"""Read Android liblp metadata from a RAW super container."""
import hashlib
import re
import struct

SECTOR = 512
GEOMETRY_OFFSETS = (4096, 8192)
METADATA_OFFSET = 12288
GEOMETRY_MAGIC = b"gDla"
METADATA_MAGIC = b"0PLA"
TABLE_ENTRIES = tuple(map(struct.Struct, ("<36sIIII", "<QIQI", "<36sIQ", "<QIIQ36sI")))


def _read(stream, base, size, offset, length):
    if offset + length > size:
        raise ValueError("Android Super: данные выходят за границы контейнера")
    stream.seek(base + offset)
    data = stream.read(length)
    if len(data) != length:
        raise ValueError("Android Super: короткое чтение")
    return data


def detected(stream, base, size):
    for offset in GEOMETRY_OFFSETS:
        if offset + 4 <= size:
            stream.seek(base + offset)
            if stream.read(4) == GEOMETRY_MAGIC:
                return True
    return False


def _digest(data, offset):
    return hashlib.sha256(data[:offset] + bytes(32) + data[offset + 32:]).digest()


def _geometry(read):
    for offset in GEOMETRY_OFFSETS:
        data = read(offset, 52)
        if data[:4] != GEOMETRY_MAGIC or struct.unpack_from("<I", data, 4)[0] != len(data):
            continue
        if _digest(data, 8) != data[8:40]:
            continue
        maximum, slots, block = struct.unpack_from("<III", data, 40)
        if (512 <= maximum <= 1024 * 1024 and maximum % SECTOR == 0
                and 1 <= slots <= 32 and block >= SECTOR and block % SECTOR == 0):
            return maximum, slots
    raise ValueError("Android Super: повреждена геометрия liblp")


def _tables(read, offset, maximum):
    prefix = read(offset, 128)
    magic, major, minor, header_size = struct.unpack_from("<4sHHI", prefix)
    expected_size = {0: 128, 1: 128, 2: 256}.get(minor)
    if magic != METADATA_MAGIC or major != 10 or header_size != expected_size:
        raise ValueError("неподдерживаемый заголовок liblp")
    header = read(offset, header_size)
    length = struct.unpack_from("<I", header, 44)[0]
    if length > maximum - header_size or _digest(header, 12) != header[12:44]:
        raise ValueError("повреждён заголовок liblp")
    data = read(offset + header_size, length)
    if hashlib.sha256(data).digest() != header[48:80]:
        raise ValueError("повреждены таблицы liblp")

    result = []
    ranges = []
    for index, entry in enumerate(TABLE_ENTRIES):
        start, count, stride = struct.unpack_from("<III", header, 80 + index * 12)
        end = start + count * stride
        if stride != entry.size or end > length:
            raise ValueError("неверные границы таблицы liblp")
        if count:
            ranges.append((start, end))
        result.append(list(entry.iter_unpack(data[start:end])))
    ranges.sort()
    if any(a[1] > b[0] for a, b in zip(ranges, ranges[1:])):
        raise ValueError("таблицы liblp пересекаются")
    return result


def partitions(stream, base, size):
    """Return slot 0 rows and whether the backup metadata was used."""
    def read(offset, length):
        return _read(stream, base, size, offset, length)

    maximum, slots = _geometry(read)
    reserved_end = METADATA_OFFSET + 2 * slots * maximum
    for backup in (False, True):
        offset = METADATA_OFFSET + (slots * maximum if backup else 0)
        try:
            tables = _tables(read, offset, maximum)
        except ValueError as error:
            if backup:
                raise ValueError("Android Super: обе копии метаданных слота 0 недоступны (" + str(error) + ")") from error
        else:
            return _partition_rows(tables, base, size, reserved_end), backup


def _partition_rows(tables, base, size, reserved_end):
    partitions, extents, groups, devices = tables
    if len(devices) != 1:
        raise ValueError("Android Super: требуется контейнер на одном блочном устройстве")
    first, _, _, device_size, _, _ = devices[0]
    data_start = first * SECTOR
    if not reserved_end <= data_start <= device_size <= size:
        raise ValueError("Android Super: неверные границы блочного устройства")

    names, rows = set(), []
    for raw_name, _, first_extent, count, group in partitions:
        name = raw_name.split(b"\0", 1)[0]
        if (not re.fullmatch(rb"[A-Za-z0-9_-]+", name) or name in names
                or group >= len(groups) or first_extent + count > len(extents)):
            raise ValueError("Android Super: некорректная запись логического раздела")
        names.add(name)
        spans = []
        for sectors, kind, start, source in extents[first_extent:first_extent + count]:
            length = sectors * SECTOR
            if not length or kind not in (0, 1):
                raise ValueError("Android Super: неподдерживаемый экстент")
            offset = None
            if kind == 0:
                start *= SECTOR
                if source != 0 or start < data_start or start + length > device_size:
                    raise ValueError("Android Super: экстент вне области данных")
                offset = base + start
            spans.append((offset, length))
        total = sum(length for _, length in spans)
        if total > device_size:
            raise ValueError("Android Super: неверный размер логического раздела")
        rows.append(dict(name=name.decode("ascii"), offset=spans[0][0] if len(spans) == 1 else None,
                         size=total, extents=spans))
    return rows


class ExtentReader:
    """Sequential view of a logical partition, including zero extents."""

    def __init__(self, stream, extents):
        self.stream = stream
        self.extents = iter(extents)
        self.offset = None
        self.remaining = 0

    def read(self, length):
        result = bytearray()
        while len(result) < length:
            if not self.remaining:
                extent = next(self.extents, None)
                if extent is None:
                    break
                self.offset, self.remaining = extent
            count = min(length - len(result), self.remaining)
            if self.offset is None:
                result.extend(bytes(count))
            else:
                self.stream.seek(self.offset)
                block = self.stream.read(count)
                if len(block) != count:
                    raise OSError("Android Super: короткое чтение экстента")
                result.extend(block)
                self.offset += count
            self.remaining -= count
        return bytes(result)
