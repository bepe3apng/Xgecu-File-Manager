"""Amlogic eMMC MPT 01.00.00 at the start of the reserved partition."""
import re
import struct

TABLE_OFFSET = 36 * 1024 * 1024
MAGIC = b"MPT\0"
VERSION = b"01.00.00".ljust(12, b"\0")
HEADER = struct.Struct("<4s12sII")
ENTRY = struct.Struct("<16sQQI4x")
MAX_ENTRIES = 32
TABLE_SECTORS = (HEADER.size + MAX_ENTRIES * ENTRY.size + 511) // 512


def parse(data, user_bytes):
    """Return byte ranges, an empty list for absent magic, or raise for invalid MPT."""
    if not data.startswith(MAGIC):
        return []
    if len(data) < HEADER.size:
        raise ValueError("Amlogic MPT: усечённый заголовок")
    _, version, count, checksum = HEADER.unpack_from(data)
    if version != VERSION or not 1 <= count <= MAX_ENTRIES:
        raise ValueError("Amlogic MPT: неподдерживаемая версия или число записей")
    table_size = HEADER.size + count * ENTRY.size
    if len(data) < table_size:
        raise ValueError("Amlogic MPT: усечённая таблица")

    # The vendor checksum sums the first entry repeatedly, once per partition.
    words = struct.unpack_from("<10I", data, HEADER.size)
    if (sum(words) * count) & 0xffffffff != checksum:
        raise ValueError("Amlogic MPT: неверная контрольная сумма")

    rows = []
    names = set()
    for index in range(count):
        raw_name, size, offset, _ = ENTRY.unpack_from(data, HEADER.size + index * ENTRY.size)
        raw_name = raw_name.rstrip(b"\0")
        if not re.fullmatch(rb"[A-Za-z0-9_.-]+", raw_name) or raw_name in (b".", b".."):
            raise ValueError("Amlogic MPT: некорректное имя раздела")
        name = raw_name.decode("ascii")
        if name in names or not size or (offset | size) % 512 or offset + size > user_bytes:
            raise ValueError(f"Amlogic MPT: повтор имени или неверный диапазон раздела {name}")
        names.add(name)
        rows.append(dict(name=name, offset=offset, size=size))

    ordered = sorted(rows, key=lambda row: row["offset"])
    if any(a["offset"] + a["size"] > b["offset"] for a, b in zip(ordered, ordered[1:])):
        raise ValueError("Amlogic MPT: разделы пересекаются")
    reserved = next((row for row in rows if row["name"] == "reserved"), None)
    if not reserved or reserved["offset"] != TABLE_OFFSET or reserved["size"] < table_size:
        raise ValueError("Amlogic MPT: таблица вне начала раздела reserved")
    return rows
