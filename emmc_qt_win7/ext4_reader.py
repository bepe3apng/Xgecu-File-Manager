"""Bounded read-only ext4 browser: extents, no mount or native libraries."""
import struct
from pathlib import Path
import dump_tools as d


class Ext4:
    def __init__(self, stream, offset, size, cancel=None):
        self.stream, self.offset, self.size, self.cancel = stream, offset, size, cancel
        sb = self.read(1024, 1024)
        if sb[56:58] != b"\x53\xef":
            raise ValueError("Сигнатура ext4 не найдена")
        u32 = lambda n: struct.unpack_from("<I", sb, n)[0]
        log = u32(24)
        if log > 6:
            raise ValueError("Некорректный размер блока")
        self.bs = 1024 << log
        self.ipg, self.isize = u32(40), struct.unpack_from("<H", sb, 88)[0]
        self.incompat = u32(96)
        # ENCRYPT permits unencrypted inodes; encrypted inode content is rejected.
        # FILETYPE, RECOVER (read-only warning), EXTENTS, 64BIT, FLEX_BG, ENCRYPT.
        if self.incompat & ~0x102c6:
            raise ValueError("Неподдерживаемые incompat-флаги ext4: %x" % self.incompat)
        self.descsize = max(32, struct.unpack_from("<H", sb, 254)[0]) if self.incompat & 128 else 32
        self.inodes = u32(0)
        if not self.ipg or not 128 <= self.isize <= self.bs or not 32 <= self.descsize <= self.bs:
            raise ValueError("Некорректная геометрия ext4")

    def read(self, offset, length):
        d.checkpoint(self.cancel)
        if offset < 0 or length < 0 or offset+length > self.size:
            raise ValueError("Метаданные ext4 выходят за раздел")
        self.stream.seek(self.offset+offset)
        data = self.stream.read(length)
        if len(data) != length:
            raise OSError("Короткое чтение ext4")
        return data

    def inode(self, number):
        if not 1 <= number <= self.inodes:
            raise ValueError("Некорректный inode")
        group, local = divmod(number-1, self.ipg)
        desc = self.read((2 if self.bs == 1024 else 1)*self.bs+group*self.descsize, self.descsize)
        table = struct.unpack_from("<I", desc, 8)[0]
        if self.incompat & 128:
            table |= struct.unpack_from("<I", desc, 40)[0] << 32
        raw = self.read(table*self.bs+local*self.isize, self.isize)
        mode = struct.unpack_from("<H", raw)[0]
        size = struct.unpack_from("<I", raw, 4)[0] | struct.unpack_from("<I", raw, 108)[0] << 32
        return mode, size, raw

    def extents(self, node, expected=None, seen=None):
        seen = set() if seen is None else seen
        magic, count, maximum, depth = struct.unpack_from("<HHHH", node)
        if magic != 0xf30a or depth > 5 or count > maximum or 12+count*12 > len(node) or (expected is not None and depth != expected):
            raise ValueError("Повреждённое дерево extents")
        output = []
        for i in range(count):
            entry = node[12+i*12:24+i*12]
            logical = struct.unpack_from("<I", entry)[0]
            if depth:
                lo, hi = struct.unpack_from("<IH", entry, 4)
                block = lo | hi << 32
                if block in seen or len(seen) >= 4096:
                    raise ValueError("Цикл или слишком большое дерево extents")
                seen.add(block)
                output.extend(self.extents(self.read(block*self.bs, self.bs), depth-1, seen))
            else:
                length, hi, lo = struct.unpack_from("<HHI", entry, 4)
                unwritten = length > 32768
                count_blocks = length-32768 if unwritten else length
                if not count_blocks:
                    raise ValueError("Пустой extent")
                output.append((logical, count_blocks, lo | hi << 32, unwritten))
        return output

    def content(self, number, limit=32*1024*1024):
        mode, size, raw = self.inode(number)
        if struct.unpack_from("<I", raw, 32)[0] & 0x800:
            raise ValueError("Файл или каталог зашифрован (fscrypt); чтение без ключа не поддерживается")
        if size > limit:
            raise ValueError("Файл/каталог превышает предел 32 МиБ")
        if not struct.unpack_from("<I", raw, 32)[0] & 0x80000:
            raise ValueError("Поддерживаются inode с extents; legacy indirect/inline не поддерживаются")
        extents = sorted(self.extents(raw[40:100]))
        data, last = bytearray(size), 0
        for logical, count, physical, unwritten in extents:
            start = logical*self.bs
            if start < last:
                raise ValueError("Пересекающиеся extents")
            last = start+count*self.bs
            length = min(count*self.bs, max(0, size-start))
            if length and not unwritten:
                data[start:start+length] = self.read(physical*self.bs, length)
        return mode, bytes(data)

    def directory(self, number):
        mode, data = self.content(number)
        if mode & 0xf000 != 0x4000:
            raise ValueError("Это не каталог")
        rows, pos = [], 0
        while pos < len(data):
            d.checkpoint(self.cancel)
            if pos+8 > len(data):
                raise ValueError("Обрезанная запись каталога")
            inode, length, namelen = struct.unpack_from("<IHB", data, pos)
            if length < 8 or length % 4 or pos+length > len(data) or namelen > length-8:
                raise ValueError("Повреждённая запись каталога")
            if inode:
                name = data[pos+8:pos+8+namelen].decode("utf8", "replace")
                rows.append(dict(name=name, inode=inode))
            pos += length
        return rows

    def resolve(self, path):
        number = 2
        for name in path.split("/"):
            if name in ("", "."):
                continue
            if name == "..":
                raise ValueError("Используйте абсолютный путь без ..")
            candidates = [r for r in self.directory(number) if r["name"] == name]
            if len(candidates) != 1:
                raise ValueError("Файл/каталог не найден или неоднозначен: " + name)
            number = candidates[0]["inode"]
        return number

    def directory_size(self, number):
        pending, seen = [number], set()
        total = 0
        while pending:
            current = pending.pop()
            if current in seen:
                raise ValueError("Повторная ссылка на каталог ext4")
            seen.add(current)
            for entry in self.directory(current):
                if entry["name"] in (".", ".."):
                    continue
                inode = entry["inode"]
                mode, size, _ = self.inode(inode)
                kind = mode & 0xf000
                if kind == 0x4000:
                    pending.append(inode)
                elif kind == 0x8000:
                    total += size
        return total


def inspect(image, offset, size, internal="/", destination=None, cancel=None, progress=None,
            *, include_directory_sizes=False):
    with open(image, "rb") as stream:
        fs = Ext4(stream, offset, size, cancel)
        number = fs.resolve(internal)
        mode, length, raw = fs.inode(number)
        report = dict(path=str(Path(image).resolve()), internal=internal, size=length,
                      warnings=["Журнал не воспроизводится; контрольные суммы метаданных не проверяются",
                                "Поддерживаются extents; encrypted, inline и legacy indirect отклоняются"])
        if mode & 0xf000 == 0x4000:
            report["entries"] = []
            for row in fs.directory(number):
                if row["name"] in (".", ".."):
                    continue
                if "/" in row["name"] or "\0" in row["name"]:
                    raise ValueError("Некорректное имя ext4")
                entry_mode, entry_size, _ = fs.inode(row["inode"])
                kind = {0x4000: "directory", 0x8000: "file",
                        0xa000: "symlink"}.get(entry_mode & 0xf000, "other")
                row.update(size=entry_size, kind=kind)
                if include_directory_sizes and kind == "directory":
                    try:
                        row["directory_size"] = fs.directory_size(row["inode"])
                    except (ValueError, OSError) as error:
                        row["directory_size_error"] = str(error)
                report["entries"].append(row)
        elif mode & 0xf000 == 0x8000:
            _, data = fs.content(number)
            if destination:
                d.checkpoint(cancel)
                with open(destination, "xb") as output:
                    output.write(data)
                report["output"] = str(Path(destination).resolve())
            else:
                report["preview"] = data[:65536].decode("utf8", "replace")
                report["preview_truncated"] = len(data) > 65536
        else:
            raise ValueError("Ссылки и специальные файлы не извлекаются")
    if progress:
        progress(100, 0)
    return report
