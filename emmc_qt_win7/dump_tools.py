"""Offline image inspection. No USB access or changes to source files."""
import hashlib
import re
import struct
import zlib
from pathlib import Path

CHUNK = 4 * 1024 * 1024


class Cancelled(Exception):
    pass


def checkpoint(cancel):
    if cancel and cancel():
        raise Cancelled("Операция отменена")


def partitions(path):
    """Read bounded partition metadata and report invalid tables explicitly."""
    result, warnings = [], []
    size = Path(path).stat().st_size
    with open(path, "rb") as f:
        head = f.read(1024)
        import mstar_partitions
        if mstar_partitions.detected(head):
            f.seek(0)
            return mstar_partitions.parse(f.read(mstar_partitions.MAX_TABLE_BYTES), size, allow_partial=True)
        if head[512:520] == b"EFI PART":
            hdr = head[512:1024]
            length = struct.unpack_from("<I", hdr, 12)[0]
            if not 92 <= length <= 512:
                return [], ["Некорректный размер GPT-заголовка"]
            crc = struct.unpack_from("<I", hdr, 16)[0]
            check = bytearray(hdr[:length])
            check[16:20] = b"\0" * 4
            if zlib.crc32(check) & 0xffffffff != crc:
                warnings.append("CRC GPT-заголовка не совпадает")
            lba, count, stride, table_crc = struct.unpack_from("<QIII", hdr, 72)
            if not 1 <= count <= 4096 or not 128 <= stride <= 1024 or stride % 8:
                return [], warnings + ["Некорректная геометрия GPT"]
            offset, total = lba * 512, count * stride
            if offset < 1024 or offset + total > size:
                return [], warnings + ["Таблица GPT выходит за файл"]
            f.seek(offset)
            raw = f.read(total)
            if len(raw) != total:
                raise OSError("Короткое чтение GPT")
            if zlib.crc32(raw) & 0xffffffff != table_crc:
                warnings.append("CRC записей GPT не совпадает")
            for i in range(count):
                entry = raw[i * stride:(i + 1) * stride]
                if entry[:16] == b"\0" * 16:
                    continue
                first, last = struct.unpack_from("<QQ", entry, 32)
                name = entry[56:128].decode("utf-16le", "replace").rstrip("\0")
                if last < first or (last + 1) * 512 > size:
                    warnings.append(f"Раздел {name or i}: диапазон вне файла")
                    continue
                result.append(dict(name=name or f"gpt_{i+1}", offset=first * 512,
                                   size=(last - first + 1) * 512))
            warnings.append("Резервная GPT и совместимость с устройством не проверены")
        elif head[510:512] == b"\x55\xaa":
            for i in range(4):
                entry = head[446+i*16:462+i*16]
                kind = entry[4]
                first, count = struct.unpack_from("<II", entry, 8)
                if not kind or not count:
                    continue
                if kind in (5, 15, 133):
                    from image_workbench import logical_partitions
                    rows, issues = logical_partitions(f, first, count, size)
                    result.extend(rows)
                    warnings.extend(issues)
                    continue
                if kind == 238:
                    warnings.append("Защитная MBR без доступной основной GPT")
                    continue
                if (first + count) * 512 > size:
                    warnings.append(f"MBR {i+1}: диапазон вне файла")
                    continue
                result.append(dict(name=f"mbr_{i+1}", offset=first*512, size=count*512))
        else:
            import amlogic_partitions as mpt
            f.seek(mpt.TABLE_OFFSET)
            data = f.read(mpt.TABLE_SECTORS * 512)
            try:
                rows = mpt.parse(data, size)
            except ValueError as error:
                return [], [str(error)]
            if rows:
                return rows, ["Обнаружена разметка Amlogic MPT"]
            warnings.append("GPT, MBR и Amlogic MPT не найдены; это не доказывает повреждение дампа")
    return result, warnings


def passport(path, cancel=None, progress=None):
    path = Path(path)
    before = path.stat()
    digest, props, markers = hashlib.sha256(), {}, set()
    signatures = {b"AMLOGIC": "Amlogic", b"MStar": "MStar", b"RTK_BOOT": "Realtek",
                  b"U-Boot": "U-Boot", b"ANDROID!": "Android boot",
                  b"sunxi": "Allwinner", b"Allwinner": "Allwinner",
                  b"RK32": "Rockchip RK32", b"RK33": "Rockchip RK33",
                  b"RK35": "Rockchip RK35", b"preloader": "Preloader",
                  b"Hisilicon": "HiSilicon", b"RTD28": "Realtek RTD28"}
    carry, done = b"", 0
    with path.open("rb") as f:
        while True:
            checkpoint(cancel)
            block = f.read(CHUNK)
            if not block:
                break
            digest.update(block)
            data = carry + block
            for sig, title in signatures.items():
                if sig in data:
                    markers.add(title)
            for m in re.finditer(rb"(ro\.(?:product|build|board|hardware|vendor)[a-zA-Z0-9_.-]*)=([^\x00\r\n]{1,160})(?=[\x00\r\n])", data):
                if len(props) < 200:
                    props.setdefault(m[1].decode("ascii"), m[2].decode("utf8", "replace"))
            carry = data[-512:]
            done += len(block)
            if progress:
                progress(100 * done / max(before.st_size, 1), 0)
    if (path.stat().st_size, path.stat().st_mtime_ns) != (before.st_size, before.st_mtime_ns):
        raise OSError("Образ изменился во время анализа")
    checkpoint(cancel)
    try:
        rows, warnings = partitions(path)
    except (ValueError, struct.error) as error:
        rows, warnings = [], ["Ошибка разбора разметки: " + str(error)]
    from modes.emmc.partitions import fs_magic
    with path.open("rb") as stream:
        filesystem = fs_magic(stream.read(2048))
    return dict(filesystem_signature=filesystem, path=str(path.resolve()), size=before.st_size, sha256=digest.hexdigest(),
                signatures=sorted(markers), properties=props, partitions=rows,
                warnings=warnings + ["Сигнатуры не подтверждают целостность или работоспособность прошивки"])


def backup_set(folder, cancel=None, progress=None):
    """Find candidates without silently selecting ambiguous roles."""
    folder = Path(folder)
    candidates = {key: [] for key in ("USER", "BOOT1", "BOOT2", "EXTCSD")}
    for p in sorted(folder.iterdir()):
        checkpoint(cancel)
        if not p.is_file():
            continue
        name, stem = p.name.lower(), p.stem.lower()
        aliases = {"USER": ("userdata", "user", "rom1"),
                   "BOOT1": ("boot1", "boot0", "rom2"),
                   "BOOT2": ("boot2", "rom3"),
                   "EXTCSD": ("extcsd", "ext_csd", "ecsd_csd")}
        for key, names in aliases.items():
            if name in names or stem in names or any(name.endswith("."+n) for n in names):
                candidates[key].append(p)
    report, warnings = {}, []
    chosen = {key: paths[0] for key, paths in candidates.items() if len(paths) == 1}
    total = sum(p.stat().st_size for p in chosen.values())
    done = 0
    ext = None
    for key, paths in candidates.items():
        checkpoint(cancel)
        if len(paths) != 1:
            report[key] = dict(status="Отсутствует" if not paths else "Неоднозначно: выберите вручную",
                               candidates=[str(p.resolve()) for p in paths])
            continue
        p = paths[0]
        before = p.stat()
        size, h = before.st_size, hashlib.sha256()
        with p.open("rb") as f:
            while True:
                checkpoint(cancel)
                b = f.read(CHUNK)
                if not b:
                    break
                h.update(b)
                done += len(b)
                if progress:
                    progress(100 * done / max(total, 1), 0)
        if (p.stat().st_size, p.stat().st_mtime_ns) != (size, before.st_mtime_ns):
            raise OSError(f"Файл изменился: {p.name}")
        issues = []
        if not size:
            issues.append("Пустой файл")
        if key == "EXTCSD":
            if size not in (512, 544):
                issues.append("EXT_CSD должен иметь размер 512 или 544 байта")
            else:
                ext = p.read_bytes()[:512]
        elif size % 512:
            issues.append("Размер не кратен сектору 512 байт")
        report[key] = dict(path=str(p.resolve()), size=size, sha256=h.hexdigest(),
                           status="; ".join(issues) if issues else "Файл прочитан")
    if ext is not None:
        capacities = {"USER": int.from_bytes(ext[212:216], "little") * 512,
                      "BOOT1": ext[226] * 128 * 1024, "BOOT2": ext[226] * 128 * 1024}
        for key, capacity in capacities.items():
            if key in chosen and "size" in report[key]:
                report[key]["capacity_from_file"] = capacity
                if capacity and report[key]["size"] != capacity:
                    warnings.append(f"{key}: размер файла отличается от геометрии EXT_CSD")
                if not capacity:
                    warnings.append(f"{key}: геометрия из EXT_CSD не определена")
    warnings += ["Имена файлов — кандидаты, принадлежность одному чипу не подтверждена",
                 "EXT_CSD из файла не заменяет свежие регистры; готовность к записи не проверялась",
                 "SHA256 вычислены сейчас, эталонного manifest для проверки происхождения нет"]
    return dict(folder=str(folder.resolve()), files=report, warnings=warnings)


def compare_images(left, right, cancel=None, progress=None):
    paths = [Path(left), Path(right)]
    stats = [p.stat() for p in paths]
    hashes = [hashlib.sha256(), hashlib.sha256()]
    different, first, offset = 0, None, 0
    with paths[0].open("rb") as a, paths[1].open("rb") as b:
        while True:
            checkpoint(cancel)
            x, y = a.read(CHUNK), b.read(CHUNK)
            if not x and not y:
                break
            hashes[0].update(x)
            hashes[1].update(y)
            if x != y:
                shared = min(len(x), len(y))
                differing = sum(u != v for u, v in zip(x, y))
                different += differing + abs(len(x) - len(y))
                if first is None:
                    first = offset + next((i for i in range(shared) if x[i] != y[i]), shared)
            offset += max(len(x), len(y))
            if progress:
                progress(100 * offset / max(stats[0].st_size, stats[1].st_size, 1), 0)
    for p, st in zip(paths, stats):
        if (p.stat().st_size, p.stat().st_mtime_ns) != (st.st_size, st.st_mtime_ns):
            raise OSError("Файл изменился во время сравнения")
    tables = [partitions(p) for p in paths]
    return dict(identical=different == 0, different_bytes=different, first_difference=first,
                images=[dict(path=str(p.resolve()), size=st.st_size, sha256=h.hexdigest(),
                             partitions=t[0], warnings=t[1])
                        for p, st, h, t in zip(paths, stats, hashes, tables)],
                same_partition_layout=tables[0][0] == tables[1][0] if all(t[0] for t in tables) else None)
