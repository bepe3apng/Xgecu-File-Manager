"""Offline partition workbench. Python 3.8, no external dependencies."""
import hashlib
import json
import re
import struct
from pathlib import Path
import dump_tools as d


def logical_partitions(stream, base, sectors, image_size):
    rows, warnings, seen = [], [], set()
    current, end = base, base + sectors
    for index in range(128):
        if current in seen or not base <= current < end or (current + 1)*512 > image_size:
            warnings.append("EBR: цикл или адрес вне контейнера/файла")
            break
        seen.add(current)
        stream.seek(current*512)
        raw = stream.read(512)
        if len(raw) != 512 or raw[510:] != b"\x55\xaa":
            warnings.append("EBR: неверная сигнатура")
            break
        kind = raw[450]
        start, count = struct.unpack_from("<II", raw, 454)
        first = current + start
        if kind and count:
            if kind in (5, 15, 133) or start == 0 or first + count > end or (first+count)*512 > image_size:
                warnings.append("EBR: неверный диапазон логического раздела")
                break
            rows.append(dict(name="logical_%d" % current, offset=first*512, size=count*512))
        link_kind = raw[466]
        link, length = struct.unpack_from("<II", raw, 470)
        if not link_kind:
            break
        if link_kind not in (5, 15, 133) or not length or base+link+length > end:
            warnings.append("EBR: неверная ссылка")
            break
        current = base + link
    else:
        warnings.append("EBR: превышен предел 128 звеньев")
    return rows, warnings


def _copy(source, target, size, cancel, progress=None):
    digest, done = hashlib.sha256(), 0
    while done < size:
        d.checkpoint(cancel)
        block = source.read(min(d.CHUNK, size-done))
        if not block:
            raise OSError("Короткое чтение исходного файла")
        target.write(block)
        digest.update(block)
        done += len(block)
        if progress:
            progress(100*done/max(size, 1), 0)
    return digest.hexdigest()


def extract_partition(image, index, destination, cancel=None, progress=None):
    rows, warnings = d.partitions(image)
    row = rows[index]
    # Exclusive creation also protects aliases/hardlinks to existing sources.
    output = Path(destination)
    created = False
    try:
        with open(image, "rb") as source, output.open("xb") as target:
            created = True
            source.seek(row["offset"])
            sha = _copy(source, target, row["size"], cancel, progress)
    except BaseException:
        if created:
            output.unlink()
        raise
    return dict(path=str(Path(image).resolve()), output=str(output.resolve()),
                partition=row, sha256=sha, warnings=warnings)


def compare_partitions(left, right, cancel=None, progress=None):
    a, wa = d.partitions(left)
    b, wb = d.partitions(right)
    names = sorted(set(r["name"] for r in a+b))
    report = []
    with open(left, "rb") as x, open(right, "rb") as y:
        for number, name in enumerate(names):
            d.checkpoint(cancel)
            aa = [r for r in a if r["name"] == name]
            bb = [r for r in b if r["name"] == name]
            if len(aa) != 1 or len(bb) != 1:
                report.append(dict(name=name, status="Отсутствует или неоднозначен",
                                   left=aa, right=bb))
                continue
            ra, rb = aa[0], bb[0]
            x.seek(ra["offset"]); y.seek(rb["offset"])
            lengths = [ra["size"], rb["size"]]
            hashes = [hashlib.sha256(), hashlib.sha256()]
            offset, different, first = 0, 0, None
            while offset < max(lengths):
                d.checkpoint(cancel)
                blocks = [f.read(min(d.CHUNK, max(0, size-offset)))
                          for f, size in zip((x, y), lengths)]
                for block, size, h in zip(blocks, lengths, hashes):
                    if len(block) != min(d.CHUNK, max(0, size-offset)):
                        raise OSError("Короткое чтение раздела")
                    h.update(block)
                u, v = blocks
                if u != v:
                    shared = min(len(u), len(v))
                    different += sum(c != e for c, e in zip(u, v)) + abs(len(u)-len(v))
                    if first is None:
                        first = offset + next((i for i in range(shared) if u[i] != v[i]), shared)
                offset += max(len(u), len(v))
                if progress:
                    progress(100*(number+offset/max(lengths))/max(len(names), 1), 0)
            report.append(dict(name=name, left=ra, right=rb, identical=different == 0,
                               different_bytes=different, first_difference=first,
                               sha256=[h.hexdigest() for h in hashes]))
    return dict(images=[dict(path=str(Path(p).resolve())) for p in (left, right)],
                partitions=report, warnings=wa+wb,
                matching="По точному имени; смещение первого отличия относительно раздела")


def analyze_uart(path, cancel=None, progress=None):
    patterns = {
        "MMC": r"\b(?:e?mmc|sdhci|mmcblk)\b",
        "ECC": r"\b(?:ecc|uncorrectable|bitflip)\b",
        "Bootloader": r"u-boot|bootloader|bootrom|preloader",
        "Filesystem": r"ext[234]|f2fs|ubifs|squashfs|vfs|yaffs",
        "Errors": r"error|fail|timeout|timed out|panic|corrupt|i/o",
    }
    compiled = {k: re.compile(v, re.I) for k, v in patterns.items()}
    counts = dict.fromkeys(patterns, 0)
    matches, total = [], Path(path).stat().st_size
    with open(path, "rb") as stream:
        line_number = 0
        while True:
            d.checkpoint(cancel)
            # Bound memory even for binary input or missing newlines.
            raw = stream.readline(65536)
            if not raw:
                break
            line_number += 1
            line = raw.decode("utf8", "replace").rstrip()
            categories = [k for k, pat in compiled.items() if pat.search(line)]
            for key in categories:
                counts[key] += 1
            if categories and len(matches) < 5000:
                matches.append(dict(line=line_number, categories=categories, text=line[:2000]))
            if progress:
                progress(100*stream.tell()/max(total, 1), 0)
    return dict(path=str(Path(path).resolve()), counts=counts, matches=matches,
                warnings=["Эвристический анализ; совпадения не являются диагнозом",
                          "Вывод ограничен 5000 записями; строки длиннее 64 КиБ разбиты"])


def assemble_raw(manifest, destination, cancel=None, progress=None):
    """JSON: {size: bytes, parts: [{file: relative_path, offset: bytes}]}.
    Gaps are zero-filled by file extension; partition tables must be explicit inputs.
    """
    manifest = Path(manifest).resolve()
    spec = json.loads(manifest.read_text(encoding="utf8"))
    size = spec["size"]
    if type(size) is not int or size <= 0:
        raise ValueError("size должен быть положительным целым числом байтов")
    entries = []
    for part in spec["parts"]:
        source = (manifest.parent / part["file"]).resolve()
        offset = part["offset"]
        length = source.stat().st_size
        if type(offset) is not int or offset < 0 or length <= 0 or offset+length > size:
            raise ValueError("Некорректный диапазон: " + str(source))
        entries.append((offset, length, source))
    entries.sort(key=lambda row: row[0])
    if not entries or any(a[0]+a[1] > b[0] for a,b in zip(entries, entries[1:])):
        raise ValueError("Нет частей или диапазоны пересекаются")
    output = Path(destination)
    created = False
    records = []
    try:
        with output.open("xb") as target:
            created = True
            target.truncate(size)
            for index, (offset, length, source) in enumerate(entries):
                d.checkpoint(cancel)
                target.seek(offset)
                with source.open("rb") as stream:
                    sha = _copy(stream, target, length, cancel,
                                (lambda value, speed, i=index: progress(100*(i+value/100)/len(entries), 0))
                                if progress else None)
                records.append(dict(path=str(source), offset=offset, size=length, sha256=sha))
    except BaseException:
        if created:
            output.unlink()
        raise
    return dict(manifest=dict(path=str(manifest)), output=str(output.resolve()), size=size,
                parts=records, warnings=["Промежутки заполнены нулями; GPT/MBR автоматически не создаются",
                                        "Результат не подтверждает пригодность для записи на чип"])
