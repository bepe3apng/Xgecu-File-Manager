"""MStar 0x1630 / 0x5840 sector table, observed on CV6683H-C42.
Read-only parser. Unknown variants are rejected; no table generation.
"""
import struct
import re

MAX_TABLE_BYTES = 512 * 256


def detected(data):
    return len(data) >= 1024 and data[:4] == b"\x30\x16\0\0" and data[512:516] == b"\x40\x58\0\0"


def parse(data, image_size=None, allow_partial=False):
    if not detected(data):
        return [], []
    rows, names, terminated = [], set(), False
    for offset in range(512, min(len(data), MAX_TABLE_BYTES), 512):
        entry = data[offset:offset+512]
        if len(entry) != 512:
            raise ValueError("MStar: truncated table record")
        if entry == b"\0"*512 or entry == b"\xff"*512:
            terminated = True
            break
        if entry[:8] != b"\x40\x58" + b"\0"*6:
            if allow_partial and rows and entry[:16] == b"\0"*16:
                # A zero record header followed by foreign payload is not a
                # verified terminator. Expose only the contiguous prefix offline.
                terminated = True
                break
            raise ValueError("MStar: unsupported record signature/flags")
        first, count = struct.unpack_from("<II", entry, 8)
        raw_name = entry[16:48]
        name = raw_name.split(b"\0", 1)[0]
        if b"\0" not in raw_name or not re.fullmatch(rb"[A-Za-z0-9_.-]{1,31}", name):
            raise ValueError("MStar: invalid partition name")
        name = name.decode("ascii")
        if name in names or not count or first == 0:
            raise ValueError("MStar: duplicate name or empty/invalid range")
        row = dict(name=name, offset=first*512, size=count*512)
        if image_size is not None and (first+count)*512 > image_size:
            if not allow_partial:
                raise ValueError("MStar: partition outside USER: " + name)
            row.update(incomplete=True, available_bytes=max(0, image_size-first*512))
        names.add(name)
        rows.append(row)
    if not terminated or not rows:
        raise ValueError("MStar: no terminator within bounded table")
    table_end = offset+512
    ordered = sorted(rows, key=lambda row: row["offset"])
    if ordered[0]["offset"] < table_end or any(a["offset"]+a["size"] > b["offset"] for a,b in zip(ordered, ordered[1:])):
        raise ValueError("MStar: overlapping partitions/table")
    warnings = ["MStar: sector table; metadata checksums and other variants are not verified"]
    if entry not in (b"\0"*512, b"\xff"*512):
        warnings.insert(0, "MStar: частичный разбор до 0x%X: нулевой заголовок содержит посторонние данные. "
                        "Завершение таблицы не подтверждено; последующие записи исключены. "
                        "Список предназначен для локального просмотра, не для аппаратных операций." % offset)
    for row in rows:
        if row.get("incomplete"):
            warnings.append("MStar: %s: отсутствует %d байт до заявленного конца раздела; "
                            "извлечение полного раздела невозможно" %
                            (row["name"], row["size"]-row["available_bytes"]))
    return rows, warnings
