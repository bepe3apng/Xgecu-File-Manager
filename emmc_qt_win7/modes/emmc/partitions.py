"""Анализ разметки User Area: GPT и MBR."""
import struct

from android_boot import image_type

_FS_SIGNATURES = (
    (0x438, b'\x53\xEF', 'EXT4'), (0x400, b'\x10\x20\xF5\xF2', 'F2FS'),
    (0x400, b'\xE2\xE1\xF5\xE0', 'EROFS'), (0x000, b'hsqs', 'SquashFS'),
    (0x003, b'NTFS    ', 'NTFS'), (0x003, b'EXFAT   ', 'exFAT'),
)

_MBR_TYPE_NAMES = {
    0x83: "Linux", 0x07: "NTFS/exFAT", 0x0B: "FAT32",
    0x0C: "FAT32-LBA", 0x05: "Extended", 0x0F: "Ext-LBA",
}


def fat_type(sec):
    """Classify FAT using the BIOS parameter block, independent of its label."""
    if len(sec) < 512 or sec[510:512] != b"\x55\xaa" or sec[0] not in (0xEB, 0xE9):
        return None
    sector_size, cluster_size, reserved, copies, root_entries, total16, _, fat16 = (
        struct.unpack_from("<HBHBHHBH", sec, 11)
    )
    if (sector_size not in (512, 1024, 2048, 4096)
            or cluster_size not in (1, 2, 4, 8, 16, 32, 64, 128)
            or not reserved or not copies):
        return None
    total32, fat32 = struct.unpack_from("<II", sec, 32)
    total = total16 or total32
    fat_size = fat16 or fat32
    root_sectors = (root_entries * 32 + sector_size - 1) // sector_size
    clusters = (total - reserved - copies * fat_size - root_sectors) // cluster_size
    if not fat_size or clusters <= 0:
        return None
    if not fat16 and not root_entries and not total16:
        root_cluster = struct.unpack_from("<I", sec, 44)[0]
        if 2 <= root_cluster < clusters + 2 <= 0x0FFFFFF0 and (clusters + 2) * 4 <= fat_size * sector_size:
            return "FAT32"
    if fat16 and root_entries:
        if clusters < 4085 and ((clusters + 2) * 3 + 1) // 2 <= fat_size * sector_size:
            return "FAT12"
        if 4085 <= clusters < 65525 and (clusters + 2) * 2 <= fat_size * sector_size:
            return "FAT16"
    return None


def fs_magic(sec) -> str:
    if not sec or sec.count(0) > len(sec) - 4:
        return "(blank)"
    boot_type = image_type(sec)
    if boot_type:
        return boot_type
    if sec[0:8] == b"\x88\x16\x88\x58" or sec[0:4] == b"\x3a\xff\x26\xed":
        return "sparse-img"
    fat = fat_type(sec)
    if fat:
        return fat
    for sig_offset, sig_bytes, fs_name in _FS_SIGNATURES:
        if len(sec) >= sig_offset + len(sig_bytes) and \
                sec[sig_offset:sig_offset + len(sig_bytes)] == sig_bytes:
            return fs_name
    return "?"


def _sample_fs(sample_fn, lba, default):
    try:
        return fs_magic(sample_fn(lba, 4))
    except Exception:
        return default


def _gpt_row(first, last, name, fs, is_table=False):
    return {
        "name": name,
        "first": first,
        "last": last,
        "size": (last - first + 1) * 512 / (1024 * 1024),
        "fs": fs,
        **({"is_table": True} if is_table else {}),
    }


def parse_gpt(buf, sample_fn, abort_check=None) -> list:
    """Разбор GPT-заголовка и таблицы записей из первых 64 секторов."""
    gpt = buf[512:1024]
    entry_lba = struct.unpack_from("<Q", gpt, 72)[0]
    num = struct.unpack_from("<I", gpt, 80)[0]
    esize = struct.unpack_from("<I", gpt, 84)[0]
    gpt_table_sectors = int(entry_lba + (num * esize + 511) // 512)

    parts = [_gpt_row(0, gpt_table_sectors - 1, "Таблица разметки GPT", "GPT", True)]

    for i in range(min(num, 128)):
        if abort_check and abort_check():
            break
        off = entry_lba * 512 + i * esize
        if off + esize > len(buf):
            break
        e = buf[off:off + esize]
        if e[:16] == b"\x00" * 16:
            continue
        f_lba, l_lba = struct.unpack_from("<Q", e, 32)[0], struct.unpack_from("<Q", e, 40)[0]
        name = e[56:128].decode("utf-16-le", "replace").rstrip("\x00") or f"part_{i+1}"
        parts.append(_gpt_row(f_lba, l_lba, name, _sample_fs(sample_fn, f_lba, "err")))
    return parts


def parse_mbr(buf, sample_fn, abort_check=None) -> list:
    """Разбор таблицы разделов DOS/MBR из LBA 0."""
    parts = [_gpt_row(0, 0, "Таблица разметки MBR", "MBR", True)]

    for i in range(4):
        if abort_check and abort_check():
            break
        entry = buf[446 + i * 16: 446 + (i + 1) * 16]
        part_type = entry[4]
        if part_type == 0x00:
            continue
        first_lba, num_sectors = struct.unpack_from("<II", entry, 8)
        if num_sectors == 0:
            continue
        type_str = _MBR_TYPE_NAMES.get(part_type, f"Type 0x{part_type:02X}")
        parts.append(_gpt_row(
            first_lba, first_lba + num_sectors - 1,
            f"p{i+1} [{type_str}]",
            _sample_fs(sample_fn, first_lba, "?"),
        ))
    return parts


def parse(buf, sample_fn, log_cb, abort_check=None, user_sectors=None) -> list:
    _, parts = parse_with_scheme(buf, sample_fn, log_cb, abort_check, user_sectors)
    return parts


def parse_with_scheme(buf, sample_fn, log_cb, abort_check=None, user_sectors=None):
    """Возвращает тип принятой разметки и строки её таблицы."""
    import mstar_partitions
    if mstar_partitions.detected(buf):
        if not user_sectors:
            log_cb("[!] MStar: неизвестна ёмкость USER; таблица не принята.")
            return None, []
        try:
            rows, warnings = mstar_partitions.parse(buf, user_sectors * 512)
        except ValueError as error:
            log_cb("[!] " + str(error))
            return None, []
        for warning in warnings:
            log_cb("[!] " + warning)
        log_cb("[+] Обнаружена MStar разметка.")
        parts = []
        for row in rows:
            if abort_check and abort_check():
                return None, []
            first = row["offset"] // 512
            last = first + row["size"] // 512 - 1
            parts.append(_gpt_row(first, last, row["name"],
                                  _sample_fs(sample_fn, first, "?")))
        return "MStar", parts
    if len(buf) >= 1024 and buf[512:520] == b"EFI PART":
        log_cb("[+] Обнаружена GPT разметка.")
        return "GPT", parse_gpt(buf, sample_fn, abort_check)
    if len(buf) >= 512 and buf[510:512] == b"\x55\xAA":
        log_cb("[+] Обнаружена MBR разметка (DOS/MBR Table).")
        return "MBR", parse_mbr(buf, sample_fn, abort_check)
    import amlogic_partitions as mpt
    from .protocol import CHUNK_SECTORS

    table_lba = mpt.TABLE_OFFSET // 512
    # The session reads this aligned table location in a full T48 chunk.
    if user_sectors and user_sectors >= table_lba + CHUNK_SECTORS:
        if abort_check and abort_check():
            return None, []
        data = sample_fn(table_lba, mpt.TABLE_SECTORS)
        if abort_check and abort_check():
            return None, []
        try:
            rows = mpt.parse(data, user_sectors * 512)
        except ValueError as error:
            log_cb("[!] " + str(error))
            return None, []
        if rows:
            parts = []
            for row in rows:
                if abort_check and abort_check():
                    return None, []
                first = row["offset"] // 512
                last = first + row["size"] // 512 - 1
                parts.append(_gpt_row(first, last, row["name"],
                                      _sample_fs(sample_fn, first, "?")))
            log_cb("[+] Обнаружена разметка Amlogic MPT.")
            return "Amlogic MPT", parts
    log_cb("[-] Разметка GPT, MBR и Amlogic MPT не обнаружена.")
    return None, []
