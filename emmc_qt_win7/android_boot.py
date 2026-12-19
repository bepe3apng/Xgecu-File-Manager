"""Bounded component ranges for Android boot and vendor_boot images."""
import struct

BOOT_MAGIC = b"ANDROID!"
VENDOR_MAGIC = b"VNDRBOOT"
MAX_HEADER_SIZE = 2128


def image_type(header):
    if header.startswith(BOOT_MAGIC):
        return "android-boot"
    if header.startswith(VENDOR_MAGIC):
        return "vendor-boot"
    return None


def components(header, image_size):
    """Return (header version, component rows with image-relative offsets)."""
    kind = image_type(header)
    if kind is None:
        raise ValueError("Сигнатура Android Boot отсутствует")

    def uint(offset):
        return struct.unpack_from("<I", header, offset)[0]

    if len(header) < 44:
        raise ValueError("Усечённый заголовок Android Boot")
    vendor = kind == "vendor-boot"
    version = uint(8 if vendor else 40)
    header_sizes = {3: 2112, 4: 2128} if vendor else {
        0: 1632, 1: 1648, 2: 1660, 3: 1580, 4: 1584,
    }
    if version not in header_sizes:
        raise ValueError(f"Неподдерживаемая версия заголовка {kind} v{version}")
    header_size = header_sizes[version]
    if len(header) < header_size or image_size < header_size:
        raise ValueError("Усечённый заголовок Android Boot")

    if vendor:
        declared_size = uint(2096)
        page_size = uint(12)
    elif version >= 3:
        declared_size = uint(20)
        page_size = 4096
    else:
        declared_size = uint(1644) if version else header_size
        page_size = uint(36)
    min_page_size = 2048 if vendor else header_size
    if (declared_size != header_size or not min_page_size <= page_size <= 65536
            or page_size & (page_size - 1)):
        raise ValueError("Некорректный размер заголовка или страницы Android Boot")

    rows = []
    # A 2 KiB Vendor Boot page cannot hold the entire header.
    cursor = (header_size + page_size - 1) // page_size * page_size
    if cursor > image_size:
        raise ValueError("Усечённая область заголовка Android Boot")

    def add(name, size, offset=None):
        nonlocal cursor
        if not size:
            return
        start = cursor if offset is None else offset
        end = start + size
        if start < cursor or start % page_size or end > image_size:
            raise ValueError(f"Компонент {name} выходит за границы или нарушает разметку Android Boot")
        rows.append(dict(name=name, offset=start, size=size))
        cursor = (end + page_size - 1) // page_size * page_size

    if vendor:
        add("vendor_ramdisk.bin", uint(24))
        add("dtb.bin", uint(2100))
        if version == 4:
            table_size, count, entry_size, config_size = struct.unpack_from("<4I", header, 2112)
            if table_size != count * entry_size or (count and entry_size < 108):
                raise ValueError("Некорректный размер таблицы vendor ramdisk")
            add("vendor_ramdisk_table.bin", table_size)
            add("bootconfig.bin", config_size)
    else:
        add("kernel.bin", uint(8))
        add("ramdisk.bin", uint(12 if version >= 3 else 16))
        if version < 3:
            add("second.bin", uint(24))
            if version >= 1:
                add("recovery_dtbo.bin", uint(1632), struct.unpack_from("<Q", header, 1636)[0])
            if version == 2:
                add("dtb.bin", uint(1648))
        if version == 4:
            add("boot_signature.bin", uint(1580))

    if not rows:
        raise ValueError("В Android Boot отсутствуют компоненты")
    return version, rows
