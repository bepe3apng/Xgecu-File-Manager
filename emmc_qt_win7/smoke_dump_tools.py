"""Offline regression scenarios; no USB."""
import tempfile
import struct
import zlib
from pathlib import Path
import dump_tools as d


def main():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        a, b = root / "a.bin", root / "b.bin"
        a.write_bytes(b"A" * (d.CHUNK - 8) + b"U-Boot\0ro.product.model=TEST\0")
        b.write_bytes(a.read_bytes())
        assert d.compare_images(a, b)["identical"]
        data = bytearray(b.read_bytes())
        data[7] = 0
        b.write_bytes(data + b"END")
        r = d.compare_images(a, b)
        assert r["different_bytes"] == 4 and r["first_difference"] == 7
        r = d.passport(a)
        assert r["properties"]["ro.product.model"] == "TEST" and "U-Boot" in r["signatures"]
        try:
            d.passport(a, cancel=lambda: True)
            raise AssertionError("Cancellation ignored")
        except d.Cancelled:
            pass
        folder = root / "set"
        folder.mkdir()
        (folder / "userdata.img").write_bytes(b"\0" * 1024)
        (folder / "boot1.bin").write_bytes(b"\0" * 512)
        (folder / "boot1.img").write_bytes(b"\0" * 512)
        (folder / "boot2.bin").write_bytes(b"\0" * 512)
        (folder / "EXT_CSD.bin").write_bytes(b"\0" * 17)
        r = d.backup_set(folder)
        assert "Неоднозначно" in r["files"]["BOOT1"]["status"]
        assert "512" in r["files"]["EXTCSD"]["status"]
        disk = bytearray(512 * 16)
        disk[512:520] = b"EFI PART"
        struct.pack_into("<I", disk, 524, 92)
        table = bytearray(128)
        table[:16] = b"X" * 16
        struct.pack_into("<QQ", table, 32, 4, 7)
        table[56:64] = "test".encode("utf-16le")
        disk[1024:1152] = table
        struct.pack_into("<QIII", disk, 584, 2, 1, 128, zlib.crc32(table))
        struct.pack_into("<I", disk, 528, zlib.crc32(disk[512:604]))
        a.write_bytes(disk)
        rows, warnings = d.partitions(a)
        assert rows[0]["size"] == 2048 and not any("CRC" in w for w in warnings)
        disk[1024] ^= 1
        a.write_bytes(disk)
        assert any("CRC записей" in w for w in d.partitions(a)[1])
        assert a.read_bytes() == disk
    print("PASS: offline passport, comparison, backup ambiguity, GPT CRC, cancellation")


if __name__ == "__main__":
    main()
