"""Offline structural patcher tests; synthetic images, no hardware access."""
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from modes.emmc.firmware import checksum, inspect_firmware, prepare_firmware


def make_image(size=4096, version=7, vnc=False, duplicate=False):
    data = bytearray(size)
    data[:4] = bytes.fromhex("bebabeba")
    if vnc:
        data[4:8] = b"VNC0"
    struct.pack_into("<I", data, 12, version)
    struct.pack_into("<I", data, 16, 0x12345678)
    struct.pack_into("<I", data, 24, 0x9abcdef0)
    for base in ((0x200, 0x300) if duplicate else (0x200,)):
        # LDR status; MOV.W error; LSLS bit10; BPL to CMD62 literal load.
        data[base:base+28] = bytes.fromhex(
            "00984ff40022400507d5104600f000f800e00c2000f000f800e00149")
        struct.pack_into("<I", data, base+32, 0xefac62ec)
    key = 16 if vnc else 24
    struct.pack_into("<I", data, size-4, checksum(data, key))
    return bytes(data)


def main():
    snapshot = dict(firmware=(9).to_bytes(8, "little").hex())
    with TemporaryDirectory() as folder:
        source = Path(folder) / "unlisted_model.bin"

        def reject(blob):
            source.write_bytes(blob)
            try:
                prepare_firmware(source, snapshot=snapshot)
            except ValueError:
                return
            raise AssertionError("Malformed/ambiguous image accepted")

        for vnc in (False, True):
            native = make_image(size=0x3f000 if vnc else 4096, vnc=vnc)
            footer = bytes.fromhex("d02701320f5903fff6db") + bytes(22)
            for suffix in (b"", bytes(16), bytes(16)+footer):
                source.write_bytes(native+suffix)
                parsed, profile = inspect_firmware(source)
                assert parsed == native and profile["gate_offset"] == 0x208
                assert profile["sectors"] == len(native)//512
                patched = prepare_firmware(source, snapshot=snapshot)
                stock = prepare_firmware(source, vendor_patch=False, snapshot=snapshot)
                assert struct.unpack_from("<I", patched, 12)[0] == 9
                assert stock[0x208:0x20a] == bytes.fromhex("07d5")
                assert patched[0x208:0x20a] == bytes.fromhex("07e0")
                assert struct.unpack_from("<I", patched, len(patched)-4)[0] == checksum(patched, profile["checksum_key_offset"])
                assert struct.unpack_from("<I", stock, len(stock)-4)[0] == checksum(stock, profile["checksum_key_offset"])
                allowed = set(range(12,16)) | {0x208,0x209} | set(range(len(native)-4,len(native)))
                assert all(a==b or i in allowed for i,(a,b) in enumerate(zip(native,patched)))
                assert source.read_bytes() == native+suffix
                assert prepare_firmware(source, vendor_patch=False) == native

        source.write_bytes(make_image(version=12))
        assert struct.unpack_from("<I", prepare_firmware(source, snapshot=snapshot), 12)[0] == 12

        # Audited RST_n handler in an otherwise unlisted synthetic native image.
        handler = bytes.fromhex("95f8a20080ea040111f0ff0f00d0e0bb14f0fc0f39d124f0fc01032935d2a107b1eb807f0ad0012785f8a240e00705d0d9f8680040f48011c9f86810f0e0")
        data = bytearray(make_image())
        data[0x800:0x800+len(handler)] = handler
        data[0xa20:0xa28] = bytes.fromhex("01260fb100f000f8")
        struct.pack_into("<I", data, len(data)-4, checksum(data, 24))
        source.write_bytes(data)
        trial = prepare_firmware(source, vendor_patch=False, rstn_patch=True)
        assert trial[0x80e:0x810] == bytes.fromhex("00bf")
        assert trial[0x208:0x20a] == data[0x208:0x20a]
        assert checksum(trial,24) == struct.unpack_from("<I",trial,len(trial)-4)[0]
        assert all(a == b or 0x80e <= i < 0x810 or i >= len(data)-4 for i,(a,b) in enumerate(zip(data,trial)))
        for offset in (0x810, 0x828, 0xa20):
            bad = bytearray(data); bad[offset] ^= 1
            struct.pack_into("<I", bad,len(bad)-4,checksum(bad,24))
            source.write_bytes(bad)
            try:
                prepare_firmware(source,rstn_patch=True)
            except ValueError:
                pass
            else:
                raise AssertionError("Corrupt RST_n handler accepted")
        duplicate = bytearray(data)
        duplicate[0x500:0x500+len(handler)] = handler
        duplicate[0x720:0x728] = bytes.fromhex("01260fb100f000f8")
        struct.pack_into("<I",duplicate,len(duplicate)-4,checksum(duplicate,24))
        source.write_bytes(duplicate)
        try:
            prepare_firmware(source,rstn_patch=True)
        except ValueError:
            pass
        else:
            raise AssertionError("Ambiguous RST_n handlers accepted")
        source.write_bytes(make_image())
        try:
            prepare_firmware(source,rstn_patch=True)
        except ValueError:
            pass
        else:
            raise AssertionError("Missing RST_n handler accepted")

        corrupt = bytearray(make_image())
        corrupt[100] ^= 1
        reject(bytes(corrupt))
        reject(make_image(duplicate=True))
        no_gate = bytearray(make_image())
        no_gate[0x208:0x20a] = bytes.fromhex("00bf")
        struct.pack_into("<I", no_gate, len(no_gate)-4, checksum(no_gate,24))
        reject(bytes(no_gate))
        wrong_literal = bytearray(make_image())
        struct.pack_into("<I", wrong_literal, 0x220, 0xefac60fc)
        struct.pack_into("<I", wrong_literal, len(wrong_literal)-4, checksum(wrong_literal,24))
        reject(bytes(wrong_literal))
        reject(make_image()+bytes(48))
        reject(bytes(512))
    print("PASS: unlisted models, variable sizes/versions, native/16/48 trailers, VNC0 checksum, branch shape, ambiguity/corruption guards; no USB")


if __name__ == "__main__":
    main()
