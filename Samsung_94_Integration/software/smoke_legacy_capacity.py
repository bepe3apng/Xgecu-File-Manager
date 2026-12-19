"""Legacy capacity regression from the observed eMMC 4.41; never opens USB."""
from modes.emmc.registers import user_sector_count, decode_registers

csd = bytes.fromhex("0600100000000000320127d0b9035a0fe7ffdbf60a40408a")
ext = bytearray(512)
ext[192] = 5
original = bytes(ext)
assert user_sector_count(ext, csd) == 3907584
assert decode_registers(bytes(32), ext, csd)["user_bytes"] == 2000683008
assert bytes(ext) == original
assert user_sector_count(ext) == 0
assert user_sector_count(ext, csd[:23]) == 0
assert user_sector_count(ext, b"\x06\x01" + csd[2:]) == 0
assert user_sector_count(ext[:215], csd) == 0
ext[192] = 7
assert user_sector_count(ext, csd) == 0  # Do not hide a broken modern SEC_COUNT.
ext[212:216] = (122142720).to_bytes(4, "little")
assert user_sector_count(ext, csd) == 122142720
ext[212:216] = bytes(4)
ext[192] = 5
from modes.emmc.registers import dword_swap
value = int.from_bytes(dword_swap(csd[8:24]), "big")
value = (value & ~(4095 << 62)) | (4095 << 62)
sentinel = csd[:8] + bytes(dword_swap(value.to_bytes(16, "big")))
assert user_sector_count(ext, sentinel) == 0
print("PASS: legacy CSD capacity, unchanged EXT_CSD, modern SEC_COUNT, malformed/sentinel rejection; no USB")

import ctypes
import struct
from types import SimpleNamespace
from modes.emmc.session import EmmcSession
from modes.emmc import protocol as P
commands = []
packet = b""
image = bytes(range(251)) * 1000
def write(endpoint, command):
    global packet
    commands.append(command)
    address = struct.unpack_from("<I", command, 4)[0]
    packet = bytes(16) + image[address:address + P.CHUNK_BYTES]
    return len(command)
def read_into(endpoint, buffer):
    global packet
    size = len(buffer)
    data, packet = packet[:size], packet[size:]
    ctypes.memmove(buffer, data, len(data))
    return len(data)
session = EmmcSession.__new__(EmmcSession)
session.dev = SimpleNamespace(write_pipe=write, read_pipe_into=read_into)
session._sector_addressed = False
assert session.read_sectors(33, 64) == image[33*512:97*512]
assert [struct.unpack_from("<I", c, 4)[0] for c in commands] == [16384, 32768, 49152]
assert all(struct.unpack_from("<I", c, 16)[0] == 1 for c in commands)
commands.clear()
try:
    session.start_write(0, 1, "1-bit")
except RuntimeError:
    pass
else:
    raise AssertionError("byte-addressed write accepted")
assert not commands
session._sector_addressed = True
session.start_read(128, 3)
assert commands == [bytes(P.read_setup(128, 3))]
print("PASS: byte-addressed unaligned multi-chunk read, sector stream unchanged, byte writes blocked; no USB")
