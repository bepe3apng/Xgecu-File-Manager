"""Build an OFFLINE experimental T48 update candidate. Never opens USB or installs it."""
import binascii
import hashlib
import json
import struct
from pathlib import Path
from decode_t48_firmware import decode

ROOT = Path(__file__).resolve().parent
BASE = 0x5000
HOOK = 0x20386
CAVE = 0x3EC60
EXPECTED_SHA = "5526a49e799b27bf7ee0bb258b7fdd3268d667379c3df5a57e4a119e6885b329"
EXPECTED_HOOK = bytes.fromhex("378701405c4393f707f05d8d48c38280")


def i_type(imm, rs1, funct3, rd, opcode=0x13):
    return ((imm & 4095) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode


def r_type(rs2, rs1, funct3, rd):
    return (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | 0x33


def bne(rs1, rs2, delta):
    return (((delta >> 12) & 1) << 31 | ((delta >> 5) & 63) << 25 |
            rs2 << 20 | rs1 << 15 | 1 << 12 | ((delta >> 1) & 15) << 8 |
            ((delta >> 11) & 1) << 7 | 0x63)


def jal_zero(delta):
    if delta % 2 or not -(1 << 20) <= delta < (1 << 20):
        raise ValueError("JAL out of range")
    return (((delta >> 20) & 1) << 31 | ((delta >> 1) & 1023) << 21 |
            ((delta >> 11) & 1) << 20 | ((delta >> 12) & 255) << 12 | 0x6F)


# Only caller-saved t0/t1/t2 are used. a0 is the requested divider.
WORDS = [
    0x400182B7,                       # lui t0,0x40018
    i_type(4, 5, 2, 6, 0x03),        # lw t1,4(t0)
    0xFFFFE3B7,                       # lui t2,0xffffe
    i_type(-256, 7, 0, 7),           # addi t2,t2,-256 => mask 0xffffdf00
    r_type(7, 6, 7, 6),              # and t1,t1,t2: clear divider and edge
    r_type(10, 6, 6, 6),             # or t1,t1,a0
    i_type(1, 0, 0, 7),              # addi t2,zero,1
    bne(10, 7, 12),                  # bne a0,t2,store
    0x000023B7,                       # lui t2,2 => falling edge
    r_type(7, 6, 6, 6),              # or t1,t1,t2
    (6 << 20) | (5 << 15) | (2 << 12) | (4 << 7) | 0x23,  # sw t1,4(t0)
    0x00008067,                       # ret
]
STUB = struct.pack("<" + "I" * len(WORDS), *WORDS)


def signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def emulate(old, divider):
    """Execute the generated RV32I words, checking the actual encodings."""
    regs = [0] * 32
    regs[10] = divider
    regs[1] = 0xDEADBEEE
    pc = 0
    writes = []
    for _ in range(30):
        word = WORDS[pc // 4]
        op, rd, rs1, rs2 = word & 127, (word >> 7) & 31, (word >> 15) & 31, (word >> 20) & 31
        funct3 = (word >> 12) & 7
        next_pc = pc + 4
        if op == 0x37:
            regs[rd] = word & 0xFFFFF000
        elif op == 0x03 and funct3 == 2:
            assert regs[rs1] + signed(word >> 20, 12) == 0x40018004
            regs[rd] = old
        elif op == 0x13 and funct3 == 0:
            regs[rd] = (regs[rs1] + signed(word >> 20, 12)) & 0xFFFFFFFF
        elif op == 0x33:
            if funct3 == 7:
                regs[rd] = regs[rs1] & regs[rs2]
            elif funct3 == 6:
                regs[rd] = regs[rs1] | regs[rs2]
            else:
                raise AssertionError("Unknown ALU instruction")
        elif op == 0x63 and funct3 == 1:
            imm = ((word >> 31) << 12 | ((word >> 7) & 1) << 11 |
                   ((word >> 25) & 63) << 5 | ((word >> 8) & 15) << 1)
            if regs[rs1] != regs[rs2]:
                next_pc = pc + signed(imm, 13)
        elif op == 0x23 and funct3 == 2:
            imm = ((word >> 25) << 5) | ((word >> 7) & 31)
            assert regs[rs1] + signed(imm, 12) == 0x40018004
            writes.append(regs[rs2])
        elif word == 0x00008067:
            assert regs[1] == 0xDEADBEEE and len(writes) == 1
            return writes[0]
        else:
            raise AssertionError(f"Unknown instruction {word:08x}")
        regs[0] = 0
        pc = next_pc
    raise AssertionError("Stub did not return")


def encode_update(source, key, image):
    result = bytearray(source)
    count = struct.unpack_from("<I", source, 12)[0]
    for block in range(count):
        offset = 16 + block * 276
        _, seed, unknown, padding, data = struct.unpack_from("<4I260s", source, offset)
        start = ((seed >> 8) + (seed & 255)) & 255
        fixed = struct.pack("<I", ((seed & 0x07070707) << 5) | ((seed & 0xF8F8F8F8) >> 3))
        raw = bytes(v ^ key[(j + start) % len(key)] ^ fixed[j % 4] for j, v in enumerate(data))
        plain = bytes(((v & 0xE0) >> 5) | ((v & 31) << 3) for v in raw)
        address = struct.unpack_from("<I", plain)[0]
        index = address - 0x08000000 - BASE
        plain = plain[:4] + image[index:index + 256]
        rotated = bytes((v >> 3) | ((v & 7) << 5) for v in plain)
        encoded = bytes(v ^ key[(j + start) % len(key)] ^ fixed[j % 4] for j, v in enumerate(rotated))
        struct.pack_into("<4I260s", result, offset, binascii.crc32(plain) ^ 0xFFFFFFFF,
                         seed, unknown, padding, encoded)
    struct.pack_into("<I", result, 4, binascii.crc32(result[16:]) ^ 0xFFFFFFFF)
    return bytes(result)


def main():
    source = (ROOT.parent / "OR" / "UpdateT48.dat").read_bytes()
    key = (ROOT / "t48_key.dat").read_bytes()
    original, metadata = decode(source, key)
    if hashlib.sha256(original).hexdigest() != EXPECTED_SHA:
        raise ValueError("Unsupported firmware image")
    if original[HOOK - BASE:HOOK - BASE + len(EXPECTED_HOOK)] != EXPECTED_HOOK:
        raise ValueError("Hook bytes differ")
    if original[CAVE - BASE:CAVE - BASE + len(STUB)] != b"\xff" * len(STUB):
        raise ValueError("Candidate location is not padding")
    checks = 0
    for old in (0, 0x100, 0x900, 0x2901, 0xFFFFFFFF, 0xFFFF8100):
        for divider in range(256):
            actual = emulate(old, divider)
            expected = (old & 0xFFFFDF00) | divider | (0x2000 if divider == 1 else 0)
            assert actual == expected
            checks += 1
    delta = CAVE - HOOK
    jump = jal_zero(delta)
    decoded_delta = signed(((jump >> 31) << 20 | ((jump >> 12) & 255) << 12 |
                            ((jump >> 20) & 1) << 11 | ((jump >> 21) & 1023) << 1), 21)
    assert HOOK + decoded_delta == CAVE
    patched = bytearray(original)
    patched[HOOK - BASE:HOOK - BASE + 4] = struct.pack("<I", jump)
    patched[CAVE - BASE:CAVE - BASE + len(STUB)] = STUB
    update = encode_update(source, key, bytes(patched))
    restored, candidate_meta = decode(update, key)
    assert restored == patched
    changed = [i + BASE for i, (a, b) in enumerate(zip(original, patched)) if a != b]
    assert all(HOOK <= a < HOOK + 4 or CAVE <= a < CAVE + len(STUB) for a in changed)
    out = ROOT / "firmware_candidates"
    out.mkdir(exist_ok=True)
    (out / "t48_falling_div1_UNTESTED.bin").write_bytes(patched)
    (out / "UpdateT48_falling_div1_UNTESTED.dat").write_bytes(update)
    report = dict(status="OFFLINE ONLY; NOT INSTALLED; HARDWARE RESULT UNKNOWN",
                  original=metadata, candidate=candidate_meta,
                  hook=hex(HOOK), cave=hex(CAVE), stub_bytes=len(STUB), changed_bytes=len(changed),
                  opcode_simulations_passed=checks, update_decode_roundtrip=True,
                  candidate_image_sha256=hashlib.sha256(patched).hexdigest(),
                  behavior="Divider 1 sets falling edge; other divider values use rising edge. Other CLKCR bits preserved.",
                  limitations=["FF padding is not proof of an unused region.",
                               "Static checks do not validate bootloader acceptance or electrical timing.",
                               "No hardware success at 40 MHz has been established."])
    (out / "t48_falling_div1_UNTESTED.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()
