"""Build an offline BGA153 E0 compatibility response for T48 1.39; no USB access."""
import hashlib
import json
import random
import struct
from pathlib import Path

from decode_t48_firmware import decode
from build_t48_falling_candidate import encode_update, i_type, jal_zero, signed
from build_t48_emmc_gate_candidate import EXPECTED_SOURCE_SHA, EXPECTED_IMAGE_SHA, BEFORE, AFTER

ROOT = Path(__file__).resolve().parent
BASE = 0x5000
HOOK = 0x2ABA2
CAVE = 0x3EC60
ORIGINAL_TARGET = 0x2BBDA
GATE = 0x1EE8E
RESPONSE = b"BGA153 compat".ljust(28, b"\0") + struct.pack("<I", 0xADA00009)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def store(rs2, rs1, immediate, funct3=2):
    imm = immediate & 4095
    return ((imm >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | ((imm & 31) << 7) | 0x23


def li(rd, value):
    value &= 0xFFFFFFFF
    lo = signed(value & 4095, 12)
    hi = ((value - lo) >> 12) & 0xFFFFF
    return [(hi << 12) | (rd << 7) | 0x37, i_type(lo, rd, 0, rd)]


def stub_words():
    # a0 is payload pointer; ra already restored by the dispatcher tail-call.
    # Unknown selectors tail-call the original E0 handler without changing payload.
    words = [i_type(0, 11, 2, 5, 0x03), (0xE5000 << 12) | (6 << 7) | 0x37,
             (6 << 20) | (5 << 15) | (4 << 8) | 0x63,
             jal_zero(ORIGINAL_TARGET - (CAVE + 12))]  # beq t0,t1,+8 then fallback j
    for offset in range(0, 32, 4):
        value = struct.unpack_from("<I", RESPONSE, offset)[0]
        if value:
            words.extend(li(5, value))
            words.append(store(5, 10, offset))
        else:
            words.append(store(0, 10, offset))
    words.extend([i_type(1, 0, 0, 6), store(6, 3, -0x7AF, 0),
                  i_type(0, 0, 0, 10), 0x00008067])
    return words


WORDS = stub_words()
STUB = struct.pack("<" + "I" * len(WORDS), *WORDS)


def emulate(selector, seed):
    rng = random.Random(seed)
    regs = [rng.getrandbits(32) for _ in range(32)]
    regs[0] = 0
    regs[1] = 0x100000
    regs[3] = 0x20000898
    regs[10] = 0x20001000  # response buffer
    regs[11] = 0x20002000  # separate request buffer, as at dispatcher 0x2D10C
    original_regs = regs[:]
    payload = bytes(rng.getrandbits(8) for _ in range(32))
    memory = {0x20001000 + i: v for i, v in enumerate(payload)}
    request = struct.pack("<I", selector) + bytes(rng.getrandbits(8) for _ in range(28))
    memory.update({0x20002000 + i: v for i, v in enumerate(request)})
    memory[0x200000E9] = seed & 1
    original_memory = memory.copy()
    writes = []
    pc = CAVE
    for _ in range(128):
        if pc in (0x100000, ORIGINAL_TARGET):
            break
        require(CAVE <= pc < CAVE + len(STUB) and pc % 4 == 0, "Emulator PC escaped stub")
        w = WORDS[(pc - CAVE) // 4]
        op, rd, f3, rs1, rs2 = w & 127, (w >> 7) & 31, (w >> 12) & 7, (w >> 15) & 31, (w >> 20) & 31
        next_pc = pc + 4
        if op == 0x37:
            regs[rd] = w & 0xFFFFF000
        elif op == 0x13 and f3 == 0:
            regs[rd] = (regs[rs1] + signed(w >> 20, 12)) & 0xFFFFFFFF
        elif op == 0x03 and f3 == 2:
            address = (regs[rs1] + signed(w >> 20, 12)) & 0xFFFFFFFF
            regs[rd] = sum(memory[address + j] << (j * 8) for j in range(4))
        elif op == 0x23 and f3 in (0, 2):
            immediate = signed(((w >> 25) << 5) | ((w >> 7) & 31), 12)
            address = (regs[rs1] + immediate) & 0xFFFFFFFF
            for j in range(1 if f3 == 0 else 4):
                require(address + j in memory, "Stub writes outside payload/flag")
                memory[address + j] = (regs[rs2] >> (j * 8)) & 255
                writes.append(address + j)
        elif op == 0x63 and f3 == 0:
            immediate = signed(((w >> 31) << 12) | (((w >> 7) & 1) << 11) | (((w >> 25) & 63) << 5) | (((w >> 8) & 15) << 1), 13)
            if regs[rs1] == regs[rs2]:
                next_pc = pc + immediate
        elif op == 0x6F and rd == 0:
            immediate = signed(((w >> 31) << 20) | (((w >> 12) & 255) << 12) | (((w >> 20) & 1) << 11) | (((w >> 21) & 1023) << 1), 21)
            next_pc = pc + immediate
        elif w == 0x00008067:
            next_pc = regs[1] & ~1
        else:
            raise ValueError(f"Unsupported generated instruction {w:08x}")
        regs[0] = 0
        pc = next_pc
    else:
        raise ValueError("Stub failed to return/tail-call")
    if selector == 0xE5000000:
        require(pc == 0x100000 and regs[10] == 0, "Compatibility response did not return success")
        require(bytes(memory[0x20001000 + j] for j in range(32)) == RESPONSE, "Response differs")
        require(memory[0x200000E9] == 1 and len(writes) == 33, "Unexpected flag/payload writes")
    else:
        require(pc == ORIGINAL_TARGET and memory == original_memory and not writes, "Other selector altered")
        require(regs[10] == original_regs[10], "Fallback payload argument altered")
    require(bytes(memory[0x20002000 + j] for j in range(32)) == request, "Request buffer altered")
    for reg in range(32):
        if reg not in (5, 6, 10):
            require(regs[reg] == original_regs[reg], f"Register x{reg} clobbered")


def main():
    source = (ROOT.parent / "OR/UpdateT48.dat").read_bytes()
    key = (ROOT / "t48_key.dat").read_bytes()
    require(hashlib.sha256(source).hexdigest() == EXPECTED_SOURCE_SHA, "Unsupported source")
    image, metadata = decode(source, key)
    require(hashlib.sha256(image).hexdigest() == EXPECTED_IMAGE_SHA, "Unsupported image")
    require(encode_update(source, key, image) == source, "Unmodified encode differs")
    require(image[HOOK-BASE:HOOK-BASE+4] == bytes.fromhex("6f108003"), "Unexpected E0 tail-call")
    require(image[GATE-BASE:GATE-BASE+4] == BEFORE, "Unexpected init gate")
    require(image[CAVE-BASE:CAVE-BASE+len(STUB)] == b"\xff" * len(STUB), "Stub area is not FF padding")
    selectors = (0xE5000000, 0, 1, 0x4000, 0xE1000000, 0xE6000000, 0xEC000000, 0xFFFFFFFF)
    checks = 0
    for selector in selectors:
        for seed in range(128):
            emulate(selector, seed)
            checks += 1
    patched = bytearray(image)
    patched[GATE-BASE:GATE-BASE+4] = AFTER
    patched[HOOK-BASE:HOOK-BASE+4] = struct.pack("<I", jal_zero(CAVE - HOOK))
    patched[CAVE-BASE:CAVE-BASE+len(STUB)] = STUB
    update = encode_update(source, key, bytes(patched))
    restored, candidate_metadata = decode(update, key)
    require(restored == patched and len(restored) == len(image), "Candidate round-trip differs")
    allowed = [(GATE, GATE+4), (HOOK, HOOK+4), (CAVE, CAVE+len(STUB))]
    changes = [BASE+i for i, (a, b) in enumerate(zip(image, patched)) if a != b]
    require(all(any(a <= address < b for a, b in allowed) for address in changes), "Changes outside allowed ranges")
    out = ROOT / "firmware_candidates"
    out.mkdir(exist_ok=True)
    (out / "t48_bga153_compat_V2_UNTESTED.bin").write_bytes(patched)
    (out / "UpdateT48_bga153_compat_V2_UNTESTED.dat").write_bytes(update)
    report = {
        "status": "OFFLINE VERIFIED; NOT INSTALLED", "original": metadata, "candidate": candidate_metadata,
        "gate": hex(GATE), "hook": hex(HOOK), "stub": hex(CAVE), "stub_bytes": len(STUB),
        "semantic_checks_passed": checks, "changed_image_bytes": len(changes),
        "candidate_update_sha256": hashlib.sha256(update).hexdigest(),
        "candidate_image_sha256": hashlib.sha256(patched).hexdigest(),
        "selector": "E5000000", "response_id": "ADA00009", "response_label": "BGA153 compat",
        "behavior": "BGA153 selector gets a synthetic compatibility response and MCU flag; all other selectors tail-call the original handler. Existing init-gate patch retained.",
        "limitations": ["Synthetic E0 success is not cryptographic authentication.", "FF padding and absent known references do not prove the stub area is unused by all runtime paths.", "Xgpro hardware compatibility is not yet tested.", "No patches to Xgpro executable files are included."]
    }
    (out / "t48_bga153_compat_V2_UNTESTED.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
