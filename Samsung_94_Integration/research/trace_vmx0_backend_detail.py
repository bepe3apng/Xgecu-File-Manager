"""Bounded VMX0 backend trace for 086; no USB or NAND."""
from pathlib import Path
import sys, json, hashlib, struct
sys.path.insert(0, r"F:\\XGecu_prog\\reverse\\samsung_fw_research")
from trace_vmx0_runtime import machine, put, word, SHA
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_INVALID
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
ROOT = Path(r"F:\\XGecu_prog\\Samsung_94_Integration")
SOURCE = ROOT / "work" / "originals" / "086_KMV3W000LM-B310.bin"
OUT = ROOT / "evidence" / "reports" / "vmx0_backend_detail.json"
CODE = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
def main():
    b = SOURCE.read_bytes()
    assert hashlib.sha256(b).hexdigest() == SHA
    u = machine(b)
    u.reg_write(UC_ARM_REG_LR, 0x7e001)
    u.emu_start(0x5bf15, 0x7e000, count=20)
    u.mem_write(0x5b900, b[0x20200:0x22900])
    u.mem_write(0x60014, bytes([0, 0, 1, 0]))
    put(u, 0x60f80, 37)
    u.mem_write(0x70000, bytes([0xa5]) * 0x100)
    put(u, 0x70024, 37)
    calls = []
    events = []
    faults = []
    def ret(v):
        v.reg_write(UC_ARM_REG_PC, v.reg_read(UC_ARM_REG_LR))
    def fault(v, access, addr, size, value, data):
        faults.append({"pc": hex(v.reg_read(UC_ARM_REG_PC)), "address": hex(addr), "size": size})
        return False
    def hook(v, at, size, _):
        if at in (0x454d8, 0x4aff6, 0x4ba5e, 0x4bac0, 0x4bc66, 0x53464):
            calls.append({"pc": hex(at), "r0": hex(v.reg_read(UC_ARM_REG_R0)), "r1": hex(v.reg_read(UC_ARM_REG_R1)), "r2": hex(v.reg_read(UC_ARM_REG_R2)), "r3": hex(v.reg_read(UC_ARM_REG_R3)), "sp": hex(v.reg_read(UC_ARM_REG_SP)), "lr": hex(v.reg_read(UC_ARM_REG_LR))})
        if len(calls) < 200:
            raw = bytes(v.mem_read(at, min(size, 4)))
            ins = next(CODE.disasm(raw, at), None)
            if ins and ins.mnemonic in ("bl", "blx", "bx"):
                calls.append({"pc": hex(at), "insn": ins.mnemonic, "op": ins.op_str, "r0": hex(v.reg_read(UC_ARM_REG_R0)), "r1": hex(v.reg_read(UC_ARM_REG_R1)), "r2": hex(v.reg_read(UC_ARM_REG_R2)), "r3": hex(v.reg_read(UC_ARM_REG_R3)), "lr": hex(v.reg_read(UC_ARM_REG_LR))})
        if at == 0x4ba5e:
            put(v, v.reg_read(UC_ARM_REG_R0), 0)
            v.reg_write(UC_ARM_REG_R0, 0x72000)
            ret(v)
        elif at == 0x53464:
            ret(v)
        elif at == 0x4bac0:
            d = v.reg_read(UC_ARM_REG_R0)
            slot = v.reg_read(UC_ARM_REG_R1)
            events.append({"operation": word(v, d + 4), "slot": slot, "descriptor": hex(d), "chunks": [[hex(word(v, d + 0x18 + i * 4)), word(v, d + 0x28 + i * 4)] for i in range(2)]})
            ret(v)
    u.hook_add(UC_HOOK_CODE, hook)
    u.hook_add(UC_HOOK_MEM_INVALID, fault)
    u.reg_write(UC_ARM_REG_R0, 0x0fac0051)
    u.reg_write(UC_ARM_REG_LR, 0x7e001)
    try:
        u.emu_start(0x5c191, 0x7e000, count=20000)
    except Exception as e:
        faults.append({"exception": str(e)})
    report = {"source_sha256": SHA, "returned_pc": hex(u.reg_read(UC_ARM_REG_PC)), "counter_after": word(u, 0x60f80), "calls": calls, "events": events, "faults": faults, "hardware_operations": False, "persistence_verified": False, "limitations": ["storage submit and completion are synthetic", "RAM mapping and context pointer are synthetic", "trace does not prove physical RPMB/NAND persistence"]}
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"calls": len(calls), "events": len(events), "faults": len(faults), "counter_after": report["counter_after"], "out": str(OUT)}))
if __name__ == "__main__":
    main()