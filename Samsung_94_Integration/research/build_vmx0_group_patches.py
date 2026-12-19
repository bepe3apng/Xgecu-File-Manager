"""Adapt the 086 vendor-entry gate patch; offline only, no device imports."""
from pathlib import Path
import hashlib, json, struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R1

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "candidates" / "VMX0_Group_Offline"
IDS = "004 017 018 019 026 034 035 058 069 070 079 084 086".split()
CS = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
sha = lambda b: hashlib.sha256(b).hexdigest()
def checksum(b):
    return (sum(struct.unpack("<%dI" % ((0x23000-4)//4), b[:0x22ffc])) & 0xffffffff) ^ struct.unpack_from("<I", b, 0x24)[0]
def gate_result(data, offset, state):
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    u.mem_map(0x20000, 0x1000)
    u.mem_write(offset, data)
    u.reg_write(UC_ARM_REG_R1, state)
    u.emu_start(offset | 1, 0x21000, count=2)
    return u.reg_read(UC_ARM_REG_PC)
def build():
    catalog = json.loads((ROOT / "catalog.json").read_text(encoding="utf-8"))["images"]
    prepared = []
    blocked = []
    for ident in IDS:
        row = next(r for r in catalog if r["id"] == ident)
        source = ROOT / "work/originals" / Path(row["file"]).name
        b = source.read_bytes()
        assert sha(b) == row["sha256"], (ident, "source SHA")
        assert len(b) in (0x23010, 0x23020) and b[0x1c:0x20] == b"VMX0"
        stored_checksum = struct.unpack_from("<I", b, 0x22ffc)[0]
        if checksum(b) != stored_checksum:
            blocked.append(dict(id=ident, model=row["label"], source_sha256=sha(b),
                reason="Original checksum does not match the 086 rule; no patch exported.",
                stored_checksum=hex(stored_checksum), expected_checksum=hex(checksum(b))))
            continue
        candidates = [i for i in range(0x20200, 0x228f0, 2) if b[i:i+4] == bytes.fromhex("11f4c07f")]
        assert len(candidates) == 1, (ident, candidates)
        tst = candidates[0]
        ins = list(CS.disasm(b[tst:tst+10], tst))
        assert ins[0].mnemonic == "tst.w" and ins[0].op_str == "r1, #0x180"
        assert ins[1].mnemonic == "beq" and ins[1].size == 2
        branch = tst + 4
        reject = int(ins[1].op_str.removeprefix("#"), 0)
        reject_ins = list(CS.disasm(b[reject:reject+8], reject))
        assert reject_ins[0].mnemonic == "movs" and reject_ins[0].op_str == "r0, #0xc", (ident, "reject path")
        assert bytes.fromhex("82edcc00") in b[0x20200:0x22900], (ident, "unlock literal")
        patched = bytearray(b)
        patched[branch:branch+2] = bytes.fromhex("00bf")
        struct.pack_into("<I", patched, 0x22ffc, checksum(patched))
        patched = bytes(patched)
        assert checksum(patched) == struct.unpack_from("<I", patched, 0x22ffc)[0]
        assert patched[0x23000:] == b[0x23000:]
        assert all(i in (branch, branch+1, *range(0x22ffc,0x23000)) for i,(x,y) in enumerate(zip(b,patched)) if x != y)
        cases = []
        for state in (0,1,2,8,0x80,0x100,0x180,0x200,0xffffffff):
            old = gate_result(b[tst:tst+6], tst, state)
            new = gate_result(patched[tst:tst+6], tst, state)
            assert old == (tst+6 if state & 0x180 else reject), (ident,state,old)
            assert new == tst+6
            cases.append(dict(state=hex(state), original_next=hex(old), patched_next=hex(new)))
        if ident == "086":
            assert branch == 0x20ddc and b[branch:branch+2] == bytes.fromhex("0ad0")
        manifest = dict(id=ident, model=row["label"], source=str(source.relative_to(ROOT)),
            source_sha256=sha(b), patched_sha256=sha(patched), container_bytes=len(b),
            payload_bytes=0x23000, tail_bytes=len(b)-0x23000,
            status="experimental_offline_only", hardware_ready=False, persistence_verified=False,
            edits=[dict(offset=hex(branch),old=b[branch:branch+2].hex(),new="00bf"),
                   dict(offset="0x22ffc",old=b[0x22ffc:0x23000].hex(),new=patched[0x22ffc:0x23000].hex())],
            checks=dict(source_sha256=True, original_checksum=True, patched_checksum=True,
                        tail_preserved=True, bounded_gate_cases=cases),
            limitations=["Executed only TST/BEQ or TST/NOP in file coordinates.",
                         "No full dispatcher, validator, backend or transport execution for this adaptation.",
                         "No proof of CID write, RPMB reset, key preservation or persistence."])
        prepared.append((ident,b,patched,manifest))
    # Validate the whole set before creating artifacts; existing exports are never overwritten.
    assert not OUT.exists(), "Output already exists; inspect it before choosing a new destination"
    OUT.mkdir()
    notice = ("Экспериментальная адаптация входной проверки vendor-команд VMX0.\n"
              "Изменены только BEQ -> NOP и checksum. Хвост сохранён.\n"
              "Эмуляция проверяет только ветвление на 9 состояниях.\n"
              "Это не проверенный аппаратный сброс RPMB или смена CID.\n"
              "Аппаратная совместимость, сохранность ключа и persistence не подтверждены.\n")
    for ident,b,patched,m in prepared:
        if ident == "086":
            continue
        folder = OUT / ident
        folder.mkdir()
        (folder / "stock.bin").write_bytes(b)
        (folder / "patched.bin").write_bytes(patched)
        (folder / "manifest.json").write_text(json.dumps(m,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
        (folder / "README_RU.txt").write_text(notice,encoding="utf-8")
        assert sha((folder/"stock.bin").read_bytes()) == m["source_sha256"]
        assert sha((folder/"patched.bin").read_bytes()) == m["patched_sha256"]
        assert sha((ROOT/m["source"]).read_bytes()) == m["source_sha256"]
    exported = len(prepared) - 1
    summary = dict(exported=exported, reference_id="086", validated=len(prepared), gate_emulation_cases=len(prepared)*18,
                   blocked=blocked, hardware_operations=False,persistence_verified=False,images=[m for _,_,_,m in prepared])
    (OUT/"manifest.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    (OUT/"README_RU.md").write_text("# VMX0: адаптация патча 086\n\n"+notice+
        f"\nСозданы {exported} пар stock.bin/patched.bin. Образ 086 проверен как эталон, повторно не экспортирован.\n"
        "\nЭкспорт заблокирован для ID: " + ", ".join(r["id"] for r in blocked) + ". Причина: исходная checksum не совпала с правилом 086. Исходники не исправлялись.\n" +
        "\nSHA256, размеры, смещения, checksum и результаты эмуляции приведены в manifest.json.\n",encoding="utf-8")
    print(json.dumps(dict(exported=exported,validated=len(prepared),blocked=blocked,gate_emulation_cases=len(prepared)*18,output=str(OUT))))
if __name__ == "__main__":
    build()
