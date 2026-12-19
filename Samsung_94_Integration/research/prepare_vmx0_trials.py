"""Build a fresh VMX0 trial kit; execute each image's validator, never USB."""
from pathlib import Path
import argparse
import hashlib
import json
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP,
)
from build_vmx0_group_patches import IDS, checksum, gate_result

ROOT = Path(__file__).resolve().parents[1]
CS = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
BASE = 0x40000
SIZE = 0x23000
SHA = lambda data: hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def instruction(data, address):
    return next(CS.disasm(data[address-BASE:address-BASE+4], address))


def target(ins):
    return int(ins.op_str.removeprefix("#"), 0)


def literal(data, ins):
    import re
    displacement = int(re.search(r"#(0x[0-9a-f]+|[0-9]+)", ins.op_str).group(1), 0)
    offset = ((ins.address + 4) & ~3) + displacement - BASE
    return struct.unpack_from("<I", data, offset)[0]


def locate(data):
    hits = [p for p in range(0x4000, 0x6000, 2)
            if data[p:p+4] == bytes.fromhex("84ea0804")]
    require(len(hits) == 1, "checksum anchor is not unique")
    anchor = BASE + hits[0]
    loop = list(CS.disasm(data[hits[0]-20:hits[0]+12], anchor-20))
    require([(i.mnemonic, i.op_str) for i in loop[:3]] == [
        ("subs", "r3, r1, #1"), ("b", "#" + hex(anchor-8)),
        ("ldr.w", "ip, [r2, r0, lsl #2]")], "checksum loop layout changed")
    pushes = []
    for p in range(anchor-0x180, anchor-20, 2):
        # Scan exact prologue bytes: halfword offsets can lie inside Thumb-2 instructions.
        if data[p-BASE:p-BASE+4] == bytes.fromhex("2de9f14f"):
            pushes.append(p)
    require(len(pushes) == 1, "validator entry is not unique")
    entry = pushes[0]
    body = list(CS.disasm(data[entry-BASE:anchor-BASE], entry))
    calls = [i for i in body if i.mnemonic == "bl"]
    require(len(calls) == 7, "unexpected validator call layout")
    recv = calls[5]
    receiver_call = recv.address
    initial_calls = calls[:5]
    branches = [i for i in body if i.mnemonic == "b" and
                entry < i.address < receiver_call and target(i) > anchor]
    require(len(branches) == 1, "receive loop branch not unique")
    loop_branch = branches[0]
    stop = target(loop_branch) + 6
    require(instruction(data, stop).op_str.startswith("r6,"), "install boundary missing")
    after = list(CS.disasm(data[anchor-BASE:stop-BASE], anchor))
    save_calls = [i for i in after if i.mnemonic == "bl"]
    require(len(save_calls) == 1, "save call is not unique")
    header = list(CS.disasm(data[receiver_call+4-BASE:anchor-BASE], receiver_call+4))
    loads = [i for i in header if i.mnemonic in ("ldr", "ldr.w") and i.op_str.startswith("r2, [pc,")]
    subs = [i for i in header if i.mnemonic == "subs" and i.op_str.startswith("r2, #")]
    require(len(loads) == len(subs) == 1, "magic base instructions not unique")
    magic_load, magic_sub = loads[0], subs[0]
    magic = literal(data, magic_load) - int(magic_sub.op_str.split("#")[1], 0)
    failure = instruction(data, anchor+10)
    require(failure.mnemonic == "bne", "checksum failure branch missing")
    # The checksum error block ends in a branch to the status setter call.
    error_branch = instruction(data, target(failure)+2)
    require(error_branch.mnemonic == "b", "error status route missing")
    error_call = instruction(data, target(error_branch))
    require(error_call.mnemonic == "bl", "status setter missing")
    return dict(entry=entry, anchor=anchor, receiver=target(recv),
                skipped=[target(i) for i in initial_calls[1:]],
                save=target(save_calls[0]), stop=stop, magic=magic,
                error=target(error_call))


def validator(code, payload, layout):
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    u.mem_map(BASE, 0x40000)
    u.mem_write(BASE, code)
    u.mem_map(0x20000000, 0x10000)
    u.mem_map(0x40000000, 0x5000)
    u.reg_write(UC_ARM_REG_SP, 0x7f000)
    context = 0x73000
    u.mem_write(context, struct.pack("<II", 25, 0xc7810000))
    u.mem_write(layout["magic"], code[0x1c:0x20])
    u.reg_write(UC_ARM_REG_R0, context)
    u.reg_write(UC_ARM_REG_LR, 0x7e001)
    chunks, saves, outcomes = [], [], []

    def ret(value=None):
        if value is not None:
            u.reg_write(UC_ARM_REG_R0, value)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    def hook(v, at, size, data):
        if at in layout["skipped"]:
            ret()
        elif at == layout["receiver"]:
            offset = len(chunks) * 0x7000
            block = payload[offset:offset+0x7000]
            require(len(block) == 0x7000, "unexpected receive beyond payload")
            v.mem_write(v.reg_read(UC_ARM_REG_R1), block)
            chunks.append(offset)
            ret(1)
        elif at == layout["save"]:
            saves.append(v.reg_read(UC_ARM_REG_R0))
            ret(1)
        elif at == layout["stop"]:
            outcomes.append(True)
            v.emu_stop()
        elif at == layout["error"]:
            outcomes.append(False)
            v.emu_stop()
    u.hook_add(UC_HOOK_CODE, hook)
    u.emu_start(layout["entry"] | 1, 0x7e000, count=400000)
    require(len(outcomes) == 1, "validator did not reach a terminal boundary: " + hex(u.reg_read(UC_ARM_REG_PC)))
    return dict(accepted=outcomes[0], receives=len(chunks), synthetic_saves=len(saves),
                pc=hex(u.reg_read(UC_ARM_REG_PC)))


def build(out):
    require(not out.exists(), "Destination exists; choose a new destination")
    catalog = json.loads((ROOT/"catalog.json").read_text(encoding="utf-8"))["images"]
    prepared = []
    for ident in IDS:
        row = next(r for r in catalog if r["id"] == ident)
        source = ROOT/"work/originals"/Path(row["file"]).name
        stock = source.read_bytes()
        require(SHA(stock) == row["sha256"], ident + ": source SHA mismatch")
        require(len(stock) in (SIZE+16, SIZE+32) and stock[0x1c:0x20] == b"VMX0", ident + ": container")
        layout = locate(stock)
        stored = struct.unpack_from("<I", stock, SIZE-4)[0]
        valid = stored == checksum(stock)
        gate = [p for p in range(0x20200, 0x228f0, 2) if stock[p:p+4] == bytes.fromhex("11f4c07f")]
        require(len(gate) == 1, ident + ": gate missing")
        branch = gate[0]+4
        ins = instruction(stock, BASE+branch)
        require(ins.mnemonic == "beq" and ins.size == 2, ident + ": gate branch")
        reject = target(ins)-BASE
        require(instruction(stock, BASE+reject).op_str == "r0, #0xc", ident + ": reject status")
        patch = bytearray(stock)
        patch[branch:branch+2] = bytes.fromhex("00bf")
        struct.pack_into("<I", patch, SIZE-4, checksum(patch))
        patch = bytes(patch)
        require(patch[SIZE:] == stock[SIZE:], ident + ": tail changed")
        require(all(p in (branch, branch+1, *range(SIZE-4,SIZE))
                    for p,(a,b) in enumerate(zip(stock,patch)) if a != b), ident + ": diff")
        gate_cases = []
        for state in (0,1,2,8,0x80,0x100,0x180,0x200,0xffffffff):
            original_next = gate_result(stock[gate[0]:branch+2], gate[0], state)
            patched_next = gate_result(patch[gate[0]:branch+2], gate[0], state)
            require(original_next == (branch+2 if state & 0x180 else reject), ident + ": original gate")
            require(patched_next == branch+2, ident + ": patched gate")
            gate_cases.append(dict(state=state, stock_pc=original_next, patched_pc=patched_next))
        cases = []
        inputs = [("stock", stock[:SIZE], valid),
                  ("patched" if valid else "diagnostic_gate_checksum_only", patch[:SIZE], True)]
        for name, offset in (("corrupt_data",0x11000), ("corrupt_checksum",SIZE-4), ("wrong_magic",0x1c)):
            bad = bytearray(patch[:SIZE]); bad[offset] ^= 1
            inputs.append((name,bytes(bad),False))
        for name,payload,wanted in inputs:
            result = validator(stock, payload, layout)
            require(result["accepted"] == wanted, ident + ": unexpected validator result " + name + " " + str(result))
            cases.append(dict(name=name, **result))
        manifest = dict(id=ident, model=row["label"], source=str(source.relative_to(ROOT)),
            source_sha256=SHA(stock), payload_bytes=SIZE, tail_bytes=len(stock)-SIZE,
            stock_payload_sha256=SHA(stock[:SIZE]), stored_checksum=hex(stored),
            calculated_checksum=hex(checksum(stock)), original_checksum_valid=valid,
            patch_exported=valid, patched_payload_sha256=SHA(patch[:SIZE]) if valid else None,
            patched_container_sha256=SHA(patch) if valid else None,
            gate_offset=hex(branch), gate_cases=gate_cases,
            validator_layout={k:([hex(x) for x in val] if isinstance(val,list) else hex(val)) for k,val in layout.items()},
            validator_cases=cases, hardware_ready=False, chip_profile_reviewed=False,
            full_backend_verified=False, installed_code_identity_verified=False,
            hardware_operations=False, persistence_verified=False,
            blocked_reasons=([] if valid else ["Stock rejected by its own validator; checksum anomaly. No repair or patch exported."]) +
                ["Independent chip compatibility profile and actual register snapshot required before hardware trial.",
                 "Full backend and physical transport/completion/restart are not verified."])
        prepared.append((stock,patch,manifest))
        print(ident + ": validator=" + str([(c["name"],c["accepted"]) for c in cases]), flush=True)
    out.mkdir(parents=True)
    for stock,patch,m in prepared:
        folder = out/m["id"]; folder.mkdir()
        # For 058 retain only metadata: do not make a rejected payload look deployable.
        if m["patch_exported"]:
            for name,data in (("stock.bin",stock),("patched.bin",patch),
                              ("stock.payload.bin",stock[:SIZE]),("patched.payload.bin",patch[:SIZE])):
                with (folder/name).open("xb") as f:
                    f.write(data)
                require((folder/name).read_bytes() == data, "artifact readback mismatch")
        (folder/"manifest.json").write_text(json.dumps(m,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
        profile = dict(id=m["id"], model=m["model"], source_sha256=m["source_sha256"],
            reviewed=False, compatibility_evidence="", firmware=None, csd=None,
            sec_count=None, boot_size_mult=None, rpmb_size_mult=None, ext_csd_rev=None)
        (folder/"chip_profile.template.json").write_text(json.dumps(profile,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
        require(SHA((ROOT/m["source"]).read_bytes()) == m["source_sha256"], "source changed")
    report = dict(images=[m for _,_,m in prepared], validated_images=len(prepared),
        validator_cases=sum(len(m["validator_cases"]) for _,_,m in prepared),
        gate_executions=len(prepared)*18,
        exported_ids=[m["id"] for _,_,m in prepared if m["patch_exported"]],
        blocked_ids=[m["id"] for _,_,m in prepared if not m["patch_exported"]],
        hardware_operations=False)
    (out/"manifest.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    (out/"README_RU.md").write_text(
        "# VMX0: комплект поэтапных испытаний\n\n"
        "13 образов проверены собственными download validator с синтетическим транспортом. "
        "12 комплектов содержат исходный/патченный контейнер и отдельные payload без хвоста. "
        "058: собственный валидатор отвергает stock; диагностическая коррекция в памяти проходит, "
        "но причина изменения исходного содержимого не установлена. BIN для него не экспортированы.\n\n"
        "Это не разрешение на аппаратную загрузку. Аппаратная совместимость каждой модели требует "
        "независимого подтверждения: chip_profile.template.json намеренно не заполнены и reviewed=false. "
        "Не переносите регистры 086 на другие модели. Проверки модели и маркировки недостаточно.\n\n"
        "Сценарии в software/modes/emmc/vmx0_trials.py: stock_transport, patched_transport, counter_only. "
        "Сначала чтение регистров и резервная копия, затем отдельный stock_transport; "
        "после его проверки — patched_transport, затем counter_only. "
        "Каждый вызов отдельно; цепочка не запускается автоматически. "
        "Очистки key-state и CMD26 в этих сценариях нет. Counter readback без известного ключа "
        "не является HMAC-проверкой сохранности ключа.\n\n"
        "STOP проверяется до начала записи; начатый поток передаётся целиком. "
        "Потерянный ACK означает неизвестное состояние: автоматический restart/stock restore запрещён. "
        "Успешный install status и повторное чтение регистров не доказывают идентичность установленного кода. "
        "Физическое отключение питания и persistence ещё не проверены. "
        "T48 не перепрошивать; проверить соответствие установленного SCV3 исследованному исходнику.\n\n"
        "Полный backend, recovery и CID write path всех моделей этим комплектом не проверены.\n",
        encoding="utf-8")
    print(json.dumps({k:val for k,val in report.items() if k != "images"},ensure_ascii=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    build(parser.parse_args().output)
