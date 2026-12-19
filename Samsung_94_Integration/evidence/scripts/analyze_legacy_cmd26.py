"""Offline legacy CID handler tests. Helper contracts are models, not persistent storage."""
import json, struct
from pathlib import Path
import audit_remaining_rpmb_cid as audit
import analyze_all_rpmb as a
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import *

def recognize(b,crc):
    # Require the complete observed validation/CRC/copy/commit shape.
    start=crc-52
    ins=a.instructions(b,start,crc+40)
    by={i.address:i for i in ins}
    expected={0:("push","{r2, r3, r4, r5, r6, lr}"),
        2:("mov","r4, r0"),8:("ldr","r6, [r0]"),
        16:("mov","r0, sp"),22:("ldr","r0, [sp]"),
        24:("lsls","r1, r0, #0x1f"),26:("beq",None),
        28:("bic","r0, r0, #1"),36:("mov","r1, r4"),
        38:("add","r0, sp, #4"),48:("ldr","r0, [r4]"),
        50:("movs","r2, #0x10"),52:("bfi","r0, r1, #1, #7"),
        56:("orr","r0, r0, #1"),60:("str","r0, [r4]"),
        62:("mov","r1, r4"),64:("mov","r0, r6"),
        70:("mov","r0, r6"),76:("movs","r5, #1")}
    for off,(mn,op) in expected.items():
        i=by.get(start+off)
        assert i and i.mnemonic==mn and (op is None or i.op_str==op),(hex(start+off),mn,op)
    calls=[by[start+off] for off in (18,32,40,66,72)]
    assert all(i.mnemonic=="bl" for i in calls)
    ptr=a.lit(b,by[start+4]);assert ptr is not None
    return start,ptr,calls,by[start+26],ins

def emulate(b,crc):
    start,ptr,calls,branch,ins=recognize(b,crc)
    cases=[]
    for state in (0,2,1,3,0x181):
        u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0,b)
        u.mem_map(0x20000000,0x20000)
        if not (ptr<0x100000 or 0x20000000<=ptr<0x20020000):
            u.mem_map(ptr&~0xfff,0x2000)
        src,dst,sp=0x20001000,0x20002000,0x20010000
        u.mem_write(ptr,dst.to_bytes(4,"little"))
        original=bytes(range(16));sentinel=bytes([0xa5])*32
        u.mem_write(src,original);u.mem_write(dst,sentinel)
        u.reg_write(UC_ARM_REG_R0,src);u.reg_write(UC_ARM_REG_SP,sp)
        records=[];done=[];current=[state];path=[]
        callmap={i.address:n for n,i in enumerate(calls)}
        reject=int(branch.op_str[1:],0)
        def hook(uc,address,size,data):
            path.append(address)
            if address==start+76 or address==reject:
                done.append("accepted" if address==start+76 else "rejected");uc.emu_stop();return
            n=callmap.get(address)
            if n is None:return
            r0=uc.reg_read(UC_ARM_REG_R0);r1=uc.reg_read(UC_ARM_REG_R1)
            if n==0:uc.mem_write(r0,current[0].to_bytes(4,"little"))
            elif n==1:current[0]=r0;records.append("clear_unlock")
            elif n==2:
                assert r1==src;uc.mem_write(r0,bytes([0x55]));records.append("crc_model")
            elif n==3:
                assert (r0,r1,uc.reg_read(UC_ARM_REG_R2))==(dst,src,16)
                uc.mem_write(dst,bytes(uc.mem_read(src,16)));records.append("copy16_model")
            elif n==4:
                assert r0==dst;records.append("persistence_boundary")
            uc.reg_write(UC_ARM_REG_PC,(address+size)|1)
        u.hook_add(UC_HOOK_CODE,hook);u.emu_start(start|1,0xfffff,count=100)
        accepted=bool(state&1)
        assert done==["accepted" if accepted else "rejected"]
        if accepted:
            expected=bytearray(original);word=int.from_bytes(expected[:4],"little")
            expected[:4]=((word&~0xfe)|(0x55<<1)|1).to_bytes(4,"little")
            assert bytes(u.mem_read(dst,32))==bytes(expected)+sentinel[16:]
            assert current[0]==state&~1
            assert records==["clear_unlock","crc_model","copy16_model","persistence_boundary"]
        else:
            assert bytes(u.mem_read(src,16))==original
            assert bytes(u.mem_read(dst,32))==sentinel and not records
        cases.append(dict(state=hex(state),accepted=accepted,helper_events=records,
                          neighboring_bytes_preserved=True))
    return dict(entry=hex(start),context_pointer=hex(ptr),
                calls=[dict(offset=hex(i.address),numeric_target=i.op_str) for i in calls],
                instructions=a.listing(ins),cases=cases,
                dispatch_mapping_verified=False,persistence_verified=False,
                modeled_helpers=["state getter/setter","CRC7","copy16","persistence boundary"])

def main():
    inventory=json.loads((audit.OUT/"audit.json").read_text(encoding="utf-8"))
    files=[]
    for row in inventory["files"]:
        if row.get("auxiliary") or "known44" in row:continue
        source=audit.ROOT/"firmware_database"/row["aliases"][0]["original_path"]
        b=source.read_bytes()
        if b[:2]==b"PK":continue
        assert audit.sha(audit.payload(b))==row["payload_sha256"]
        hits=[]
        for crc in a.hits(b,"61f34700"):
            try:recognize(b,crc)
            except (AssertionError,IndexError,KeyError,struct.error):continue
            hits.append(emulate(b,crc))
        if hits:files.append(dict(label=row["label"],payload_sha256=row["payload_sha256"],handlers=hits))
    summary=dict(images=len(files),handlers=sum(len(r["handlers"]) for r in files),
                 cases=sum(len(h["cases"]) for r in files for h in r["handlers"]),
                 hardware_operations=False,full_cmd26_route_verified=False)
    output=dict(summary=summary,files=files,
                limits=["Handler entry is synthetic; command dispatcher and runtime mapping unresolved.",
                        "Helper contracts modeled; no backend storage executed.",
                        "This evidence must not enable GUI programming by itself."])
    (audit.OUT/"legacy_cmd26_evidence.json").write_text(json.dumps(output,ensure_ascii=False,indent=2),encoding="utf-8")
    print(json.dumps(summary))
    for r in files:print(r["label"],[h["entry"] for h in r["handlers"]])
if __name__=="__main__":main()
