"""Offline execution of visible legacy CID helpers; runtime placement remains unproven."""
import json, struct
import analyze_all_rpmb as a
import audit_remaining_rpmb_cid as audit
from analyze_legacy_cmd26 import recognize
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import *

def crc7(data):
    # Standard x^7+x^3+1, over the 120 data bits in register wire order.
    crc=0
    for byte in reversed(data[1:]):
        for bit in range(7,-1,-1):
            feedback=((crc>>6)^((byte>>bit)&1))&1
            crc=(crc<<1)&0x7f
            if feedback: crc^=9
    return crc

def run(b,crc,execute_copy=False):
    start,ptr,calls,branch,ins=recognize(b,crc)
    targets=[int(i.op_str[1:],0) for i in calls]
    getter,setter,crc_target,copy_target,register_target=targets
    # Require actual bounded implementations, with no nested calls or arbitrary mappings.
    g=a.instructions(b,getter,getter+8)
    s=a.instructions(b,setter,setter+6)
    c=a.instructions(b,crc_target,crc_target+46)
    r=a.instructions(b,register_target,register_target+20)
    assert [(i.mnemonic,i.op_str) for i in g[1:]]==[
        ("ldr","r1, [r1, #0x50]"),("str","r1, [r0]"),("bx","lr")]
    assert [(i.mnemonic,i.op_str) for i in s[1:]]==[
        ("str","r0, [r1, #0x50]"),("bx","lr")]
    state_base=a.lit(b,g[0])
    assert state_base==a.lit(b,s[0])==0x60000
    assert len(c)==21 and c[-1].mnemonic=="pop" and c[-1].op_str=="{r4, r5, r6, pc}"
    assert len(r)==10 and r[-1].mnemonic=="bx"
    assert a.lit(b,r[0])==0x40000000
    assert [(i.mnemonic,i.op_str) for i in r[1:]]==[
        ("ldr","r2, [r0]"),("str","r2, [r1]"),
        ("ldr","r2, [r0, #4]"),("str","r2, [r1, #4]"),
        ("ldr","r2, [r0, #8]"),("str","r2, [r1, #8]"),
        ("ldr","r0, [r0, #0xc]"),("str","r0, [r1, #0xc]"),("bx","lr")]
    assert ptr<0x100000
    results=[]
    vectors=[bytes(range(16)),bytes(16),bytes([255])*16,
             bytes.fromhex("00112233445566778899aabbccddeeff")]
    for state in (0,2,1,3,0x181):
        for vector in vectors:
            u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
            u.mem_map(0,0x100000);u.mem_write(0,b)
            u.mem_map(0x20000000,0x20000)
            u.mem_map(0x40000000,0x1000)
            src,dst,sp=0x20001000,0x20002000,0x20010000
            sentinel=bytes([0xa5])*32
            u.mem_write(ptr,struct.pack("<I",dst))
            u.mem_write(state_base+0x50,struct.pack("<I",state))
            u.mem_write(src,vector);u.mem_write(dst,sentinel)
            u.mem_write(0x40000000,sentinel)
            u.reg_write(UC_ARM_REG_R0,src);u.reg_write(UC_ARM_REG_SP,sp)
            entered=[];done=[];writes=[];copies=[]
            reject=int(branch.op_str[1:],0)
            def hook(uc,address,size,data):
                if address in (start+76,reject):
                    done.append(address);uc.emu_stop();return
                if address in (getter,setter,crc_target,register_target):entered.append(address)
                if address==calls[3].address:
                    args=tuple(uc.reg_read(x) for x in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2))
                    assert args==(dst,src,16)
                    copies.append(args)
                    if not execute_copy:
                        uc.mem_write(dst,bytes(uc.mem_read(src,16)))
                        uc.reg_write(UC_ARM_REG_PC,(address+size)|1)
            def write_hook(uc,access,address,size,value,data):
                writes.append((address,size,value))
            u.hook_add(UC_HOOK_CODE,hook)
            u.hook_add(UC_HOOK_MEM_WRITE,write_hook,begin=0x40000000,end=0x4000001f)
            u.emu_start(start|1,0xfffff,count=6000)
            accepted=bool(state&1)
            assert done==[start+76 if accepted else reject]
            expected=bytearray(vector)
            expected[0]=(crc7(vector)<<1)|1
            if accepted:
                assert entered==[getter,setter,crc_target,register_target]
                assert len(copies)==1
                assert bytes(u.mem_read(src,16))==bytes(expected)
                assert bytes(u.mem_read(dst,32))==bytes(expected)+sentinel[16:]
                assert bytes(u.mem_read(0x40000000,32))==bytes(expected)+sentinel[16:]
                assert [x[:2] for x in writes]==[(0x40000000+i,4) for i in (0,4,8,12)]
            else:
                assert entered==[getter] and not writes and not copies
                assert bytes(u.mem_read(src,16))==vector
                assert bytes(u.mem_read(dst,32))==sentinel
                assert bytes(u.mem_read(0x40000000,32))==sentinel
            actual=struct.unpack("<I",u.mem_read(state_base+0x50,4))[0]
            assert actual==(state&~1 if accepted else state)
            results.append(dict(state=hex(state),input=vector.hex(),accepted=accepted,
                                crc7=crc7(vector) if accepted else None,register_writes=len(writes)))
    return dict(entry=hex(start),targets=[hex(x) for x in targets],cases=results,
                executed_helpers=["getter","setter","CRC7","register_writer"]+(["copy16"] if execute_copy else []),
                modeled_helpers=[] if execute_copy else ["copy16"],runtime_mapping_verified=False,
                persistence_verified=False)

def main():
    inventory=json.loads((audit.OUT/"audit.json").read_text(encoding="utf-8"))
    evidence=json.loads((audit.OUT/"legacy_cmd26_evidence.json").read_text(encoding="utf-8"))
    rows={r.get("payload_sha256"):r for r in inventory["files"]}
    output=[]
    for row in evidence["files"]:
        src=rows[row["payload_sha256"]]
        b=(audit.ROOT/"firmware_database"/src["aliases"][0]["original_path"]).read_bytes()
        assert audit.sha(audit.payload(b))==row["payload_sha256"]
        result=dict(label=row["label"],payload_sha256=row["payload_sha256"])
        try:
            result["handlers"]=[run(b,int(h["entry"],16)+52) for h in row["handlers"]]
        except (AssertionError,IndexError,KeyError,ValueError) as exc:
            result["blocked"]=type(exc).__name__+": "+str(exc)
        output.append(result)
    summary=dict(images_executed=sum("handlers" in r for r in output),
                 cases=sum(len(h["cases"]) for r in output for h in r.get("handlers",[])),
                 blocked=sum("blocked" in r for r in output),hardware_operations=False)
    report=dict(summary=summary,files=output,limits=[
        "Original file coordinates are a synthetic execution arrangement, not a proven runtime map.",
        "Register writes in mapped MMIO establish data flow only, not NAND persistence.",
        "Copy16 is the only substituted helper; command dispatcher is not executed."])
    (audit.OUT/"legacy_cid_real_helpers.json").write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding="utf-8")
    print(json.dumps(summary))
    for r in output:
        if "blocked" in r:print(r["label"],r["blocked"])
if __name__=="__main__":main()
