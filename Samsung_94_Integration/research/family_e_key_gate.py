"""Execute actual family-E key/status preconditions up to transport call.
No transport success is substituted. Research plans only; no USB or export.
"""
from pathlib import Path
import hashlib,json,struct,re
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_SP,UC_ARM_REG_PC
BASE=Path(__file__).resolve().parents[1]
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
catalog=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
validation=json.loads((BASE/"research/family_e_validation.json").read_text())
manifest=json.loads((BASE/"research/normalized_pages/manifest.json").read_text())
def literal(b,i):
 m=re.fullmatch(r"r\d+, \[pc, #(0x[0-9a-f]+|\d+)\]",i.op_str)
 assert i.mnemonic=="ldr" and m,i.op_str
 return struct.unpack_from("<I",b,((i.address+4)&~3)+int(m[1],0))[0]
rows=[]
for v in validation["images"]:
 assert v["status"]=="PASS"
 row=next(r for r in catalog["images"] if r["id"]==v["id"])
 raw=(BASE/row["file"]).read_bytes()
 assert hashlib.sha256(raw).hexdigest()==row["sha256"]
 nm=next((r for r in manifest["images"] if r["id"]==row["id"]),None)
 b=(BASE/nm["artifact"]).read_bytes() if nm else raw
 if nm:assert hashlib.sha256(b).hexdigest()==nm["data_sha256"]
 suffix=int(v["suffix_start"],16);tail=int(v["counter_tail"],16)
 entry=suffix-(30 if row["id"]=="038" else 32)
 ins=list(cs.disasm(b[entry:suffix],entry));by={i.address:i for i in ins}
 assert ins[0].mnemonic=="push" and ins[0].op_str=="{r4, r5, r6, lr}"
 assert by[entry+8].op_str=="r5, [r0]"
 assert by[entry+12].op_str=="r0, [r0, #0x58]"
 assert by[entry+14].op_str=="r1, [r5]"
 ptr=literal(b,by[entry+2]);state=literal(b,by[entry+10])
 transport=next(i for i in ins if i.mnemonic=="bl")
 assert transport.address==suffix-6
 gate=by[entry+18] if row["id"]=="038" else by[entry+20]
 assert gate.mnemonic==("cbnz" if row["id"]=="038" else "beq")
 assert int(gate.op_str.split("#")[-1],0)==tail+4
 if row["id"]!="038":assert by[entry+18].op_str=="r1, #1"
 image=bytearray(b);image[gate.address:gate.address+2]=bytes.fromhex("00bf")
 tests=[]
 for changed in (False,True):
  code=bytes(image) if changed else b
  for flag in (0,1):
   for mode in (0,1,2,0x10001,0xffffffff):
    u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    u.mem_map(0,0x100000);u.mem_write(0,code)
    u.mem_map(0x30000000,0x20000)
    ctx=0x30001000
    assert 0<=ptr<=0xfffffffb and 0<=state+0x58<=0xfffffffb
    pages={(ptr&~0xfff),((ptr+3)&~0xfff),((state+0x58)&~0xfff),((state+0x5b)&~0xfff)}
    for page in sorted(pages):
     if not (0<=page<0x100000 or 0x30000000<=page<0x30020000):u.mem_map(page,0x1000)
    u.mem_write(ptr,struct.pack("<I",ctx))
    u.mem_write(ctx,struct.pack("<I",flag)+bytes([0xa5])*252)
    u.mem_write(state+0x58,struct.pack("<I",mode))
    u.reg_write(UC_ARM_REG_SP,0x3001f000)
    seen=[]
    def hook(uc,at,size,user):
     if at in (transport.address,tail+4):
      seen.append(at);uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook)
    u.emu_start(entry|1,0xffffe,count=100)
    accepted=(mode&0xffff)==1 and (changed or flag==0)
    assert seen==[transport.address if accepted else tail+4],(row["id"],changed,flag,mode,seen)
    assert bytes(u.mem_read(ctx,256))==struct.pack("<I",flag)+bytes([0xa5])*252
    assert bytes(u.mem_read(state+0x58,4))==struct.pack("<I",mode)
    tests.append(dict(patched=changed,key_present=flag,mode=hex(mode),reached_transport=accepted,result="PASS"))
 patch=dict(offset=hex(gate.address),old=b[gate.address:gate.address+2].hex(),new="00bf")
 if nm:patch["original_file_offset"]=hex(gate.address//512*528+gate.address%512)
 rows.append(dict(id=row["id"],source_sha256=row["sha256"],executed_image_sha256=hashlib.sha256(b).hexdigest(),coordinate_space="normalized_data512" if nm else "original_file",entry=hex(entry),context_pointer=hex(ptr),mode_state_base=hex(state),transport_call=hex(transport.address),transport_target=transport.op_str,proposed_key_gate_patch=patch,cases=len(tests),tests=tests,status="PASS",transport_executed=False,persistence_verified=False,export_loadable_image=False))
report=dict(summary=dict(images=len(rows),cases=sum(r["cases"] for r in rows),hardware_operations=False,full_command_route_verified=False),images=rows,limits=["Actual key/status prefix only; execution stops before calling transport and before error reporting.","NOP removes the existing-key rejection while preserving the 16-bit mode check. Only valid key flags 0 and 1 are tested.","Transport, dispatcher, save backend, runtime placement and container checksum are not verified. These are research edits, not loadable images."])
(BASE/"research/family_e_key_gate.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report["summary"]))
