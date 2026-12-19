"""Execute 019 patched setter through actual backend/allocator to submission.
Stops before uninitialized controller pointer dereference; no USB or MMIO stubs.
"""
from pathlib import Path
import json,hashlib,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
row=next(r for r in cat["images"] if r["id"]=="019")
b=(BASE/row["file"]).read_bytes();assert hashlib.sha256(b).hexdigest()==row["sha256"]
plan=json.loads((BASE/"research/family_e/019.json").read_text())
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
for lo,size in [(0,0x100000),(0x20070000,0x1000),(0x30000000,0x20000),(0xe000e000,0x1000)]:u.mem_map(lo,size)
u.mem_write(0,b)
ptr=int(plan["context_pointer_literal"],16);stop=0xf0000
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,stop|1);u.reg_write(UC_ARM_REG_R0,ptr)
u.emu_start(0x2f0d,stop,count=100)
assert u.reg_read(UC_ARM_REG_PC)==stop
ctx=struct.unpack("<I",u.mem_read(ptr,4))[0];assert ctx==0x60f5c
for edit in plan["patches"]:
 at=int(edit["offset"],16);old=bytes.fromhex(edit["old"]);assert b[at:at+len(old)]==old
 u.mem_write(at,bytes.fromhex(edit["new"]))
u.mem_write(ctx,struct.pack("<I",1)+bytes([0xa5])*32+struct.pack("<I",37)+bytes(0x60))
# Synthetic nonempty metadata page avoids the backend erase-first branch.
u.mem_write(0x60016,struct.pack("<H",1))
# All eight allocator slots available. Actual allocator consumes a slot itself.
u.mem_write(0x6aa88,struct.pack("<I",255))
seen=[];done=[]
milestones={0xb66c:"save_wrapper",0x5a30:"backend",0xc0e2:"allocate_wrapper",0x15718:"allocator",0xbea0:"descriptor_builder",0xc138:"queue_wrapper",0x15508:"submit_wrapper",0x15392:"submission",0x153a8:"controller_pointer_boundary"}
def hook(uc,at,size,user):
 if at in milestones:seen.append(dict(pc=hex(at),function=milestones[at]))
 if at==0x153a8:
  desc=uc.reg_read(UC_ARM_REG_R4)
  done.append(dict(descriptor=hex(desc),words=[hex(x) for x in struct.unpack("<16I",uc.mem_read(desc,64))]));uc.emu_stop()
u.hook_add(UC_HOOK_CODE,hook)
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,stop|1)
u.emu_start(int(plan["setter_file_offset"],16)|1,stop,count=20000)
assert done,(hex(u.reg_read(UC_ARM_REG_PC)),seen)
assert bytes(u.mem_read(ctx,40))==bytes(40)
assert done[0]["words"][6:8]==["0x60000","0x62000"]
report=dict(id="019",source_sha256=row["sha256"],status="PASS_TO_CONTROLLER_BOUNDARY",milestones=seen,submission=done[0],cleared_context=hex(ctx),allocator_free_mask=hex(struct.unpack("<I",u.mem_read(0x6aa88,4))[0]),helper_stubs=False,controller_pointer_literal="0x6a984",controller_pointer_value=hex(struct.unpack("<I",u.mem_read(0x6a984,4))[0]),persistence_verified=False,limits=["File-coordinate execution; runtime loading remains separate.","Synthetic page state and allocator bitmap; NVIC register page is passive memory.","Execution stops before reading uninitialized controller pointer. No completion or cold reload is simulated."])
(BASE/"research/family_e_save019.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report,indent=2))
