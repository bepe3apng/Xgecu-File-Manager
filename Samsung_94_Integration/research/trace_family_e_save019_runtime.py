"""019 reset/scatter initialization, then patched setter through backend to MMIO.
Peripheral accesses stop execution; no controller responses or call stubs.
"""
from pathlib import Path
import json,hashlib,struct
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1];LOAD=0x40000;STOP=0xf0000
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
row=next(r for r in cat["images"] if r["id"]=="019");b=(BASE/row["file"]).read_bytes()
assert hashlib.sha256(b).hexdigest()==row["sha256"]
plan=json.loads((BASE/"research/family_e/019.json").read_text())
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(LOAD,b)
u.mem_map(0x20000000,0x80000);u.mem_map(0x30000000,0x20000);u.mem_map(0xe000e000,0x1000)
invalid=[]
def bad(uc,access,at,size,value,user):
 invalid.append(dict(pc=hex(uc.reg_read(UC_ARM_REG_PC)),address=hex(at),size=size,access=access));return False
u.hook_add(UC_HOOK_MEM_INVALID,bad)
initial_sp,entry=struct.unpack_from("<II",b);assert entry==0x40181
u.reg_write(UC_ARM_REG_SP,initial_sp)
try:u.emu_start(entry,0x80000,count=50000)
except UcError:pass
assert invalid and invalid[0]["address"]=="0x40004000",invalid
startup_invalid=list(invalid);invalid.clear()
controller=struct.unpack("<I",u.mem_read(0x6a984,4))[0];assert controller==0x40002000
ptr=int(plan["context_pointer_literal"],16)
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,STOP|1);u.reg_write(UC_ARM_REG_R0,ptr)
u.emu_start(LOAD+0x2f0d,STOP,count=100)
assert u.reg_read(UC_ARM_REG_PC)==STOP
ctx=struct.unpack("<I",u.mem_read(ptr,4))[0];assert ctx==0x60f5c
# Actual shared-queue initialization; flash geometry is still zero in this partial startup.
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,STOP|1)
u.emu_start(0x5384d,STOP,count=10000)
assert u.reg_read(UC_ARM_REG_PC)==STOP
assert struct.unpack("<I",u.mem_read(0x20070e78,4))[0]==1
for edit in plan["patches"]:
 off=int(edit["offset"],16);at=LOAD+off;old=bytes.fromhex(edit["old"])
 assert bytes(u.mem_read(at,len(old)))==old
 u.mem_write(at,bytes.fromhex(edit["new"]))
u.mem_write(ctx,struct.pack("<I",1)+bytes([0xa5])*32+struct.pack("<I",37)+bytes(0x60))
# Explicit synthetic input state; startup is not claimed to have initialized storage.
u.mem_write(0x60014,bytes(2)+struct.pack("<H",1))
u.mem_write(0x6aa88,struct.pack("<I",255))
u.mem_write(0x6af52,bytes(2))
seen=[];descriptors=[];queue_writes=[]
points={0xb66c:"save_wrapper",0x5a30:"backend",0xc0e2:"allocate_wrapper",0x15718:"allocator",0xbea0:"descriptor_builder",0xc138:"queue_wrapper",0x15508:"submit_wrapper",0x15392:"submission"}
def code(uc,at,size,user):
 off=at-LOAD
 if off in points:seen.append(dict(pc=hex(at),function=points[off]))
 if off in (0x154e0,0x154ec):
  address=uc.reg_read(UC_ARM_REG_R1)+(4 if off==0x154ec else 0)
  value=uc.reg_read(UC_ARM_REG_R0 if off==0x154ec else UC_ARM_REG_R2)
  queue_writes.append(dict(pc=hex(at),address=hex(address),value=hex(value)))
 if off==0x153ae:
  desc=uc.reg_read(UC_ARM_REG_R4)
  descriptors.append(dict(address=hex(desc),words=[hex(v) for v in struct.unpack("<16I",uc.mem_read(desc,64))]))
u.hook_add(UC_HOOK_CODE,code)
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,STOP|1)
error=None
try:u.emu_start((LOAD+int(plan["setter_file_offset"],16))|1,STOP,count=30000)
except UcError as exc:error=str(exc)
assert descriptors and invalid,(hex(u.reg_read(UC_ARM_REG_PC)),seen,error)
assert invalid[0]["address"]=="0x400021b0",invalid
assert bytes(u.mem_read(ctx,40))==bytes(40)
assert descriptors[0]["words"][6:8]==["0x60000","0x62000"]
report=dict(id="019",source_sha256=row["sha256"],status="PASS_TO_FIRST_STORAGE_MMIO",load_base=hex(LOAD),startup_invalid=startup_invalid,startup_controller_pointer=hex(controller),milestones=seen,descriptor=descriptors[0],storage_invalid=invalid,cleared_context=hex(ctx),helper_stubs=False,persistence_verified=False,limits=["Reset executes only to first peripheral access; remaining startup is not executed.","Then RPMB context initializer and patched setter are invoked explicitly.","Metadata page, allocator free mask and backend flag are synthetic inputs; NVIC is passive mapped memory.","Controller completion, cold reload and full command dispatcher remain unverified."])
report["storage_invalid"]=list(invalid);report["milestones"]=list(seen)
report["shared_queue_initialization"]=dict(entry="0x5384c",actual_code_executed=True,flash_geometry_initialized=False,ready_address="0x20070e78",ready_value=1,handshake_address="0x20070f14",handshake_value=0)
# Diagnostic continuation with only the discovered controller page as passive memory.
# This does not emulate hardware completion or establish a successful command.
u.mem_map(controller,0x1000)
invalid.clear();resume=u.reg_read(UC_ARM_REG_PC);continuation_error=None
try:u.emu_start(resume|1,STOP,count=10000)
except UcError as exc:continuation_error=str(exc)
report["passive_control_page_probe"]=dict(assumption="Control registers initially zero; writes retained as RAM, no completion events",resume_pc=hex(resume),end_pc=hex(u.reg_read(UC_ARM_REG_PC)),invalid=list(invalid),error=continuation_error,returned=u.reg_read(UC_ARM_REG_PC)==STOP,persistence_verified=False)
if invalid and invalid[0]["address"]=="0x4001a000":
 u.mem_map(0x4001a000,0x1000)
 queue_writes.clear();invalid.clear();resume=u.reg_read(UC_ARM_REG_PC)
 continuation_error=None
 try:u.emu_start(resume|1,STOP,count=10000)
 except UcError as exc:continuation_error=str(exc)
 report["passive_queue_probe"]=dict(assumption="Queue port retains writes as RAM; no device completion",writes=queue_writes,end_pc=hex(u.reg_read(UC_ARM_REG_PC)),invalid=list(invalid),error=continuation_error,returned=u.reg_read(UC_ARM_REG_PC)==STOP,persistence_verified=False)
 assert queue_writes[:2]==[dict(pc="0x554e0",address="0x4001a000",value="0x30"),dict(pc="0x554ec",address="0x4001a004",value="0x401")],queue_writes
(BASE/"research/family_e_save019_runtime.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report,indent=2))
