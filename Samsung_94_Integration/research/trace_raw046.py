"""Execute original 046 routines without helper stubs; synthetic RAM, file-coordinate model."""
from pathlib import Path
import hashlib,json,struct
from collections import deque
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import UC_ARM_REG_PC,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_R0,UC_ARM_REG_R1
BASE=Path(__file__).resolve().parents[1]
catalog=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
row=next(r for r in catalog["images"] if r["id"]=="046")
image=(BASE/row["file"]).read_bytes()
assert hashlib.sha256(image).hexdigest()==row["sha256"]
def u32(b,at):return struct.unpack_from("<I",b,at)[0]
def run(entry,setup=None,limit=100000):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
 # Only image, observed RAM region and isolated test stack are mapped.
 # de64: literal df98=0x20010000, 0x6c buffer slots with a 1 KiB stride.
 assert u32(image,0xdf98)==0x20010000
 for addr,size in [(0,0x41000),(0x60000,0x20000),(0x100000,0x11000),(0x20010000,0x1b000)]:u.mem_map(addr,size)
 u.mem_write(0,image);u.reg_write(UC_ARM_REG_SP,0x110000);u.reg_write(UC_ARM_REG_LR,0x40001)
 if setup:setup(u)
 recent=deque(maxlen=40);writes=[];invalid=[];steps=0;returned=False
 def code(uc,at,size,user):
  nonlocal steps,returned
  steps+=1;recent.append(hex(at))
  if at==0x40000:returned=True;uc.emu_stop()
 def write(uc,access,at,size,value,user):
  if len(writes)<300:writes.append(dict(address=hex(at),size=size,value=hex(value)))
 def bad(uc,access,at,size,value,user):
  invalid.append(dict(access=access,address=hex(at),size=size,pc=hex(uc.reg_read(UC_ARM_REG_PC))))
  return False
 u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_WRITE,write);u.hook_add(UC_HOOK_MEM_INVALID,bad)
 error=None
 try:u.emu_start(entry|1,0x40000,count=limit)
 except UcError as exc:error=str(exc)
 returned=returned or (u.reg_read(UC_ARM_REG_PC)==0x40000)
 return dict(entry=hex(entry),returned=returned,steps=steps,error=error,invalid_access=invalid,recent_pc=list(recent),writes=writes,result=hex(u.reg_read(UC_ARM_REG_R0)),helpers_stubbed=False)
cases=[]
# ac3a obtains a buffer from de64. State points to allocator metadata, not counter reset.
state=u32(image,0xacbc)
for owner in (0,8):
 def setup(u,owner=owner):u.mem_write(state,bytes([owner,0,1]))
 cases.append(dict(name="buffer_allocation_owner_"+str(owner),state=hex(state),execution=run(0xac3a,setup)))
cases.append(dict(name="original_reset_zero_initialized_ram",execution=run(0x6f9e)))
result=dict(source_sha256=row["sha256"],cases=cases,limitations=["RAM initialization is synthetic; file-to-runtime mapping is not established.","No helper calls are skipped and no MMIO success is injected.","Returning from buffer allocator does not demonstrate persistent reset."],hardware_operations=False)
out=BASE/"research/raw046_real_helpers.json";out.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
for c in cases:
 e=c["execution"];print(c["name"],"returned",e["returned"],"steps",e["steps"],"result",e["result"],"error",e["error"],"invalid",e["invalid_access"])
print("Saved",out)
