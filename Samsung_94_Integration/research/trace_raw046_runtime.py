"""046 execution at vector-derived image base; no helper or MMIO stubs."""
from pathlib import Path
import hashlib,json,struct
from collections import deque
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_INVALID,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_PC,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_R0
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
r=next(x for x in cat["images"] if x["id"]=="046");image=(BASE/r["file"]).read_bytes()
assert hashlib.sha256(image).hexdigest()==r["sha256"]
u32=lambda b,at:struct.unpack_from("<I",b,at)[0]
LOAD=0x40000;STOP=0x100000
assert u32(image,0)==0x75000 and u32(image,4)==LOAD+0x181
assert u32(image,0xdf98)==0x20010000
# The vector handlers corroborate a base candidate, but startup relocation remains unverified.
def run(entry,setup=None,limit=200000,nvic=False):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(LOAD,0x41000);u.mem_write(LOAD,image)
 # 0x52a70 returns descriptors at 0x20000000; b712 uses two 0x80-byte entries.
 u.mem_map(STOP,0x1000);u.mem_map(0x20000000,0x2b000)
 u.reg_write(UC_ARM_REG_SP,u32(image,0));u.reg_write(UC_ARM_REG_LR,STOP|1)
 if setup:setup(u)
 recent=deque(maxlen=40);invalid=[];steps=0;calls=[]
 def code(uc,at,size,user):
  nonlocal steps
  steps+=1;recent.append(hex(at))
  if at==STOP:uc.emu_stop()
  if len(calls)<100 and LOAD<=at<LOAD+len(image)-4:
   off=at-LOAD;h,j=struct.unpack_from("<HH",image,off)
   if h&0xf800==0xf000 and j&0xd000==0xd000:calls.append(hex(at))
 def bad(uc,access,at,size,value,user):
  invalid.append(dict(access=access,address=hex(at),size=size,pc=hex(uc.reg_read(UC_ARM_REG_PC))));return False
 nvic_events=[];enabled=[0]*8
 if nvic:
  # ARM NVIC ISER/ICER: reads return enable bits; W1S/W1C updates them.
  # No other system registers are modeled. Initial interrupts disabled.
  u.mem_map(0xe000e000,0x1000)
  def nr(uc,access,at,size,value,user):
   off=at-0xe000e000
   if size!=4 or at%4 or not (0x100<=off<0x120 or 0x180<=off<0x1a0):
    invalid.append(dict(access="unmodeled_system_register",address=hex(at),size=size));uc.emu_stop();return
   bank=((off-0x100) if off<0x180 else (off-0x180))//4
   uc.mem_write(at,struct.pack("<I",enabled[bank]))
   if len(nvic_events)<100:nvic_events.append(dict(read=hex(at),value=hex(enabled[bank])))
  def nw(uc,access,at,size,value,user):
   off=at-0xe000e000
   if size!=4 or at%4 or not (0x100<=off<0x120 or 0x180<=off<0x1a0):
    invalid.append(dict(access="unmodeled_system_register",address=hex(at),size=size));uc.emu_stop();return
   bank=((off-0x100) if off<0x180 else (off-0x180))//4
   enabled[bank]=(enabled[bank]|value) if off<0x180 else (enabled[bank]&~value)
   if len(nvic_events)<100:nvic_events.append(dict(write=hex(at),value=hex(value)))
  u.hook_add(UC_HOOK_MEM_READ,nr,begin=0xe000e000,end=0xe000efff)
  u.hook_add(UC_HOOK_MEM_WRITE,nw,begin=0xe000e000,end=0xe000efff)
 u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,bad)
 error=None
 try:u.emu_start((LOAD+entry)|1,STOP,count=limit)
 except UcError as exc:error=str(exc)
 return dict(entry=hex(LOAD+entry),returned=u.reg_read(UC_ARM_REG_PC)==STOP,steps=steps,error=error,invalid_access=invalid,recent_pc=list(recent),call_sites=calls,nvic_events=nvic_events,result=hex(u.reg_read(UC_ARM_REG_R0)),helpers_stubbed=False)
state=u32(image,0xacbc);cases=[]
for owner in (0,8):
 def setup(u,owner=owner):u.mem_write(state,bytes([owner,0,1]))
 cases.append(dict(name="allocator_owner_"+str(owner),execution=run(0xac3a,setup)))
cases.append(dict(name="reset_without_startup",execution=run(0x6f9e)))
cases.append(dict(name="reset_with_nvic_disabled_initial_state",execution=run(0x6f9e,nvic=True)))
cases.append(dict(name="getter_without_startup",execution=run(0x6fd8)))
result=dict(source_sha256=r["sha256"],image_base=hex(LOAD),base_evidence="Initial SP 0x75000, reset vector 0x40181; exception vectors 0x4027d etc.",cases=cases,limitations=["Startup and peripheral initialization have not run.","Vector-derived base is a candidate until startup sections and overlays are traced.","No success return or storage contents are injected."],hardware_operations=False)
out=BASE/"research/raw046_runtime.json";out.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
for c in cases:
 e=c["execution"];print(c["name"],"returned",e["returned"],"steps",e["steps"],"result",e["result"],"error",e["error"],"invalid",e["invalid_access"],"tail",e["recent_pc"][-8:])
