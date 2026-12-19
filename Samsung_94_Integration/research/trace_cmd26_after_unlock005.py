"""Observe original CMD26 after real staged unlock; never repair table or stack."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1];output=BASE/'research/cmd26_after_unlock005.json'
assert not output.exists(),'Preserve previous evidence'
cat=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'));row=next(r for r in cat['images'] if r['id']=='005')
b=(BASE/row['file']).read_bytes();assert hashlib.sha256(b).hexdigest()==row['sha256']
cases=[]
for token in (0xef50,0xcced82):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000)
 u.mem_write(0x40000,b[0x3800:0x77a0]);u.reg_write(UC_ARM_REG_SP,0x75000)
 u.emu_start(0x40189,0x4025c,count=200000);assert u.reg_read(UC_ARM_REG_PC)==0x4025c
 for off,dest,n in [(0xa800,0x41410,102460),(0x26800,0x5a5f0,14592),(0x38000,0x704c0,11764)]:u.mem_write(dest,b[off:off+n])
 u.mem_map(0x40000000,0x20000)
 for at,v in [(0x4000004c,1),(0x4000005c,0x180),(0x672c8,0x60000)]:u.mem_write(at,struct.pack('<I',v))
 for value in (0xefac62ec,token):
  u.mem_write(0x74000,struct.pack('<II',62,value))
  for reg,v in [(UC_ARM_REG_R0,0x74000),(UC_ARM_REG_SP,0x75000),(UC_ARM_REG_LR,0xf0001)]:u.reg_write(reg,v)
  u.emu_start(0x42271,0xf0000,count=100000);assert u.reg_read(UC_ARM_REG_PC)==0xf0000
 assert int.from_bytes(u.mem_read(0x60050,4),'little')==1
 before=bytes(u.mem_read(0x60000,16));u.mem_write(0x74000,struct.pack('<I',26)+bytes(range(16)))
 for reg,v in [(UC_ARM_REG_R0,0x74000),(UC_ARM_REG_SP,0x75000),(UC_ARM_REG_LR,0xf0001)]:u.reg_write(reg,v)
 trace=[];invalid=[];boundary=[]
 def hook(uc,at,size,user):
  trace.append(hex(at))
  if at==0x5a99c:
   boundary.append(dict(pc=hex(at),sp=hex(uc.reg_read(UC_ARM_REG_SP)),stack_bytes=bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_SP),24)).hex()))
  if not 0x40000<=at<0x80000:
   uc.emu_stop()
 def bad(uc,access,at,size,value,user):
  invalid.append(dict(access=access,address=hex(at),size=size));return False
 u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_INVALID,bad);error=None
 try:u.emu_start(0x42271,0xf0000,count=1000)
 except UcError as exc:error=str(exc)
 pc=u.reg_read(UC_ARM_REG_PC);sp=u.reg_read(UC_ARM_REG_SP)
 cases.append(dict(token=hex(token),gate_state=1,context_bb=0,table_target=hex(int.from_bytes(u.mem_read(0x66c6c,4),'little')),trace=trace,return_boundary=boundary,final_pc=hex(pc),initial_sp='0x75000',final_sp=hex(sp),returned_to_sentinel=pc==0xf0000,cid_context_changed=bytes(u.mem_read(0x60000,16))!=before,invalid=invalid,error=error))
report=dict(id='005',source_sha256=row['sha256'],status='PARTIAL_CMD26_AFTER_UNLOCK_OBSERVATION',case_count=len(cases),cases=cases,hardware_operations=False,helper_stubs=False,table_modified=False,storage_read_executed=False,persistence_verified=False,limits=['Main/part2/OVL2 are manually staged after real boot scatter; final runtime placement remains unresolved.','Two actual internal command-62 requests establish the gate. Context pointer and ready/status MMIO are prepared inputs.','CMD26 executes original table target with a synthetic request. Execution stops on leaving firmware memory or after 1000 instructions; this is an observation, not validation of a valid CID route.','Stack is left as produced by previous original-code requests, then SP/LR are initialized for a normal call; no return frame is fabricated for the internal fragment.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report))
