"""Execute OVL2 scalar gate decoder with staged original code and synthetic RAM."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/unlock005_overlay_runtime.json'
assert not output.exists(),'Preserve existing report'
cat=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
row=next(r for r in cat['images'] if r['id']=='005')
b=(BASE/row['file']).read_bytes()
assert hashlib.sha256(b).hexdigest()==row['sha256']
prior=json.loads((BASE/'research/cid005_parts_runtime.json').read_text())
assert prior['source_sha256']==row['sha256']
state_base=int(prior['state_base'],16);state_at=state_base+int(prior['state_offset'],16)
def ovword(at):return struct.unpack_from('<I',b,0x38000+at-0x704c0)[0]
first=(-ovword(0x70970)-ovword(0x70974))&0xffffffff
second=(first-ovword(0x70978)+0x13edb)&0xffffffff
cases=[]
for token in (first,second,first^1):
 for initial in (0,2,8,0x40):
  u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000)
  u.mem_write(0x40000,b[0x3800:0x77a0]);u.reg_write(UC_ARM_REG_SP,0x75000)
  u.emu_start(0x40189,0x4025c,count=200000)
  assert u.reg_read(UC_ARM_REG_PC)==0x4025c
  for off,dest,n in [(0xa800,0x41410,102460),(0x26800,0x5a5f0,14592),(0x38000,0x704c0,11764)]:u.mem_write(dest,b[off:off+n])
  u.mem_write(state_at,struct.pack('<I',initial));u.mem_write(0x6709c,struct.pack('<I',0x18))
  before=bytes(u.mem_read(0x66c04,67*4));visited=[]
  def hook(uc,at,size,user):
   if at in (0x70876,0x708fe,0x70afc,0x4b07c,0x4b084,0x70bee):visited.append(hex(at))
  u.hook_add(UC_HOOK_CODE,hook)
  u.reg_write(UC_ARM_REG_SP,0x75000);u.reg_write(UC_ARM_REG_LR,0xf0001);u.reg_write(UC_ARM_REG_R0,token)
  u.emu_start(0x70877,0xf0000,count=5000)
  assert u.reg_read(UC_ARM_REG_PC)==0xf0000
  actual=struct.unpack('<I',u.mem_read(state_at,4))[0]
  reached='0x70afc' in visited
  assert actual==(initial|1 if reached else initial)
  assert bytes(u.mem_read(0x66c04,67*4))==before
  cases.append(dict(token=hex(token),initial_state=hex(initial),final_state=hex(actual),gate_set_branch=reached,trace=visited,command_table_unchanged=True))
assert any(c['gate_set_branch'] for c in cases)
report=dict(id='005',source_sha256=row['sha256'],status='PASS_STAGED_OVL2_SCALAR_GATE',entry='0x70876',state_address=hex(state_at),candidate_tokens=[hex(first),hex(second)],case_count=len(cases),cases=cases,hardware_operations=False,helper_stubs=False,storage_read_executed=False,persistence_verified=False,full_dispatch_verified=False,limits=['Original boot scatter executes before main/part2/OVL2 bytes are manually staged. No continuous storage loading is verified.','Scalar decoder is invoked directly with synthetic state and RAM; its caller and request transport are not verified.','Gate branch calls actual getter/setter and sets bit 0. CID dispatch, controller completion and persistence remain unresolved.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(cases=len(cases),gate_cases=sum(c['gate_set_branch'] for c in cases),tokens=report['candidate_tokens'],state_address=hex(state_at))))
