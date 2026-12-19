"""Two command-62 requests execute arm and gate paths, including response code.
Original code and passive synthetic MMIO; no hardware completion or storage proof.
"""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/unlock005_sequence_runtime.json'
assert not output.exists(),'Preserve previous evidence'
cat=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
row=next(r for r in cat['images'] if r['id']=='005');b=(BASE/row['file']).read_bytes()
assert hashlib.sha256(b).hexdigest()==row['sha256']
cases=[]
for arm_value in (0xefac62ec,0xefac62ed):
 for token in (0xef50,0xcced82,0xef51):
  u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000)
  u.mem_write(0x40000,b[0x3800:0x77a0]);u.reg_write(UC_ARM_REG_SP,0x75000)
  u.emu_start(0x40189,0x4025c,count=200000);assert u.reg_read(UC_ARM_REG_PC)==0x4025c
  for off,dest,n in [(0xa800,0x41410,102460),(0x26800,0x5a5f0,14592),(0x38000,0x704c0,11764)]:u.mem_write(dest,b[off:off+n])
  u.mem_map(0x40000000,0x20000)
  for at,v in [(0x4000004c,1),(0x4000005c,0x180),(0x672c8,0x60000)]:u.mem_write(at,struct.pack('<I',v))
  assert bytes(u.mem_read(0x6709c,4))==bytes(4)
  before=bytes(u.mem_read(0x66c04,268));trace=[]
  def hook(uc,at,size,user):
   if at in (0x42270,0x70bfe,0x70c34,0x59a16,0x59bc4,0x59b90,0x70c66,0x70876,0x70afc,0x4b07c,0x4b084,0x41956,0x4103a):trace.append(hex(at))
  u.hook_add(UC_HOOK_CODE,hook)
  stages=[]
  for value in (arm_value,token):
   trace.clear();u.mem_write(0x74000,struct.pack('<II',62,value))
   for reg,val in [(UC_ARM_REG_R0,0x74000),(UC_ARM_REG_SP,0x75000),(UC_ARM_REG_LR,0xf0001)]:u.reg_write(reg,val)
   u.emu_start(0x42271,0xf0000,count=100000)
   assert u.reg_read(UC_ARM_REG_PC)==0xf0000
   stages.append(dict(value=hex(value),armed_state=hex(int.from_bytes(u.mem_read(0x6709c,4),'little')),gate_state=int.from_bytes(u.mem_read(0x60050,4),'little'),trace=trace[:],returned=True))
  expected=int(arm_value==0xefac62ec and token in (0xef50,0xcced82))
  assert stages[-1]['gate_state']==expected
  if arm_value==0xefac62ec:assert stages[0]['armed_state']=='0xa'
  assert bytes(u.mem_read(0x66c04,268))==before
  cases.append(dict(arm_value=hex(arm_value),token=hex(token),stages=stages,command_table_unchanged=True))
report=dict(id='005',source_sha256=row['sha256'],status='PASS_STAGED_DISPATCH62_ARM_AND_GATE_SEQUENCE',case_count=len(cases),request_count=12,cases=cases,helper_stubs=False,hardware_operations=False,storage_read_executed=False,persistence_verified=False,full_cid_route_verified=False,synthetic_inputs=dict(context_pointer='0x672c8 -> 0x60000',mmio={'0x4000004c':1,'0x4000005c':'0x180'}),limits=['Original parts are manually staged after boot scatter; continuous boot/storage loading remains unresolved.','Armed flag and CID gate start at zero. Actual code establishes armed state through first request, then gate through second request.','Actual response code returns in the passive MMIO model. Ready/status MMIO and context pointer are prepared inputs; this is not physical transfer completion.','Internal command 62 is a firmware dispatcher index, not proof of physical eMMC CMD62.','CMD26 table entry remains unchanged. End-to-end CID, persistent RPMB reset and cold reload remain unverified.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(cases=len(cases),requests=12,gate_enabled=sum(c['stages'][-1]['gate_state'] for c in cases),status=report['status'])))
