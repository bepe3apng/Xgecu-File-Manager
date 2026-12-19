"""Trace real OVL2 request wrapper to gate decoder; MMIO input is synthetic."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/unlock005_request_runtime.json'
assert not output.exists(),'Preserve previous evidence'
cat=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
row=next(r for r in cat['images'] if r['id']=='005');raw=(BASE/row['file']).read_bytes()
assert hashlib.sha256(raw).hexdigest()==row['sha256']
cases=[]
for token in (0xef50,0xcced82,0xef51):
 for armed in (False,True):
  u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000)
  u.mem_write(0x40000,raw[0x3800:0x77a0]);u.reg_write(UC_ARM_REG_SP,0x75000)
  u.emu_start(0x40189,0x4025c,count=200000);assert u.reg_read(UC_ARM_REG_PC)==0x4025c
  for off,dest,n in [(0xa800,0x41410,102460),(0x26800,0x5a5f0,14592),(0x38000,0x704c0,11764)]:u.mem_write(dest,raw[off:off+n])
  u.mem_map(0x40000000,0x2000)
  u.mem_write(0x4000004c,struct.pack('<I',1));u.mem_write(0x4000005c,struct.pack('<I',0x180))
  u.mem_write(0x6709c,struct.pack('<I',8 if armed else 0))
  u.mem_write(0x60050,struct.pack('<I',0));request=0x74000
  u.mem_write(request,struct.pack('<II',0,token));u.reg_write(UC_ARM_REG_R0,request)
  u.reg_write(UC_ARM_REG_SP,0x75000);u.reg_write(UC_ARM_REG_LR,0xf0001)
  trace=[]
  def hook(uc,at,size,user):
   if at in (0x70bfe,0x40dc8,0x70c74,0x70876,0x70afc,0x4b07c,0x4b084,0x41956):trace.append(hex(at))
  u.hook_add(UC_HOOK_CODE,hook)
  before=bytes(u.mem_read(0x66c04,268))
  u.emu_start(0x70bff,0x41956,count=5000)
  assert u.reg_read(UC_ARM_REG_PC)==0x41956
  state=struct.unpack('<I',u.mem_read(0x60050,4))[0]
  expected=int(armed and token in (0xef50,0xcced82));assert state==expected
  assert bytes(u.mem_read(0x66c04,268))==before
  cases.append(dict(token=hex(token),armed=armed,gate_state=state,trace=trace,stop='0x41956',command_table_unchanged=True))
report=dict(id='005',source_sha256=row['sha256'],status='PASS_STAGED_REQUEST_TO_GATE_BOUNDARY',entry='0x70bfe',case_count=len(cases),cases=cases,helper_stubs=False,hardware_operations=False,storage_read_executed=False,persistence_verified=False,full_dispatch_verified=False,synthetic_mmio={'0x4000004c':1,'0x4000005c':'0x180'},limits=['Original parts are manually staged after boot scatter, not loaded continuously.','Request and armed RAM state are synthetic. Ready/status MMIO values are supplied inputs, not controller completion evidence.','Actual wrapper, ready poll and gate decoder execute to 0x41956 before response handling. Caller dispatch, response, CID route and persistence remain unverified.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(cases=len(cases),gate_enabled=sum(c['gate_state'] for c in cases),status=report['status'])))
