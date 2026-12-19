"""Isolated header comparison suffix, no read helper or controller result injected."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/metadata019_header_selection.json'
assert not output.exists(),'Preserve earlier evidence'
cat=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
row=next(r for r in cat['images'] if r['id']=='019')
raw=(BASE/row['file']).read_bytes()
assert hashlib.sha256(raw).hexdigest()==row['sha256']
cases=[]
controls=[
 (0xffffffff,4,0x4f42,True,False),
 (4,5,0x4f42,False,False),
 (4,4,0x4f42,False,False),
 (0xffffffff,0xffffffff,0x4f42,False,False),
 (0xffffffff,0,0x4f42,True,False),
 (0xffffffff,0x80000000,0x4f42,True,False),
 (4,0x80000000,0x4f42,False,False),
 (5,4,0,False,True),
 (4,5,0,False,False),
]
for prior,candidate,magic,accepted,invalid_magic in controls:
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0x40000,0x40000);u.mem_write(0x40000,raw)
 stack=0x30010000;u.mem_map(stack,0x1000)
 bank,slot=1,3;initial_selection=0xabcd0002
 u.mem_write(stack+0x24,struct.pack('<II',candidate,magic))
 for reg,value in [(UC_ARM_REG_SP,stack),(UC_ARM_REG_R9,prior),(UC_ARM_REG_R5,bank),(UC_ARM_REG_R4,slot),(UC_ARM_REG_R6,initial_selection)]:
  u.reg_write(reg,value)
 trace=[]
 def stop(uc,at,size,user):
  trace.append(hex(at))
  if at in (0x5d334,0x5d346):uc.emu_stop()
 u.hook_add(UC_HOOK_CODE,stop)
 # Starts after the reader-status checks. No helper is called or returns success.
 u.emu_start(0x5d323,0x5d348,count=80)
 end=u.reg_read(UC_ARM_REG_PC)
 selection=u.reg_read(UC_ARM_REG_R6);best=u.reg_read(UC_ARM_REG_R9)
 assert end==(0x5d334 if invalid_magic else 0x5d346),(hex(end),trace)
 assert selection==((initial_selection&0xffff0000)|(slot<<8)|bank if accepted else initial_selection)
 assert best==(candidate if accepted else prior)
 cases.append(dict(previous_best=hex(prior),candidate=hex(candidate),magic=hex(magic),accepted=accepted,error_path=invalid_magic,selected_bank_slot=hex(selection),best_after=hex(best),end_pc=hex(end),trace=trace))
report=dict(id='019',source_sha256=row['sha256'],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),status='PASS_ISOLATED_HEADER_COMPARISON_SUFFIX',entry='0x5d322',case_count=len(cases),cases=cases,hardware_operations=False,storage_read_executed=False,storage_write_completed=False,persistence_verified=False,limits=['Only original instructions 0x5d322..0x5d344 execute, stopping before error helper or loop continuation. No reset, read helper, controller response or completion is executed or replaced.','Stack header records, previous-best counter and bank/slot registers are explicitly synthetic local inputs. Reader-status eligibility checks before 0x5d322 are outside this test.','The suffix selects a strictly smaller unsigned generation after magic validation. Equal values and 0xffffffff against initial 0xffffffff are not selected. This does not prove full loader behavior at generation rollover.','Physical header transfer, page scan, successful payload loading and cold reload remain unverified.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(cases=len(cases),accepted=sum(x['accepted'] for x in cases),error_paths=sum(x['error_path'] for x in cases),output=str(output))))
