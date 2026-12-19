"""Isolate zero-count bypass in fallback block probe; synthetic sensitivity only."""
from pathlib import Path
import hashlib,json,struct
from unicorn import *
from unicorn.arm_const import *
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
p=Path(__file__).with_name('audit_container050_bootstrap_dependency_chain.py');base={'__file__':str(Path(__file__))}
exec(compile(p.read_text(encoding='utf-8').split('cases=[]')[0],str(p)+'[setup]','exec'),base)
parts=base['parts'];setup=base['setup'];cases=[]
for count in (0,1,2):
 ns={'__file__':str(Path(__file__))};exec(compile(base['setup_text'],str(setup),'exec'),ns)
 u=ns['u'];ns['active'][0]=(0x40000,parts[0][:0x14c8])
 for index,at in ((1,0x414c8),(2,0x5a480)):
  u.mem_write(at,parts[index]);ns['active'].append((at,parts[index]))
 ns['phase'][0]='diagnostic_geometry_count_gate'
 for init in (0x5133c,0x52a44):
  u.reg_write(UC_ARM_REG_SP,0x7f000);u.reg_write(UC_ARM_REG_LR,0x90001)
  u.ctl_remove_cache(0x40000,0x90000);u.emu_start(init|1,0x90000,count=1000)
  assert u.reg_read(UC_ARM_REG_PC)==0x90000 and not ns['events']
 # Both fields synthetic; constant nonzero divisor isolates only count sensitivity.
 u.mem_write(0x6d1e8,struct.pack('<I',count));u.mem_write(0x6d1fc,struct.pack('<I',1))
 reached=[]
 def mark(uc,pc,size,_):
  if pc in (0x5c650,0x53464,0x471c2):reached.append(hex(pc))
 u.hook_add(UC_HOOK_CODE,mark)
 for reg,value in ((UC_ARM_REG_R0,1),(UC_ARM_REG_R1,0),(UC_ARM_REG_SP,0x7f000),(UC_ARM_REG_LR,0x90001)):u.reg_write(reg,value)
 ns['events'].clear();ns['tail'].clear();before=ns['count'][0];error=None
 u.ctl_remove_cache(0x40000,0x90000)
 try:u.emu_start(0x5c587,0x90000,count=10000)
 except UcError as exc:error=str(exc)
 pc=u.reg_read(UC_ARM_REG_PC);result=u.reg_read(UC_ARM_REG_R0)
 if count==0:assert pc==0x90000 and result==0 and not reached and not ns['events'] and error is None
 else:assert '0x5c650' in reached and '0x53464' in reached and ns['events'] and pc!=0x90000
 cases.append(dict(synthetic_count=count,synthetic_divisor=1,candidate=1,entry='0x5c586',instructions=ns['count'][0]-before,stop_pc=hex(pc),returned_to_sentinel=pc==0x90000,r0=hex(result),reached=reached,events=list(ns['events']),error=error))
checks=[]
for pc,m,o in ((0x5c590,'ldr','r1, [r3, #0x18]'),(0x5c594,'udiv','fp, r0, r1'),(0x5c5a0,'b','#0x5c5d2'),(0x5c5ac,'bl','#0x5c650'),(0x5c5d2,'ldr.w','r0, [sl, #4]'),(0x5c5d8,'bhi','#0x5c5a2')):
 i=base['one'](2,0x5a480,pc);assert (i['mnemonic'],i['operands'])==(m,o);checks.append(i)
r=dict(id='050',source_sha256=base['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),parent_script_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),cases=cases,checked_instructions=checks,findings=['Zero geometry count makes native 0x5c586 return0 without calling block probe0x5c650.','Counts1/2 with the same nonzero divisor reach native probe and stop at an unresolved external read.','Fallback treats a zero result as acceptance at 0x5ac4e/0x5ac78, so candidate selection under absent geometry does not prove successful NAND probing.'],limitations=['Direct diagnostic entry after native scatter, staged parts and original binding initializer; enclosing startup not executed.','Count and divisor are synthetic controls, not production geometry or a model of NAND.','No device result, ready value, IRQ or completion supplied. Returned0 with count0 is explicitly a bypass result, not device success.','Physical candidate validity, durable RPMB reset and independent cold read remain unverified.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),cases=cases),indent=2))
