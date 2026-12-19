"""Native command builder sensitivity to captured words; diagnostic input, no MMIO response."""
from pathlib import Path
import json,hashlib,struct
from unicorn.arm_const import *
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
setup=Path(__file__).with_name('trace_container050_startup_dependencies.py')
setup_text=setup.read_text(encoding='utf-8').split('# Main transfer is explicitly staged')[0]
cases=[]
samples=[('zero',(0,0,0)),('first_only',(1,0,0)),('third_only',(0,0,1)),('middle',(0,0x12345678,0)),('all',(1,0x12345678,1))]
for label,words in samples:
 for mode in (1,4,6,7,10):
  ns={'__file__':str(Path(__file__))}
  exec(compile(setup_text,str(setup),'exec'),ns)
  u=ns['u'];parts=ns['ns']['parts']
  ns['active'][0]=(0x40000,parts[0][:0x14c8])
  for base,b in ((0x414c8,parts[1]),(0x5a480,parts[2])):
   u.mem_write(base,b);ns['active'].append((base,b))
  ns['phase'][0]='diagnostic_capture_consumer'
  u.reg_write(UC_ARM_REG_SP,0x7f000);u.reg_write(UC_ARM_REG_LR,0x90001)
  u.ctl_remove_cache(0x40000,0x90000);u.emu_start(0x5133d,0x90000,count=100)
  assert u.reg_read(UC_ARM_REG_PC)==0x90000 and not ns['events']
  u.mem_write(0x6efc4,struct.pack('<III',*words))
  u.reg_write(UC_ARM_REG_R0,mode);u.reg_write(UC_ARM_REG_R1,1)
  u.reg_write(UC_ARM_REG_SP,0x7f000);u.reg_write(UC_ARM_REG_LR,0x90001)
  ns['events'].clear();ns['tail'].clear();before=ns['count'][0]
  u.ctl_remove_cache(0x40000,0x90000);u.emu_start(0x524cb,0x90000,count=1000)
  assert u.reg_read(UC_ARM_REG_PC)==0x5259c
  assert len(ns['events'])==1 and ns['events'][0]['kind']=='unsupplied_read_stopped_before_instruction',ns['events']
  assert ns['events'][0]['address']=='0x4001a000',ns['events']
  cases.append(dict(sample=label,mode=mode,synthetic_capture=[hex(x) for x in words],command_r1=hex(u.reg_read(UC_ARM_REG_R1)),instructions=ns['count'][0]-before,event=ns['events'][0],tail=list(ns['tail'])))
lookup={(c['sample'],c['mode']):c['command_r1'] for c in cases}
for mode in (1,4,6,7,10):
 assert lookup['middle',mode]==lookup['all',mode]
 assert lookup['first_only',mode]==lookup['third_only',mode]
for mode in (4,6,7,10):
 assert lookup['middle',mode]!=lookup['zero',mode]
 assert lookup['first_only',mode]!=lookup['zero',mode]
assert lookup['middle',1]==lookup['zero',1]
main=parts[1];cs=ns['cs']
instructions=[dict(pc=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for i in cs.disasm(main[0x524ca-0x414c8:0x5263c-0x414c8],0x524ca)]
r=dict(id='050',source_sha256=ns['ns']['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(setup.read_bytes()).hexdigest(),entry='0x524ca',cases=cases,instructions=instructions,findings=['Native entry executes continuously to first peripheral read at 0x5259c; command r1 is observed before MMIO.','Captured middle word changes command for modes4/6/7/10; mode1 remains unchanged in these scenarios.','First/third captured words alone enable correction and change commands for modes4/6/7/10 even with middle word zero; first-only and third-only results agree.','Middle and all-three inputs yield equal commands for every tested mode.'],limitations=['Diagnostic direct entry after native scatter and explicit main/part2 staging; binding pointers initialized by original 0x5133c.','All captured words are synthetic sensitivity inputs, not observations of 0x4000a02c/30/34.','No capture value, production startup or complete caller chain recovered.','No peripheral response, helper success, interrupt or transfer completion supplied.','Command semantics, persistent backend and independent cold read remain unverified.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),case_count=len(cases),commands=[dict(sample=c['sample'],mode=c['mode'],command=c['command_r1']) for c in cases],stop_pc='0x5259c',hardware_enabled=False,persistence_verified=False),indent=2))
