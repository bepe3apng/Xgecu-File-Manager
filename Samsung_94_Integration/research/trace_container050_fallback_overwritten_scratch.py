"""Prove scratch RMW removes all input bits, then extend fallback with restricted scratch reads."""
from pathlib import Path
import hashlib,json,struct
from unicorn import *
from unicorn.arm_const import *
from capstone import *
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
p=Path(__file__).with_name('audit_container050_bootstrap_dependency_chain.py')
base={'__file__':str(Path(__file__))}
exec(compile(p.read_text(encoding='utf-8').split('cases=[]')[0],str(p)+'[source setup]','exec'),base)
parts=base['parts'];expected=(0x81e<<17)|0x20000000
assert expected==0x303c0000
# Each of 32 source bits is either cleared or overwritten by a constant.
mask=0xffffffff
mask &= ~0x1ffff
mask &= ~(0xfff<<17)
mask &= ~0xc0000000
mask &= ~0x20000000
assert mask==0
cs=base['cs'];block=parts[2][0x5c3ce-0x5a480:0x5c3de-0x5a480]
ins=[(i.mnemonic,i.op_str) for i in cs.disasm(block,0x5c3ce)]
assert ins==[('bfc','r0, #0, #0x11'),('orr','r0, r0, #0x20000000'),('bfi','r0, r2, #0x11, #0xc'),('bic','r0, r0, #0xc0000000')],ins
native=[]
for word in [0,0xffffffff,0xa5a5a5a5]+[1<<i for i in range(32)]:
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);u.mem_map(0x5c000,0x1000);u.mem_write(0x5c3ce,block)
 u.reg_write(UC_ARM_REG_R0,word);u.reg_write(UC_ARM_REG_R2,0x81e)
 u.emu_start(0x5c3cf,0x5c3de,count=4)
 result=u.reg_read(UC_ARM_REG_R0);assert result==expected,(word,result)
 native.append(dict(input=hex(word),result=hex(result)))
setup=base['setup'];source=base['setup_text']
old='if 0x20000000<=address<0x50000000 or 0xe0000000<=address:'
assert source.count(old)==1
source=source.replace(old,'if (0x20000000<=address<0x50000000 or 0xe0000000<=address) and not (pc==0x5c3ca and 0x20010000<=address<=0x20012074):')
cases=[]
for fill in (0,0xff,0xa5):
 ns={'__file__':str(Path(__file__))};exec(compile(source,str(setup)+'[restricted scratch read]','exec'),ns)
 u=ns['u'];ns['active'][0]=(0x40000,parts[0][:0x14c8])
 for index,at in ((1,0x414c8),(2,0x5a480)):
  u.mem_write(at,parts[index]);ns['active'].append((at,parts[index]))
 ns['phase'][0]='fallback_input_independent_scratch'
 for init in (0x5133c,0x52a44,0x5aa4e):
  u.reg_write(UC_ARM_REG_SP,0x7f000);u.reg_write(UC_ARM_REG_LR,0x90001)
  u.ctl_remove_cache(0x40000,0x90000);u.emu_start(init|1,0x90000,count=100000)
  assert u.reg_read(UC_ARM_REG_PC)==0x90000 and not ns['events']
 u.mem_map(0x20010000,0x3000);u.mem_write(0x20010000,bytes([fill])*0x3000)
 for reg,value in ((UC_ARM_REG_R0,0x80000),(UC_ARM_REG_R1,0x80010),(UC_ARM_REG_SP,0x7f000),(UC_ARM_REG_LR,0x90001)):u.reg_write(reg,value)
 reads=[];verified=[];reached=[]
 def mark(uc,pc,size,_):
  if pc==0x5c3ca:
   index=uc.reg_read(UC_ARM_REG_R1);address=uc.reg_read(UC_ARM_REG_R4)+4*index
   assert address==0x20010000+4*len(reads)
   assert uc.reg_read(UC_ARM_REG_R2)==0x81e
   reads.append(address)
  if pc==0x5c3e2:
   address=uc.reg_read(UC_ARM_REG_R4)+4*uc.reg_read(UC_ARM_REG_R1)
   assert int.from_bytes(uc.mem_read(address,4),'little')==expected
   verified.append(address)
  if pc in (0x5ac26,0x45130,0x44f72):reached.append(hex(pc))
 u.hook_add(UC_HOOK_CODE,mark);ns['events'].clear();ns['tail'].clear();before=ns['count'][0];error=None
 u.ctl_remove_cache(0x40000,0x90000)
 try:u.emu_start(0x5a739,0x90000,count=200000)
 except UcError as exc:error=str(exc)
 assert len(reads)==len(verified)==0x81e,(len(reads),len(verified))
 assert ns['events'],'Inspect instruction bound before success claim'
 assert bytes(u.mem_read(0x20010000,0x2078))==struct.pack('<I',expected)*0x81e
 cases.append(dict(fill=hex(fill),instructions=ns['count'][0]-before,verified_words=len(verified),scratch_sha256=hashlib.sha256(bytes(u.mem_read(0x20010000,0x2078))).hexdigest(),stop_pc=hex(u.reg_read(UC_ARM_REG_PC)),events=list(ns['events']),reached=reached,error=error,tail=list(ns['tail'])))
assert len({(c['stop_pc'],json.dumps(c['events'],sort_keys=True),c['scratch_sha256']) for c in cases})==1,cases
r=dict(id='050',source_sha256=base['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),parent_script_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(setup.read_bytes()).hexdigest(),transform=dict(instructions=ins,remaining_input_mask=mask,result=hex(expected),native_cases=native),cases=cases,limitations=['Diagnostic fallback entry after scatter with explicitly staged main/part2 and separately executed native initializers; production geometry and record remain absent.','Synthetic scratch fills are sensitivity controls. Restricted read exception applies only at PC0x5c3ca to allocator scratch range; every resulting native store is checked.','Input-bit independence is proved for this four-instruction transform with r2=0x81e and confirmed at all loop iterations; it supplies no device status.','Other external reads retain strict guard; no IRQ, helper success, controller completion, persistent write or cold-read is supplied.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),input_mask=mask,native_cases=len(native),cases=cases),indent=2))
