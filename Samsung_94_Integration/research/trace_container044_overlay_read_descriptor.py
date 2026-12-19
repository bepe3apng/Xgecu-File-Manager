"""Diagnostic reference overlay read entry, native setup; no peripheral responses."""
from pathlib import Path
import json,hashlib,struct,collections
from unicorn import *
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
b=(ROOT/'originals/044_KMDD60018M-B320_REV0.bin').read_bytes()
p=Path(r'C:\Program Files\Z3X\EASYJTAG\eMMC Firmware\KMDH6001DA-B42264+32LPDDR4@FBGA254.bin')
d=p.read_bytes()
assert hashlib.sha256(b).hexdigest()=='3f26400334cc36361ba51cdc31b8e1f3f57a5caa709f4e5133bce7166d65e39f'
assert hashlib.sha256(d).hexdigest()=='f0e9e8ade0dca5f132081340e7ab6f84a3ebcf504af21ce7d43406e9fbbb0134'
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
u.mem_map(0,0x40000);u.mem_write(0,b[0x2000:0x7800]);u.mem_write(0x3188,b[0x8000:0x1b634]);u.mem_protect(0,0x40000,UC_PROT_READ|UC_PROT_EXEC)
u.mem_map(0x20000000,0x80000);u.mem_write(0x2001abb4,d[0x3e000:0x45bcc])
u.mem_map(0x41200000,0x1000)
ranges=[(0,0x3188),(0x3188,0x167bc),(0x2001abb4,0x20022780)]
events=[];tail=collections.deque(maxlen=20);count=[0]
def hook(uc,a,size,data):
 count[0]+=1;tail.append(hex(a))
 if a in (0x6a78,0xaa0):
  events.append(dict(kind='guard_or_submit_boundary',pc=hex(a)));uc.emu_stop()
 elif not any(lo<=a and a+size<=hi for lo,hi in ranges):
  events.append(dict(kind='outside_staged_code',pc=hex(a)));uc.emu_stop()
def invalid(uc,access,address,size,value,data):
 events.append(dict(kind='unmodeled_access',pc=hex(uc.reg_read(UC_ARM_REG_PC)),access=access,address=hex(address),size=size));return False
u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
def run(entry):
 events.clear();tail.clear();count[0]=0;error=None
 try:u.emu_start(entry|1,0x30000,count=30000)
 except UcError as e:error=str(e)
 return dict(entry=hex(entry),pc=hex(u.reg_read(UC_ARM_REG_PC)),instructions=count[0],events=list(events),tail=list(tail),error=error)
setup=[]
for entry in (0xa04,0xd24,0x5d80):
 u.reg_write(UC_ARM_REG_SP,0x2007f000);u.reg_write(UC_ARM_REG_LR,0x30001)
 step=run(entry);setup.append(step)
 if step['pc']!='0x30000':break
case=None
if all(x['pc']=='0x30000' for x in setup) and len(setup)==3:
 sp=0x2007f000;u.reg_write(UC_ARM_REG_SP,sp);u.reg_write(UC_ARM_REG_LR,0x30001)
 for reg,value in [(UC_ARM_REG_R0,0),(UC_ARM_REG_R1,0x28),(UC_ARM_REG_R2,1),(UC_ARM_REG_R3,0x20022800)]:u.reg_write(reg,value)
 u.mem_write(sp,struct.pack('<2I',0x20030000,1))
 case=run(0x2001d97c)
report=dict(id='044',source_sha256=hashlib.sha256(b).hexdigest(),reference_sha256=hashlib.sha256(d).hexdigest(),setup=setup,read_entry=case,descriptor_prefix=bytes(u.mem_read(0x41200000,80)).hex(),limitations=['Reference OV09 explicitly staged; exact revision tail identity unproven.','Diagnostic read parameters: internal block0x28,one page,destination0x20022800; no caller completion claimed.','Descriptor window is passive diagnostic storage, not a controller model. All peripheral response reads remain unmapped.','RAM begins zero; geometry and startup contexts not supplied. No write, persistent reset or cold read executed.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
