"""Direct reference OV09 backend trace; explicitly separate from continuous handler."""
from pathlib import Path
import json,hashlib,collections
from unicorn import *
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1];out=Path(__file__).with_suffix('.json')
assert not out.exists()
r=next(x for x in json.loads((ROOT/'catalog.json').read_text())['images'] if x['id']=='044')
b=(ROOT/r['file']).read_bytes()
p=Path(r'C:\Program Files\Z3X\EASYJTAG\eMMC Firmware\KMDH6001DA-B42264+32LPDDR4@FBGA254.bin')
d=p.read_bytes();sha=hashlib.sha256(d).hexdigest()
assert hashlib.sha256(b).hexdigest()==r['sha256']
assert sha=='f0e9e8ade0dca5f132081340e7ab6f84a3ebcf504af21ce7d43406e9fbbb0134'
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
u.mem_map(0,0x40000);u.mem_map(0x20000000,0x80000)
u.mem_write(0x3188,b[0x8000:0x1b634]);u.mem_write(0x2001abb4,d[0x3e000:0x45bcc])
u.reg_write(UC_ARM_REG_SP,0x2007f000);u.reg_write(UC_ARM_REG_R0,2);u.reg_write(UC_ARM_REG_LR,0x30001)
counts=collections.Counter();tail=collections.deque(maxlen=32);stop=[];total=0
def ch(uc,a,size,data):
 global total
 total+=1;counts[a]+=1;tail.append(hex(a))
 if a==0x30000:
  stop.append({'reason':'returned_to_sentinel','r0':uc.reg_read(UC_ARM_REG_R0)});uc.emu_stop()
 elif not (0x3188<=a<0x167bc or 0x2001abb4<=a<0x20022780):
  stop.append({'reason':'outside_loaded_code','pc':hex(a)});uc.emu_stop()
 elif counts[a]>1000:
  stop.append({'reason':'repeated_pc_limit','pc':hex(a),'r0':hex(uc.reg_read(UC_ARM_REG_R0)),'r1':hex(uc.reg_read(UC_ARM_REG_R1)),'r5':hex(uc.reg_read(UC_ARM_REG_R5))});uc.emu_stop()
def bad(uc,access,a,size,value,data):
 stop.append({'reason':'unmapped_access','access':access,'address':hex(a),'size':size,'pc':hex(uc.reg_read(UC_ARM_REG_PC))});return False
u.hook_add(UC_HOOK_CODE,ch);u.hook_add(UC_HOOK_MEM_INVALID,bad)
error=None
try:u.emu_start(0x2001cecd,0,count=100000)
except UcError as e:error=str(e)
report={'id':'044','source_sha256':r['sha256'],'reference_sha256':sha,'entry':'0x2001cecc','argument':2,
 'instructions':total,'pc':hex(u.reg_read(UC_ARM_REG_PC)),'stops':stop,'error':error,'tail':list(tail),
 'limitations':['Direct backend entry; preceding handler/save-prefix wait not bypassed in any continuous proof.',
 'Reference OV09 and original main explicitly loaded; RAM otherwise zero and stack provided.',
 'No helper, allocator, IRQ, completion or controller response substituted.',
 'No persistent write or cold reload established.'],'hardware_enabled':False,'persistence_verified':False}
out.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
