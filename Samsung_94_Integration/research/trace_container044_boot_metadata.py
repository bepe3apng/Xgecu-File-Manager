"""Execute original OV04 BOOT initializer; trace geometry setup to first MMIO."""
from pathlib import Path
import json,struct,hashlib,collections
from unicorn import *
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
out=Path(__file__).with_suffix('.json')
assert not out.exists()
r=next(x for x in json.loads((ROOT/'catalog.json').read_text())['images'] if x['id']=='044')
b=(ROOT/r['file']).read_bytes()
assert hashlib.sha256(b).hexdigest()==r['sha256']
def scenario(entry):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
 u.mem_map(0,0x40000)
 u.mem_write(0,b[0x2000:0x7800])
 u.mem_write(0x3188,b[0x8000:0x1b634])
 u.mem_write(0x18fe8,b[0x2c000:0x31b74])
 u.mem_map(0x20000000,0x80000)
 u.mem_protect(0,0x40000,UC_PROT_READ|UC_PROT_EXEC)
 u.reg_write(UC_ARM_REG_SP,0x2007f000);u.reg_write(UC_ARM_REG_LR,0x30001)
 tail=collections.deque(maxlen=24);visits=collections.Counter();boundaries=[];count=0
 def hook(uc,a,size,data):
  nonlocal count
  count+=1;tail.append(hex(a));visits[a]+=1
  if a==0x30000:
   boundaries.append({'kind':'return','pc':hex(a)});uc.emu_stop()
  elif not any(lo<=a and a+size<=hi for lo,hi in [(0,0x5800),(0x3188,0x167bc),(0x18fe8,0x1eb5c)]):
   boundaries.append({'kind':'outside_staged_code','pc':hex(a)});uc.emu_stop()
 def invalid(uc,access,address,size,value,data):
  boundaries.append({'kind':'unmodeled_access','pc':hex(uc.reg_read(UC_ARM_REG_PC)),'address':hex(address),'size':size,'access':access})
  return False
 u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
 error=None
 try:u.emu_start(entry|1,0x30000,count=100000)
 except UcError as e:error=str(e)
 pc=u.reg_read(UC_ARM_REG_PC)
 result={'entry':hex(entry),'pc':hex(pc),'instructions':count,'boundaries':boundaries,'error':error,'tail':list(tail),
 'metadata_first_112_bytes':bytes(u.mem_read(0x20000000,112)).hex(),
 'metadata_cursor':bytes(u.mem_read(0x2000002c,4)).hex(),
 'geometry':bytes(u.mem_read(0x20007978,32)).hex(),
 'metadata_context_pointer':hex(struct.unpack('<I',bytes(u.mem_read(0x20007f3c,4)))[0]),
 'queried_geometry_helper':bool(visits[0x26e]),'most_frequent':[(hex(a),n) for a,n in visits.most_common(6)]}
 if entry==0x1982e:
  assert pc==0x30000 and error is None
  assert bytes(u.mem_read(0x20000000,4))==b'BOOT'
  assert bytes(u.mem_read(0x2000002c,4))==bytes.fromhex('00ff0001')
  assert result['metadata_context_pointer']=='0x20000000'
 return result
report={'id':'044','source_sha256':r['sha256'],'scenarios':[scenario(0x1982e),scenario(0x1948c)],
 'limitations':['Original boot/main/OV04 bytes explicitly staged; this does not execute the overlay loader.',
 'RAM and geometry initially zero; no fabricated device response, completion, interrupt or storage behavior.',
 'BOOT initializer results with zero geometry are diagnostic and do not establish valid device geometry.',
 'No reference continuation used; no persistent write, cold reload, CID route or RPMB reset established.'],
 'hardware_enabled':False,'persistence_verified':False}
out.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
