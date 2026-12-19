"""Read-only EASYJTAG reference comparison, real loader-prefix and staged save trace."""
from pathlib import Path
import json,struct,hashlib,collections
from unicorn import *
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
out=Path(__file__).with_suffix('.json')
assert not out.exists()
r=next(x for x in json.loads((ROOT/'catalog.json').read_text())['images'] if x['id']=='044')
b=(ROOT/r['file']).read_bytes()
p=Path(r'C:\Program Files\Z3X\EASYJTAG\eMMC Firmware\KMDH6001DA-B42264+32LPDDR4@FBGA254.bin')
d=p.read_bytes()
assert hashlib.sha256(b).hexdigest()==r['sha256']
assert hashlib.sha256(d).hexdigest()=='f0e9e8ade0dca5f132081340e7ab6f84a3ebcf504af21ce7d43406e9fbbb0134'
assert b[:0x3f800]==d[:0x3f800]
loader=[]
for idx in range(10):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
 u.mem_map(0,0x8000);u.mem_write(0,b[0x2000:0x7800])
 u.mem_map(0x20000000,0x80000);u.mem_write(0x20040000,b[:0x1000])
 u.reg_write(UC_ARM_REG_SP,0x2007f000);u.reg_write(UC_ARM_REG_R0,0x20040000);u.reg_write(UC_ARM_REG_R1,idx)
 hits=[]
 def lh(uc,a,size,data):
  if a==0x4e3c:
   hits.append({n:uc.reg_read(reg) for n,reg in [('destination',UC_ARM_REG_R4),('source_block',UC_ARM_REG_R6),('last_block_bytes',UC_ARM_REG_R7),('pages_per_block',UC_ARM_REG_R8)]})
   uc.emu_stop()
 u.hook_add(UC_HOOK_CODE,lh);u.emu_start(0x4dc3,0,count=200)
 assert len(hits)==1
 loader.append({'index':idx,**hits[0]})
assert loader[1]['destination']==0x3188 and loader[6]['destination']==0x1ec48 and loader[9]['destination']==0x2001abb4
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
u.mem_map(0,0x40000);u.mem_map(0x20000000,0x80000);u.mem_map(0x41210000,0x1000)
u.mem_write(0x3188,b[0x8000:0x1b634]);u.mem_write(0x1ec48,b[0x35000:0x3636c])
u.mem_write(0x2001abb4,d[0x3e000:0x45bcc])
ctx=0x20030000
u.mem_write(0x20013bc0,struct.pack('<I',ctx));u.mem_write(ctx+0xd8,struct.pack('<H',0x80))
u.mem_write(0x412100c4,bytes(range(32)));u.reg_write(UC_ARM_REG_SP,0x2007f000)
counts=collections.Counter();tail=collections.deque(maxlen=24);boundaries=[];executed=0
ranges=[(0x3188,0x167bc),(0x1ec48,0x1ffb4),(0x2001abb4,0x20022780)]
def ch(uc,a,size,data):
 global executed
 executed+=1;counts[a]+=1;tail.append(hex(a))
 if not any(lo<=a and a+size<=hi for lo,hi in ranges):
  boundaries.append({'kind':'execution_outside_staged_code','pc':hex(a)});uc.emu_stop()
def invalid(uc,access,address,size,value,data):
 boundaries.append({'kind':'unmapped_access','access':access,'address':hex(address),'size':size,'pc':hex(uc.reg_read(UC_ARM_REG_PC))})
 return False
u.hook_add(UC_HOOK_CODE,ch);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
error=None
try:u.emu_start(0x1f6a5,0,count=200000)
except UcError as e:error=str(e)
report={'id':'044','source_sha256':r['sha256'],
 'reference':{'path':str(p),'sha256':hashlib.sha256(d).hexdigest(),'length':len(d),'matching_prefix_length':0x3f800,'original_length':len(b),'original_final_16_bytes':b[-16:].hex(),'reference_same_position_16_bytes':d[0x3f800:0x3f810].hex()},
 'original_loader_prefix':loader,
 'backend_body':{'runtime':'0x2001cecc','reference_file':'0x40318','first_32_bytes':d[0x40318:0x40338].hex(),'beyond_original_payload':True},
 'staged_save_trace':{'executed_instructions':executed,'pc':hex(u.reg_read(UC_ARM_REG_PC)),'backend_entry_executed':bool(counts[0x2001cecc]),'tail':list(tail),'boundaries':boundaries,'error':error,'most_frequent':[(hex(a),n) for a,n in counts.most_common(8)]},
 'limitations':['Original 044 preserved; longer reference is a separate source, not a proven extension of the exact firmware revision.',
 'Boot loader prefix executed from original bytes with original header staged in RAM; stopped before storage reads.',
 'Main, OV06 and reference OV09 explicitly staged; context/request prepared, other RAM zero; no completion or storage stubs.',
 'No persistent write, cold reload, full CID route or successful RPMB reset established.'],
 'hardware_enabled':False,'persistence_verified':False}
out.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
