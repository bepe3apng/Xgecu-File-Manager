"""Offline original-044 scatter execution and OV06 relocation hypothesis audit.
No device access, successful controller responses, or persistent-write claims.
"""
from pathlib import Path
import json, hashlib, struct, collections
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm import ARM_OP_IMM
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
out=Path(__file__).with_suffix('.json')
assert not out.exists(), 'Preserve historical evidence'
r=next(x for x in json.loads((ROOT/'catalog.json').read_text())['images'] if x['id']=='044')
b=(ROOT/r['file']).read_bytes()
assert hashlib.sha256(b).hexdigest()==r['sha256']
cs=Cs(CS_ARCH_ARM, CS_MODE_THUMB|CS_MODE_MCLASS);cs.detail=True;cs.skipdata=True
main_calls=[(i.address,i.operands[0].imm) for i in cs.disasm(b[0x2000:0x1b400],0) if i.id and i.mnemonic=='bl' and i.operands[0].type==ARM_OP_IMM]
main_targets={t for _,t in main_calls}
ov_calls=[(i.address,i.operands[0].imm) for i in cs.disasm(b[0x35004:0x36500],4) if i.id and i.mnemonic=='bl' and i.operands[0].type==ARM_OP_IMM]
scores=[]
for base in range(0x10000,0x30000,4):
 matches=[(a,t+base) for a,t in ov_calls if t+base in main_targets]
 if matches:scores.append({'base':hex(base),'matched_calls':len(matches),'distinct_targets':len({t for _,t in matches})})
scores.sort(key=lambda x:(x['distinct_targets'],x['matched_calls']),reverse=True)
# Execute the original scatter loop at the low-address placement suggested by vectors.
# This placement is explicitly a hypothesis; stopping before startup prevents MMIO.
u=Uc(UC_ARCH_ARM, UC_MODE_THUMB|UC_MODE_MCLASS)
u.mem_map(0,0x40000);u.mem_write(0,b[0x2000:])
u.mem_map(0x20000000,0x80000);u.mem_write(0x20000000,b'\xa5'*0x80000)
u.reg_write(UC_ARM_REG_SP,struct.unpack_from('<I',b,0x2000)[0])
trace=[]; stopped=[]
def hook(uc,a,size,data):
 if a==0x162:trace.append({k:hex(uc.reg_read(reg)) for k,reg in [('table',UC_ARM_REG_R10),('r0',UC_ARM_REG_R0),('r1',UC_ARM_REG_R1),('r2',UC_ARM_REG_R2),('r3',UC_ARM_REG_R3)]})
 if a==0x1fc:stopped.append(hex(a));uc.emu_stop()
u.hook_add(UC_HOOK_CODE,hook)
error=None
try:u.emu_start(0x141,0,count=2000000)
except Exception as e:error=str(e)
ram=bytes(u.mem_read(0x20000000,0x40000))
refs={hex(v):[hex(0x20000000+a) for a in range(len(ram)-3) if ram.startswith(struct.pack('<I',v),a)] for v in (0x21ac0,0x20021ac0,0x1941c,0x2001941c,0x2251d,0x2002251d)}
records=[]
for a in range(0x5124,0x5154,16):
 src,dst,n,fn=struct.unpack_from('<IIII',b,a)
 data=bytes(u.mem_read(dst,n))
 records.append({'file_record':hex(a),'source_low':hex(src),'destination':hex(dst),'length':n,'function':hex(fn),'result_sha256':hashlib.sha256(data).hexdigest(),'all_zero':not any(data)})
report={'id':'044','source_sha256':r['sha256'],'coordinate_warning':'Low-address main placement and OV06 relocation are hypotheses until loader/alias is proven. Call-target agreement is not independent loading evidence.','main_call_targets':len(main_targets),'ov06_calls':len(ov_calls),'candidate_scores':scores[:12],'scatter':{'placement':'file 0x2000 -> low address 0; RAM initialized to 0xa5','stopped':stopped,'pc':hex(u.reg_read(UC_ARM_REG_PC)),'error':error,'record_entry_observations':trace,'records':records,'ram_literal_references':refs},'candidate_route':{'ov06_base_low':'0x21ac0','handler_low':'0x2251c','save_low':'0x1285c','save_file':'0x1485c','save_followups_low':['0x14810','0x1897a']},'hardware_enabled':False,'persistence_verified':False}
out.write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
