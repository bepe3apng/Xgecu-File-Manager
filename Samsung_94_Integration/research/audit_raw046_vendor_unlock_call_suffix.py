"""046 caller suffix -> unlock -> caller boundary; diagnostic latch, no MMIO replies."""
from pathlib import Path
import json,hashlib,struct
source=Path(__file__).with_name('audit_raw046_tail_unlock_cid.py').read_text(encoding='utf-8').split('boundaries=[];visits=[]')[0]
exec(compile(source,str(Path(__file__)),'exec'))
assert struct.unpack('<I',bytes(u.mem_read(0x66cfc,4)))[0]==0x48484848
boundaries=[];visits=[]
def guard(uc,a,size,data):
 if a in (0x70c92,0x70882,0x70b08,0x4b110,0x70c18,0x70c96):visits.append(hex(a))
 if a==0x41a12:
  boundaries.append(hex(a));uc.emu_stop()
u.hook_add(UC_HOOK_CODE,guard)
cases=[]
for latch in (0,8):
 u.mem_write(0x60050,struct.pack('<I',0x40))
 u.mem_write(0x670d4,struct.pack('<I',latch))
 for reg,value in [(UC_ARM_REG_R4,0x672e8),(UC_ARM_REG_R5,0x670c4),(UC_ARM_REG_R6,0xffff)]:u.reg_write(reg,value)
 boundaries.clear();visits.clear()
 hits=enter(0x70c8c,0xef50)
 assert boundaries==['0x41a12']
 flag=struct.unpack('<I',bytes(u.mem_read(0x60050,4)))[0]
 assert flag==(0x41 if latch else 0x40)
 assert struct.unpack('<I',bytes(u.mem_read(0x670d4,4)))[0]==0
 if latch:assert '0x70c18' in visits and '0x70c96' in visits
 cases.append(dict(diagnostic_latch=hex(latch),flags_after=hex(flag),visits=visits[:],boundary=boundaries[:],code_hook_hits=hits))
report=dict(id='046',source_sha256=row['sha256'],cases=cases,post_scatter_dispatch_slot=dict(address='0x66cfc',value='0x48484848',original_file_value=hex(struct.unpack_from('<I',image,0x26cfc)[0]),registered_handler_proven=False),limitations=['Original image staged; native reset/scatter followed by separate context initializer.','Entry0x70c8c skips outer peripheral readiness and command fetch. r4/r5/r6, argument0xef50 and latch are diagnostic inputs.','Latch8 causes native caller to call unlock, execute its common epilogue, return to0x70c96, and stop before0x41a12. No readiness helper or MMIO response supplied.','Latch0 skips unlock; latch origin and dispatch registration are unproved. File pointer0x66cfc is overwritten by native decompression.','No full vendor/CID route, storage write, RPMB key reset or independent cold read established.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8');print(json.dumps(report,indent=2))
