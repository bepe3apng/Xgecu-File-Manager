"""SHA-bound046 CID context initializer and command26 suffix; no cold persistence claim."""
from pathlib import Path
import json,hashlib,struct
from unicorn import *
from unicorn.arm_const import *
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
p=Path(__file__).with_name('trace_raw046_native_startup.py')
source=p.read_text(encoding='utf-8').split('snapshots=[]')[0]
exec(compile(source,str(Path(__file__)),'exec'))
assert u.reg_read(UC_ARM_REG_PC)==0x41432
assert struct.unpack_from('<I',image,0x2aec)[0]==0x67300
assert struct.unpack_from('<I',image,0xb140)[0]==0x60d18
startup_hits=count[0]
assert bytes(u.mem_read(0x67300,4))==bytes(4)
u.reg_write(UC_ARM_REG_SP,0x75000);u.reg_write(UC_ARM_REG_LR,0x100001)
u.ctl_remove_cache(0x40000,0x80010);events.clear()
u.emu_start(0x42793,0x100000,count=100)
assert u.reg_read(UC_ARM_REG_PC)==0x100000
context=struct.unpack('<I',bytes(u.mem_read(0x67300,4)))[0]
assert context==0x60d30
init_hits=count[0]-startup_hits
# Command fetch, DMA, allocation and controller readiness are deliberately NOT fabricated.
# Enter the native command-number comparison suffix with explicit diagnostic registers.
command=0x20018000;buffer=0x20010000
original_flags=bytes(u.mem_read(0x60050,4));original_context=bytes(u.mem_read(context,0x240))
assert struct.unpack('<I',original_flags)[0]==0x40
u.mem_map(0x40000000,0x1000,UC_PROT_WRITE)
boundaries=[];calls=[]
def guard(uc,a,size,data):
 if a in (0x42a14,0x4b110,0x4b1f0,0x40aca,0x598cc):calls.append(hex(a))
 if a in (0x59938,0x5a89c,0x5a8a2):
  boundaries.append(hex(a));uc.emu_stop()
h=u.hook_add(UC_HOOK_CODE,guard)
results=[]
for name,cmd,flags in [('original_flags_cmd26',26,0x40),('diagnostic_enabled_cmd26',26,0x41),('original_flags_cmd27',27,0x40)]:
 u.mem_write(context,original_context);u.mem_write(0x60050,struct.pack('<I',flags))
 u.mem_write(command,struct.pack('<I',cmd));u.mem_write(buffer,bytes(range(16)))
 u.mem_write(0x40000000,b'\xa5'*16)
 for reg,val in [(UC_ARM_REG_SP,0x75000),(UC_ARM_REG_LR,0x100001),(UC_ARM_REG_R9,command),(UC_ARM_REG_R7,buffer)]:u.reg_write(reg,val)
 boundaries.clear();calls.clear();events.clear();n=count[0]
 u.ctl_remove_cache(0x40000,0x80010)
 u.emu_start(0x5a859,0x100000,count=10000)
 assert boundaries,(name,events,hex(u.reg_read(UC_ARM_REG_PC)))
 current=bytes(u.mem_read(context,16));payload=bytes(u.mem_read(buffer,16));registers=bytes(u.mem_read(0x40000000,16))
 if name=='diagnostic_enabled_cmd26':
  assert boundaries==['0x5a8a2'] and current==payload==registers
  assert struct.unpack('<I',bytes(u.mem_read(0x60050,4)))[0]==0x40
  assert u.reg_read(UC_ARM_REG_R0)==1
 else:
  assert current==original_context[:16] and registers==b'\xa5'*16
 results.append(dict(case=name,command=cmd,input_flags=hex(flags),boundary=boundaries[:],code_hook_hits=count[0]-n,calls=calls[:],events=events[:],flags_after=hex(struct.unpack('<I',bytes(u.mem_read(0x60050,4)))[0]),context_cid=current.hex(),input_after=payload.hex(),register_backing=registers.hex(),r0=hex(u.reg_read(UC_ARM_REG_R0))))
report=dict(id='046',source_sha256=row['sha256'],native_scatter_hits=startup_hits,initializer=dict(entry='0x42792',helper='0x4b0ec',pointer_slot='0x67300',pointer_value=hex(context),code_hook_hits=init_hits,static_caller='0x4e008 within0x4dfe2; prerequisite0x5b170 not executed'),dispatch_suffix=dict(entry='0x5a858',command_structure=hex(command),buffer=hex(buffer),cases=results),limitations=['Firmware explicitly staged at0x40000; reset/scatter executed only to0x41432.','Context initializer separately entered; full startup/prerequisite0x5b170 has not completed.','Native command26 comparison suffix entered with diagnostic r9/r7; command fetch, DMA, allocation, readiness and full caller route not executed.','Original flag0x40 rejects CID change; enabled0x41 is an explicit diagnostic input, not a reachable-state proof.','MMIO page is passive write backing only. Enabled path uses native four-word writer; observed backing bytes are not hardware readback.','Command26 updates BOOT-backed context and register backing; no storage save or cold load established by these paths.','No permanent CID change, authenticated RPMB key reset or independent cold reload proven.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
