"""Native vendor entry to key-flag/counter clear; no save completion is supplied."""
from pathlib import Path
import json,hashlib,struct
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
p=Path(__file__).with_name('trace_raw046_native_startup.py')
setup=p.read_text(encoding='utf-8').split('snapshots=[]')[0]
ns={'__file__':str(OUT.with_suffix('.py'))};exec(compile(setup,str(p),'exec'),ns)
u=ns['u'];image=ns['image']
assert u.reg_read(UC_ARM_REG_PC)==0x41432
# Compare at 0x708de establishes r1=argument-literal(0x708d8).
base=struct.unpack_from('<I',image,0x70974-0x40000)[0]
assert image[0x70a16-0x40000:0x70a1a-0x40000]==bytes.fromhex('2e296cd0')
assert image[0x70a30-0x40000:0x70a34-0x40000]==bytes.fromhex('2f2972d0')
def enter(entry,arg=0,limit=10000):
 u.reg_write(UC_ARM_REG_SP,0x75000);u.reg_write(UC_ARM_REG_LR,0x100001)
 u.reg_write(UC_ARM_REG_R0,arg);u.ctl_remove_cache(0x40000,0x80010)
 u.emu_start(entry|1,0x100000,count=limit)
enter(0x42792,limit=100)
context=0x80000
# Diagnostic RPMB context: no claim that native loader populated this slot.
u.mem_write(0x6730c,struct.pack('<I',context))
trace=[];bounds=[]
def hook(uc,pc,size,_):
 trace.append(hex(pc))
 if pc in (0x44604,0x46200,0x70c0c):
  bounds.append(hex(pc));uc.emu_stop()
u.hook_add(UC_HOOK_CODE,hook)
cases=[]
for delta,flags in [(0x2e,0x40),(0x2f,0x40),(0x2e,0x48),(0x2f,0x48),(0x2d,0x40)]:
 marker=struct.pack('<I',1)+bytes(range(32))+struct.pack('<I',0x11223344)+bytes(0x40)
 u.mem_write(context,marker);u.mem_write(0x60050,struct.pack('<I',flags))
 trace.clear();bounds.clear()
 arg=(base+delta)&0xffffffff
 enter(0x70882,arg)
 after=bytes(u.mem_read(context,len(marker)))
 if flags==0x40 and delta==0x2e:
  assert bounds==['0x44604'] and '0x42e46' in trace
  assert after[:4]==bytes(4) and after[4:]==marker[4:]
 elif flags==0x40 and delta==0x2f:
  assert bounds==['0x46200'] and '0x42e52' in trace
  assert after[0x24:0x28]==bytes(4) and after[:0x24]==marker[:0x24]
 else:
  assert bounds==['0x70c0c'] and after==marker
 cases.append(dict(argument=hex(arg),delta=hex(delta),flags=hex(flags),boundary=list(bounds),trace=list(trace),context_before=marker.hex(),context_after=after.hex(),key_bytes_unchanged=after[4:0x24]==marker[4:0x24]))
r=dict(id='046',source_sha256=ns['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),argument_base_literal=hex(base),cases=cases,findings=['Original surviving vendor entry selects native key-present-flag clear and native counter-clear routines.','Key-flag clear tail-branches to save; counter clear reaches prerequisite 0x46200 before GLOB clear/save.','Both routines leave the 32 key bytes unchanged at the observed boundary.'],limitations=['Native scatter ran from explicitly staged image; outer vendor readiness/command latch not executed.','RPMB context pointer and nonzero marker were supplied diagnostically.','Execution stops before save or prerequisite call; no fake response, callback, IRQ or successful completion.','Flag clear is not physical key erasure; independent cold reload and persistence remain unverified.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),base=hex(base),cases=[{k:v for k,v in c.items() if k not in ('trace','context_before','context_after')} for c in cases])))
