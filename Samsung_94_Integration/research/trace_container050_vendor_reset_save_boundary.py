"""Diagnostic vendor reset with native context binding and metadata initializer; strict reads."""
from pathlib import Path
import json,hashlib,struct
from unicorn import UC_HOOK_CODE,UcError
from unicorn.arm_const import *
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
setup=Path(__file__).with_name('trace_container050_startup_dependencies.py')
cases=[]
for delta,gate in ((0x2e,0x40),(0x2f,0x40),(0x2e,0x48),(0x2f,0x48),(0x2d,0x40)):
 ns={'__file__':str(Path(__file__))}
 exec(compile(setup.read_text(encoding='utf-8').split('# Main transfer is explicitly staged')[0],str(setup),'exec'),ns)
 u=ns['u'];parts=ns['ns']['parts']
 ns['active'][0]=(0x40000,parts[0][:0x14c8])
 for ix,base in ((1,0x414c8),(2,0x5a480),(5,0x704c0)):
  b=parts[ix];u.mem_write(base,b);ns['active'].append((base,b))
 ns['phase'][0]='diagnostic_vendor_reset'
 def enter(entry,arg=0):
  u.reg_write(UC_ARM_REG_SP,0x7f000);u.reg_write(UC_ARM_REG_LR,0x90001);u.reg_write(UC_ARM_REG_R0,arg)
  ns['events'].clear();ns['tail'].clear();u.ctl_remove_cache(0x40000,0x90000)
  u.emu_start(entry|1,0x90000,count=200000)
 initializers=[]
 for entry in (0x5aa4e,0x5a6c8):
  before=ns['count'][0];enter(entry)
  assert u.reg_read(UC_ARM_REG_PC)==0x90000 and not ns['events']
  initializers.append(dict(entry=hex(entry),instructions=ns['count'][0]-before))
 context=int.from_bytes(u.mem_read(0x6730c,4),'little');assert context==0x60f50
 # Synthetic nonzero context for sensitivity only; no NAND-loaded BOOT is claimed.
 marker=struct.pack('<I',1)+bytes(range(32))+struct.pack('<I',0x11223344)
 u.mem_write(context,marker);u.mem_write(0x60050,struct.pack('<I',gate))
 base=int.from_bytes(u.mem_read(0x70974,4),'little')
 reached=[];snapshots=[]
 def mark(uc,pc,size,_):
  if pc in (0x42e46,0x42e52,0x44604,0x44490,0x445c2,0x44f72,0x44972,0x46200,0x4ad9e,0x70c0c):
   reached.append(hex(pc))
   snapshots.append(dict(pc=hex(pc),r0=hex(uc.reg_read(UC_ARM_REG_R0)),r1=hex(uc.reg_read(UC_ARM_REG_R1)),r2=hex(uc.reg_read(UC_ARM_REG_R2)),r3=hex(uc.reg_read(UC_ARM_REG_R3))))
 u.hook_add(UC_HOOK_CODE,mark)
 before=ns['count'][0];error=None
 try:enter(0x70882,base+delta)
 except UcError as exc:error=str(exc)
 after=bytes(u.mem_read(context,len(marker)))
 if gate==0x40 and delta==0x2e:assert after[:4]==bytes(4) and after[4:]==marker[4:] and '0x44604' in reached
 elif gate==0x40 and delta==0x2f:assert after[0x24:0x28]==bytes(4) and after[:0x24]==marker[:0x24] and '0x46200' in reached
 else:assert after==marker and '0x44604' not in reached and '0x46200' not in reached
 assert after[4:0x24]==marker[4:0x24]
 cases.append(dict(argument=hex(base+delta),gate=hex(gate),initializers=initializers,context_pointer=hex(context),instructions=ns['count'][0]-before,stop_pc=hex(u.reg_read(UC_ARM_REG_PC)),events=list(ns['events']),reached=reached,call_snapshots=snapshots,key_bytes_unchanged=True,flag_after=int.from_bytes(after[:4],'little'),counter_after=int.from_bytes(after[0x24:0x28],'little'),tail=list(ns['tail']),error=error))
r=dict(id='050',source_sha256=ns['ns']['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(setup.read_bytes()).hexdigest(),cases=cases,limitations=['Diagnostic direct vendor entry after native050 scatter; main/part2/unlock overlay explicitly staged.','Native 0x5aa4e initializes save metadata and 0x5a6c8 binds RPMB context; reset-to-vendor continuity not proved.','Context contents and BOOT gate are synthetic. BOOT was not loaded from NAND; geometry and block tables remain uninitialized.','No external read response, helper success, callback, IRQ or completion is supplied.','Unchanged key bytes do not establish key erasure; modified flags/counters do not establish persistence.','A returned diagnostic path with invalid/unloaded BOOT is not successful storage. Independent cold read remains unverified.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),cases=[{k:c[k] for k in ('argument','gate','instructions','stop_pc','events','reached','flag_after','counter_after','error')} for c in cases]),indent=2))
