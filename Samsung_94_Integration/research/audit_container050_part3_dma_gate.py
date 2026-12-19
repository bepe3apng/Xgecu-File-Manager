"""Separate negative control for conditional DMA; preserves prior suffix evidence."""
from pathlib import Path
import json,hashlib
from unicorn import *
from unicorn.arm_const import *
p=Path(__file__).with_name('audit_container050_part3_dma.py')
ns={'__file__':str(Path(__file__))}
exec(compile(p.read_text(encoding='utf-8').split('u=Uc(')[0],str(p)+'[setup]','exec'),ns)
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
main=ns['main'];base=ns['base'];cases=[]
for argument in (0,1):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);u.mem_map(0x40000,0x20000);u.mem_write(base,main);u.reg_write(UC_ARM_REG_R7,argument)
 trace=[]
 def hook(uc,pc,size,_):
  assert bytes(uc.mem_read(pc,size))==main[pc-base:pc-base+size]
  trace.append(hex(pc))
  if pc in (0x51996,0x519d0):uc.emu_stop()
 u.hook_add(UC_HOOK_CODE,hook);u.ctl_remove_cache(0x40000,0x60000);u.emu_start(0x51995,0x60000,count=4)
 expected=0x519d0 if argument==0 else 0x51996
 assert u.reg_read(UC_ARM_REG_PC)==expected
 cases.append(dict(diagnostic_r7=argument,trace=trace,stop_pc=hex(expected),dma_branch_selected=bool(argument)))
callers=[]
for address,expected in [(0x52480,'fff772fa'),(0x528d8,'fff746f8'),(0x52916,'fff727f8')]:
 assert main[address-2-base:address-base]==bytes.fromhex('0020')
 assert main[address-base:address+4-base]==bytes.fromhex(expected)
 callers.append(dict(call_pc=hex(address),preceding_movs_r0=0,dma_branch_selected=False))
r=dict(id='050',source_sha256=ns['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),cases=cases,validated_direct_call_windows=callers,findings=['All three discovered direct call windows set r0=0 immediately before calling 0x51968. Entry copies r0 into r7; cbz r7 at 0x51994 skips the DMA block.','The prior DMA suffix demonstrates setup bytes and matching payload size only; it does not demonstrate startup selecting that block.'],limitations=['Branch diagnostic enters at 0x51994 with supplied r7; helpers and enclosing execution remain unresolved.','Direct call instructions validated; whole enclosing functions and indirect callers not proved.','No MMIO values or completion supplied; no persistent write or cold-read.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8');print(json.dumps(r,indent=2))
