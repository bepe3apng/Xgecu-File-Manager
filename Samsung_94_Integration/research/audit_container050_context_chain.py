"""Original050 context-binding chain after unresolved metadata-read predicate."""
from pathlib import Path
import json,hashlib
from unicorn import *
from unicorn.arm_const import *
p=Path(__file__).with_name('audit_container050_rpmb_initializer.py')
ns={'__file__':str(Path(__file__))}
exec(compile(p.read_text(encoding='utf-8').split('cases=[]')[0],str(p)+'[setup]','exec'),ns)
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
placements=ns['placements'];u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);u.mem_map(0x40000,0x50000)
for base,b in placements:u.mem_write(base,b)
u.mem_write(0x67300,bytes(0x20));u.reg_write(UC_ARM_REG_SP,0x80000);u.reg_write(UC_ARM_REG_LR,0x90001)
trace=[];events=[]
def hook(uc,pc,size,_):
 expected=None
 for base,b in placements:
  if base<=pc and pc+size<=base+len(b):expected=b[pc-base:pc-base+size]
 assert expected is not None and bytes(uc.mem_read(pc,size))==expected,hex(pc)
 trace.append(hex(pc))
 if pc==0x5a486:events.append('before hardware-dependent overlay initializer');uc.emu_stop()
u.hook_add(UC_HOOK_CODE,hook);u.ctl_remove_cache(0x40000,0x90000)
u.emu_start(0x4e005,0x90000,count=100)
assert u.reg_read(UC_ARM_REG_PC)==0x5a486
slots={hex(a):hex(int.from_bytes(u.mem_read(a,4),'little')) for a in (0x67300,0x6730c,0x67314,0x67318)}
assert slots['0x67300']=='0x60d30' and slots['0x6730c']=='0x60f50'
assert all(hex(a) in trace for a in (0x4e004,0x4e008,0x4e00c,0x4e010,0x4e014,0x4e018,0x5a6c8,0x4b0fa))
r=dict(id='050',source_sha256=ns['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),entry='0x4e004',stop_pc=hex(u.reg_read(UC_ARM_REG_PC)),trace=trace,slots=slots,events=events,findings=['Original main calls the overlay RPMB wrapper in one continuous context-binding chain.','CID and RPMB slots receive their native pointers without supplying helper arguments.'],limitations=['Explicit staging of original050 boot/main/part2; actual overlay loading not executed.','Entry follows the unresolved 0x5b170 read and cmp r0,1 gate. Neither the read nor its successful return is supplied or executed.','Execution stops before 0x5a486; context loading, hardware readiness, save and cold-read remain unresolved.','This is a diagnostic suffix; no full startup or applicability to raw046 is claimed.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(r,indent=2))
