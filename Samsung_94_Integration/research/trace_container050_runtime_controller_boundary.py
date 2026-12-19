"""Runtime loader: execute native controller binding, then selector to strict read boundary."""
from pathlib import Path
import json,hashlib
from unicorn.arm_const import *
p=Path(__file__).with_name('trace_container050_startup_dependencies.py')
ns={'__file__':str(Path(__file__))}
exec(compile(p.read_text(encoding='utf-8').split('# Main transfer is explicitly staged')[0],str(p),'exec'),ns)
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
u=ns['u'];boot=ns['boot'];loader=boot[0x14c8:0x3bec]
u.mem_write(0x60000,loader)
ns['active'][:]=[(0x40000,boot[:0x14c8]),(0x60000,loader)]
ns['phase'][0]='runtime_loader';ns['events'].clear();ns['tail'].clear()
u.reg_write(UC_ARM_REG_SP,0x7f000);u.reg_write(UC_ARM_REG_LR,0x90001)
u.ctl_remove_cache(0x40000,0x90000)
u.emu_start(0x60479,0x90000,count=1000)
assert u.reg_read(UC_ARM_REG_PC)==0x90000 and not ns['events']
bindings={hex(i):hex(int.from_bytes(u.mem_read(0x6e3e8+i,4),'little')) for i in range(0,0x1c,4)}
assert bindings['0x0']=='0x40002000'
assert bindings['0x18']=='0x4000a000'
init_count=ns['count'][0]-ns['scatter_instructions']
cases=[]
for index in (1,2,3,4,5):
 ns['events'].clear();ns['tail'].clear()
 u.mem_write(0x80000,ns['ns']['raw'][:0x100])
 for reg,v in [(UC_ARM_REG_R0,0x80000),(UC_ARM_REG_R1,index),(UC_ARM_REG_R2,0),(UC_ARM_REG_R3,0),(UC_ARM_REG_SP,0x7f000),(UC_ARM_REG_LR,0x90001)]:u.reg_write(reg,v)
 before=ns['count'][0];u.ctl_remove_cache(0x40000,0x90000)
 u.emu_start(0x62463,0x90000,count=5000)
 events=list(ns['events'])
 assert len(events)==1 and events[0]['kind']=='unsupplied_read_stopped_before_instruction',events
 assert events[0]['address']=='0x4000201c',events
 assert u.reg_read(UC_ARM_REG_PC)==0x6269c
 descriptor=bytes(u.mem_read(0x674a0,0x40))
 assert int.from_bytes(descriptor[8:12],'little')==3
 cases.append(dict(index=index,instructions=ns['count'][0]-before,events=events,descriptor=descriptor.hex(),tail=list(ns['tail'])))
r=dict(id='050',source_sha256=ns['ns']['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),native_controller_initializer=dict(entry='0x60478',returned=True,instructions=init_count,bindings=bindings),cases=cases,findings=['Native runtime initializer supplies controller MMIO pointers without prepared binding table.','All five selectors execute native memset, address packing and command dispatch continuously to readiness read 0x4000201c at PC 0x6269c.','This read precedes the NAND command stores in 0x61086; no request completion or ready value supplied.'],limitations=['Diagnostic entries after native scatter; split loader placement and container header explicitly staged.','Controller pointer initialization is not production NAND geometry.','Device readiness, NAND transfer, full reset continuity, persistent storage and independent cold read remain unverified.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(r,indent=2))
