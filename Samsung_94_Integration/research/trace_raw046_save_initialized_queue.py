"""046 native queue/pointer initializers plus separate diagnostic save; no completion."""
from pathlib import Path
source=Path(__file__).with_name('trace_raw046_save_descriptor.py').read_text(encoding='utf-8').split('start_count=count[0]')[0]
exec(compile(source,str(Path(__file__)),'exec'))
nv=Path(__file__).with_name('trace_container044_queue_nvic.py').read_text(encoding='utf-8')
start=nv.index('addition="""')+len('addition="""');end=nv.index('"""',start)
exec(compile(nv[start:end].replace('boundaries.append','events.append'),str(Path(__file__)),'exec'))
setup=[]
for entry in (0x52a44,0x5133c):
 u.reg_write(UC_ARM_REG_SP,0x75000);u.reg_write(UC_ARM_REG_LR,0x100001)
 u.ctl_remove_cache(0x40000,0x80010);n=count[0];events.clear()
 u.emu_start(entry|1,0x100000,count=10000)
 assert u.reg_read(UC_ARM_REG_PC)==0x100000,(hex(entry),events)
 setup.append(dict(entry=hex(entry),code_hook_hits=count[0]-n))
pointers=list(struct.unpack('<8I',bytes(u.mem_read(0x6e2fc,32))))
assert pointers==[0x20000000+0x140*i for i in range(8)]
assert struct.unpack('<I',bytes(u.mem_read(0x6e2f8,4)))[0]==0xffffffff
u.reg_write(UC_ARM_REG_SP,0x75000);u.reg_write(UC_ARM_REG_LR,0x100001)
for reg,value in [(UC_ARM_REG_R0,7),(UC_ARM_REG_R1,0),(UC_ARM_REG_R2,0),(UC_ARM_REG_R3,buffer)]:u.reg_write(reg,value)
u.ctl_remove_cache(0x40000,0x80010);n=count[0];events.clear();tail.clear();error=None
try:u.emu_start(0x44f73,0x100000,count=50000)
except UcError as e:error=str(e)
report=dict(id='046',source_sha256=row['sha256'],entry='0x44f72',setup=setup,descriptor_pointers=[hex(x) for x in pointers],nvic_model=dict(initial_enabled='zero; diagnostic assumption',semantics='ISER set/ICER clear; no IRQ delivery',events=nvic_events),pc=hex(u.reg_read(UC_ARM_REG_PC)),code_hook_hits=count[0]-n,events=events,tail=list(tail),error=error,descriptor_prefix=bytes(u.mem_read(pointers[0],0x140)).hex(),payload_matches_current_glob=bytes(u.mem_read(buffer+0x2000,0x1400))==bytes(u.mem_read(glob,0x1400)),limitations=['Continuous original reset/scatter followed by separate diagnostic reset suffix, native queue/pointer initializers and separate save entry. Full caller route is not continuous.','Initializers0x52a44/0x5133c are executed, not replaced by prepared pointer/bitmap values.','RAM initially poisoned and native scatter executed; descriptor backing RAM has no controller side effects. Geometry/full runtime initialization not completed.','Buffer pointer0x20010000 and nonzero reset markers are explicit diagnostic inputs.','Only architectural NVIC enable semantics modeled with assumed initial disabled state. No IRQ, fabricated storage data or successful completion.','No persistent write, full CID route, authenticated RPMB reset or independent cold reload established.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
