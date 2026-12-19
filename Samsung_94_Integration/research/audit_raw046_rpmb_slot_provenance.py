"""RPMB pointer provenance after original scatter; no fabricated initializer caller."""
from pathlib import Path
import hashlib,json,struct
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
p=Path(__file__).with_name('trace_raw046_native_startup.py')
setup=p.read_text(encoding='utf-8').split('snapshots=[]')[0]
ns={'__file__':str(Path(__file__))};exec(compile(setup,str(p),'exec'),ns)
u=ns['u'];image=ns['image'];assert u.reg_read(UC_ARM_REG_PC)==0x41432
slot=0x6730c;context=0x60f50
file_pointer=struct.unpack_from('<I',image,slot-0x40000)[0]
after_scatter=int.from_bytes(u.mem_read(slot,4),'little')
assert file_pointer==context and after_scatter==0
assert bytes(u.mem_read(context,0x4c))==bytes(0x4c)
clears=[x for x in ns['records'] if int(x['destination'],16)<=slot<int(x['destination'],16)+x['bytes']]
assert len(clears)==1 and clears[0]['dispatch']=='0x40234'
trace=[];bounds=[]
def hook(uc,pc,size,_):
 trace.append(hex(pc))
 if pc in (0x42e4c,0x42e58,0x70c0c):
  bounds.append(dict(pc=hex(pc),r0=hex(uc.reg_read(UC_ARM_REG_R0))));uc.emu_stop()
u.hook_add(UC_HOOK_CODE,hook)
cases=[]
for argument,flags in ((0x0fac0050,0x40),(0x0fac0051,0x40),(0x0fac0050,0x48),(0x0fac0051,0x48),(0x0fac004f,0x40)):
 assert int.from_bytes(u.mem_read(slot,4),'little')==0
 u.mem_write(0x60050,struct.pack('<I',flags))
 u.reg_write(UC_ARM_REG_SP,0x75000);u.reg_write(UC_ARM_REG_LR,0x100001);u.reg_write(UC_ARM_REG_R0,argument)
 trace.clear();bounds.clear();ns['events'].clear();u.ctl_remove_cache(0x40000,0x80010)
 u.emu_start(0x70883,0x100000,count=10000)
 assert not ns['events'],ns['events']
 expected=0x42e4c if argument==0x0fac0050 else 0x42e58
 if flags==0x40 and argument in (0x0fac0050,0x0fac0051):
  assert bounds==[dict(pc=hex(expected),r0='0x0')]
 else:assert len(bounds)==1 and bounds[0]['pc']=='0x70c0c'
 cases.append(dict(argument=hex(argument),diagnostic_flags=hex(flags),boundary=list(bounds),trace=list(trace)))
# Isolated helper execution verifies its output, but deliberately supplies its argument.
u.reg_write(UC_ARM_REG_SP,0x75000);u.reg_write(UC_ARM_REG_LR,0x100001);u.reg_write(UC_ARM_REG_R0,slot)
u.ctl_remove_cache(0x40000,0x80010);u.emu_start(0x4b0fb,0x100000,count=10)
assert u.reg_read(UC_ARM_REG_PC)==0x100000
assert int.from_bytes(u.mem_read(slot,4),'little')==context
report=dict(id='046',source_sha256=ns['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),slot=hex(slot),file_pointer=hex(file_pointer),after_scatter_pointer=hex(after_scatter),clear_record=clears[0],cases=cases,isolated_helper=dict(entry='0x4b0fa',supplied_r0=hex(slot),result_pointer=hex(context),native_caller_proven=False),findings=['Scatter clears the file RPMB pointer slot. The flat file pointer is not surviving runtime state.','Diagnostic vendor entry with only flags supplied reaches a null-context store for both reset arguments; execution stops before that store.','Helper 0x4b0fa can bind the expected context when explicitly given this slot; its startup caller remains unresolved.'],limitations=['Reset/scatter image staging and diagnostic vendor entry remain explicit.','Flags are supplied only to inspect branch selection; outer command latch/readiness is not proved.','No null store, save completion, controller response, persistent write or cold-load claim.','The isolated helper call is not a demonstrated initialization sequence.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),file_pointer=hex(file_pointer),after_scatter=hex(after_scatter),cases=[{k:v for k,v in c.items() if k!='trace'} for c in cases],isolated_helper=report['isolated_helper'])))
