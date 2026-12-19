"""Original pre-upload MMIO wait with passive registers, no fabricated status."""
from pathlib import Path
import ast,hashlib,json
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
BASE=Path(__file__).resolve().parents[1]
out=BASE/'research/controller019_preupload_status.json'
assert not out.exists(),'Preserve evidence'
source=BASE/'research/trace_family_e_save019_runtime.py'
nodes=[]
for node in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(node,ast.For) and ast.unparse(node.target)=='edit':break
 nodes.append(node)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
ns={'__file__':str(source)}
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[setup]','exec'),ns)
u=ns['u'];raw=ns['b'];stop=ns['STOP']
assert int.from_bytes(u.mem_read(0x6a984,4),'little')==0x40002000
u.mem_map(0x40002000,0x1000)
visits={};writes=[]
# Observe only executed STR PCs; no memory-write hook (Thumb IT sensitivity).
stores={0x54b8a:(0x218,UC_ARM_REG_R1),0x54b96:(0x30,UC_ARM_REG_R1),0x54b9a:(0x10,UC_ARM_REG_R3),0x54ba0:(0x18,UC_ARM_REG_R4),0x54baa:(0x30,UC_ARM_REG_R2),0x54bac:(0x10,UC_ARM_REG_R3),0x54bb0:(0x18,UC_ARM_REG_R4),0x54bba:(0x218,UC_ARM_REG_R1)}
def observe(uc,pc,size,user):
 visits[pc]=visits.get(pc,0)+1
 if pc in stores:
  offset,reg=stores[pc]
  writes.append(dict(pc=hex(pc),address=hex(uc.reg_read(UC_ARM_REG_R0)+offset),value=hex(uc.reg_read(reg))))
u.hook_add(UC_HOOK_CODE,observe)
u.ctl_remove_cache(0x54b82,0x54bc0)
results=[]
for poison in (0,0xa5):
 before=bytes([poison])*0x2200
 u.mem_write(0x20030400,before);u.mem_write(0x40002000,bytes(0x1000))
 u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,stop|1)
 visits.clear();writes.clear()
 u.emu_start(0x54b83,stop,count=2000)
 pc=u.reg_read(UC_ARM_REG_PC)
 assert pc in (0x54ba2,0x54ba4,0x54ba6),hex(pc)
 assert visits.get(0x54ba2,0)>100
 assert 0x54ba8 not in visits and 0x54bb8 not in visits
 assert bytes(u.mem_read(0x20030400,len(before)))==before
 assert int.from_bytes(u.mem_read(0x40002030,4),'little')==0x80005ff0
 assert int.from_bytes(u.mem_read(0x40002218,4),'little')==0
 results.append(dict(poison=poison,end_pc=hex(pc),wait_reads=visits[0x54ba2],stores=list(writes),buffer_unchanged=True,status=0,returned=False))
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
instructions=[dict(pc=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for i in cs.disasm(raw[0x14b82:0x14bc0],0x54b82)]
report=dict(id='019',source_sha256=hashlib.sha256(raw).hexdigest(),script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),status='PASS_PREUPLOAD_STATUS_BOUNDARY',case_count=len(results),scenarios=results,instructions=instructions,hardware_operations=False,persistence_verified=False,limits=['Routine explicitly invoked after partial-reset setup, not continuous startup.','MMIO is passive RAM; no ready bit, DMA, interrupt or completion supplied.','Static operands 0x80004000/0x80005ff0 do not establish a memory map or physical transfer semantics.','Observed wait precedes upload on the static startup path; no controller execution, persistent reset or cold reload proven.'])
out.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(status=report['status'],cases=len(results),wait_reads=[r['wait_reads'] for r in results],output=str(out))))
