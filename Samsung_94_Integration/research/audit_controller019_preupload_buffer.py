"""Bounded original pre-upload routine execution; no hardware completion supplied."""
from pathlib import Path
import ast,hashlib,json,struct
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
out=BASE/"research/controller019_preupload_buffer.json"
assert not out.exists(),"Preserve evidence"
source=BASE/"research/trace_family_e_save019_runtime.py"
nodes=[]
for n in ast.parse(source.read_text(encoding="utf-8")).body:
 if isinstance(n,ast.For) and ast.unparse(n.target)=="edit":break
 nodes.append(n)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ("write_text","write_bytes","mkdir") for node in nodes for n in ast.walk(node))
ns={"__file__":str(source)}
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+"[setup]","exec"),ns)
u=ns["u"];raw=ns["b"];stop=ns["STOP"]
u.mem_map(0x40002000,0x1000)
assert int.from_bytes(u.mem_read(0x6a984,4),"little")==0x40002000
trace=[]
def observe(uc,pc,size,user):trace.append(pc)
u.hook_add(UC_HOOK_CODE,observe)
u.ctl_remove_cache(0x549b2,0x54a1a)
scenarios=[]
for value in (0,1,4,8,32):
 for poison in (0,0xa5):
  before=bytes([poison])*0x2200
  u.mem_write(0x20030400,before)
  u.mem_write(0x40002000,bytes(0x1000))
  u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,stop|1);u.reg_write(UC_ARM_REG_R0,value)
  trace.clear();u.emu_start(0x549b3,stop,count=1000)
  assert u.reg_read(UC_ARM_REG_PC)==stop
  after=bytes(u.mem_read(0x20030400,len(before)))
  assert after==before
  assert all(0x549b2<=pc<0x54a1a for pc in trace)
  scenarios.append(dict(argument=value,buffer_poison=poison,instructions=len(trace),executed_pcs=[hex(x) for x in sorted(set(trace))],buffer_unchanged=True,buffer_sha256=hashlib.sha256(after).hexdigest(),registers={hex(a):hex(int.from_bytes(u.mem_read(a,4),"little")) for a in (0x40002010,0x40002018,0x40002034)}))
report=dict(status="PASS_BOUNDED_PREUPLOAD_BUFFER_PRESERVATION",source_sha256=hashlib.sha256(raw).hexdigest(),script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),routine="0x549b2",buffer="0x20030400",checked_bytes=0x2200,scenarios=scenarios,interpretation=["Original routine returns for five explicit input arguments under passive zero-initialized control-register memory.","Both poison patterns survive unchanged across the whole controller candidate buffer.","This routine alone does not populate the controller program buffer in these executions.","Allocator0x4d9c0 returns0x20030000+(slot<<11);0x20030400 is not itself a slot base."],limits=["Inputs are isolated explicit arguments; continuous hardware startup is not emulated.","Control registers retain writes as RAM; peripheral effects, DMA and aliases are not modeled.","Unchanged RAM cannot exclude a hardware transfer on the actual device.","No successful handshake, NAND write, RPMB reset or cold reload established."],hardware_operations=False,persistence_verified=False)
out.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(dict(output=str(out),scenarios=len(scenarios),status=report["status"])))
