"""Original geometry query submission; no controller response or completion supplied."""
from pathlib import Path
import ast,hashlib,json,struct
from unicorn import UcError
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/"research/geometry019_query.json"
assert not output.exists(),"Preserve prior evidence"
source=BASE/"research/trace_family_e_save019_runtime.py"
nodes=[]
for n in ast.parse(source.read_text(encoding="utf-8")).body:
 if isinstance(n,ast.For) and ast.unparse(n.target)=="edit":break
 nodes.append(n)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ("write_text","write_bytes","mkdir") for node in nodes for n in ast.walk(node))
ns={"__file__":str(source)}
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+"[setup]","exec"),ns)
u=ns["u"];invalid=ns["invalid"];invalid.clear()
config_before=bytes(u.mem_read(0x71cf4,0xac))
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,ns["STOP"]|1)
# Arguments match 0x5decc..0x5ded0 after caller obtained its own sl value.
# r0=0 here remains an explicit prepared argument, not discovered hardware geometry.
u.reg_write(UC_ARM_REG_R0,0);u.reg_write(UC_ARM_REG_R1,1)
def run(entry):
 invalid.clear();error=None
 try:u.emu_start(entry|1,ns["STOP"],count=20000)
 except UcError as exc:error=str(exc)
 return dict(entry=hex(entry),end_pc=hex(u.reg_read(UC_ARM_REG_PC)),invalid=list(invalid),error=error,handshake=int.from_bytes(u.mem_read(0x20070f14,4),"little"))
stages=[run(0x546e6)]
assert invalid and invalid[0]["address"]=="0x400021b0",stages
at=u.reg_read(UC_ARM_REG_R4)
words=struct.unpack("<16I",u.mem_read(at,64))
assert words[1]==6 and words[14]==0x540c3,words
for page,expected in [(0x40002000,"0x4001a000"),(0x4001a000,None)]:
 u.mem_map(page,0x1000)
 stages.append(run(u.reg_read(UC_ARM_REG_PC)))
 if expected:assert invalid and invalid[0]["address"]==expected,stages
assert stages[-1]["end_pc"] in ("0x5537c","0x55380","0x55382") and stages[-1]["handshake"]==0,stages
assert bytes(u.mem_read(0x71cf4,0xac))==config_before
report=dict(id="019",source_sha256=ns["row"]["sha256"],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),status="PARTIAL_ORIGINAL_TYPE6_QUERY_TO_HANDSHAKE",descriptor=dict(address=hex(at),words=[hex(v) for v in words]),stages=stages,config_unchanged=True,hardware_operations=False,persistence_verified=False,static_provenance=["0x546e6 builds type6 descriptor with callback 0x540c3 and calls submit 0x55508 before wait 0x5564c.","0x54720..0x54738 reads descriptor words +0x10..+0x24 only after the wait returns.","0x54766..0x54856 parses response into config 0x71cf4; this suffix has NOT executed in this scenario.","0x54cbe copies 0xac bytes from 0x71cf4; 0x4daae calls it and calculates geometry.","0x4db0e writes pair at geometry +0x14/+0x18; +0x18 derives from config +0x0c divided by 4, multiplied by original count / capped count.","Native callers 0x5dd88 and 0x5ddaa run geometry calculation after controller initialization paths."],limits=["Partial reset and explicit real queue/context setup; no continuous startup.","Query arguments r0=0,r1=1 are prepared inputs; no actual device identity is claimed.","Passive MMIO retains writes only. No ready, IRQ, response, handshake or completion supplied.","Type6 is an internal descriptor type, not evidence of physical eMMC CMD6.","Response decoding and nonzero geometry remain unexecuted."])
output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report,indent=2))
