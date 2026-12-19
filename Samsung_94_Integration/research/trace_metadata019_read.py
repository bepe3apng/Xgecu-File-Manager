"""Trace original metadata loader to queue boundary; no storage responses."""
from pathlib import Path
import ast,contextlib,io,hashlib,json,struct
from unicorn import UcError,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_R0
import argparse
parser=argparse.ArgumentParser()
parser.add_argument("--passive-mmio",action="store_true")
args=parser.parse_args()
BASE=Path(__file__).resolve().parents[1]
output=BASE/"research"/("metadata019_read_passive.json" if args.passive_mmio else "metadata019_read.json")
assert not output.exists(),"Preserve previous evidence"
source=BASE/"research/trace_family_e_save019_runtime.py"
tree=ast.parse(source.read_text(encoding="utf-8"));nodes=[]
for node in tree.body:
 if isinstance(node,ast.For) and isinstance(node.target,ast.Name) and node.target.id=="edit":break
 nodes.append(node)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ("write_text","write_bytes","mkdir") for root in nodes for n in ast.walk(root))
ns={"__file__":str(source)}
with contextlib.redirect_stdout(io.StringIO()):exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+"[read-setup]","exec"),ns)
u=ns["u"];raw=ns["b"];row=ns["row"];STOP=ns["STOP"];invalid=ns["invalid"]
assert hashlib.sha256(raw).hexdigest()==row["sha256"]
# Explicit candidate-block inputs and one geometry field; not read from storage.
u.mem_write(0x30010000,struct.pack("<HH",0x12,0x34))
assert struct.unpack_from("<I",raw,0x5d5dc-0x40000)[0]==0x70e00
u.mem_write(0x70e04,struct.pack("<I",1))
ctx=0x60f5c;sentinel=bytes([0xa5])*40;u.mem_write(ctx,sentinel)
seen=[];descriptors=[];tail=[]
points={0x5d29e:"metadata_loader",0x48f7c:"read_wrapper",0x4c0e2:"allocate_wrapper",0x4bea0:"descriptor_builder",0x4c138:"queue_wrapper",0x55392:"submission",0x55342:"doorbell_submission",0x5537c:"handshake_wait"}
def code(uc,at,size,user):
 tail.append(hex(at))
 if len(tail)>16:tail.pop(0)
 if at in points and not any(x["pc"]==hex(at) for x in seen):seen.append(dict(pc=hex(at),name=points[at]))
 if at==0x553ae:
  from unicorn.arm_const import UC_ARM_REG_R4
  desc=uc.reg_read(UC_ARM_REG_R4)
  descriptors.append(dict(address=hex(desc),words=[hex(v) for v in struct.unpack("<32I",uc.mem_read(desc,128))]))
u.hook_add(UC_HOOK_CODE,code)
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,STOP|1);u.reg_write(UC_ARM_REG_R0,0x30010000)
error=None
try:u.emu_start(0x5d29f,STOP,count=30000)
except UcError as exc:error=str(exc)
assert descriptors and invalid,(seen,error)
assert invalid[0]["address"]=="0x400021b0",invalid
words=descriptors[0]["words"]
assert words[1]=="0x3",words[:8]
assert words[3]=="0x8194",words[:8]
# Builder 0x4bf4c..0x4bf66 merges non-type4 transfers into one buffer.
assert words[6:10]==["0x60000","0x0","0x0","0x0"],words[:12]
assert words[10]=="0x10",words[:12]
assert 0x60000<=ctx and ctx+40<=0x60000+(16<<10)
assert bytes(u.mem_read(ctx,40))==sentinel
report=dict(id="019",source_sha256=row["sha256"],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),status="PASS_METADATA_READ_TO_FIRST_STORAGE_MMIO",case_count=1,milestones=seen,descriptor=descriptors[0],boundary=list(invalid),final_pc=hex(u.reg_read(UC_ARM_REG_PC)),tail=tail,error=error,context_address=hex(ctx),context_unchanged=True,hardware_operations=False,storage_read_executed=False,persistence_verified=False,limits=["Original metadata loader 0x5d29e and actual allocator/builder/queue run without firmware patches or helper stubs.","Setup reuses partial original reset followed by explicit context and queue initialization; continuous startup is not established.","Two candidate blocks 0x12/0x34 and geometry word 0x70e04=1 are synthetic input. Context is a synthetic sentinel, not a key.","Stops at first real storage MMIO read 0x400021b0. No controller response, page data, completion or handshake is injected.","Descriptor type 3 and field 0x8194 are internal protocol values, not proven physical eMMC commands. Buffer association alone does not prove successful metadata loading or cold reload."])
if args.passive_mmio:
 first_boundary=list(invalid)
 for page in (0x40002000,0x4001a000):u.mem_map(page,0x1000)
 invalid.clear();error=None
 try:u.emu_start(u.reg_read(UC_ARM_REG_PC)|1,STOP,count=15000)
 except UcError as exc:error=str(exc)
 assert not invalid and u.reg_read(UC_ARM_REG_PC)==0x5537c,(invalid,error,hex(u.reg_read(UC_ARM_REG_PC)))
 assert int.from_bytes(u.mem_read(0x20070f14,4),"little")==0
 assert bytes(u.mem_read(ctx,40))==sentinel
 report.update(status="PASS_METADATA_READ_TO_HANDSHAKE_BOUNDARY",milestones=seen,first_boundary=first_boundary,boundary=list(invalid),final_pc=hex(u.reg_read(UC_ARM_REG_PC)),tail=tail,error=error,handshake=0,context_unchanged=True,passive_mmio_pages=["0x40002000","0x4001a000"])
 report["limits"].append("Passive continuation retains MMIO writes as RAM for 15000 instructions and stops at handshake polling. No storage response or completion event is modeled; the earlier first-MMIO stop is preserved separately.")
output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report,indent=2))
