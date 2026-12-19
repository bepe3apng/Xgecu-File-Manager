"""005: execute real part selector, then stage part1 at its selected destination.
No storage completion, ROM helper substitution, USB or persistent-write claims.
"""
from pathlib import Path
import ast, hashlib, json, struct, re
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import *
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
row=next(r for r in cat["images"] if r["id"]=="005")
b=(BASE/row["file"]).read_bytes()
assert hashlib.sha256(b).hexdigest()==row["sha256"]
parts=next(r for r in json.loads((BASE/"research/container_parts94.json").read_text())["images"] if r["id"]=="005")["parts"]
selector=[]
for index, expected in [(1,0x41410),(2,0x5a5f0)]:
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000)
 u.mem_write(0x40000,b[0x3800:0x77a0]);u.mem_map(0x30000000,0x20000)
 # Descriptor bytes come directly from the original container header.
 u.mem_write(0x30001000,b[:0x100]);u.reg_write(UC_ARM_REG_R0,0x30001000)
 u.reg_write(UC_ARM_REG_R1,index);u.reg_write(UC_ARM_REG_R2,0);u.reg_write(UC_ARM_REG_R3,0)
 u.reg_write(UC_ARM_REG_SP,0x3001f000)
 u.emu_start(0x43783,0x4381a,count=1000)
 assert u.reg_read(UC_ARM_REG_PC)==0x4381a
 dest=u.reg_read(UC_ARM_REG_R5);assert dest==expected
 part=parts[index]
 assert u.reg_read(UC_ARM_REG_R4)==part["first_slot_number"]
 assert u.reg_read(UC_ARM_REG_R7)==part["first_slot_number"]+part["slots"]
 assert u.reg_read(UC_ARM_REG_SB)==part["last_slot_used"]
 selector.append(dict(index=index,destination=hex(dest),first_slot=part["first_slot_number"],slots=part["slots"],last_slot_used=part["last_slot_used"],storage_read_executed=False))
# Execute startup scatter while boot part is still present. Stage main part only afterwards.
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000)
u.mem_write(0x40000,b[0x3800:0x77a0]);u.reg_write(UC_ARM_REG_SP,0x75000)
u.emu_start(0x40189,0x4025c,count=200000)
assert u.reg_read(UC_ARM_REG_PC)==0x4025c
part=parts[1];payload=b[int(part["file_offset"],16):int(part["file_offset"],16)+part["bytes"]]
assert hashlib.sha256(payload).hexdigest()==part["sha256"]
u.mem_write(0x41410,payload)
runtime=bytes(u.mem_read(0,0x100000));entry=0x4294a
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
ins=list(cs.disasm(runtime[entry:entry+0x50],entry))
targets=[int(i.op_str[1:],0) for i in ins if i.mnemonic=="bl"][:5]
assert targets==[0x4b07c,0x4b084,0x4b168,0x40922,0x59c14],targets
assert runtime[targets[3]:targets[3]+16]==b[0x4122:0x4132]
def literal(at):
 h=struct.unpack_from("<H",runtime,at)[0];assert h&0xf800==0x4800
 return struct.unpack_from("<I",runtime,((at+4)&~3)+(h&255)*4)[0]
ptr=literal(entry+4)
state_base=literal(targets[0]);assert state_base==literal(targets[1])
g=list(cs.disasm(runtime[targets[0]:targets[0]+8],targets[0]))
state_offset=int(re.search(r"#(0x[0-9a-f]+)",g[1].op_str)[1],0)
assert literal(targets[4])==0x40000000
frozen=(BASE/"evidence/scripts/execute_legacy_cid_helpers.py").read_bytes()
tree=ast.parse(frozen.decode("utf-8"))
exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="crc7"],type_ignores=[]),"frozen_crc7","exec"))
reference=(BASE/"research/trace_cid038_runtime.py").read_bytes()
tree=ast.parse(reference.decode("utf-8"))
node=next(n for n in tree.body if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=="state")
# Preserve shared assertions, using the actual getter offset from this image.
source=ast.unparse(node).replace("state_base + 104","state_base + state_offset")
assert "state_base + 104" not in source
cases=[]
exec(compile(source,"shared_cid_cases","exec"),globals())
report=dict(id="005",source_sha256=row["sha256"],status="PASS_STAGED_PART_CID",selector=selector,entry=hex(entry),context_pointer=hex(ptr),state_base=hex(state_base),state_offset=hex(state_offset),helpers=[hex(t) for t in targets],case_count=len(cases),cases=cases,part1=dict(file_offset=part["file_offset"],destination="0x41410",bytes=len(payload),sha256=part["sha256"]),shared_cases_sha256=hashlib.sha256(reference).hexdigest(),crc_reference_sha256=hashlib.sha256(frozen).hexdigest(),helper_stubs=False,hardware_operations=False,storage_read_executed=False,persistence_verified=False,limits=["Original header is supplied as a synthetic descriptor input; real selector executes only to the first loop test.","Original main-part bytes are staged at the selected address; storage reader and ROM copy are not executed.","Real startup scatter and five CID helpers execute with synthetic state/request and passive MMIO.","Dispatcher, unlock, controller completion and cold reload remain unverified."])
output=BASE/"research/cid005_parts_runtime.json"
assert not output.exists(),"Preserve prior report before replacement"
output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(dict(id="005",status=report["status"],cases=len(cases),selector=selector,state_offset=hex(state_offset))))
