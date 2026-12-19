"""Independent synthetic metadata controls through the original dispatcher."""
from pathlib import Path
import ast,json,hashlib,struct
BASE=Path(__file__).resolve().parents[1]
output=BASE/"research/cmd26_019_gate_matrix.json"
assert not output.exists(),"Preserve previous evidence"
source=BASE/"research/trace_cmd26_019_initialized.py"
nodes=[]
for n in ast.parse(source.read_text(encoding="utf-8")).body:
 if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="cases" for t in n.targets):break
 if isinstance(n,ast.Assert) and "output.exists" in ast.unparse(n):continue
 nodes.append(n)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ("write_text","write_bytes","mkdir") for node in nodes for n in ast.walk(node))
rows=[]
for gate,unlock in [(0,0xcced82),(8,0xcced82),(0,0xef50),(0,0x1234)]:
 ns={"__file__":str(source)}
 exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+"[setup]","exec"),ns)
 u=ns["u"];call=ns["call"]
 # Explicit test value only; not the result of metadata loading.
 u.mem_write(0x60068,struct.pack("<I",gate))
 steps=[]
 for cmd,arg in [(62,0xefac62ec),(62,unlock),(26,0)]:
  u.mem_write(0x3001e000,struct.pack("<II",cmd,arg)+bytes(24))
  u.mem_write(0x200a0000,bytes(range(16)))
  before=bytes(u.mem_read(0x60d3c,16))
  r=call(0x4131a,0x3001e000,count=30000)
  r.update(command=cmd,argument=hex(arg),cid_before=before.hex(),cid_after=bytes(u.mem_read(0x60d3c,16)).hex())
  steps.append(r)
  if not r["returned"]:break
 assert bytes(u.mem_read(0x6a810,256))==ns["table"]
 rows.append(dict(initial_synthetic_gate=gate,unlock_argument=hex(unlock),steps=steps))
report=dict(id="019",source_sha256=ns["row"]["sha256"],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),status="PARTIAL_SYNTHETIC_METADATA_GATE_MATRIX",cases=rows,table_unchanged=True,firmware_patched=False,hardware_operations=False,persistence_verified=False,limits=["Independent partial-reset snapshots; actual CID initializer and OVLY copy invoked explicitly.","Only metadata gate word at 0x60068 is set to a synthetic control value; other metadata remains from partial snapshot and is not validated.","Request payload and ready/status MMIO are synthetic. No completion or handshake is injected.","A path reaching storage submission is not proof of persistence or continuous startup."])
output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report,indent=2))
