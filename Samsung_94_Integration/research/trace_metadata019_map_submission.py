"""Inspect original initializer map request and passive continuation; no completion."""
from pathlib import Path
import ast,json,hashlib,struct
from unicorn import UcError
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
destination=BASE/'research/metadata019_map_submission.json'
assert not destination.exists(),'Preserve prior evidence'
source=BASE/'research/trace_metadata019_initializer_boundary.py'
nodes=[]
for n in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='report' for t in n.targets):break
 if isinstance(n,ast.Assert) and 'output.exists' in ast.unparse(n):continue
 nodes.append(n)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
ns={'__file__':str(source)}
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[to-boundary]','exec'),ns)
u=ns['u'];invalid=ns['invalid']
assert invalid[0]['address']=='0x400021b0'
at=u.reg_read(UC_ARM_REG_R4)
descriptor=dict(address=hex(at),words=[hex(v) for v in struct.unpack('<64I',u.mem_read(at,256))])
stages=[]
for page in (0x40002000,0x4001a000):
 u.mem_map(page,0x1000);invalid.clear();resume=u.reg_read(UC_ARM_REG_PC)
 error=None
 try:u.emu_start(resume|1,ns['ns']['STOP'],count=20000)
 except UcError as exc:error=str(exc)
 stages.append(dict(passive_page=hex(page),resume=hex(resume),end_pc=hex(u.reg_read(UC_ARM_REG_PC)),invalid=list(invalid),error=error,handshake=int.from_bytes(u.mem_read(0x20070f14,4),'little'),tail=list(ns['tail'])))
 if page==0x40002000:
  assert invalid and invalid[0]['address']=='0x4001a000',stages
assert stages[-1]['handshake']==0
report=dict(id='019',source_sha256=ns['ns']['row']['sha256'],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),status='PARTIAL_INITIALIZER_MAP_REQUEST_TO_PASSIVE_QUEUE',descriptor=descriptor,stages=stages,milestones=ns['milestones'],hardware_operations=False,persistence_verified=False,limits=['Original metadata initializer runs continuously until its map-init storage request; partial reset and geometry word=1 remain prepared inputs.','Descriptor raw words are observed RAM; operation type does not establish a physical eMMC command.','Only passive zero MMIO pages are added. Writes retain values; no device success, handshake, IRQ or completion is supplied.','Candidate block scan, metadata save, physical transfer and cold reload remain unexecuted.'])
destination.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
