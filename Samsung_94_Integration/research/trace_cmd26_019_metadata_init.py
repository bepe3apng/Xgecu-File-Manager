"""Real metadata initialization prefix -> CID defaults -> staged OVLY -> original commands."""
from pathlib import Path
import ast,hashlib,json,struct
from unicorn import UcError
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/cmd26_019_metadata_init.json'
assert not output.exists(),'Preserve previous evidence'
source=BASE/'research/trace_cmd26_019_initialized.py'
nodes=[]
for n in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='init' for t in n.targets):break
 if isinstance(n,ast.Assert) and 'output.exists' in ast.unparse(n):continue
 nodes.append(n)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
ns={'__file__':str(source)}
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[setup]','exec'),ns)
u=ns['u'];call=ns['call'];raw=ns['b'];invalid=ns['invalid'];invalid.clear()
# Geometry is explicit input; metadata gate and page bytes are never assigned by this script.
u.mem_write(0x70e04,struct.pack('<I',1))
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,ns['STOP']|1)
u.reg_write(UC_ARM_REG_R0,0x30010000);u.reg_write(UC_ARM_REG_R1,0x30010004)
u.emu_start(0x5d1e5,0x5d232,count=30000)
assert u.reg_read(UC_ARM_REG_PC)==0x5d232 and not invalid
header=struct.unpack('<10I',u.mem_read(0x60000,40))
assert header[0]==0x544f4f42 and header[2]==0xffffffff
assert bytes(u.mem_read(0x60068,4))==bytes(4)
prefix=dict(entry='0x5d1e4',stop_before='0x5d232',header_words=[hex(v) for v in header],gate=0,metadata_zeroing_and_defaults_executed=True,initializer_returned=False)
# Original caller 0x5c4ca..0x5c4ce supplies these CID-default values.
init=call(0x5c1fe,0xbf0005,0x11040530)
assert init['returned'] and init['cid_pointer']=='0x60d3c' and init['gate']=='0x0',init
overlay=raw[0x20200:0x22200];assert overlay[:4]==b'OVLY'
u.mem_write(0x20020000,overlay);copy=call(0x4db42,0x5c000,0x20020000)
assert copy['returned'] and bytes(u.mem_read(0x5c000,8192))==overlay
for page in (0x200a0000,0x40000000,0x40001000):u.mem_map(page,0x1000)
u.mem_write(0x4000004c,struct.pack('<I',1));u.mem_write(0x4000005c,struct.pack('<I',0x80))
# Allocator input is explicit, not the result of complete allocator startup.
u.mem_write(0x6aa88,struct.pack('<I',255))
table=bytes(u.mem_read(0x6a810,256));steps=[]
for cmd,arg in [(62,0xefac62ec),(62,0xcced82),(26,0)]:
 u.mem_write(0x3001e000,struct.pack('<II',cmd,arg)+bytes(24))
 u.mem_write(0x200a0000,bytes(range(16)))
 before=bytes(u.mem_read(0x60d3c,16))
 result=call(0x4131a,0x3001e000,count=30000)
 result.update(command=cmd,argument=hex(arg),cid_before=before.hex(),cid_after=bytes(u.mem_read(0x60d3c,16)).hex())
 steps.append(result)
 if not result['returned']:break
assert len(steps)==3 and steps[1]['gate']=='0x1',steps
assert steps[2]['cid_after']!=steps[2]['cid_before']
assert any(m['function']=='save' for m in steps[2]['milestones'])
assert bytes(u.mem_read(0x6a810,256))==table
desc=None
if invalid and invalid[0]['address']=='0x400021b0':
 at=u.reg_read(UC_ARM_REG_R4)
 desc=dict(address=hex(at),words=[hex(v) for v in struct.unpack('<16I',u.mem_read(at,64))])
report=dict(id='019',source_sha256=ns['row']['sha256'],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),status='PARTIAL_REAL_METADATA_PREFIX_TO_CMD26_SAVE',case_count=1,metadata_initialization_prefix=prefix,cid_initializer=init,overlay_copy=copy,steps=steps,first_storage_descriptor=desc,gate_assigned_by_test=False,table_unchanged=True,firmware_patched=False,hardware_operations=False,persistence_verified=False,limits=['Partial reset/context/queue setup reused. Actual metadata initializer executes only 0x5d1e4..0x5d230, stopping before its first following helper; full initializer does not return.','Then CID initializer is invoked explicitly with original caller constants, followed by real OVLY copy of explicitly staged original bytes. Continuous startup order remains unverified.','Metadata/gate bytes are initialized by original code, not test writes. Geometry 0x70e04=1, allocator mask, request and ready/status MMIO remain synthetic inputs.','Candidate-block selection and storage initialization after metadata prefix are incomplete; first storage request need not be payload write.','No controller response, handshake or storage completion is injected. CID RAM mutation and entry to save are not proof of persistence or cold reload.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
