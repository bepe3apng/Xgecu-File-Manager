"""Execute real CID initialization before OVLY replacement, then original dispatcher."""
from pathlib import Path
import ast,json,hashlib,struct
from unicorn import UC_HOOK_CODE,UcError
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/cmd26_019_initialized.json'
assert not output.exists(),'Preserve previous evidence'
source=BASE/'research/trace_family_e_save019_runtime.py'
nodes=[]
for n in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(n,ast.For) and ast.unparse(n.target)=='edit':break
 nodes.append(n)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[setup]','exec'),globals())
seen=[]
points={0x5c1fe:'cid_initializer',0x4b698:'metadata_pointer_getter',0x41a3e:'cid_defaults',0x5c102:'csd_defaults',0x417c6:'ext_csd_defaults',0x4131a:'dispatcher',0x5ca94:'cmd62',0x5c6ae:'unlock_selector',0x41208:'cmd26_wrapper',0x41d88:'cid_handler',0x4b66c:'save',0x45a30:'backend',0x5537c:'handshake_wait'}
def hook(uc,at,size,user):
 if at in points and (not seen or seen[-1]['pc']!=hex(at)):
  seen.append(dict(pc=hex(at),function=points[at]))
u.hook_add(UC_HOOK_CODE,hook)
def call(at,r0=0,r1=0,count=20000):
 invalid.clear();seen.clear()
 u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,STOP|1)
 u.reg_write(UC_ARM_REG_R0,r0);u.reg_write(UC_ARM_REG_R1,r1)
 error=None
 try:u.emu_start(at|1,STOP,count=count)
 except UcError as e:error=str(e)
 return dict(end_pc=hex(u.reg_read(UC_ARM_REG_PC)),returned=u.reg_read(UC_ARM_REG_PC)==STOP,error=error,invalid=list(invalid),milestones=list(seen),cid_pointer=hex(int.from_bytes(u.mem_read(0x6a920,4),'little')),gate=hex(int.from_bytes(u.mem_read(0x60068,4),'little')))
init=call(0x5c1fe)
assert init['cid_pointer']=='0x60d3c',init
# Original source explicitly staged; no storage read is claimed.
overlay=b[0x20200:0x22200];assert overlay[:4]==b'OVLY'
u.mem_write(0x20020000,overlay)
copy=call(0x4db42,0x5c000,0x20020000)
assert copy['returned'] and bytes(u.mem_read(0x5c000,8192))==overlay
u.mem_map(0x200a0000,0x1000);u.mem_map(0x40000000,0x1000)
u.mem_map(0x40001000,0x1000)
table=bytes(u.mem_read(0x6a810,256))
u.mem_write(0x4000004c,struct.pack('<I',1))
u.mem_write(0x4000005c,struct.pack('<I',0x80))
cases=[]
for cmd,arg in [(62,0xefac62ec),(62,0xcced82),(26,0)]:
 u.mem_write(0x3001e000,struct.pack('<II',cmd,arg)+bytes(24))
 u.mem_write(0x200a0000,bytes(range(16)))
 before=bytes(u.mem_read(0x60d3c,16))
 result=call(0x4131a,0x3001e000,count=30000)
 result.update(command=cmd,argument=hex(arg),cid_before=before.hex(),cid_after=bytes(u.mem_read(0x60d3c,16)).hex())
 cases.append(result)
 if not result['returned']:break
assert bytes(u.mem_read(0x6a810,256))==table
report=dict(id='019',source_sha256=row['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),status='PARTIAL_REAL_CID_INITIALIZER_BEFORE_OVLY',initializer=init,overlay_copy=copy,cases=cases,table_unchanged=True,firmware_patched=False,hardware_operations=False,persistence_verified=False,limits=['Partial reset; context and queue initialization invoked explicitly.','CID initializer uses actual original code before OVLY replaces its address range; continuous startup order remains unverified.','OVLY source, request and MMIO input flags are staged synthetic inputs. MMIO pages retain writes without controller semantics.','No storage completion, handshake success or cold reload is injected.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
