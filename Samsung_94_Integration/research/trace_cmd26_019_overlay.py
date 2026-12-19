"""Original OVLY copy and CMD26 dispatcher; explicitly staged offline inputs."""
from pathlib import Path
import ast,hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from unicorn import UC_HOOK_CODE,UcError
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/cmd26_019_overlay.json'
assert not output.exists(),'Preserve previous evidence'
source=BASE/'research/trace_family_e_save019_runtime.py'
nodes=[]
for n in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(n,ast.For) and ast.unparse(n.target)=='edit':break
 nodes.append(n)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[setup]', 'exec'),globals())
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
def decode(at):return [dict(pc=hex(i.address),instruction=i.mnemonic+' '+i.op_str) for i in cs.disasm(bytes(u.mem_read(at,32)),at,count=8)]
def call(at,r0=0,r1=0,count=30000):
 invalid.clear();u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,STOP|1);u.reg_write(UC_ARM_REG_R0,r0);u.reg_write(UC_ARM_REG_R1,r1)
 error=None
 try:u.emu_start(at|1,STOP,count=count)
 except UcError as e:error=str(e)
 return dict(end_pc=hex(u.reg_read(UC_ARM_REG_PC)),returned=u.reg_read(UC_ARM_REG_PC)==STOP,invalid=list(invalid),error=error)
overlay=b[0x20200:0x22200];assert len(overlay)==0x2000 and overlay[:4]==b'OVLY'
before=decode(0x5ca94)
u.mem_write(0x20020000,overlay)
copy_result=call(0x4db42,0x5c000,0x20020000)
assert copy_result['returned'] and bytes(u.mem_read(0x5c000,0x2000))==overlay
points={0x4131a:'dispatcher',0x41208:'cmd26_wrapper',0x41d88:'cid_handler',0x4b66c:'save',0x5b8fc:'wait_input',0x5b6f4:'read_status',0x4bd5c:'software_status',0x55f1e:'copy_input',0x4bd64:'clear_status'}
seen=[]
def hook(uc,at,size,user):
 if at in points and (not seen or seen[-1]['pc']!=hex(at)):seen.append(dict(pc=hex(at),function=points[at]))
u.hook_add(UC_HOOK_CODE,hook)
u.mem_map(0x200a0000,0x1000);u.mem_map(0x40000000,0x1000)
u.mem_write(0x200a0000,bytes(range(16)));u.mem_write(0x3001e000,struct.pack('<I',26)+bytes(28))
table_before=bytes(u.mem_read(0x6a810,256));assert struct.unpack_from('<I',table_before,26*4)[0]==0x41209
cases=[]
for name,input_flag,status in [('passive_input',0,0),('synthetic_ready_no_status',1,0),('synthetic_ready_status80',1,0x80)]:
 u.mem_write(0x4000004c,struct.pack('<I',input_flag));u.mem_write(0x4000005c,struct.pack('<I',status));seen.clear()
 result=call(0x4131a,0x3001e000,count=3000)
 result.update(name=name,synthetic_mmio={'0x4000004c':input_flag,'0x4000005c':status},milestones=list(seen),cid_buffer_pointer=hex(struct.unpack('<I',u.mem_read(0x6a920,4))[0]))
 cases.append(result)
assert bytes(u.mem_read(0x6a810,256))==table_before
assert any(x['function']=='cmd26_wrapper' for x in cases[0]['milestones'])
report=dict(id='019',source_sha256=row['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),status='PARTIAL_ORIGINAL_DISPATCHER_WITH_STAGED_OVLY',overlay=dict(source_file_offset='0x20200',staged_source='0x20020000',destination='0x5c000',bytes=len(overlay),sha256=hashlib.sha256(overlay).hexdigest(),copy_result=copy_result,cmd62_before=before,cmd62_after=decode(0x5ca94)),cases=cases,table_unchanged=True,firmware_patched=False,hardware_operations=False,persistence_verified=False,limits=['Partial reset and explicit context/queue initialization reused; continuous startup remains blocked.','OVLY source bytes are staged explicitly from original file, not read by a completed storage operation.','MMIO flags and request payload are synthetic; no controller completion or storage success is injected.','CID pointer/unlock initialization and cold reload remain unverified.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
