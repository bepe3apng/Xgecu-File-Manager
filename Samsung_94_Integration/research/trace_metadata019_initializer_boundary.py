"""Original full metadata initializer attempt; bounded at MMIO, no success injection."""
from pathlib import Path
import ast,hashlib,json,struct
from collections import deque
from unicorn import UcError,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/metadata019_initializer_boundary.json'
assert not output.exists(),'Preserve previous evidence'
source=BASE/'research/trace_family_e_save019_runtime.py'
nodes=[]
for n in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(n,ast.For) and ast.unparse(n.target)=='edit':break
 nodes.append(n)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
ns={'__file__':str(source)}
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[setup]','exec'),ns)
u=ns['u'];invalid=ns['invalid'];invalid.clear()
# Explicit geometry input only. Metadata and helper outputs are original code results.
u.mem_write(0x70e04,struct.pack('<I',1))
points={0x5d232:'table_init_call',0x5d236:'table_init_return_global_init_call',0x5d23a:'global_init_return_map_init_call',0x5d23e:'map_init_return',0x5d24e:'candidate_scan',0x5d26e:'map_operation',0x5d27a:'initial_save',0x45a30:'backend',0x4c7ca:'controller_mask_operation',0x5537c:'queue_handshake_wait'}
milestones=[];tail=deque(maxlen=48)
def observe(uc,pc,size,user):
 tail.append(hex(pc))
 if pc in points:
  milestones.append(dict(pc=hex(pc),name=points[pc],r0=hex(uc.reg_read(UC_ARM_REG_R0)),r1=hex(uc.reg_read(UC_ARM_REG_R1)),lr=hex(uc.reg_read(UC_ARM_REG_LR))))
u.hook_add(UC_HOOK_CODE,observe)
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,ns['STOP']|1)
u.reg_write(UC_ARM_REG_R0,0x30010000);u.reg_write(UC_ARM_REG_R1,0x30010004)
error=None
try:u.emu_start(0x5d1e5,ns['STOP'],count=300000)
except UcError as exc:error=str(exc)
def words(at,n):return [hex(v) for v in struct.unpack('<'+'I'*n,u.mem_read(at,n*4))]
report=dict(id='019',source_sha256=ns['row']['sha256'],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),status='PARTIAL_ORIGINAL_METADATA_INITIALIZER_TO_BOUNDARY',entry='0x5d1e4',end_pc=hex(u.reg_read(UC_ARM_REG_PC)),returned=u.reg_read(UC_ARM_REG_PC)==ns['STOP'],error=error,invalid=list(invalid),milestones=milestones,tail=list(tail),metadata_header=words(0x60000,10),gate=words(0x60068,1),map_header=words(0x65800,8),global_header=words(0x64000,8),geometry=words(0x70e00,12),handshake=words(0x20070f14,1),hardware_operations=False,persistence_verified=False,limits=['Partial reset/context/queue setup; continuous startup not executed.','Geometry word 0x70e04=1 is explicit synthetic input; remaining geometry retains partial-reset state.','Original initializer executes continuously from its entry; helpers are not skipped or replaced. No OVLY replacement is applied.','No controller response, ready flag, handshake or completion is injected. At most 300000 instructions.','RAM table initialization does not prove block selection, physical write or cold reload.'])
assert report['metadata_header'][0]=='0x544f4f42'
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
