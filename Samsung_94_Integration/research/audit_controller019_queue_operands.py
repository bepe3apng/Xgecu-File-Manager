"""Measure ARM queue ABI and candidate operand matches without assigning ISA semantics."""
from pathlib import Path
import ast,hashlib,json,struct
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/controller019_queue_operands.json'
assert not output.exists(),'Preserve previous evidence'
source=BASE/'research/trace_family_e_save019_runtime.py'
nodes=[]
for node in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(node,ast.For) and ast.unparse(node.target)=='edit':break
 nodes.append(node)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
ns={'__file__':str(source)}
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[setup]','exec'),ns)
u=ns['u'];ns['invalid'].clear()
queue=int.from_bytes(u.mem_read(0x6a98c,4),'little')
assert queue==0x20070a00
fields={'ready':0x478,'request_argument':0x47c,'request_index':0x480,'handshake':0x514,'post_handshake':0x518}
for offset in fields.values():u.mem_write(queue+offset,struct.pack('<I',0xa5a5a5a5))
observed=[]
pcs={0x53c64:('ready',UC_ARM_REG_R8),0x53c68:('handshake',UC_ARM_REG_R3),0x53c6c:('post_handshake',UC_ARM_REG_R3),0x53c70:('request_argument',UC_ARM_REG_R3),0x53c74:('request_index',UC_ARM_REG_R3)}
def hook(uc,pc,size,user):
 if pc in pcs:
  name,reg=pcs[pc]
  assert uc.reg_read(UC_ARM_REG_R0)==queue
  observed.append(dict(pc=hex(pc),field=name,address=hex(queue+fields[name]),value=uc.reg_read(reg)))
u.hook_add(UC_HOOK_CODE,hook)
# Setup already executed this function; invalidate translated blocks so the new hook runs.
u.ctl_remove_cache(0x5384c,0x53ce8)
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,ns['STOP']|1)
u.emu_start(0x5384d,ns['STOP'],count=10000)
assert u.reg_read(UC_ARM_REG_PC)==ns['STOP'] and not ns['invalid']
assert len(observed)==5
for name,offset in fields.items():assert int.from_bytes(u.mem_read(queue+offset,4),'little')==(1 if name=='ready' else 0)
catalog=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
layout_path=BASE/'research/controller_family_layout.json'
layout=json.loads(layout_path.read_text())
variants=[]
for members in layout['candidate_groups'].values():
 ident=members[0];info=next(r for r in layout['images'] if r['id']==ident);row=next(r for r in catalog['images'] if r['id']==ident)
 raw=(BASE/row['file']).read_bytes();assert hashlib.sha256(raw).hexdigest()==row['sha256']
 packed=raw[int(info['candidate_start'],16):int(info['candidate_end'],16)]
 assert hashlib.sha256(packed).hexdigest()==info['candidate_sha256']
 n=info['word_count'];words=[struct.unpack_from('<H',packed,2*i)[0]|(((packed[2*n+i//8]>>(i%8))&1)<<16) for i in range(n)]
 matches={}
 for name,offset in fields.items():
  hits=[i for i,w in enumerate(words) if (w&0x1ff)*4==offset]
  matches[name]=[dict(word_index=hex(i),word=hex(words[i]),upper8=hex(words[i]>>9),context=[hex(v) for v in words[max(0,i-2):i+6]]) for i in hits]
 variants.append(dict(id=ident,identical_ids=members,source_sha256=row['sha256'],matches=matches))
report=dict(id='019',source_sha256=ns['row']['sha256'],status='PARTIAL_ARM_QUEUE_ABI_VERIFIED_OPERAND_HYPOTHESIS',scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),layout_sha256=hashlib.sha256(layout_path.read_bytes()).hexdigest(),queue_base=hex(queue),original_initializer_writes=observed,variants=variants,hardware_operations=False,persistence_verified=False,confirmed=['Original queue initializer replaces five poisoned fields: ready=1, other four=0.','Stores observed before original STR instructions; final memory checked after return.','Low9(0x01745)*4=0x514 and low9(0x01746)*4=0x518 are arithmetic identities.'],hypotheses=['Some controller words may use a low9 word offset relative to the ARM shared queue.','The 0x01745,0,0,0x10401 sequence may relate to handshake, but its data flow and instruction boundaries are unknown.'],limits=['Partial reset and explicit queue initializer invocation, not continuous startup.','All classes matching low9 are retained, including likely control-transfer operands; numerical matches can be accidental.','No instruction class is assigned load/store behavior, register operands, pipeline delay or memory window.','No native candidate transfer, controller execution, positive handshake, physical transfer, persistence or cold reload established.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(output),initializer=observed,variants=[dict(id=v['id'],matches={k:len(x) for k,x in v['matches'].items()}) for v in variants])))
