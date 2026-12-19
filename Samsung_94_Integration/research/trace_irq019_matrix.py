"""Invoke original external-vector handlers on cloned pending-submission memory.
Diagnostic function calls only: no device IRQ delivery or controller completion model.
"""
from pathlib import Path
import ast,contextlib,io,hashlib,json,struct
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
import argparse
parser=argparse.ArgumentParser()
parser.add_argument('--passive-mmio',action='store_true',help='Map discovered IRQ peripheral pages as zero-initialized RAM; no device responses')
args=parser.parse_args()
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research'/('irq019_matrix_passive_mmio.json' if args.passive_mmio else 'irq019_matrix.json')
assert not output.exists(),'Preserve previous evidence'
source=BASE/'research/trace_family_e_save019_runtime.py';source_bytes=source.read_bytes()
tree=ast.parse(source_bytes.decode('utf-8'));nodes=[];removed_writes=0
for node in tree.body:
 if isinstance(node,ast.Expr) and isinstance(node.value,ast.Call):
  f=node.value.func
  if isinstance(f,ast.Attribute) and f.attr=='write_text':removed_writes+=1;continue
  if isinstance(f,ast.Name) and f.id=='print':continue
 nodes.append(node)
assert removed_writes==1,'Recheck source side effects before reuse'
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for root in nodes for n in ast.walk(root))
ns={'__file__':str(source)}
with contextlib.redirect_stdout(io.StringIO()):exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[no-output]','exec'),ns)
original=ns['u'];raw=ns['b'];row=ns['row'];STOP=ns['STOP']
assert hashlib.sha256((BASE/row['file']).read_bytes()).hexdigest()==row['sha256']
assert original.reg_read(UC_ARM_REG_PC)==0x5537c
snapshot=[(lo,hi-lo+1,bytes(original.mem_read(lo,hi-lo+1))) for lo,hi,perms in original.mem_regions()]
handshake=0x20070f14;completion=0x706cc
assert int.from_bytes(original.mem_read(handshake,4),'little')==0
assert int.from_bytes(original.mem_read(completion,4),'little')==0
rows=[]
for vector_index in range(16,64):
 vector=struct.unpack_from('<I',raw,vector_index*4)[0]
 if vector==0:continue
 if not vector&1 or not 0x40000<=(vector&~1)<0x40000+len(raw):
  rows.append(dict(vector_index=vector_index,entry=hex(vector),status='UNRESOLVED_VECTOR_ADDRESS'));continue
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
 for lo,size,data in snapshot:u.mem_map(lo,size);u.mem_write(lo,data)
 if args.passive_mmio:
  for page in (0x40000000,0x40006000,0x4000a000):u.mem_map(page,0x1000)
 u.reg_write(UC_ARM_REG_SP,0x3001d000);u.reg_write(UC_ARM_REG_LR,STOP|1)
 tail=[];invalid=[];events=[];seen=[];previous=[None];last_values=[0,0];steps=[0];outside=[]
 def observe(uc):
  values=[int.from_bytes(uc.mem_read(at,4),'little') for at in (handshake,completion)]
  for i,(before,after) in enumerate(zip(last_values,values)):
   if before!=after:events.append(dict(after_pc=hex(previous[0]) if previous[0] is not None else None,address=hex((handshake,completion)[i]),before=before,after=after))
  last_values[:]=values
 def hook(uc,at,size,user):
  observe(uc);steps[0]+=1;tail.append(hex(at))
  if len(tail)>12:tail.pop(0)
  if at in (0x55662,0x4c4d4,0x5503e,0x4d1ee,0x4c7ca) and hex(at) not in seen:seen.append(hex(at))
  if not 0x40000<=at<0x40000+len(raw):outside.append(hex(at));uc.emu_stop()
  previous[0]=at
 def bad(uc,access,at,size,value,user):
  invalid.append(dict(pc=hex(uc.reg_read(UC_ARM_REG_PC)),address=hex(at),size=size,access=access));return False
 u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_INVALID,bad);error=None
 try:u.emu_start(vector,STOP,count=5000)
 except UcError as exc:error=str(exc)
 observe(u);pc=u.reg_read(UC_ARM_REG_PC)
 result=dict(vector_index=vector_index,entry=hex(vector),status='DIAGNOSTIC_VECTOR_CALL',returned=pc==STOP,final_pc=hex(pc),steps=steps[0],instruction_limit=5000,handshake=last_values[0],completion=last_values[1],changes=events,milestones=seen,tail=tail,invalid=invalid,outside_image=outside,error=error)
 rows.append(result);print(json.dumps({k:result[k] for k in ('vector_index','entry','returned','final_pc','handshake','completion')}),flush=True)
control=next(r for r in rows if r['vector_index']==46)
assert control['returned'] and control['completion']==1 and control['handshake']==0,control
report=dict(id='019',source_sha256=row['sha256'],status='PARTIAL_SYNTHETIC_VECTOR_MATRIX',case_count=len(rows),cases=rows,scenario_source_sha256=hashlib.sha256(source_bytes).hexdigest(),pending_submission_pc='0x5537c',positive_control=dict(vector_index=46,completion=1,handshake=0,returned=True),hardware_operations=False,storage_read_executed=False,persistence_verified=False,limits=['Reuses real partial startup, queue initialization and patched setter/backend through the original pending submission. Original script report writes are excluded using AST; previous reports are preserved.','Each nonzero vector 16..63 is called as a function on an independent cloned memory snapshot, with initially zero general registers and a separate synthetic stack. This does not emulate hardware exception entry or IRQ priority.','MMIO is limited to the passive ranges already mapped by the baseline setup; no descriptor statuses or completion signals are supplied. Missing MMIO, loops and missing callbacks are boundaries, not successful interrupt handling.','At most 5000 instructions per vector; execution stops on leaving the original image. Loaded external code and actual runtime vector relocation are not modeled.','Handshake/completion changes are observed between instructions using actual memory reads; UC_HOOK_MEM_WRITE is not used. Attribution is to the preceding observed instruction.','Synthetic vector-46 callback completion is a positive control only; it proves neither hardware completion nor persistent metadata storage.'])
report['passive_irq_mmio_pages']=[hex(p) for p in (0x40000000,0x40006000,0x4000a000)] if args.passive_mmio else []
report['scenario_script_sha256']=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
if args.passive_mmio:
 report['limits'].append('Additional IRQ pages 0x40000000, 0x40006000 and 0x4000a000 are zero-initialized passive RAM. Writes are retained; read/clear, interrupt and controller semantics are not modeled. This variant does not establish real handler behavior for active device status.')
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(vectors=len(rows),returned=sum(r.get('returned',False) for r in rows),handshake_nonzero=[r['vector_index'] for r in rows if r.get('handshake',0)],positive_control=True)))
