"""Bounded abstract call/return search; no firmware execution completion is modeled."""
from pathlib import Path
import ast,hashlib,json,struct
from collections import Counter
from capstone import *
from capstone.arm import *
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/handshake019_returns.json'
assert not output.exists(),'Preserve prior evidence'
source=BASE/'research/audit_handshake019_aliases.py'
nodes=[]
for n in ast.parse(source.read_text(encoding='utf-8')).body:
 if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=='offset':break
 if isinstance(n,ast.Assert) and 'output.exists' in ast.unparse(n):continue
 nodes.append(n)
assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr in ('write_text','write_bytes','mkdir') for node in nodes for n in ast.walk(node))
ns={'__file__':str(source)}
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source)+'[snapshot]','exec'),ns)
u=ns['u'];original=ns['raw'];row=ns['row'];overlay=original[0x20200:0x22200]
assert len(overlay)==8192 and overlay[:4]==b'OVLY'
u.mem_write(0x20020000,overlay)
for reg,value in [(UC_ARM_REG_SP,0x3001f000),(UC_ARM_REG_LR,0xf0001),(UC_ARM_REG_R0,0x5c000),(UC_ARM_REG_R1,0x20020000)]:u.reg_write(reg,value)
u.emu_start(0x4db43,0xf0000,count=30000)
assert u.reg_read(UC_ARM_REG_PC)==0xf0000 and bytes(u.mem_read(0x5c000,8192))==overlay
runtime=bytes(u.mem_read(0x40000,len(original)))
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);cs.detail=True
target=0x20070f14
preserved=(ARM_REG_R4,ARM_REG_R5,ARM_REG_R6,ARM_REG_R7,ARM_REG_R8,ARM_REG_R9,ARM_REG_R10,ARM_REG_R11,ARM_REG_SP)
scratch=(ARM_REG_R0,ARM_REG_R1,ARM_REG_R2,ARM_REG_R3,ARM_REG_R12,ARM_REG_LR)
def shift(v,s):
 if v is None:return None
 if not s.value:return v
 if s.type==ARM_SFT_LSL:return (v<<s.value)&0xffffffff
 if s.type==ARM_SFT_LSR:return v>>s.value
 if s.type==ARM_SFT_ASR:return ((v if v<0x80000000 else v-0x100000000)>>s.value)&0xffffffff
 return None
def value(op,k):
 return shift(op.imm&0xffffffff if op.type==ARM_OP_IMM else k.get(op.reg) if op.type==ARM_OP_REG else None,op.shift)
def address(ins,op,k):
 if ins.writeback:return None
 m=op.mem;base=((ins.address+4)&~3) if m.base==ARM_REG_PC else k.get(m.base)
 if base is None:return None
 idx=0
 if m.index:
  idx=shift(k.get(m.index),op.shift)
  if idx is None:return None
  idx*=m.scale
 return (base+idx+m.disp)&0xffffffff
def search(seed,code_reader,read_memory,lo,hi,stats):
 work=[(seed,{},(),[])];visited=set();hits={};states=0
 while work and states<512:
  pc,k,stack,path=work.pop()
  key=(pc,tuple(sorted(k.items())),stack)
  if key in visited or not lo<=pc<hi:continue
  if len(path)>=128:stats['path_limited']+=1;continue
  visited.add(key);states+=1
  ins=code_reader(pc)
  if ins is None:continue
  ops=ins.operands;mn=ins.mnemonic.split('.')[0]
  path=path+[(pc,ins.mnemonic+' '+ins.op_str)]
  stores=[]
  if mn in ('str','strb','strh') and len(ops)==2 and ops[1].type==ARM_OP_MEM:
   at=address(ins,ops[1],k)
   if at is not None:stores=[(at,value(ops[0],k))]
  elif mn=='strd' and len(ops)==3 and ops[2].type==ARM_OP_MEM:
   at=address(ins,ops[2],k)
   if at is not None:stores=[(at+4*j,value(op,k)) for j,op in enumerate(ops[:2])]
  elif mn in ('stm','stmia','stmdb') and len(ops)>1 and all(op.type==ARM_OP_REG for op in ops):
   at=k.get(ops[0].reg)
   if at is not None:
    if mn=='stmdb':at-=4*(len(ops)-1)
    stores=[((at+4*j)&0xffffffff,k.get(op.reg)) for j,op in enumerate(ops[1:])]
  for at,v in stores:
   if target-0xa0<=at<=target+8:
    keyhit=(pc,at)
    if keyhit not in hits or len(path)<len(hits[keyhit]['path']):
     hits[keyhit]=dict(pc=hex(pc),address=hex(at),value=hex(v) if v is not None else None,instruction=ins.mnemonic+' '+ins.op_str,seed=hex(seed),exact_handshake=at==target,path=[dict(pc=hex(a),instruction=s) for a,s in path])
  is_return=ins.group(CS_GRP_RET) or (mn=='bx' and ops and ops[0].type==ARM_OP_REG and ops[0].reg==ARM_REG_LR) or (mn in ('pop','ldm','ldmia') and any(op.type==ARM_OP_REG and op.reg==ARM_REG_PC for op in ops))
  if is_return:
   if stack:
    ret,saved=stack[-1];restored=k.copy()
    for reg in preserved:restored.pop(reg,None)
    restored.update(dict(saved));stats['returns_followed']+=1
    work.append((ret,restored,stack[:-1],path))
   continue
  if ins.group(CS_GRP_CALL):
   callee=value(ops[-1],k) if ops else None
   if callee is not None and lo<=callee&~1<hi and len(stack)<3:
    frame=(pc+ins.size,tuple((reg,k[reg]) for reg in preserved if reg in k))
    child=k.copy();child[ARM_REG_LR]=(pc+ins.size)|1
    stats['calls_followed']+=1
    work.append((callee&~1,child,stack+(frame,),path))
   else:
    stats['depth_limited' if callee is not None and len(stack)>=3 else 'unresolved_call']+=1
    # Unknown return value, never a fabricated successful device result.
    after=k.copy()
    for reg in scratch:after.pop(reg,None)
    work.append((pc+ins.size,after,stack,path))
   continue
  updates={}
  if len(ops)>=2 and ops[0].type==ARM_OP_REG:
   dest=ops[0].reg;v=None
   if mn in ('ldr','ldrb','ldrh') and ops[1].type==ARM_OP_MEM:
    at=address(ins,ops[1],k)
    if at is not None:v=read_memory(at,1 if mn=='ldrb' else 2 if mn=='ldrh' else 4)
   elif mn in ('mov','movs','movw'):v=value(ops[1],k)
   elif mn=='movt' and dest in k:v=(k[dest]&65535)|(ops[1].imm<<16)
   elif mn in ('add','adds','sub','subs','orr','orrs','bic','bics','and','ands'):
    a=k.get(dest) if len(ops)==2 else value(ops[1],k);b=value(ops[-1],k)
    if a is not None and b is not None:
     if mn.startswith('add'):v=a+b
     elif mn.startswith('sub'):v=a-b
     elif mn.startswith('orr'):v=a|b
     elif mn.startswith('bic'):v=a&~b
     else:v=a&b
   if v is not None:updates[dest]=v&0xffffffff
  nxt=k.copy()
  for reg in ins.regs_access()[1]:nxt.pop(reg,None)
  nxt.update(updates)
  if ins.group(CS_GRP_JUMP):
   dest=value(ops[-1],k) if ops else None
   if dest is not None:work.append((dest&~1,nxt.copy(),stack,path))
   if mn not in ('b','bx'):work.append((pc+ins.size,nxt,stack,path))
   continue
  work.append((pc+ins.size,nxt,stack,path))
 if work:stats['state_limited']+=1
 return hits
# Independent synthetic abstract-code control: literal callback -> helper return -> nonzero store.
control={0x1000:bytes.fromhex('024a90470121c0f81415704701110000'),0x1100:bytes.fromhex('00487047000a0720')}
def control_bytes(at,size):
 for base,b in control.items():
  if base<=at and at+size<=base+len(b):return b[at-base:at-base+size]
 return None
def control_decode(pc):
 b=control_bytes(pc,2)
 if b is None:return None
 b4=control_bytes(pc,4)
 return next(cs.disasm(b4 or b,pc,count=1),None)
def control_read(at,size):
 b=control_bytes(at,size);return int.from_bytes(b,'little') if b is not None else None
control_stats=Counter();control_hits=search(0x1000,control_decode,control_read,0x1000,0x1110,control_stats)
assert any(r['address']==hex(target) and r['value']=='0x1' for r in control_hits.values()),(control_hits,control_stats)
cache={}
def decode(pc):
 if pc not in cache:
  off=pc-0x40000
  cache[pc]=next(cs.disasm(runtime[off:off+4],pc,count=1),None) if 0<=off<len(runtime)-1 else None
 return cache[pc]
def read_memory(at,size):
 if 0x40000<=at<=0x80000-size or 0x20000000<=at<=0x20080000-size:return int.from_bytes(u.mem_read(at,size),'little')
 return None
stats=Counter();hits={};seeds=0
for off in range(0,len(runtime)-3,2):
 seed=0x40000+off;ins=decode(seed)
 if not ins or ins.mnemonic not in ('ldr','ldr.w') or len(ins.operands)!=2:continue
 if ins.operands[1].type!=ARM_OP_MEM or ins.operands[1].mem.base!=ARM_REG_PC:continue
 seeds+=1
 for key,r in search(seed,decode,read_memory,0x40000,0x40000+len(runtime),stats).items():
  if key not in hits or len(r['path'])<len(hits[key]['path']):hits[key]=r
rows=sorted(hits.values(),key=lambda r:(int(r['pc'],16),int(r['address'],16)))
exact=[r for r in rows if r['exact_handshake']]
assert any(r['pc']=='0x55384' and r['value']=='0x0' for r in exact),exact
report=dict(id='019',source_sha256=row['sha256'],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),runtime_sha256=hashlib.sha256(runtime).hexdigest(),status='PARTIAL_ABSTRACT_CALL_RETURN_ALIAS_AUDIT',seed_count=seeds,stats=dict(stats),positive_controls=dict(known_clear=True,synthetic_helper_return_store=True,synthetic_control_stats=dict(control_stats)),candidates=rows,exact_candidates=exact,hardware_operations=False,persistence_verified=False,limits=['Partial reset/queue snapshot and explicitly staged original OVLY loaded by real loader; continuous startup and storage remain unverified.','At most 512 states per seed, 128 instructions per path, three active call frames. Both conditional outcomes followed; flags and IT predicates are not proven.','At recognized returns, r0-r3/r12 propagate from callee; r4-r11/SP restore under an ABI assumption. Stack locals and actual PUSH/POP dataflow are not tracked. Unknown/depth-limited calls continue with unknown scratch registers, without assuming successful results.','Snapshot memory loads assumed constant; stores are observed but not applied to abstract memory. This can yield false candidates and miss actual dynamic writes.','LDM/LDRD loads, writeback addressing, unknown indexes, computed branch tables, DMA/external hardware and code beyond original runtime extent remain incomplete.','Synthetic abstract-code control verifies returned queue pointer followed by a nonzero handshake store; it is not executed firmware or a controller completion. Static candidates require independent validation.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(seeds=seeds,stats=dict(stats),candidates=len(rows),exact=[{k:r[k] for k in ('pc','address','value','instruction')} for r in exact],controls_passed=True)))
