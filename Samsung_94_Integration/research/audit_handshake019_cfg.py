"""Bounded branch-aware alias search, with a known handshake-clear control."""
from pathlib import Path
import ast,hashlib,json
BASE=Path(__file__).resolve().parents[1]
source=BASE/'research/audit_handshake019_aliases.py'
s=source.read_text(encoding='utf-8');assert s.count('handshake019_alias_audit.json')==1
s=s.replace('handshake019_alias_audit.json','handshake019_cfg_audit.json')
tree=ast.parse(s);prefix=[]
for node in tree.body:
 if isinstance(node,ast.For) and isinstance(node.target,ast.Name) and node.target.id=='offset':break
 prefix.append(node)
# Reuse only snapshot initialization and decoder helpers, never its output loop.
exec(compile(ast.Module(body=prefix,type_ignores=[]),str(source)+'[setup]','exec'),globals())
assert readword(0x6a98c)==0x20070a00
cache={};hits={};seed_count=0;bounded=0
for offset in range(0,len(raw)-3,2):
 seed=0x40000+offset
 first=next(cs.disasm(raw[offset:offset+4],seed,count=1),None)
 if not first or first.mnemonic not in ('ldr','ldr.w') or len(first.operands)!=2:continue
 if first.operands[1].type!=ARM_OP_MEM or first.operands[1].mem.base!=ARM_REG_PC:continue
 seed_count+=1;work=[(seed,{},[])];visited=set();states=0
 while work and states<128:
  pc,known,path=work.pop();key=(pc,tuple(sorted(known.items())))
  if key in visited or not seed-32<=pc<seed+256 or len(path)>=48:continue
  visited.add(key);states+=1
  if pc not in cache:
   at=pc-0x40000
   cache[pc]=next(cs.disasm(raw[at:at+4],pc,count=1),None) if 0<=at<len(raw)-3 else None
  ins=cache[pc]
  if ins is None:continue
  path=path+[dict(pc=hex(pc),instruction=ins.mnemonic+' '+ins.op_str)]
  ops=ins.operands;updates={};mn=ins.mnemonic.split('.')[0]
  if mn in ('str','strb','strh') and len(ops)>=2 and ops[1].type==ARM_OP_MEM:
   dest=address(ins,ops[1].mem,known)
   if dest is not None and target-0xa0<=dest<=target+8:
    k=(pc,dest);value=known.get(ops[0].reg) if ops[0].type==ARM_OP_REG else None
    r=dict(pc=hex(pc),address=hex(dest),value=hex(value) if value is not None else None,instruction=ins.mnemonic+' '+ins.op_str,seed=hex(seed),path=path,exact_handshake=dest==target)
    if k not in hits or len(path)<len(hits[k]['path']):hits[k]=r
  if len(ops)>=2 and ops[0].type==ARM_OP_REG:
   destreg=ops[0].reg;v=None
   if mn in ('ldr','ldrb','ldrh') and ops[1].type==ARM_OP_MEM:
    at=address(ins,ops[1].mem,known)
    if at is not None:
     v=readword(at)
     if v is not None and mn!='ldr':v&=255 if mn=='ldrb' else 65535
   elif mn in ('mov','movs','movw'):v=val(ops[1],known)
   elif mn=='movt' and destreg in known and ops[1].type==ARM_OP_IMM:v=(known[destreg]&65535)|(ops[1].imm<<16)
   elif mn in ('add','adds','sub','subs'):
    a=known.get(destreg) if len(ops)==2 else val(ops[1],known);z=val(ops[-1],known)
    if a is not None and z is not None:v=(a+z if mn.startswith('add') else a-z)&0xffffffff
   if v is not None:updates[destreg]=v
  _,written=ins.regs_access();known=known.copy()
  for reg in written:known.pop(reg,None)
  known.update(updates)
  if ins.group(CS_GRP_CALL) or ins.group(CS_GRP_RET):continue
  if ins.group(CS_GRP_JUMP):
   if ops and ops[-1].type==ARM_OP_IMM:
    work.append((ops[-1].imm,known.copy(),path))
    if mn!='b':work.append((pc+ins.size,known.copy(),path))
   continue
  if mn in ('pop','ldm','ldmia') and any(o.type==ARM_OP_REG and o.reg==ARM_REG_PC for o in ops):continue
  work.append((pc+ins.size,known,path))
 if work:bounded+=1
rows=sorted(hits.values(),key=lambda r:int(r['pc'],16));exact=[r for r in rows if r['exact_handshake']]
assert any(r['pc']=='0x55384' and r['value']=='0x0' for r in exact),exact
report=dict(id='019',source_sha256=row['sha256'],status='PARTIAL_BOUNDED_CFG_ALIAS_AUDIT',case_count=0,scenario_source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),seed_count=seed_count,state_limited_seeds=bounded,positive_control=dict(pc='0x55384',value=0,found=True),target=hex(target),candidates=rows,exact_candidates=exact,hardware_operations=False,storage_read_executed=False,persistence_verified=False,limits=['Real partial reset and queue-init snapshot reused; no earlier report is overwritten.','Each halfword literal-load seed is explored at most 128 states, 48 instructions per path, within seed-32..seed+256. Both conditional outcomes are followed without proving predicates.','Stops at calls/returns and unknown indirect jumps. Register-indexed addresses, external code and DMA remain unresolved.','Snapshot dereferences are assumed constants for this search; actual device values can differ. Decoding can include data or instruction interiors.','Candidates are static possibilities, not executed writes. Positive control verifies detection of the known handshake clear only.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(seeds=seed_count,state_limited=bounded,candidates=len(rows),exact=[{k:r[k] for k in ('pc','address','value','instruction')} for r in exact],positive_control=True)))
