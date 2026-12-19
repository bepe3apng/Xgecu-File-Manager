"""Extend OVLY callee search to STRD/STM stores; no controller success model."""
from pathlib import Path
import ast
BASE=Path(__file__).resolve().parents[1]
setup=BASE/'research/audit_handshake019_overlay.py'
tree=ast.parse(setup.read_text(encoding='utf-8'))
assert ast.unparse(tree.body[-1]).startswith('exec(')
exec(compile(ast.Module(body=tree.body[:-1],type_ignores=[]),str(setup)+'[prepare]','exec'),globals())
wrapper=wrapper.replace('handshake019_overlay_audit.json','handshake019_bulk_audit.json')
helper="""
from capstone.arm import ARM_REG_R0,ARM_REG_R1,ARM_REG_R2
def bulk_stores(ins,known):
 mn=ins.mnemonic.split('.')[0];ops=ins.operands
 if mn=='strd' and len(ops)==3 and ops[2].type==ARM_OP_MEM:
  at=address(ins,ops[2].mem,known)
  if at is None:return []
  return [(at+4*j,known.get(op.reg)) for j,op in enumerate(ops[:2]) if op.type==ARM_OP_REG]
 if mn in ('stm','stmia','stmdb') and len(ops)>=2 and all(op.type==ARM_OP_REG for op in ops):
  at=known.get(ops[0].reg)
  if at is None:return []
  regs=ops[1:]
  if mn=='stmdb':at-=4*len(regs)
  return [((at+4*j)&0xffffffff,known.get(op.reg)) for j,op in enumerate(regs)]
 return []
bulk_controls=[]
for name,code in [('stm',bytes.fromhex('06c0')),('strd',bytes.fromhex('c0e90012'))]:
 ins=next(cs.disasm(code,0x1000,count=1))
 events=bulk_stores(ins,{ARM_REG_R0:target-4,ARM_REG_R1:0,ARM_REG_R2:1})
 assert events==[(target-4,0),(target,1)],(name,ins.mnemonic,ins.op_str,events)
 bulk_controls.append(dict(kind=name,instruction=ins.mnemonic+' '+ins.op_str,second_word_handshake_detected=True))
"""
anchor="  if mn in ('str','strb','strh') and len(ops)>=2 and ops[1].type==ARM_OP_MEM:"
extra="""  for dest,value in bulk_stores(ins,known):
   if target-0xa0<=dest<=target+8:
    k=(pc,dest)
    r=dict(pc=hex(pc),address=hex(dest),value=hex(value) if value is not None else None,instruction=ins.mnemonic+' '+ins.op_str,seed=hex(seed),path=path,exact_handshake=dest==target,bulk_store=True)
    if k not in hits or len(path)<len(hits[k]['path']):hits[k]=r
"""
changes=[
('cache={};hits={};seed_count=0;bounded=0;followed_calls=0;unresolved_calls=0;depth_limited=0',helper+'\ncache={};hits={};seed_count=0;bounded=0;followed_calls=0;unresolved_calls=0;depth_limited=0'),
(anchor,extra+anchor),
("report=dict(runtime_sha256=","report=dict(bulk_positive_controls=bulk_controls,bulk_candidates=[r for r in rows if r.get('bulk_store')],runtime_sha256="),
('PARTIAL_BOUNDED_CALLEE_ARGUMENT_ALIAS_AUDIT','PARTIAL_OVERLAY_CALLEE_BULK_STORE_ALIAS_AUDIT'),
('Candidates are static possibilities, not executed writes.','STRD without writeback and STM/STMIA/STMDB with known base are included. Synthetic decoder controls verify detection of a second-word nonzero handshake store for STRD and STM. Candidates are static possibilities, not executed writes.')
]
old='exec(compile(engine,str(source)+"[overlay-callees]", "exec"),globals())'
patch="\nfor old,new in "+repr(changes)+":\n assert engine.count(old)==1,(old,engine.count(old))\n engine=engine.replace(old,new)\n"+old
assert wrapper.count(old)==1
wrapper=wrapper.replace(old,patch)
exec(compile(wrapper,str(setup)+'[bulk-stores]','exec'),globals())
