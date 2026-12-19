"""Callee-aware MMIO pointer audit after staged original OVLY loading."""
from pathlib import Path
import ast
BASE=Path(__file__).resolve().parents[1]
setup=BASE/'research/audit_handshake019_overlay.py'
tree=ast.parse(setup.read_text(encoding='utf-8'))
assert ast.unparse(tree.body[-1]).startswith('exec(')
exec(compile(ast.Module(body=tree.body[:-1],type_ignores=[]),str(setup)+'[prepare]','exec'),globals())
wrapper=wrapper.replace('handshake019_overlay_audit.json','shared019_overlay_mmio_audit.json')
changes=[
('if dest is not None and target-0xa0<=dest<=target+8:',"value=known.get(ops[0].reg) if ops[0].type==ARM_OP_REG else None\n   if dest is not None and 0x40000000<=dest<0x60000000 and (dest==0x4001a148 or (value is not None and 0x20070000<=value<0x20080000)):"),
('exact_handshake=dest==target','queue_pointer_value=value is not None and 0x20070000<=value<0x20080000'),
("exact=[r for r in rows if r['exact_handshake']]","exact=[r for r in rows if r['queue_pointer_value']]"),
("assert any(r['pc']=='0x55384' and r['value']=='0x0' for r in exact),exact","assert any(r['pc']=='0x5535e' and r['address']=='0x4001a148' and r['value']=='0x0' for r in rows),rows"),
("positive_control=dict(pc='0x55384',value=0,found=True)","positive_control=dict(pc='0x5535e',address='0x4001a148',value=0,found=True)"),
('target=hex(target),candidates=rows,exact_candidates=exact',"queue_window=['0x20070000','0x20080000'],candidates=rows,queue_pointer_candidates=exact"),
('PARTIAL_BOUNDED_CALLEE_ARGUMENT_ALIAS_AUDIT','PARTIAL_OVERLAY_CALLEE_SHARED_POINTER_MMIO_AUDIT'),
('Positive control verifies detection of the known handshake clear only.','Positive control detects the known doorbell zero store. Pointer candidates do not establish controller semantics or persistence.')
]
old='exec(compile(engine,str(source)+"[overlay-callees]", "exec"),globals())'
patch="\nfor old,new in "+repr(changes)+":\n assert engine.count(old)==1,(old,engine.count(old))\n engine=engine.replace(old,new)\n"+old
assert wrapper.count(old)==1
wrapper=wrapper.replace(old,patch)
exec(compile(wrapper,str(setup)+'[shared-mmio]','exec'),globals())
