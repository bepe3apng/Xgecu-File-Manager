"""Expose unresolved/depth-limited call sites in runtime OVLY alias search."""
from pathlib import Path
import ast
BASE=Path(__file__).resolve().parents[1]
setup=BASE/'research/audit_handshake019_overlay.py'
tree=ast.parse(setup.read_text(encoding='utf-8'))
assert ast.unparse(tree.body[-1]).startswith('exec(')
exec(compile(ast.Module(body=tree.body[:-1],type_ignores=[]),str(setup)+'[prepare]','exec'),globals())
wrapper=wrapper.replace('handshake019_overlay_audit.json','handshake019_call_targets.json')
changes=[
 ('cache={};hits={};seed_count=0;bounded=0;followed_calls=0;unresolved_calls=0;depth_limited=0','unresolved_sites={};depth_sites={};cache={};hits={};seed_count=0;bounded=0;followed_calls=0;unresolved_calls=0;depth_limited=0'),
 ('if depth>=3:depth_limited+=1;continue',"if depth>=3:\n    depth_limited+=1\n    depth_sites[pc]=dict(pc=hex(pc),instruction=ins.mnemonic+' '+ins.op_str,seed=hex(seed),path=path)\n    continue"),
 ('if callee is None:unresolved_calls+=1;continue',"if callee is None:\n    unresolved_calls+=1\n    unresolved_sites[pc]=dict(pc=hex(pc),instruction=ins.mnemonic+' '+ins.op_str,reason='unknown_register_target',seed=hex(seed),known={cs.reg_name(k):hex(v) for k,v in known.items()},path=path)\n    continue"),
 ('else:unresolved_calls+=1',"else:\n    unresolved_calls+=1\n    unresolved_sites[pc]=dict(pc=hex(pc),instruction=ins.mnemonic+' '+ins.op_str,reason='outside_runtime_image',target=hex(callee),seed=hex(seed),path=path)"),
 ("report=dict(runtime_sha256=","report=dict(unresolved_sites=list(unresolved_sites.values()),depth_limited_sites=list(depth_sites.values()),runtime_sha256="),
 ('PARTIAL_BOUNDED_CALLEE_ARGUMENT_ALIAS_AUDIT','PARTIAL_OVERLAY_UNRESOLVED_CALL_TARGET_AUDIT'),
 ('positive_control=True,followed_calls=followed_calls','unresolved_sites=[{k:v for k,v in s.items() if k!=\'path\'} for s in unresolved_sites.values()],depth_site_count=len(depth_sites),positive_control=True,followed_calls=followed_calls')
]
old='exec(compile(engine,str(source)+"[overlay-callees]", "exec"),globals())'
patch="\nfor old,new in "+repr(changes)+":\n assert engine.count(old)==1,(old,engine.count(old))\n engine=engine.replace(old,new)\n"+old
assert wrapper.count(old)==1
wrapper=wrapper.replace(old,patch)
exec(compile(wrapper,str(setup)+'[call-targets]','exec'),globals())
