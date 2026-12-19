"""Bounded pointer propagation into callees; returns and device semantics unresolved."""
from pathlib import Path
import ast,hashlib
BASE=Path(__file__).resolve().parents[1]
source=BASE/"research/audit_handshake019_cfg.py"
indexed=BASE/"research/audit_handshake019_indexed.py"
engine=source.read_text(encoding="utf-8")
tree=ast.parse(indexed.read_text(encoding="utf-8"))
override=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="override" for t in n.targets))
override="from capstone import CS_MODE_MCLASS\ncs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);cs.detail=True\n"+override
changes=[
 ("handshake019_cfg_audit.json","handshake019_calls_audit.json"),
 ("cache={};hits={};seed_count=0;bounded=0",override+"\ncache={};hits={};seed_count=0;bounded=0;followed_calls=0;unresolved_calls=0;depth_limited=0"),
 ("work=[(seed,{},[])]","work=[(seed,{},[],0)]"),
 ("while work and states<128:","while work and states<512:"),
 ("pc,known,path=work.pop();key=(pc,tuple(sorted(known.items())))","pc,known,path,depth=work.pop();key=(pc,tuple(sorted(known.items())),depth)"),
 ("not seed-32<=pc<seed+256 or len(path)>=48","not 0x40000<=pc<0x40000+len(raw) or len(path)>=96"),
 ("if ins.group(CS_GRP_CALL) or ins.group(CS_GRP_RET):continue",
 """if ins.group(CS_GRP_CALL):
   if depth>=3:depth_limited+=1;continue
   callee=val(ops[-1],known) if ops else None
   if callee is None:unresolved_calls+=1;continue
   callee&=~1
   if 0x40000<=callee<0x40000+len(raw):
    followed_calls+=1;work.append((callee,known.copy(),path,depth+1))
   else:unresolved_calls+=1
   continue
  if ins.group(CS_GRP_RET):continue"""),
 ("work.append((ops[-1].imm,known.copy(),path))","work.append((ops[-1].imm,known.copy(),path,depth))"),
 ("work.append((pc+ins.size,known.copy(),path))","work.append((pc+ins.size,known.copy(),path,depth))"),
 ("work.append((pc+ins.size,known,path))","work.append((pc+ins.size,known,path,depth))"),
 ("PARTIAL_BOUNDED_CFG_ALIAS_AUDIT","PARTIAL_BOUNDED_CALLEE_ARGUMENT_ALIAS_AUDIT"),
 ("scenario_source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),","scenario_source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),engine_sha256="+repr(hashlib.sha256(source.read_bytes()).hexdigest())+",indexed_engine_sha256="+repr(hashlib.sha256(indexed.read_bytes()).hexdigest())+",followed_calls=followed_calls,unresolved_calls=unresolved_calls,depth_limited_calls=depth_limited,"),
 ("Each halfword literal-load seed is explored at most 128 states, 48 instructions per path, within seed-32..seed+256. Both conditional outcomes are followed without proving predicates.",
  "Each halfword literal-load seed is explored at most 512 states, 96 instructions per path, within the source image. Both conditional outcomes are followed without proving predicates."),
 ("Stops at calls/returns and unknown indirect jumps. Register-indexed addresses, external code and DMA remain unresolved.",
  "Follows direct calls and known register call targets, carrying known argument registers, at most three call levels. Stops at returns: no post-call continuation or stack reload dataflow is modeled. Constant register indexes and LSL/LSR/ASR are resolved; unknown indexes, writeback addressing, external code and DMA remain unresolved."),
 ("positive_control=True)))","positive_control=True,followed_calls=followed_calls,unresolved_calls=unresolved_calls,depth_limited_calls=depth_limited)))"),
]
for old,new in changes:
 assert engine.count(old)==1,(old,engine.count(old))
 engine=engine.replace(old,new)
exec(compile(engine,str(source)+"[callees]", "exec"),globals())
