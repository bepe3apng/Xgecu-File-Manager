"""Recover candidate function entries by CFG reachability to exact string xrefs."""
from pathlib import Path
import json,hashlib
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_RET
from capstone.x86_const import X86_OP_IMM
SRC=Path(r"F:\XGecu_prog\reverse\samsung_fw_research\runtime_14040_1793978164495631100")
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
meta=json.loads((SRC/'sections.json').read_text());b=(SRC/'text.bin').read_bytes()
sha=hashlib.sha256(b).hexdigest();assert sha==next(s['sha256'] for s in meta['sections'] if s['section']=='.text')
BASE=0x401000;md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
def walk(entry,hi):
 todo=[entry];seen={};edges=[];bad=[];outside=[];overlaps=[]
 while todo and len(seen)<20000:
  pc=todo.pop()
  if pc in seen:continue
  if not entry<=pc<hi:outside.append(hex(pc));continue
  i=next(md.disasm(b[pc-BASE:pc-BASE+15],pc,count=1),None)
  if i is None:bad.append(hex(pc));continue
  seen[pc]=i
  if i.group(CS_GRP_RET) or i.mnemonic in ('ud2','int3'):continue
  if i.group(CS_GRP_JUMP):
   dst=i.operands[0].imm if i.operands and i.operands[0].type==X86_OP_IMM else None
   edges.append([hex(pc),hex(dst) if dst is not None else i.op_str])
   if dst is not None:todo.append(dst)
   if i.mnemonic=='jmp':continue
  todo.append(pc+i.size)
 last=None
 for pc,i in sorted(seen.items()):
  if last and pc<last:overlaps.append(hex(pc))
  last=pc+i.size
 return seen,dict(edges=edges,decode_failures=bad,outside=outside,overlaps=overlaps,pending=len(todo))
rows=[]
for target in (0x8620bf,0x866122,0x88a4a1):
 candidates=[]
 if target==0x88a4a1:candidates=[0x885f32]
 else:
  start=max(0,target-BASE-0x10000);stop=target-BASE
  at=b.find(bytes.fromhex('5589e5'),start,stop)
  while at>=0:
   candidates.append(BASE+at);at=b.find(bytes.fromhex('5589e5'),at+1,stop)
  candidates=list(reversed(candidates))[:24]
 attempts=[];found=None
 for entry in candidates:
  seen,stats=walk(entry,0x88c0a0 if target==0x88a4a1 else target+0x8000)
  reaches=target in seen
  attempts.append(dict(entry=hex(entry),instructions=len(seen),reaches_target=reaches,**stats))
  if reaches and not stats['overlaps'] and not stats['decode_failures']:
   listing=[dict(pc=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for pc,i in sorted(seen.items())]
   windows=[x for x in listing if target-0x100<=int(x['pc'],16)<target+0x220]
   found=dict(entry=hex(entry),instructions=listing,target_window=windows,**stats);break
 rows.append(dict(target=hex(target),attempts=attempts,selected=found))
report=dict(source_sha256=sha,script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),routes=rows,limits=['Prologue and branch-reachability checks identify candidate function boundaries, not runtime readiness.','Conditional branches explored both ways. Callees and device operations not executed.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
for r in rows:
 print('TARGET',r['target'],'ATTEMPTS',[(x['entry'],x['instructions'],x['reaches_target']) for x in r['attempts']])
 if r['selected']:
  s=r['selected'];print('ENTRY',s['entry'],'COUNT',len(s['instructions']),'OUTSIDE',s['outside'])
  for i in s['target_window']:print(i['pc'],i['mnemonic'],i['operands'])
