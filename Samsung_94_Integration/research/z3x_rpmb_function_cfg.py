"""Bounded original x86 CFGs: follow branch edges, record but do not execute calls."""
from pathlib import Path
import json,hashlib
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_IMM
SRC=Path(r"F:\XGecu_prog\reverse\samsung_fw_research\runtime_14040_1793978164495631100")
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
b=(SRC/'text.bin').read_bytes();sha=hashlib.sha256(b).hexdigest()
assert sha=='dc3070591711f4786ff4d17191dea23ed7fed782632bcacec7f02437b128a51b'
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
def cfg(entry):
 todo=[entry];seen={};boundary=[];calls=[];fail=[]
 while todo and len(seen)<3000:
  pc=todo.pop()
  if pc in seen:continue
  if not entry<=pc<entry+0x3000:boundary.append(hex(pc));continue
  i=next(md.disasm(b[pc-0x401000:pc-0x401000+15],pc,count=1),None)
  if i is None:fail.append(hex(pc));continue
  seen[pc]=dict(pc=hex(pc),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
  direct=i.operands and i.operands[0].type==X86_OP_IMM
  if i.mnemonic.startswith('ret'):continue
  if i.mnemonic=='call':
   calls.append(dict(pc=hex(pc),target=hex(i.operands[0].imm) if direct else i.op_str))
  elif i.mnemonic.startswith('j') or i.mnemonic.startswith('loop'):
   if direct:todo.append(i.operands[0].imm)
   else:boundary.append(dict(pc=hex(pc),indirect=i.op_str))
   if i.mnemonic=='jmp':continue
  todo.append(pc+i.size)
 return dict(entry=hex(entry),instructions=[seen[k] for k in sorted(seen)],calls=calls,boundary=boundary,decode_failures=fail,pending=len(todo))
results=[cfg(e) for e in (0x7e114e,0x7e16cc,0x7e1ae4)]
report=dict(source_sha256=sha,script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),functions=results,limits=['Static CFGs follow direct branch edges only; callees and device responses are not executed.','Function entries supplied from original decoded prologues; no vendor reset or persistence established.'],persistence_verified=False,hardware_enabled=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
for r in results:
 print('FUNCTION',r['entry'],'instructions',len(r['instructions']),'calls',r['calls'],'boundary',r['boundary'],'fail',r['decode_failures'])
 for i in r['instructions']:
  if any(t in i['operands'] for t in ('0x1f','0x200','0x100','0x300','0x400','0x800','0x17','0x19','0x12')):print(i)
