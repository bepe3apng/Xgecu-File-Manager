"""Offline bounded host CFG from documented Repair entry; preserve prior evidence."""
from pathlib import Path
import hashlib,json,collections
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_RET
from capstone.x86 import X86_OP_IMM
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix(".json");assert not OUT.exists()
CAP=ROOT.parent/"reverse/samsung_fw_research/runtime_14040_1793978164495631100"
meta=json.loads((CAP/"sections.json").read_text(encoding="utf-8"))
d=(CAP/"text.bin").read_bytes();row=next(x for x in meta["sections"] if x["section"]==".text")
assert hashlib.sha256(d).hexdigest()==row["sha256"]
BASE=int(row["va"],16);lo,hi=0x885f32,0x88c0a0
cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.detail=True
pending=[lo];seen={};edges=[];outside=[];bad=[]
while pending:
 pc=pending.pop()
 while lo<=pc<hi and pc not in seen:
  ins=next(cs.disasm(d[pc-BASE:pc-BASE+15],pc,count=1),None)
  if ins is None:bad.append(hex(pc));break
  seen[pc]=ins;after=pc+ins.size
  if ins.group(CS_GRP_RET) or ins.mnemonic in ("ud2","int3"):break
  if ins.group(CS_GRP_JUMP):
   target=ins.operands[0].imm if ins.operands and ins.operands[0].type==X86_OP_IMM else None
   edges.append([hex(pc),hex(target) if target is not None else ins.op_str])
   if target is not None:
    if lo<=target<hi:pending.append(target)
    else:outside.append([hex(pc),hex(target)])
   if ins.mnemonic=="jmp":break
  pc=after
assert lo in seen
interesting=[]
for a,i in sorted(seen.items()):
 if 0x887350<=a<0x8874ba or 0x887560<=a<0x887760 or any(s in i.op_str for s in ("0x26c6f4d","0xbabebabe","0x30544356","0x41180000","0x41181000")):
  interesting.append({"address":hex(a),"bytes":i.bytes.hex(),"mnemonic":i.mnemonic,"operands":i.op_str})
report={"source":str(CAP),"source_sha256":row["sha256"],"entry":hex(lo),"bounds":[hex(lo),hex(hi)],"decoded_instructions":len(seen),"decode_failures":bad,"outside_jumps":outside,"interesting_instructions":interesting,"limitations":["Static CFG; conditional branches explored in both directions, reachability conditions not solved.","Calls recorded as instructions, callees not executed or assumed successful.","No host-to-controller buffer provenance, persistent write or cold reload established."],"hardware_enabled":False,"persistence_verified":False}
OUT.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps({"instructions":len(seen),"decode_failures":bad,"outside_jumps":outside,"listing":interesting},indent=2))
