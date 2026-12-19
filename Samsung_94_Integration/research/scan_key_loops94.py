"""Find bounded eight-word XOR/store loops beyond the original fixed signatures."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
BASE=Path(__file__).resolve().parents[1];CS=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"));rows=[]
for r in cat["images"]:
 b=(BASE/r["file"]).read_bytes();assert hashlib.sha256(b).hexdigest()==r["sha256"];hits=[]
 for at in range(4,len(b)-4,2):
  cmp,br=struct.unpack_from("<HH",b,at)
  if cmp&0xf8ff!=0x2808 or br&0xff00 not in (0xd100,0xd300):continue
  d=br&255;target=at+6+2*(d-256 if d&128 else d)
  if not max(0,at-48)<=target<at:continue
  ins=list(CS.disasm(b[target:at+4],target))
  if not ins or ins[-1].address!=at+2:continue
  if not any(i.mnemonic in ("eor","eors","eor.w") for i in ins):continue
  if not any(i.mnemonic.startswith(("str","stm")) for i in ins):continue
  hits.append(dict(loop=hex(target),compare=hex(at),instructions=[f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}" for i in ins]))
 rows.append(dict(id=r["id"],label=r["label"],sha256=r["sha256"],known_handler=bool(r.get("rpmb_ram_evidence")),candidates=hits))
result=dict(images=rows,limitations=["Eight-word XOR/store shape is a candidate only; callers, request type, key context and save target must be established."])
(BASE/"research/key_loop_candidates94.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
for r in rows:
 if r["candidates"]:print(r["id"],"known",r["known_handler"],"loops",[x["loop"] for x in r["candidates"]])
print("Images with new shape candidates",sum(bool(r["candidates"]) and not r["known_handler"] for r in rows))
