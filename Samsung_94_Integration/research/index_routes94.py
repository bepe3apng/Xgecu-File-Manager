"""Inventory literal-load evidence for all 94 images; does not infer code from strings alone."""
from pathlib import Path
import collections,hashlib,json,math,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
BASE=Path(__file__).resolve().parents[1]
CS=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
TARGETS={0xefac62ec:"vendor_entry",0x00cced82:"cid_unlock"}
def entropy(b):
 n=len(b)
 return -sum((v/n)*math.log2(v/n) for v in collections.Counter(b).values()) if n else 0
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"));rows=[]
for r in cat["images"]:
 b=(BASE/r["file"]).read_bytes();assert hashlib.sha256(b).hexdigest()==r["sha256"]
 targets={}
 for value,name in TARGETS.items():
  sig=struct.pack("<I",value);at=b.find(sig)
  while at>=0:targets[at]=name;at=b.find(sig,at+1)
 refs=[]
 for at in range(0,len(b)-4,2):
  word=int.from_bytes(b[at:at+2],"little");literal=None
  if word&0xf800==0x4800:literal=((at+4)&~3)+(word&255)*4
  elif word in (0xf8df,0xf85f):
   second=int.from_bytes(b[at+2:at+4],"little");literal=((at+4)&~3)+(1 if word==0xf8df else -1)*(second&0xfff)
  if literal not in targets:continue
  window=list(CS.disasm(b[at:min(len(b),at+80)],at))
  refs.append(dict(load=hex(at),literal=hex(literal),kind=targets[literal],listing=[dict(offset=hex(i.address),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str) for i in window]))
 evidence=r.get("rpmb_ram_evidence") or {}
 row=dict(id=r["id"],label=r["label"],sha256=r["sha256"],format_marker=r["format_marker"],bytes=len(b),header=b[:32].hex(),
  entropy_first64k=round(entropy(b[:65536]),4),entropy_payload=round(entropy(b[256:r["comparison_payload_bytes"]]),4),
  literal_occurrences=[dict(offset=hex(at),kind=name) for at,name in sorted(targets.items())],literal_load_candidates=refs,
  rpmb_handler=evidence.get("handler_start"),rpmb_save_call=evidence.get("save_call"),
  limits=["Instruction decoding and constant matches are candidate references, not proof of reachable code.","Container transformation, execution mapping and command dispatch must be independently confirmed."])
 rows.append(row)
 out=BASE/"research/routes94";out.mkdir(parents=True,exist_ok=True)
 (out/(r["id"]+".json")).write_text(json.dumps(row,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
summary=dict(images=len(rows),with_literal_load_candidates=sum(bool(r["literal_load_candidates"]) for r in rows),with_known_rpmb_handler=sum(bool(r["rpmb_handler"]) for r in rows),hardware_operations=False)
(BASE/"research/routes94_index.json").write_text(json.dumps(dict(summary=summary,images=[{k:r[k] for k in ("id","label","format_marker","entropy_payload","rpmb_handler")} for r in rows]),ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
print(json.dumps(summary))
print("High entropy payloads:",[(r["id"],r["entropy_payload"]) for r in rows if r["entropy_payload"]>7.9])
