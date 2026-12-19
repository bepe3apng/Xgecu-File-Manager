"""Strict reversible 528-byte page extraction. Originals are never changed."""
from pathlib import Path
import json,hashlib
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"));rows=[]
out=BASE/"research/normalized_pages";out.mkdir(exist_ok=True)
for r in cat["images"]:
 raw=(BASE/r["file"]).read_bytes()
 assert hashlib.sha256(raw).hexdigest()==r["sha256"]
 if len(raw)%528:continue
 pages=[raw[at:at+528] for at in range(0,len(raw),528)]
 spare=pages[0][512:]
 if spare[:3]!=bytes.fromhex("150100") or not all(32<=v<127 for v in spare[3:9]):continue
 if not all(page[512:]==spare for page in pages):continue
 data=b"".join(page[:512] for page in pages)
 rebuilt=b"".join(data[at:at+512]+spare for at in range(0,len(data),512))
 assert rebuilt==raw
 target=out/(r["id"]+".data512.bin")
 if target.exists():assert target.read_bytes()==data
 else:target.write_bytes(data)
 rows.append(dict(id=r["id"],source_sha256=r["sha256"],data_sha256=hashlib.sha256(data).hexdigest(),
  source_bytes=len(raw),data_bytes=len(data),pages=len(pages),spare_hex=spare.hex(),
  artifact=str(target.relative_to(BASE)),reconstruction="PASS",
  file_to_data_formula="(file_offset // 528)*512 + (file_offset % 528), only when remainder <512",
  data_to_file_formula="(data_offset // 512)*528 + (data_offset % 512)",
  load_profile_verified=False))
(out/"manifest.json").write_text(json.dumps(dict(images=rows,hardware_operations=False),indent=2)+"\n",encoding="utf-8")
print(json.dumps(rows,indent=2))
