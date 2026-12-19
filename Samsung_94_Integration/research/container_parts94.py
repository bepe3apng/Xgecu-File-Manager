"""Validate candidate container part records against bytes; no runtime-map inference."""
from pathlib import Path
import json,hashlib,struct
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
rows=[]
for row in cat["images"]:
 raw=(BASE/row["file"]).read_bytes()
 assert hashlib.sha256(raw).hexdigest()==row["sha256"]
 if raw[:4]!=bytes.fromhex("bebabeba"):continue
 count,total=struct.unpack_from("<II",raw,0x30)
 result=dict(id=row["id"],source_sha256=row["sha256"],part_count=count,total_slots=total,slot_bytes=0x3800,parts=[],runtime_map_verified=False)
 errors=[]
 if not 1<=count<=24 or 0x38+12*count>0x200:
  result.update(status="UNRESOLVED",reason="Unrecognized part table bounds");rows.append(result);continue
 first_record=struct.unpack_from("<I",raw,0x38)[0]
 slot_origin=first_record-1
 candidates=[s for s in (0x3800,0x1c00) if 0<total-slot_origin and (total-slot_origin)*s<=len(raw)<=(total-slot_origin)*s+64]
 if len(candidates)!=1:
  result.update(status="UNRESOLVED",reason="No unique slot size matching file extent");rows.append(result);continue
 slot_bytes=candidates[0]
 result.update(slot_bytes=slot_bytes,slot_origin=slot_origin)
 previous=first_record
 for i in range(count):
  first,slots,tail=struct.unpack_from("<III",raw,0x38+12*i)
  at=(first-slot_origin)*slot_bytes;size=(slots-1)*slot_bytes+tail
  if first!=previous or slots<1 or not 0<tail<=slot_bytes or at<0 or at+slots*slot_bytes>len(raw):
   errors.append(dict(part=i,first=first,slots=slots,tail=tail));break
  body=raw[at:at+size];pad=raw[at+size:at+slots*slot_bytes]
  # Unused bytes can hold container metadata or opaque transformed data.
  # Record them exactly; zero padding is not a format invariant.
  result["parts"].append(dict(index=i,first_slot_number=first,slots=slots,last_slot_used=tail,file_offset=hex(at),bytes=size,sha256=hashlib.sha256(body).hexdigest(),prefix=body[:16].hex(),overlay_tag=body[:4].hex() if body[:3]==b"OVL" else None,padding_bytes=len(pad),padding_zero=not any(pad)))
  previous=first+slots
 if (total-slot_origin)*slot_bytes>len(raw) or (total-slot_origin)*slot_bytes+64<len(raw):errors.append(dict(reason="total slot count does not match file extent"))
 result.update(status="PASS" if not errors else "UNRESOLVED",errors=errors)
 rows.append(result)
report=dict(summary=dict(containers=len(rows),validated_tables=sum(r["status"]=="PASS" for r in rows),hardware_operations=False),images=rows,limits=["Table boundaries and slot numbering are inferred from file extents; loader consumption is not executed. Unused slot bytes are recorded and may be nonzero.","Part source locations do not establish execution destinations, overlay switching, checksums or decryption.","High-entropy part contents remain opaque even when their boundaries validate."])
(BASE/"research/container_parts94.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report["summary"]))
for r in rows:print(r["id"],r["status"],[(p["file_offset"],hex(p["bytes"])) for p in r["parts"]],r.get("errors",[]))
