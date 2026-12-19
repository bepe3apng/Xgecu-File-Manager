"""Execute container selectors for all non-boot parts with original header input."""
from pathlib import Path
import hashlib,json,re,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
part_report=json.loads((BASE/"research/container_parts94.json").read_text())
reference=next(r for r in cat["images"] if r["id"]=="005")
ref=(BASE/reference["file"]).read_bytes()
assert hashlib.sha256(ref).hexdigest()==reference["sha256"]
signature=ref[0x6f82:0x6f92]
rows=[]
for ident in ["005","020","043","050","072","073","077","078"]:
 row=next(r for r in cat["images"] if r["id"]==ident)
 raw=(BASE/row["file"]).read_bytes()
 assert hashlib.sha256(raw).hexdigest()==row["sha256"]
 record=next(r for r in part_report["images"] if r["id"]==ident)
 assert record["source_sha256"]==row["sha256"] and record["status"]=="PASS"
 parts=record["parts"];boot=parts[0];offset=int(boot["file_offset"],16)
 payload=raw[offset:offset+boot["bytes"]]
 hits=[m.start() for m in re.finditer(re.escape(signature),payload)]
 assert len(hits)==1
 entry=0x40000+hits[0];stop=entry+0x98
 selections=[]
 for part in parts[1:]:
  index=part["index"]
  u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000)
  u.mem_write(0x40000,payload);u.mem_map(0x30000000,0x20000)
  u.mem_write(0x30001000,raw[:0x100])
  for reg,val in [(UC_ARM_REG_R0,0x30001000),(UC_ARM_REG_R1,index),(UC_ARM_REG_R2,0),(UC_ARM_REG_R3,0),(UC_ARM_REG_SP,0x3001f000)]:u.reg_write(reg,val)
  u.emu_start(entry|1,stop,count=1000)
  assert u.reg_read(UC_ARM_REG_PC)==stop,(ident,index)
  assert u.reg_read(UC_ARM_REG_R4)==part["first_slot_number"]
  assert u.reg_read(UC_ARM_REG_R7)==part["first_slot_number"]+part["slots"]
  assert u.reg_read(UC_ARM_REG_SB)==part["last_slot_used"]
  off=int(part["file_offset"],16);data=raw[off:off+part["bytes"]]
  assert hashlib.sha256(data).hexdigest()==part["sha256"]
  selections.append(dict(index=index,file_offset=part["file_offset"],bytes=len(data),sha256=part["sha256"],selected_destination=hex(u.reg_read(UC_ARM_REG_R5)),overlay_tag=part["overlay_tag"]))
 if ident=="005":
  assert [int(s["selected_destination"],16) for s in selections[2:]]==[0x20010000,0x20038000,0x704c0]
 print(json.dumps(dict(id=ident,destinations=[s["selected_destination"] for s in selections])),flush=True)
 rows.append(dict(id=ident,source_sha256=row["sha256"],selector_entry=hex(entry),stop=hex(stop),status="PASS_SELECTOR_PREFIX",selections=selections))
report=dict(images=rows,selector_cases=sum(len(r["selections"]) for r in rows),hardware_operations=False,storage_read_executed=False,full_runtime_map_verified=False,limits=["Original container header supplied as synthetic descriptor input; only selector prefix to first loop test executes.","Selected destinations describe this loader stage. No storage read, ROM copy, later overlay relocation or full command dispatch is verified.","Index 0 is the boot part and is not accepted by this selector."])
output=BASE/"research/container_selectors_runtime.json"
assert not output.exists(),"Preserve previous report before replacement"
output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(dict(images=len(rows),selector_cases=report["selector_cases"],status="PASS_SELECTOR_PREFIX")))
