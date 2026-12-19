"""Execute the actual inner-image scatter loader, stopping before application startup.
No firmware patches, USB imports, peripheral models or helper substitutions.
"""
from pathlib import Path
import json,hashlib,struct
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import UC_ARM_REG_SP,UC_ARM_REG_PC
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
rows=[]
for row in cat["images"]:
 raw=(BASE/row["file"]).read_bytes()
 assert hashlib.sha256(raw).hexdigest()==row["sha256"]
 if raw[:4]!=bytes.fromhex("bebabeba") or raw[0x3804:0x3808]!=struct.pack("<I",0x40181):continue
 image=raw[0x3800:];load=0x40000;delta=load-0x3800
 # Require the observed startup loop and relative table literals.
 if image[0x188:0x18a]!=bytes.fromhex("0aa0"):continue
 table_lo,table_hi=struct.unpack_from("<II",image,0x1b4)
 lo,hi=0x401b4+table_lo,0x401b4+table_hi
 if not load<=lo<=hi<=load+len(image) or (hi-lo)%16:continue
 entries=[]
 for addr in range(lo,hi,16):
  src,dst,size,helper=struct.unpack_from("<4I",image,addr-load)
  entries.append(dict(source=hex(src),destination=hex(dst),bytes=size,helper=hex(helper)))
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(load,0xc0000);u.mem_write(load,image)
 u.reg_write(UC_ARM_REG_SP,struct.unpack_from("<I",image)[0]);writes=[];bad=[];steps=[0];visited=[]
 def code(uc,at,size,user):
  steps[0]+=1
  if at==0x4025c:uc.emu_stop()
  if at in [int(e["helper"],16) for e in entries] and at not in visited:visited.append(at)
 def write(uc,access,at,size,value,user):
  if not any(int(e["destination"],16)<=at and at+size<=int(e["destination"],16)+e["bytes"] for e in entries):
   bad.append(dict(kind="write_outside_scatter_destinations",address=hex(at),size=size));uc.emu_stop()
  writes.append((at,size))
 def invalid(uc,access,at,size,value,user):
  bad.append(dict(kind="unmapped_access",address=hex(at),size=size));return False
 # Unicorn memory-write hooks change this Thumb IT/STM loop execution.
 # Compare final memory instead; do not attach the unreliable write observer.
 before=bytes(u.mem_read(load,0xc0000))
 u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
 error=None
 try:u.emu_start(0x40189,0x4025c,count=200000)
 except UcError as exc:error=str(exc)
 after=bytes(u.mem_read(load,0xc0000))
 allowed=[(int(e["destination"],16),int(e["destination"],16)+e["bytes"]) for e in entries]
 changed=[load+i for i,(x,y) in enumerate(zip(before,after)) if x!=y]
 outside=[at for at in changed if not any(lo<=at<hi for lo,hi in allowed)]
 if outside:bad.append(dict(kind="final_change_outside_scatter_destinations",first=hex(outside[0]),count=len(outside)))
 completed=u.reg_read(UC_ARM_REG_PC)==0x4025c and not bad and error is None
 destinations=[]
 for e in entries:
  data=bytes(u.mem_read(int(e["destination"],16),e["bytes"]))
  helper=int(e["helper"],16)
  if helper==0x40218:
   source=int(e["source"],16)-load
   assert data==before[source:source+e["bytes"]],("copy mismatch",row["id"])
  if helper==0x40234:assert data==bytes(e["bytes"]),("zero mismatch",row["id"])
  destinations.append(dict(**e,result_sha256=hashlib.sha256(data).hexdigest(),nonzero_bytes=sum(v!=0 for v in data)))
 rows.append(dict(id=row["id"],source_sha256=row["sha256"],inner_file_offset="0x3800",candidate_load_base=hex(load),scatter_table=[hex(lo),hex(hi)],entries=destinations,status="PASS" if completed else "BLOCKED",steps=steps[0],changed_bytes=len(changed),memory_write_hook_enabled=False,final_changes_confined_to_destinations=not outside,helper_entries=[hex(a) for a in visited],error=error,invalid=bad,final_pc=hex(u.reg_read(UC_ARM_REG_PC))))
summary=dict(images=len(rows),passed=sum(r["status"]=="PASS" for r in rows),hardware_operations=False,full_runtime_map_verified=False)
report=dict(summary=summary,images=rows,limits=["Only the inner startup scatter loader executes; application startup, overlays and command dispatch remain unverified.","The contiguous inner image mapping is a candidate; this does not resolve missing CID copy code or prove persistent storage."])
(BASE/"research/container_startup.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(summary))
for r in rows:print(r["id"],r["status"],r["steps"],r["error"],r["invalid"][:2])
