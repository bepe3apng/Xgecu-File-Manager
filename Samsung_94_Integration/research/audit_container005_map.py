"""Audit candidate 005 map without firmware edits or peripheral completion stubs."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UcError
from unicorn.arm_const import UC_ARM_REG_SP,UC_ARM_REG_PC
BASE=Path(__file__).resolve().parents[1]
OUTPUT=BASE/"research/container005_map_audit.json"
assert not OUTPUT.exists(),"Preserve existing audit before rerunning"
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
row=next(r for r in cat["images"] if r["id"]=="005")
raw=(BASE/row["file"]).read_bytes()
assert hashlib.sha256(raw).hexdigest()==row["sha256"]
parts_report=json.loads((BASE/"research/container_parts94.json").read_text())
parts=next(r for r in parts_report["images"] if r["id"]=="005")
assert parts["source_sha256"]==row["sha256"]
selector=json.loads((BASE/"research/container_selectors_runtime.json").read_text())
selection=next(r for r in selector["images"] if r["id"]=="005")
assert selection["source_sha256"]==row["sha256"]
def body(index):
 part=parts["parts"][index];at=int(part["file_offset"],16)
 data=raw[at:at+part["bytes"]]
 assert hashlib.sha256(data).hexdigest()==part["sha256"]
 return data
boot=body(0);main=body(1);part2=body(2)
main_base=int(selection["selections"][0]["selected_destination"],16)
part2_base=int(selection["selections"][1]["selected_destination"],16)
assert (main_base,part2_base)==(0x41410,0x5a5f0)
# Separate implementation of the original 0x401bc byte-stream decoder.
def unpack(stream,size):
 out=bytearray();pos=0
 while len(out)<size:
  tag=stream[pos];pos+=1;literals=tag&7
  if literals==0:literals=stream[pos];pos+=1
  repeat=tag>>4
  if repeat==0:repeat=stream[pos];pos+=1
  assert literals>=1 and pos+literals-1<=len(stream)
  out.extend(stream[pos:pos+literals-1]);pos+=literals-1
  if tag&8:
   back=stream[pos];pos+=1;assert 0<back<=len(out)
   for _ in range(repeat+2):out.append(out[-back])
  else:out.extend(bytes(repeat))
  assert len(out)<=size
 return bytes(out),pos
plain,consumed=unpack(boot[0x3e44:],0x32c)
orders=[]
for order in ["boot_scatter_then_parts","parts_then_scatter"]:
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000)
 u.mem_write(0x40000,boot);u.reg_write(UC_ARM_REG_SP,0x75000)
 def stage():
  u.mem_write(main_base,main);u.mem_write(part2_base,part2)
 if order=="parts_then_scatter":stage()
 error=None
 try:u.emu_start(0x40189,0x4025c,count=200000)
 except UcError as exc:error=str(exc)
 if order=="boot_scatter_then_parts":stage()
 decoded=bytes(u.mem_read(0x66c00,0x32c))
 if order=="boot_scatter_then_parts":assert decoded==plain
 orders.append(dict(order=order,final_pc=hex(u.reg_read(UC_ARM_REG_PC)),error=error,cmd26=hex(struct.unpack_from("<I",decoded,4+26*4)[0]),table_sha256=hashlib.sha256(decoded).hexdigest(),matches_independent_boot_decode=decoded==plain))
assert orders[0]["cmd26"]=="0x5a967" and orders[1]["cmd26"]=="0x0"
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
# Halfword scans are a heuristic and can include data or instruction interiors.
starts=set()
for off in range(0,len(main)-3,2):
 inst=next(cs.disasm(main[off:off+4],main_base+off,count=1),None)
 if inst and inst.mnemonic.startswith("push"):starts.add(inst.address)
calls=[]
for off in range(0,len(part2)-3,2):
 inst=next(cs.disasm(part2[off:off+4],part2_base+off,count=1),None)
 if inst and inst.mnemonic in ("bl","b.w") and inst.op_str.startswith("#"):
  target=int(inst.op_str[1:],16)
  if main_base<=target<main_base+len(main):calls.append((inst.address,target))
scores=sorted([(sum(target+shift in starts for _,target in calls),shift) for shift in range(-512,514,2)],reverse=True)
assert scores[0][1]==0
sources=[]
for address,size in [(0x43a44,0x400),(0x43e44,0x15c)]:
 old=boot[address-0x40000:address-0x40000+size]
 new=main[address-main_base:address-main_base+size]
 sources.append(dict(address=hex(address),bytes=size,boot_sha256=hashlib.sha256(old).hexdigest(),main_sha256=hashlib.sha256(new).hexdigest(),equal=old==new))
report=dict(id="005",source_sha256=row["sha256"],status="PARTIAL_MAP_ORDER_AND_TABLE_AUDIT",independent_decode=dict(output_bytes=len(plain),consumed_bytes=consumed,sha256=hashlib.sha256(plain).hexdigest(),matches_unicorn=True,cmd26="0x5a967"),stage_orders=orders,overwritten_scatter_sources=sources,static_branch_heuristic=dict(candidate_calls=len(calls),search_shift_min=-512,search_shift_max=512,top_scores=[dict(push_matches=n,shift=s) for n,s in scores[:12]]),hardware_operations=False,firmware_modified=False,full_runtime_map_verified=False,persistence_verified=False,limits=["Both staging orders are prepared-memory experiments; neither executes storage loading.","Independent decoding confirms boot table bytes, not their suitability after main loading.","Halfword branch/prologue scores are a static heuristic and may include false instruction decodes; they do not prove the runtime map.","Loading main before boot scatter completes but decodes code bytes into the command table. Completion alone is not a valid startup criterion.","Loading main after boot scatter overwrites the boot selector and scatter sources. Actual boot-to-main transition and table replacement remain unresolved."])
OUTPUT.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(dict(output=str(OUTPUT),decode_matches=True,orders=orders,static_best=scores[0],full_runtime_map_verified=False)))
