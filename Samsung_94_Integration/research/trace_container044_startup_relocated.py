"""Native boot reset/startup and source-buffer boundaries; original 044 only."""
from pathlib import Path
import json,hashlib,struct,collections
from unicorn import *
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
out=Path(__file__).with_suffix(".json");assert not out.exists()
r=next(x for x in json.loads((ROOT/"catalog.json").read_text())["images"] if x["id"]=="044")
b=(ROOT/r["file"]).read_bytes();assert hashlib.sha256(b).hexdigest()==r["sha256"]
def fresh():
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
 u.mem_map(0,0x8000);u.mem_write(0,b[0x2000:0x7800]);u.mem_protect(0,0x8000,UC_PROT_READ|UC_PROT_EXEC)
 u.mem_map(0x20000000,0x80000);u.mem_write(0x20000000,b"\xa5"*0x80000)
 u.reg_write(UC_ARM_REG_SP,struct.unpack_from("<I",b,0x2000)[0])
 return u
def run(u,entry,stop=None):
 tail=collections.deque(maxlen=16);events=[];n=0
 def code(uc,a,size,data):
  nonlocal n
  n+=1;tail.append(hex(a))
  if a==stop:events.append({"kind":"requested_boundary","pc":hex(a)});uc.emu_stop()
  elif 0x20000000<=a and a+size<=0x20002164:
   expected=b[0x5168+a-0x20000000:0x5168+a-0x20000000+size]
   assert bytes(uc.mem_read(a,size))==expected, (hex(a),"RAM code differs from native copy source")
  elif not (0<=a and a+size<=0x5800):
   events.append({"kind":"outside_boot","pc":hex(a)});uc.emu_stop()
 def invalid(uc,access,address,size,value,data):
  events.append({"kind":"unmodeled_access","pc":hex(uc.reg_read(UC_ARM_REG_PC)),"address":hex(address),"size":size,"access":access});return False
 h=u.hook_add(UC_HOOK_CODE,code);j=u.hook_add(UC_HOOK_MEM_INVALID,invalid);error=None
 try:u.emu_start(entry|1,0x30000,count=100000)
 except UcError as e:error=str(e)
 u.hook_del(h);u.hook_del(j)
 return {"entry":hex(entry),"pc":hex(u.reg_read(UC_ARM_REG_PC)),"instructions":n,"events":events,"error":error,"tail":list(tail)}
u=fresh();reset=run(u,0x140,0x1fc)
assert reset["pc"]=="0x1fc" and reset["error"] is None
snap={hex(a):bytes(u.mem_read(a,n)).hex() for a,n in [(0x20013c0c,0xa8),(0x20014790,0x60)]}
assert all(not any(bytes.fromhex(v)) for v in snap.values())
u.mem_map(0x40000000,0x20000,UC_PROT_WRITE)
startup=run(u,0x1fc)
copies=[]
for entry,source,size,destination in [(0x4c28,0x41180000,0xa8,0x20013c0c),(0x4c32,0x41181000,0x338,0x20013cb4)]:
 u=fresh();u.reg_write(UC_ARM_REG_SP,0x2007f000);u.reg_write(UC_ARM_REG_LR,0x30001);u.reg_write(UC_ARM_REG_R0,source)
 case=run(u,entry)
 assert case["events"] and case["events"][-1]["address"]==hex(source)
 case.update({"source":hex(source),"destination":hex(destination),"copy_bytes":size,"source_supplied":False});copies.append(case)
report={"id":"044","source_sha256":r["sha256"],"case_count":4,"reset":reset,"after_reset":snap,"startup":startup,"native_copy_boundaries":copies,"source_provenance":{"first_copy_caller":"boot 0x4eb6 -> 0x4eb8 -> 0x4c28","second_copy_caller":"boot 0x4ebc -> 0x4ebe -> 0x4c32","context_getter":"OV04 0x1e770 reads context+0x1c and +0x20, returns their sum","controller_buffer_alias":"boot 0xd24 sets slot buffers 0x41180000+0x180*slot; copying a file header here is not established","source_header_equivalence_proven":False},"limitations":["Boot bytes file0x2000..0x7800 explicitly staged; storage placement is not executed.","RAM starts poisoned; original reset clears both contexts. No ready geometry is present after scatter.","Startup variant accepts register writes into write-only backing storage; MMIO reads are forbidden. No peripheral response, read value or completion is supplied; this diagnoses the first required input only.","Copy helpers entered separately with native caller source pointers; controller/source memory remains unmapped, no fabricated input.","Execution in RAM0x20000000..0x20002164 is permitted only when every instruction matches original file0x5168+offset; RAM bytes were copied by native startup, not staged separately.","No reference tail, controller completion, IRQ, storage write or cold reload result; this audit establishes input boundaries only."],"hardware_enabled":False,"persistence_verified":False}
out.write_text(json.dumps(report,indent=2)+"\n");print(json.dumps(report,indent=2))
