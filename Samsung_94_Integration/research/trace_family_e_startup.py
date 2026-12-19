"""Trace vector-entry startup for three backend representatives; no peripheral stubs."""
from pathlib import Path
from collections import deque
import json,hashlib,struct
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"));rows=[]
for ident,ptr in [("019",0x6a984),("037",0x67a60),("058",0x6a984)]:
 row=next(r for r in cat["images"] if r["id"]==ident);b=(BASE/row["file"]).read_bytes()
 assert hashlib.sha256(b).hexdigest()==row["sha256"]
 sp,entry=struct.unpack_from("<II",b);assert entry==0x40181
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0x40000,0x40000);u.mem_write(0x40000,b)
 u.mem_map(0x20000000,0x80000)
 u.reg_write(UC_ARM_REG_SP,sp)
 recent=deque(maxlen=16);invalid=[];steps=[0]
 def code(uc,at,size,user):steps[0]+=1;recent.append(hex(at))
 def bad(uc,access,at,size,value,user):
  invalid.append(dict(pc=hex(uc.reg_read(UC_ARM_REG_PC)),address=hex(at),size=size,access=access));return False
 u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,bad)
 error=None
 try:u.emu_start(entry,0x80000,count=50000)
 except UcError as exc:error=str(exc)
 rows.append(dict(id=ident,source_sha256=row["sha256"],candidate_load_base="0x40000",entry=hex(entry),steps=steps[0],pc=hex(u.reg_read(UC_ARM_REG_PC)),invalid=invalid,error=error,recent=list(recent),inspected_pointer=hex(ptr),pointer_value=hex(struct.unpack("<I",u.mem_read(ptr,4))[0]),startup_complete=False))
report=dict(images=rows,limits=["Vector-derived base; code/data overlap and scatter placement remain under investigation.","RAM defaults to zero. No controller or interrupt responses are injected.","Inspected pointer for 037 is a provisional comparison address, not a verified controller pointer."])
(BASE/"research/family_e_startup.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report,indent=2))
