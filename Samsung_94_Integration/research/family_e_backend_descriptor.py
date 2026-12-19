"""Execute real RPMB context initializer and save descriptor builders; no USB.
Synthetic allocator output is supplied as a builder input, not as a call stub.
"""
from pathlib import Path
import json,hashlib,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
rows=[]
for ident,init,builder in [("019",0x2f0c,0xbea0),("058",0x2c70,0xd0ee)]:
 row=next(r for r in cat["images"] if r["id"]==ident)
 b=(BASE/row["file"]).read_bytes();assert hashlib.sha256(b).hexdigest()==row["sha256"]
 plan=json.loads((BASE/"research/family_e"/(ident+".json")).read_text())
 ptr=int(plan["context_pointer_literal"],16)
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0,b)
 u.mem_map(0x30000000,0x20000)
 stop=0xf0000;sp=0x3001f000
 def invoke(at,regs):
  u.reg_write(UC_ARM_REG_SP,sp);u.reg_write(UC_ARM_REG_LR,stop|1)
  for reg,val in regs:u.reg_write(reg,val)
  u.emu_start(at|1,stop,count=10000)
  assert u.reg_read(UC_ARM_REG_PC)==stop,hex(u.reg_read(UC_ARM_REG_PC))
 invoke(init,[(UC_ARM_REG_R0,ptr)])
 ctx=struct.unpack("<I",u.mem_read(ptr,4))[0];assert ctx==0x60f5c
 # Execute the patched setter at the context address written by real initialization.
 for edit in plan["patches"]:
  at=int(edit["offset"],16);old=bytes.fromhex(edit["old"])
  assert b[at:at+len(old)]==old
  u.mem_write(at,bytes.fromhex(edit["new"]))
 u.mem_write(ctx,struct.pack("<I",1)+bytes([0xa5])*32+struct.pack("<I",37)+bytes(0x60))
 save=int(plan["save_call_file_offset"],16);reached=[]
 def at_save(uc,at,size,user):
  if at==save:reached.append(at);uc.emu_stop()
 hook=u.hook_add(UC_HOOK_CODE,at_save)
 u.reg_write(UC_ARM_REG_SP,sp);u.reg_write(UC_ARM_REG_LR,stop|1)
 u.emu_start(int(plan["setter_file_offset"],16)|1,stop,count=1000)
 u.hook_del(hook)
 assert reached==[save]
 assert bytes(u.mem_read(ctx,0x28))==bytes(0x28)
 descriptor=0x30001000;requests=0x30002000;source=0x60000
 # Two request records matching the backend shape for zero page/block indices.
 request=struct.pack("<I4B",0x04000000,0,8,0,0)*2
 u.mem_write(requests,request)
 u.mem_write(sp,struct.pack("<III",requests,source,2))
 invoke(builder,[(UC_ARM_REG_R0,descriptor),(UC_ARM_REG_R1,0),(UC_ARM_REG_R2,4),(UC_ARM_REG_R3,0x394)])
 words=list(struct.unpack("<16I",u.mem_read(descriptor,64)))
 sources=words[6:8]
 assert sources==[source,source+0x2000],sources
 assert struct.unpack("<I",u.mem_read(descriptor+4,4))[0]==4
 assert source<=ctx and ctx+0x28<=source+0x2000
 rows.append(dict(id=ident,source_sha256=row["sha256"],initializer=hex(init),context_pointer=hex(ptr),initialized_context=hex(ctx),builder=hex(builder),request_count=2,request_units=8,source_advance_shift=10,data_sources=[hex(x) for x in sources],context_in_first_source_span=True,patched_setter_executed=True,setter_stopped_at_save_call=True,cleared_context_bytes=0x28,descriptor_words=[hex(x) for x in words],status="PASS",helper_stubs=False,persistence_verified=False))
report=dict(images=rows,limits=["Builder inputs are synthetic; allocation, backend entry, controller submission and cold reload are not executed.","The 0x394 argument is a command field; it is not treated as a byte length.","Source span uses the builder-observed advance of units << 10; physical transfer semantics remain unverified."])
(BASE/"research/family_e_backend_descriptor.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report,indent=2))
