"""Execute complete recognized RPMB validators including the real bit31 helper.
Passive synthetic request/controller state; no transport stubs or USB.
"""
from pathlib import Path
import json,hashlib,struct,re
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_SP,UC_ARM_REG_PC,UC_ARM_REG_R0
BASE=Path(__file__).resolve().parents[1]
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
catalog=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
gates=json.loads((BASE/"research/family_e_key_gate.json").read_text())
validation=json.loads((BASE/"research/family_e_validation.json").read_text())
manifest=json.loads((BASE/"research/normalized_pages/manifest.json").read_text())
overlays=json.loads((BASE/"research/family_e_overlay.json").read_text())
overlays["images"]+=json.loads((BASE/"research/family_e_overlay038.json").read_text())["images"]
rows=[]
for gate in gates["images"]:
 row=next(r for r in catalog["images"] if r["id"]==gate["id"])
 raw=(BASE/row["file"]).read_bytes()
 assert hashlib.sha256(raw).hexdigest()==gate["source_sha256"]
 nm=next((r for r in manifest["images"] if r["id"]==row["id"]),None)
 b=(BASE/nm["artifact"]).read_bytes() if nm else raw
 assert hashlib.sha256(b).hexdigest()==gate["executed_image_sha256"]
 overlay=next((r for r in overlays["images"] if r["id"]==row["id"]),None)
 target=int(gate["transport_target"][1:],0)
 delta=int(overlay["runtime_address"],16)-int(overlay["file_offset"],16) if overlay else 0
 helper_file=target+delta-0x40000 if overlay else target
 if overlay:
  assert overlay["source_sha256"]==gate["source_sha256"]
  assert overlay["status"]=="PASS_STAGED_OVERLAY_MAPPING"
  ovfile=int(overlay["file_offset"],16);ovruntime=int(overlay["runtime_address"],16);ovlength=overlay["length"]
  assert hashlib.sha256(b[ovfile:ovfile+ovlength]).hexdigest()==overlay["payload_sha256"]
 if b[helper_file:helper_file+8]!=bytes.fromhex("0148806dc00f7047") or struct.unpack_from("<I",b,helper_file+8)[0]!=0x40000000:
  rows.append(dict(id=row["id"],status="BLOCKED",reason="Status helper runtime placement unresolved",target=hex(target)));continue
 v=next(r for r in validation["images"] if r["id"]==row["id"])
 entry=int(gate["entry"],16);tail=int(v["counter_tail"],16)
 ins=list(cs.disasm(b[entry:entry+8],entry))
 load=ins[2]
 m=re.fullmatch(r"r4, \[pc, #(0x[0-9a-f]+|\d+)\]",load.op_str)
 assert load.mnemonic=="ldr" and m
 frame=struct.unpack_from("<I",b,((load.address+4)&~3)+int(m[1],0))[0]
 ptr=int(gate["context_pointer"],16);ctx=0x30001000
 assert 0<=frame<=0xfffffe00 and 0<=ptr<=0xfffffffb
 patched=bytearray(b)
 edits=[gate["proposed_key_gate_patch"],v["proposed_counter_patch"]]
 for edit in edits:
  at=int(edit["offset"],16);old=bytes.fromhex(edit["old"])
  assert patched[at:at+len(old)]==old
  patched[at:at+len(old)]=bytes.fromhex(edit["new"])
 if overlay:
  assert ovfile<=entry<ovfile+ovlength and ovfile<=tail<ovfile+ovlength
  entry+=delta;tail+=delta;target=helper_file+0x40000
 tests=[]
 for changed in (False,True):
  image=bytes(patched) if changed else b
  if overlay:
   runtime=bytearray(0x100000)
   resident_end=min(ovruntime,0x60000)
   runtime[0x40000:resident_end]=image[:resident_end-0x40000]
   runtime[ovruntime:ovruntime+ovlength]=image[ovfile:ovfile+ovlength]
   image=bytes(runtime)
  for flag in (0,1):
   for mode in (1,0x80000000,0x80000001,0x80000002):
    for counter in (0,37):
     for bad in ((None,0xc3,0xe4,0x1e4,0x1f4,0x1f8,0x1fa,0x1fc)+( (0xc4,) if row['id']=='038' else () )):
      u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
      u.mem_map(0,0x100000);u.mem_write(0,image)
      u.mem_map(0x30000000,0x20000);u.mem_map(0x40000000,0x1000)
      pages={(frame&~0xfff),((frame+511)&~0xfff),(ptr&~0xfff),((ptr+3)&~0xfff)}
      for page in sorted(pages):
       if not (0<=page<0x100000 or 0x30000000<=page<0x30020000 or page==0x40000000):u.mem_map(page,0x1000)
      u.mem_write(ptr,struct.pack("<I",ctx))
      u.mem_write(ctx,struct.pack("<I",flag)+bytes(252))
      u.mem_write(ctx+0x24,struct.pack("<I",counter))
      u.mem_write(frame,bytes(512))
      if bad is not None:u.mem_write(frame+bad,b"\x01")
      u.mem_write(0x40000058,struct.pack("<I",mode))
      before_ctx=bytes(u.mem_read(ctx,256));before_frame=bytes(u.mem_read(frame,512))
      u.reg_write(UC_ARM_REG_SP,0x3001f000);done=[];entered=[]
      def hook(uc,at,size,user):
       if at==target:entered.append(at)
       if at==tail+8:
        done.append(uc.reg_read(UC_ARM_REG_R0));uc.emu_stop()
      u.hook_add(UC_HOOK_CODE,hook)
      u.emu_start(entry|1,0xffffe,count=12000)
      expected=int(not ((mode&0xffff)==1 and mode>>31==1 and (changed or flag==0) and (changed or counter==0) and (bad is None or (row["id"]=="038" and bad in (0xc3,0xc4)))))
      assert done==[expected],(row["id"],changed,flag,hex(mode),counter,bad,done,expected)
      assert bytes(u.mem_read(ctx,256))==before_ctx
      assert bytes(u.mem_read(frame,512))==before_frame
      assert bytes(u.mem_read(0x40000058,4))==struct.pack("<I",mode)
      tests.append(dict(patched=changed,key_present=flag,mode=hex(mode),counter=counter,bad_field=bad,result=done[0],actual_status_helper_calls=len(entered)))
 rows.append(dict(id=row["id"],source_sha256=row["sha256"],executed_image_sha256=gate["executed_image_sha256"],coordinate_space="runtime_staged_overlay" if overlay else gate["coordinate_space"],overlay_evidence=("family_e_overlay038.json" if row["id"]=="038" else "family_e_overlay.json") if overlay else None,status="PASS",entry=hex(entry),status_helper=hex(target),status_helper_meaning="bit31 of word at 0x40000058",patches=edits,cases=len(tests),tests=tests,helper_stubs=False,save_backend_executed=False,persistence_verified=False))
report=dict(summary=dict(images=len(rows),pass_images=sum(r["status"]=="PASS" for r in rows),cases=sum(r.get("cases",0) for r in rows),hardware_operations=False),images=rows,limits=["Validator entry through result calculation executes; dispatcher, setter and save backend are outside this test.","Controller register 0x40000058 is passive synthetic state. Physical controller behavior and startup initialization are not modeled.","The former transport precondition is a direct bit31 test in the recognized variants only. Unresolved targets are not substituted.","No container export or persistent reset is established."])
(BASE/"research/family_e_full_validation.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report["summary"]))
for r in rows:print(r["id"],r["status"],r.get("cases",0))
