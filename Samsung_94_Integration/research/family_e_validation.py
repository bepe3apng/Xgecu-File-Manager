"""Execute validation suffix and real request helpers, with no call stubs.
Transport precondition and persistence are outside this bounded test.
"""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
CS=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
previous_path=BASE/"research/family_e_validation.json"
previous=json.loads(previous_path.read_text())["images"] if previous_path.exists() else []
rows=[]
for profile in sorted((BASE/"research/family_e").glob("*.json")):
 p=json.loads(profile.read_text(encoding="utf-8"))
 if p.get("superseded"):continue
 r=next(x for x in cat["images"] if x["id"]==p["id"])
 b=(BASE/r["file"]).read_bytes()
 assert hashlib.sha256(b).hexdigest()==p["source_sha256"]
 normalized=BASE/"research/normalized_pages"/(r["id"]+".data512.bin")
 if normalized.exists():
  nm=json.loads((normalized.parent/"manifest.json").read_text())
  nr=next(x for x in nm["images"] if x["id"]==r["id"])
  assert nr["source_sha256"]==r["sha256"]
  b=normalized.read_bytes();assert hashlib.sha256(b).hexdigest()==nr["data_sha256"]
 prior=next((x for x in previous if x["id"]==r["id"] and x["status"]=="PASS" and x["source_sha256"]==r["sha256"]),None)
 if prior is not None:
  rows.append(prior);continue
 sig=bytes.fromhex("686a00b101263046")
 hits=[at for at in range(len(b)) if b.startswith(sig,at)]
 if len(hits)!=1:
  rows.append(dict(id=r["id"],status="unresolved_tail",matches=hits));continue
 tail=hits[0];start=tail-({"038":40,"058":74,"069":74,"070":74}.get(r["id"],48))
 ins=list(CS.disasm(b[start:tail+8],start))
 if b[start:start+2]!=bytes.fromhex("2046") or len([i for i in ins if i.mnemonic=="bl"])!=(2 if r["id"]=="038" else 3):
  rows.append(dict(id=r["id"],status="unresolved_suffix",tail=hex(tail)));continue
 targets=[int(i.op_str[1:],0) for i in ins if i.mnemonic=='bl']
 if any(b[t:t+6]!=bytes.fromhex('024601200021') for t in targets):
  rows.append(dict(id=r['id'],status='helper_placement_unresolved',targets=[hex(t) for t in targets],target_bytes=[b[t:t+16].hex() for t in targets]))
  continue
 # Execute real byte-range helpers; the preceding transport test is not invoked.
 # Patch counter guard to branch to success. Keep all request field checks.
 patched=bytearray(b);patched[tail+2:tail+4]=bytes.fromhex("00e0")
 fields=[None,0,0xc3,0xe4,0x1e3,0x1e4,0x1f3,0x1f4,0x1f8,0x1fa,0x1fc]
 tests=[]
 for changed in (False,True):
  image=bytes(patched) if changed else b
  for counter in (0,1,37,0xffffffff):
   for bad in fields:
    u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    u.mem_map(0,0x100000);u.mem_write(0,image)
    u.mem_map(0x30000000,0x20000)
    ctx,frame=0x30001000,0x30002000
    u.mem_write(ctx+0x24,struct.pack("<I",counter))
    if bad is not None:u.mem_write(frame+bad,b"\x01")
    for reg,val in [(UC_ARM_REG_R4,frame),(UC_ARM_REG_R5,ctx),(UC_ARM_REG_R6,0),(UC_ARM_REG_SP,0x3001f000)]:
     u.reg_write(reg,val)
    done=[];calls=[]
    def hook(uc,at,size,user):
     if at==tail+8:
      done.append(uc.reg_read(UC_ARM_REG_R0));uc.emu_stop()
     if start<=at<tail:
      decoded=list(CS.disasm(image[at:at+size],at))
      if decoded and decoded[0].mnemonic=="bl":calls.append(hex(at))
    u.hook_add(UC_HOOK_CODE,hook)
    try:u.emu_start(start|1,tail+10,count=10000)
    except Exception:
     print('Execution failure',r['id'],changed,counter,bad,'PC',hex(u.reg_read(UC_ARM_REG_PC)),'calls',calls)
     raise
    expected=int((bad is not None and not (r["id"]=="038" and bad in (0,0xc3))) or (counter!=0 and not changed))
    assert done==[expected],(r["id"],changed,counter,bad,done,expected)
    assert bytes(u.mem_read(ctx+0x24,4))==struct.pack("<I",counter)
    tests.append(dict(patched=changed,counter=counter,bad_field=bad,result=done[0],real_helper_calls=len(calls)))
 rows.append(dict(id=r["id"],source_sha256=r["sha256"],executed_image_sha256=hashlib.sha256(b).hexdigest(),coordinate_space="normalized_data512" if normalized.exists() else "original_file",status="PASS",suffix_start=hex(start),counter_tail=hex(tail),
  proposed_counter_patch=dict(offset=hex(tail+2),old="00b1",new="00e0"),
  tests=tests,cases=len(tests),helper_stubs=False,
  limits=["Suffix only: key-present gate and transport precondition not executed.",
          "Synthetic file-coordinate model; runtime mapping and persistent backend not verified."]))
out=BASE/"research/family_e_validation.json"
out.write_text(json.dumps(dict(images=rows,summary=dict(pass_images=sum(r["status"]=="PASS" for r in rows),cases=sum(r.get("cases",0) for r in rows),hardware_operations=False)),indent=2)+"\n",encoding="utf-8")
print([(r["id"],r["status"],r.get("cases",0)) for r in rows])
print("Cases",sum(r.get("cases",0) for r in rows))
