"""Recover and patch family-E RPMB setters; bounded tests stop before save.
Not a loadable image exporter: upstream validation, layout and persistence are separate.
"""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
candidates=json.loads((BASE/"research/key_loop_candidates94.json").read_text(encoding="utf-8"))
def literal(b,at,reg):
 h=struct.unpack_from("<H",b,at)[0];assert h&0xff00==0x4800+(reg<<8)
 return struct.unpack_from("<I",b,((at+4)&~3)+(h&255)*4)[0]
def emulate(b,start,save,pointer,source,status,flag,counter):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0,b)
 u.mem_map(0x30000000,0x20000);ctx=0x30001000;stop=0xf0000
 # Map only the observed source literal span when it lies outside the image model.
 if not 0<=source<0x100000:
  lo=source&~0xfff;u.mem_map(lo,((source+32-lo+4095)//4096)*4096)
 if not 0<=pointer<0x100000:
  lo=pointer&~0xfff
  if not (source&~0xfff)<=pointer<((source+32+4095)&~4095):u.mem_map(lo,0x1000)
 u.mem_write(pointer,struct.pack("<I",ctx));u.mem_write(source,struct.pack("<8I",*[0x11223300+n for n in range(8)]))
 u.mem_write(ctx,bytes([0xa5])*0x100);u.mem_write(ctx,struct.pack("<I",flag));u.mem_write(ctx+0x24,struct.pack("<I",counter));u.mem_write(ctx+0x40,struct.pack("<H",status))
 u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,stop|1);reached=[]
 def hook(uc,at,size,user):
  if at==save:reached.append(at);uc.emu_stop()
 u.hook_add(UC_HOOK_CODE,hook);u.emu_start(start|1,stop,count=1000)
 assert reached or u.reg_read(UC_ARM_REG_PC)==stop,"Instruction limit or wrong route"
 return dict(reached_save=bool(reached),flag=struct.unpack("<I",u.mem_read(ctx,4))[0],key=bytes(u.mem_read(ctx+4,32)).hex(),counter=struct.unpack("<I",u.mem_read(ctx+0x24,4))[0],unchanged_neighbor=bytes(u.mem_read(ctx+0x44,0xbc))==bytes([0xa5])*0xbc)
rows=[]
for row in cat["images"]:
 cr=next(x for x in candidates["images"] if x["id"]==row["id"]);b=(BASE/row["file"]).read_bytes();assert hashlib.sha256(b).hexdigest()==row["sha256"]
 normalized=BASE/"research/normalized_pages"/(row["id"]+".data512.bin")
 coordinate_space="original_file"
 if normalized.exists():
  nr=next(x for x in json.loads((normalized.parent/"manifest.json").read_text())["images"] if x["id"]==row["id"])
  assert nr["source_sha256"]==row["sha256"]
  b=normalized.read_bytes();assert hashlib.sha256(b).hexdigest()==nr["data_sha256"]
  coordinate_space="normalized_data512"
 executed_sha=hashlib.sha256(b).hexdigest()
 for h in cr["candidates"]:
  loop=int(h["loop"],16)
  if coordinate_space=="normalized_data512":
   assert loop%528<512
   loop=(loop//528)*512+loop%528
  if b[loop:loop+16]!=bytes.fromhex("53f820606e4042f82060401c0828f7d3"):continue
  existing=BASE/"research/family_e"/(row["id"]+".json")
  if existing.exists():
   prior=json.loads(existing.read_text(encoding="utf-8"));assert prior["source_sha256"]==row["sha256"]
   if prior.get("coordinate_space","original_file")==coordinate_space:
    assert prior.get("executed_image_sha256",row["sha256"])==executed_sha
    rows.append(prior);continue
   archive=existing.with_suffix(".raw528_superseded.json")
   archived=dict(prior,superseded=True,superseded_reason="Raw 528-byte coordinates; use normalized data plan.")
   if archive.exists():assert json.loads(archive.read_text(encoding="utf-8"))==archived
   else:archive.write_text(json.dumps(archived,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
  starts=[s for s in (loop-24,loop-26) if b[s:s+2]==bytes.fromhex("70b5")]
  if len(starts)!=1:
   print("Different prologue; requires separate adapter",row["id"],hex(loop));continue
  start=starts[0];extra=start==loop-26
  expected="0168"+("c433" if extra else "")+"01f128040a1d208b30f08000"
  assert b[start+6:loop-4].hex()==expected
  assert b[loop-3]==0xd1
  flag_at=loop+16;word=struct.unpack_from("<H",b,flag_at)[0]
  if word&0xf800==0xe000:
   delta=word&0x7ff;flag_at=flag_at+4+2*(delta-2048 if delta&1024 else delta)
  assert b[flag_at:flag_at+4]==bytes.fromhex("01200860")
  save=flag_at+4
  pointer=literal(b,start+2,0);source=literal(b,start+4,3)+(0xc4 if extra else 0);xor=literal(b,loop-2,5)
  edits=[dict(offset=hex(loop),old=b[loop:loop+4].hex(),new="00264e62",purpose="zero r6 and counter at context+0x24"),dict(offset=hex(loop+4),old=b[loop+4:loop+6].hex(),new="00bf",purpose="retain zero key word"),dict(offset=hex(flag_at),old="0120",new="0020",purpose="clear key-present flag")]
  patched=bytearray(b)
  for edit in edits:
   at=int(edit["offset"],16);old=bytes.fromhex(edit["old"]);new=bytes.fromhex(edit["new"]);assert patched[at:at+len(old)]==old and len(old)==len(new);patched[at:at+len(new)]=new
  tests=[]
  for status in (0,0x80,1,0x81):
   for flag in (0,1):
    for counter in (0,37,0xffffffff):
     before=emulate(b,start,save,pointer,source,status,flag,counter);after=emulate(bytes(patched),start,save,pointer,source,status,flag,counter)
     accepted=status in (0,0x80);assert before["reached_save"]==accepted and after["reached_save"]==accepted
     if accepted:
      assert before["flag"]==1 and before["counter"]==counter
      assert before["key"]==struct.pack("<8I",*[(0x11223300+n)^xor for n in range(8)]).hex()
      assert after["flag"]==0 and after["counter"]==0 and after["key"]=="00"*32
     else:assert after==before
     assert after["unchanged_neighbor"] and before["unchanged_neighbor"]
     tests.append(dict(status=status,flag=flag,counter=counter,accepted=accepted,result="PASS"))
  result=dict(id=row["id"],label=row["label"],source_sha256=row["sha256"],family="E",setter_file_offset=hex(start),loop_file_offset=hex(loop),save_call_file_offset=hex(save),context_pointer_literal=hex(pointer),key_source_literal=hex(source),patches=edits,tests=tests,validation_scenarios=len(tests),executions=len(tests)*2,helper_stubs=False,backend_executed=False,export_loadable_image=False,upstream_validation_verified=False,persistence_verified=False,limitations=["Setter-local checks only. Upstream command validation must be recovered and patched separately.","File-coordinate execution with synthetic context and request; runtime mapping and save backend remain unverified.","No checksum/container edits or hardware route enabled."])
  result.update(coordinate_space=coordinate_space,executed_image_sha256=executed_sha)
  if coordinate_space=="normalized_data512":
   for edit in edits:
    at=int(edit["offset"],16);size=len(bytes.fromhex(edit["old"]))
    assert at%512+size<=512
    edit["original_file_offset"]=hex((at//512)*528+at%512)
  out=BASE/"research/family_e";out.mkdir(exist_ok=True);(out/(row["id"]+".json")).write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf-8");rows.append(result)
summary=dict(images=len(rows),scenarios=sum(r["validation_scenarios"] for r in rows),executions=sum(r["executions"] for r in rows),backend_executed=False,hardware_operations=False)
(BASE/"research/family_e_summary.json").write_text(json.dumps(dict(summary=summary,ids=[r["id"] for r in rows]),indent=2)+"\n",encoding="utf-8")
print(json.dumps(summary));print("IDs",[r["id"] for r in rows])
