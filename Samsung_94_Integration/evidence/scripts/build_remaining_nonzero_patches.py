"""Build bounded nonzero-counter research patches from owned originals. Never accesses USB."""
from pathlib import Path
import json,struct,hashlib
import audit_remaining_rpmb_cid as audit
import analyze_all_rpmb as a
from modes.emmc.firmware import checksum
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
ROOT=audit.ROOT
OUT=ROOT/"Samsung_Remaining_Patches_Experimental"
def sha(b):return hashlib.sha256(b).hexdigest()
def save(path,b):
 if path.exists():assert path.read_bytes()==b,("Different existing artifact",str(path))
 else:
  with path.open("xb") as f:f.write(b)
 assert path.read_bytes()==b

def validation(b,row,mode):
 gate=int(row["key_reject_branch"],16);tail=int(row["counter_check"],16)
 legacy=row["family"]=="D";results=[]
 assert legacy or row["family"]=="C"
 for flag in (0,1):
  for counter in (0,1,37,0xffffffff):
   for bad in (None,0x1f4,0x1f8,0x1fa,0x1fc):
    u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0,b);u.mem_map(0x20000000,0x10000)
    ctx,frame,meta=0x20001000,0x20002000,0x20003000
    u.mem_write(ctx,struct.pack("<I",flag));u.mem_write(ctx+0x24,struct.pack("<I",counter))
    u.mem_write(meta+0x58,struct.pack("<I",0x80000001))
    if bad is not None:u.mem_write(frame+bad,b"\x01")
    if legacy:
     regs={UC_ARM_REG_R0:1,UC_ARM_REG_R1:flag,UC_ARM_REG_R4:frame,UC_ARM_REG_R6:ctx,UC_ARM_REG_R7:0}
    else:
     prev=a.instructions(b,gate-2,gate)[0];cmd_in_r1=prev.op_str.startswith("r1,")
     regs={UC_ARM_REG_R0:meta if cmd_in_r1 else 1,UC_ARM_REG_R1:0x80000001 if cmd_in_r1 else meta,
      UC_ARM_REG_R4:frame,UC_ARM_REG_R5:ctx,UC_ARM_REG_R6:0,UC_ARM_REG_R7:ctx}
    regs[UC_ARM_REG_SP]=0x2000f000
    for reg,value in regs.items():u.reg_write(reg,value)
    done=[];stop=tail+(6 if legacy else 8)
    def hook(uc,address,size,_):
     if address==stop:
      done.append(uc.reg_read(UC_ARM_REG_R7 if legacy else UC_ARM_REG_R0));uc.emu_stop();return
     ins=a.instructions(b,address,address+size)
     if ins and ins[0].mnemonic=="bl":
      uc.reg_write(UC_ARM_REG_R0,1);uc.reg_write(UC_ARM_REG_PC,(address+size)|1)
    u.hook_add(UC_HOOK_CODE,hook);u.emu_start((gate-(2 if legacy else 4))|1,tail+12,count=200)
    accepted=bad is None and (mode!="original" or flag==0) and (mode=="nonzero" or counter==0)
    assert done==[0 if accepted else 1],(row["label"],mode,flag,counter,bad,done)
    assert bytes(u.mem_read(ctx,4))==struct.pack("<I",flag) and bytes(u.mem_read(ctx+0x24,4))==struct.pack("<I",counter)
    results.append(dict(key_present=flag,counter=counter,bad_request_field=hex(bad) if bad else None,accepted=accepted))
 return results

def handler(b,original,row):
 results=[];start=int(row["handler_start"],16);stop=int(row["save_call"],16);ptr=int(row["context_pointer"],16)
 assert b[stop:stop+4]==original[stop:stop+4]
 banks=range(4) if row["family"]=="C" else (0,)
 for counter in (1,37,0xffffffff):
  for bank in banks:
   u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0,b);u.mem_map(0x20000000,0x40000)
   ctx=0x20030000;initial=bytearray([0xa5]*0x200)
   for index in banks:
    struct.pack_into("<I",initial,index*0x30,1);struct.pack_into("<I",initial,index*0x30+0x24,counter)
   req=int(row["request_offset"],16);initial[req+0x18:req+0x1c]=bytes(4)
   if row["family"]=="C":initial[req+0x24:req+0x26]=bank.to_bytes(2,"little")
   u.mem_write(ctx,bytes(initial));u.mem_write(ptr,struct.pack("<I",ctx));u.reg_write(UC_ARM_REG_R2,ptr);u.reg_write(UC_ARM_REG_SP,0x2003f000)
   seen=[]
   def hook(uc,address,size,_):
    if address==stop:seen.append(address);uc.emu_stop()
   u.hook_add(UC_HOOK_CODE,hook);u.emu_start(start|1,stop+4,count=300)
   expected=bytearray(initial);expected[bank*0x30:bank*0x30+0x28]=bytes(0x28)
   assert seen==[stop] and bytes(u.mem_read(ctx,len(initial)))==bytes(expected),(row["label"],counter,bank,"pre-save mismatch")
   results.append(dict(initial_counter=counter,bank=bank,zeroed_bytes=40,neighbor_and_request_preserved=True,stopped_before_save=True))
 return results

def main():
 folder=ROOT/"Samsung_Remaining_94_Originals";sources=json.loads((folder/"manifest.json").read_text(encoding="utf-8"))["files"]
 inventory=json.loads((audit.OUT/"audit.json").read_text(encoding="utf-8"))
 rows={r.get("payload_sha256"):r for r in inventory["files"] if "known44" not in r and not r.get("auxiliary")}
 OUT.mkdir(exist_ok=True);records=[]
 for source in sources:
  original=(folder/source["file"]).read_bytes();assert sha(original)==source["sha256"]
  native=audit.payload(original);assert sha(native)==source["payload_sha256"]
  r=rows[source["payload_sha256"]]
  record=dict(label=r["label"],source_file=source["file"],source_sha256=sha(original),payload_sha256=sha(native),hardware_verified=False,persistence_verified=False,load_protocol_verified=False)
  if "rpmb_ram_evidence" not in r:
   record.update(status="blocked",reason=r.get("rpmb_analysis_error","RPMB handler not recovered"));records.append(record);continue
  row=r["rpmb_ram_evidence"];candidate=bytearray(native)
  for edit in row["patches"]:
   at=int(edit["offset"],16);old=bytes.fromhex(edit["old"]);new=bytes.fromhex(edit["new"])
   assert candidate[at:at+len(old)]==old;candidate[at:at+len(old)]=new
  old_candidate=bytes(candidate);tail=int(row["counter_check"],16)
  ins=a.instructions(native,tail,tail+6)
  assert len(ins)==3 and ins[0].mnemonic=="ldr" and "#0x24]" in ins[0].op_str and ins[1].mnemonic=="cbz" and ins[2].mnemonic=="movs"
  assert ins[2].op_str==("r7, #1" if row["family"]=="D" else "r6, #1")
  at=tail;extra=dict(offset=hex(at),old=native[at:at+2].hex(),new="0020",purpose="substitute zero only for internal counter check; preserve shared rejection assignment and request validation")
  candidate[at:at+2]=bytes.fromhex(extra["new"]);candidate=bytes(candidate)
  tests={mode:validation(image,row,mode) for mode,image in (("original",native),("key_clear_zero_only",old_candidate),("nonzero",candidate))}
  entries=handler(candidate,native,row)
  patches=row["patches"]+[extra];allowed=set()
  for edit in patches:
   at=int(edit["offset"],16);allowed.update(range(at,at+len(bytes.fromhex(edit["new"]))))
  assert len(candidate)==len(native) and all(x==y or n in allowed for n,(x,y) in enumerate(zip(native,candidate)))
  plan=dict(source_sha256=sha(original),payload_sha256=sha(native),coordinate_basis="sector payload file offsets; not runtime addresses",patches=patches,validation=tests,handler_cases=entries,save_call_preserved=True,storage_backend_executed=False)
  stem=source["file"].rsplit(".",1)[0];plan_name=stem+".nonzero.plan.json"
  record.update(status="plan_only",plan=plan_name,validation_cases=sum(len(x) for x in tests.values()),handler_cases=len(entries))
  if r["native_header"] and r["checksum_matches"]==[16]:
   image=bytearray(candidate);struct.pack_into("<I",image,len(image)-4,checksum(image,16));image=bytes(image)
   assert checksum(native,16)==int.from_bytes(native[-4:],"little")
   assert checksum(image,16)==int.from_bytes(image[-4:],"little")
   assert image[:-4]==candidate[:-4]
   # Check final bytes, after checksum insertion, rather than a pre-export buffer.
   validation(image,row,"nonzero");handler(image,native,row)
   bin_name=stem+".rpmb_nonzero.experimental.native.bin";stock_name=stem+".stock.native.bin"
   save(OUT/bin_name,image);save(OUT/stock_name,native)
   plan.update(checksum_key_offset=16,checksum_patch=dict(offset=hex(len(image)-4),old=native[-4:].hex(),new=image[-4:].hex()))
   record.update(status="experimental_bin",file=bin_name,sha256=sha(image),bytes=len(image),stock_file=stock_name,stock_sha256=sha(native))
  else:record["reason"]="Container/checksum/load profile unresolved; byte patch plan only"
  save(OUT/plan_name,(json.dumps(plan,ensure_ascii=False,indent=2)+"\n").encode("utf-8"));records.append(record)
 assert len(records)==94
 summary=dict(originals=94,experimental_bins=sum(r["status"]=="experimental_bin" for r in records),plans=sum("plan" in r for r in records),
  blocked=sum(r["status"]=="blocked" for r in records),validation_cases=sum(r.get("validation_cases",0) for r in records),handler_cases=sum(r.get("handler_cases",0) for r in records),hardware_operations=False)
 manifest=dict(summary=summary,files=records,limitations=[
  "Only offline RAM behavior is verified. Persistent counter reset is unproven.",
  "Validation helpers return synthetic success; dispatcher, runtime sections and storage backend are not executed.",
  "Nonzero-counter patches bypass the original internal counter guard and clear key material as well as the counter.",
  "Original save instruction and malformed request checks are preserved; this does not prove the backend accepts or persists edits.",
  "Stock native files are recovery inputs only; upload and restoration protocols remain unverified.",
  "No images from another model may be loaded on the connected KLMCG4JETD."])
 save(OUT/"manifest.json",(json.dumps(manifest,ensure_ascii=False,indent=2)+"\n").encode("utf-8"))
 print(json.dumps(summary));print(str(OUT))
if __name__=="__main__":main()
