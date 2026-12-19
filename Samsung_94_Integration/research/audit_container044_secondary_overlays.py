"""Original selector indices 0..21 and separate reference OV17 computation, offline."""
from pathlib import Path
import json,hashlib,struct
from unicorn import *
from unicorn.arm_const import *
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix(".json");assert not OUT.exists()
r=next(x for x in json.loads((ROOT/"catalog.json").read_text())["images"] if x["id"]=="044")
b=(ROOT/r["file"]).read_bytes();assert hashlib.sha256(b).hexdigest()==r["sha256"]
p=Path(r"C:\Program Files\Z3X\EASYJTAG\eMMC Firmware\KMDH6001DA-B42264+32LPDDR4@FBGA254.bin")
d=p.read_bytes();sha=hashlib.sha256(d).hexdigest();assert sha=="f0e9e8ade0dca5f132081340e7ab6f84a3ebcf504af21ce7d43406e9fbbb0134"
assert b[:0x3f800]==d[:0x3f800]
selectors=[]
for idx in range(22):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
 u.mem_map(0,0x8000);u.mem_write(0,b[0x2000:0x7800]);u.mem_protect(0,0x8000,UC_PROT_READ|UC_PROT_EXEC)
 u.mem_map(0x20000000,0x80000);u.mem_write(0x20040000,b[:0x1000]);u.reg_write(UC_ARM_REG_SP,0x2007f000);u.reg_write(UC_ARM_REG_R0,0x20040000);u.reg_write(UC_ARM_REG_R1,idx)
 hits=[]
 def code(uc,a,size,data):
  if a==0x4e3c:
   hits.append({n:uc.reg_read(reg) for n,reg in [("destination",UC_ARM_REG_R4),("source_block",UC_ARM_REG_R6),("last_block_bytes",UC_ARM_REG_R7),("pages_per_block",UC_ARM_REG_R8)]});uc.emu_stop()
 u.hook_add(UC_HOOK_CODE,code);u.emu_start(0x4dc3,0,count=200);assert len(hits)==1
 selectors.append({"index":idx,"record":list(struct.unpack_from("<6I",b,0xe0+24*idx)),**hits[0]})
assert all(x["destination"]==0x20022800 for x in selectors[10:])
assert d[0x5c000:0x5c004]==b"OV17"
base=selectors[17]["destination"];length=selectors[17]["last_block_bytes"];payload=d[0x5c000:0x5c000+length]
assert len(payload)==length and 0x20022af4<=base+length
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
listing=[{"address":hex(i.address),"bytes":i.bytes.hex(),"mnemonic":i.mnemonic,"operands":i.op_str} for i in cs.disasm(payload[0x290:0x2f4],base+0x290)]
assert listing[-1]["mnemonic"]=="bx" and listing[-1]["operands"]=="lr"
cases=[]
for arg in (0,1,2,3,4,8,16):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);u.mem_map(0x20000000,0x80000)
 u.mem_write(base,payload);u.mem_write(0x20007998,b"\xa5"*0x30);u.mem_write(0x2000799c,struct.pack("<2I",3,7));u.reg_write(UC_ARM_REG_R0,arg);u.reg_write(UC_ARM_REG_LR,0x20070001);u.reg_write(UC_ARM_REG_SP,0x2007f000)
 count=[0]
 def bound(uc,a,size,data):
  assert base+0x290<=a and a+size<=base+0x2f4,hex(a)
  assert bytes(uc.mem_read(a,size))==payload[a-base:a-base+size]
  count[0]+=1
 u.hook_add(UC_HOOK_CODE,bound);u.emu_start(0x20022a91,0x20070000,count=200)
 assert u.reg_read(UC_ARM_REG_PC)==0x20070000
 cases.append({"r0_input":arg,"instruction_count":count[0],"returned":True,"result_words":list(struct.unpack("<12I",bytes(u.mem_read(0x20007998,0x30))))})
report={"id":"044","source_sha256":r["sha256"],"reference":{"path":str(p),"sha256":sha,"exact_revision_extension_proven":False},"original_selector_cases":selectors,"secondary_window":{"destination":hex(base),"indices":list(range(10,22)),"window_shared":True},"OV09_wrapper":{"entry":"0x2001ca62","load_index":17,"load_call":"0x2001b7c4 -> main0x3496","body_call":"0x20022a90","cleanup":"0x2001b80a -> main0x3588"},"OV17":{"reference_file":"0x5c000","bytes":length,"sha256":hashlib.sha256(payload).hexdigest(),"listing":listing,"diagnostic_inputs":{"context":"0x20007998","context_plus4":3,"context_plus8":7,"other_initial_bytes":"a5"},"cases":cases},"limitations":["22 original loader prefixes executed with original header staged in RAM; all stop before storage reads.","OV17 mapping uses original selector destination and signature in a separately SHA-bound longer reference; exact revision correspondence of tail unproven.","OV17 body executed separately with explicit diagnostic inputs; overlay loader and wrapper not bypassed or claimed completed.","Observed body multiplies context fields by constants; hardware meaning and units of derived fields unproven.","No startup-buffer provenance, full geometry initializer, controller completion, NAND persistence or cold reload established."],"hardware_enabled":False,"persistence_verified":False}
OUT.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps({"selector_cases":len(selectors),"secondary_destination":hex(base),"OV17_bytes":length,"native_body_cases":cases,"persistence_verified":False}))
