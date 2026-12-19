"""Separate-chip archived ROM buffer path; diagnostic native suffix only, offline."""
from pathlib import Path
import json,hashlib,struct
from unicorn import *
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix(".json");assert not OUT.exists(),"Preserve prior evidence"
P=ROOT.parent/"emmc_continue/hardware_reports/emmc_service_1794207082261521000_b92f89fb102b45f88e69d51fe576e457.rom.bin"
D=P.read_bytes();SHA=hashlib.sha256(D).hexdigest()
assert SHA=="c4e87024025c83df52c0b1b2a724381ce9621ca1926071430be4533fff92e7e5"
J=P.with_name(P.name.removesuffix(".rom.bin")+".json");META=json.loads(J.read_text(encoding="utf-8"))
assert META["operation"]=="readonly_low_ROM_diagnostic"
cases=[]
# Enter after original call 0xcc1c; no time/event helper return is fabricated.
for flag,pointer in [(0,0),(1,0),(1,0x20030000)]:
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
 u.mem_map(0,0x20000);u.mem_write(0,D);u.mem_protect(0,0x20000,UC_PROT_READ|UC_PROT_EXEC)
 u.mem_map(0x20000000,0x80000);u.mem_map(0x41180000,0x7000)
 u.mem_write(0x41180000,b"\xa5"*0x7000)
 src=bytes((i*37+11)%256 for i in range(0x6290))
 u.mem_write(0x20030000,src)
 u.mem_write(0x2000e7ec,bytes([flag]));u.mem_write(0x2000e7ec+0xcac,struct.pack("<I",pointer))
 u.reg_write(UC_ARM_REG_SP,0x2007f000)
 n=[0];stop=[]
 def hook(uc,a,size,data):
  if a==0xcc44:stop.append(hex(a));uc.emu_stop();return
  assert any(lo<=a and a+size<=hi for lo,hi in [(0xcc20,0xcc44),(0x31ee,0x33c0)]),hex(a)
  assert bytes(uc.mem_read(a,size))==D[a:a+size]
  n[0]+=1
 u.hook_add(UC_HOOK_CODE,hook);u.emu_start(0xcc21,0x1ffff,count=100000)
 assert stop==["0xcc44"]
 actual=bytes(u.mem_read(0x41180000,0x6290));expected=src if flag and pointer else bytes(0x6290)
 assert actual==expected
 assert bytes(u.mem_read(0x41186290,0xd70))==b"\xa5"*0xd70
 cases.append({"flag":flag,"pointer":hex(pointer),"instructions":n[0],"boundary":stop[0],"result":"copied" if flag and pointer else "zeroed","destination_sha256":hashlib.sha256(actual).hexdigest(),"untouched_suffix_verified":True})
report={"source":{"path":str(P),"sha256":SHA,"bytes":len(D),"metadata_sha256":hashlib.sha256(J.read_bytes()).hexdigest(),"archived_operation":META["operation"],"different_chip_from_original044":True},"native_suffix_cases":cases,"static_chain":{"copy_entry":"0xcbfc; diagnostic suffix begins 0xcc20 after call0x60a","clear":"0xcc2e ->0x3328; destination0x41180000,size0x6290,value0","conditional_copy":"flag byte0x2000e7ec !=0 and pointer[0x2000f498] !=0; 0xcc40 ->0x31ee","pointer_writer":"0xbd22 stores native0x181ac result at context+0xcac","pointer_formula":"table=0x2001073c; [table+((r0>>8)&31)*16+0x24]+(((r0>>4)&15)<<12)","request":"0xbd42 ->0x8738 ->0x67d4; r2=7,r3=pointer","callers":["0x3bb6","0x41b0"],"downstream":"0xccb4 ->0x17f90 ->0x2001b636 (external to captured low ROM)"},"limitations":["Source came from a different chip; equal address and VCT0 signature do not establish applicability to044.","Only native zero/copy suffix executed with diagnostic flag/source pointer and known source bytes; full caller and storage request were not executed.","Copy source remains dependent on RAM table and request0x67d4; neither persistent contents nor startup provenance established.","No MMIO mapped, hardware operation, completion callback, storage emulation or cold reload performed."],"hardware_enabled":False,"persistence_verified":False}
OUT.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps({"cases":cases,"sha256":SHA,"persistence_verified":False}))
