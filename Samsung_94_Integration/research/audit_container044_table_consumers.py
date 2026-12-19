"""SHA-bound OV13 table consumer suffixes; stop on absent source, offline."""
from pathlib import Path
import hashlib,json,struct
from unicorn import *
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
b=(ROOT/'originals/044_KMDD60018M-B320_REV0.bin').read_bytes()
p=Path(r'C:\Program Files\Z3X\EASYJTAG\eMMC Firmware\KMDH6001DA-B42264+32LPDDR4@FBGA254.bin')
d=p.read_bytes()
assert hashlib.sha256(b).hexdigest()=='3f26400334cc36361ba51cdc31b8e1f3f57a5caa709f4e5133bce7166d65e39f'
assert hashlib.sha256(d).hexdigest()=='f0e9e8ade0dca5f132081340e7ab6f84a3ebcf504af21ce7d43406e9fbbb0134'
assert d[0x50000:0x50004]==b'OV13'
assert struct.unpack_from('<I',d,0x50f70)[0]==0x20014000
cases=[]
for offset in (0x1800,0x3000):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
 u.mem_map(0,0x40000);u.mem_write(0,b[0x2000:0x7800]);u.mem_protect(0,0x40000,UC_PROT_READ|UC_PROT_EXEC)
 u.mem_map(0x20000000,0x80000);u.mem_write(0x20022800,d[0x50000:0x50f74])
 u.reg_write(UC_ARM_REG_SP,0x2007f000);u.reg_write(UC_ARM_REG_LR,0x30001)
 source=0x6000c810+offset;u.reg_write(UC_ARM_REG_R0,source)
 trace=[];events=[]
 def code(uc,a,size,data):
  if 0<=a and a+size<=0x5800:expected=b[a+0x2000:a+0x2000+size]
  elif 0x20022800<=a and a+size<=0x20023774:expected=d[a-0x20022800+0x50000:a-0x20022800+0x50000+size]
  else:raise AssertionError(hex(a))
  assert bytes(uc.mem_read(a,size))==expected
  trace.append(hex(a))
 def invalid(uc,access,address,size,value,data):
  events.append(dict(pc=hex(uc.reg_read(UC_ARM_REG_PC)),access=access,address=hex(address),size=size));return False
 u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
 error=None
 try:u.emu_start(0x2002375f,0x30000,count=200)
 except UcError as e:error=str(e)
 assert len(events)==1 and int(events[0]['address'],16)==source,events
 assert events[0]['access']==UC_MEM_READ_UNMAPPED
 assert bytes(u.mem_read(0x20014000,32))==bytes(32)
 cases.append(dict(table_offset=hex(offset),diagnostic_index=0,trace=trace,boundary=events[0],error=error,destination_unchanged=True))
report=dict(id='044',source_sha256=hashlib.sha256(b).hexdigest(),reference_path=str(p),reference_sha256=hashlib.sha256(d).hexdigest(),reference_overlay=dict(index=13,file_start='0x50000',runtime='0x20022800',bytes=0xf74),literal_callsite_candidates=[dict(pc='0x20023022',table_offset='0x1800'),dict(pc='0x20023276',table_offset='0x3000'),dict(pc='0x2002343c',table_offset='0x3000')],native_helper=dict(entry='0x2002375e',destination='0x20014000',length=32,chain=['0x20023764 -> 0x20022908','0x20022908 -> 0x2732','0x2732 -> 0x23ce']),cases=cases,limitations=['Callsite candidates found by aligned instruction decoding; enclosing callers and their reachability were not executed.','Only helper suffix executed, with explicit diagnostic index zero and source addresses. No source bytes supplied; first unmapped source read stops execution.','This demonstrates another consumer of table address, not its writer, alias or physical meaning.','Reference OV13 missing from truncated original044; exact revision extension remains unproven.','No storage completion, persistent write, RPMB reset or cold reload established.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
