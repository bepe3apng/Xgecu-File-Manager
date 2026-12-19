"""Run original CID CRC and first CMD62 preparation; stop before transport."""
from pathlib import Path
source_path=Path(__file__).with_name('z3x_cid_command_boundary.py')
source=source_path.read_text(encoding='utf-8')
def replace(old,new):
 global source
 assert source.count(old)==1,old
 source=source.replace(old,new)
replace("cases=[]",'''rdata=(SRC/'rdata.bin').read_bytes()
assert hashlib.sha256(rdata).hexdigest()=='7f89803e23c283a7da264ab18af3712d2cef73f4aadcbdf4ae6d5059382dada9'
def crc7(data):
 crc=0
 for byte in data:
  for bit in range(7,-1,-1):
   feedback=((crc>>6)^(byte>>bit))&1
   crc=(crc<<1)&0x7f
   if feedback:crc^=9
 return crc
cases=[]''')
replace("u.mem_map(0x10000000,0x20000)","u.mem_map(0x21c3000,(len(rdata)+4095)&~4095);u.mem_write(0x21c3000,rdata)\n u.mem_map(0x10000000,0x20000)")
replace("hits=[];boundary=[];serialized=[];listing=[]","hits=[];boundary=[];serialized=[];listing=[];crc_records=[]")
replace("if pc==0x7dd8bf:",'''if pc==0x7dd924:
   frame=uc.reg_read(UC_X86_REG_EBP);ptr=struct.unpack('<I',uc.mem_read(frame+12,4))[0]
   data=bytes(uc.mem_read(ptr,16))
   expected_crc=(crc7(data[:15])<<1)|1
   assert data[15]==expected_crc,(data.hex(),expected_crc)
   crc_records.append(dict(payload=data.hex(),crc_end_byte=hex(expected_crc)))
  if pc==0x7dd8bf:''')
replace("i.operands[0].imm==0x7dd8d4","i.operands[0].imm in (0x7dd8d4,0x987d44,0x7dd080)")
replace("assert boundary and error is None,(boundary,error)","""assert boundary and error is None,(boundary,error)
 assert crc_records and boundary[0]['pc']=='0x7dd0e6'
 command=bytes.fromhex(boundary[0]['command_hex'])
 assert struct.unpack_from('<H',command)[0]==62
 assert struct.unpack_from('<I',command,8)[0]==0xefac62ec""")
replace("serialized_cid=serialized[0],boundary=boundary","serialized_cid=serialized[0],crc_records=crc_records,boundary=boundary")
replace("source_sha256=sha,script_sha256=","source_sha256=sha,parent_script_sha256=hashlib.sha256(source_path.read_bytes()).hexdigest(),rdata_sha256=hashlib.sha256(rdata).hexdigest(),script_sha256=")
exec(compile(source,str(Path(__file__)),'exec'))
