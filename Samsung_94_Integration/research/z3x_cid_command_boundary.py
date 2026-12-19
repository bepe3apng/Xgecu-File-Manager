"""Execute original CID serialization to first unresolved call; no transport success."""
from pathlib import Path
import json,hashlib,struct
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_IMM
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
SRC=Path(r"F:\XGecu_prog\reverse\samsung_fw_research\runtime_14040_1793978164495631100")
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
b=(SRC/'text.bin').read_bytes();sha=hashlib.sha256(b).hexdigest()
assert sha=='dc3070591711f4786ff4d17191dea23ed7fed782632bcacec7f02437b128a51b'
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
cases=[]
for cid in (bytes(range(16)),bytes.fromhex('0123456789abcdeffedcba9876543210'),b'\x00'*16,b'\xff'*16):
 u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x401000,(len(b)+4095)&~4095);u.mem_write(0x401000,b)
 u.mem_map(0x10000000,0x20000)
 obj=0x10000000;vtable=obj+0x1000;ctx=obj+0x2000;stack=obj+0x1f000
 u.mem_write(obj,struct.pack('<I',vtable));u.mem_write(ctx+0x5b0,cid)
 u.mem_write(stack,struct.pack('<II',0x10010000,ctx))
 u.reg_write(UC_X86_REG_ESP,stack);u.reg_write(UC_X86_REG_ECX,obj)
 hits=[];boundary=[];serialized=[];listing=[]
 def hook(uc,pc,size,_):
  hits.append(hex(pc))
  i=next(md.disasm(b[pc-0x401000:pc-0x401000+15],pc,count=1),None)
  assert i is not None
  listing.append(dict(pc=hex(pc),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str))
  if pc==0x7dd8bf:
   sp=uc.reg_read(UC_X86_REG_ESP);ptr=struct.unpack('<I',uc.mem_read(sp+4,4))[0]
   serialized.append(bytes(uc.mem_read(ptr,16)).hex())
  if i.mnemonic=='call':
   direct=i.operands and i.operands[0].type==X86_OP_IMM
   if direct and i.operands[0].imm==0x7dd8d4:return
   sp=uc.reg_read(UC_X86_REG_ESP)
   args=struct.unpack('<III',uc.mem_read(sp,12))
   boundary.append(dict(pc=hex(pc),target=i.op_str,args=[hex(x) for x in args],command_hex=bytes(uc.mem_read(args[1],28)).hex() if 0x10000000<=args[1]<0x1001ffe4 else None,data_descriptor_hex=bytes(uc.mem_read(args[2],16)).hex() if 0x10000000<=args[2]<0x1001fff0 else None))
   uc.emu_stop()
 u.hook_add(UC_HOOK_CODE,hook)
 error=None
 try:u.emu_start(0x7dd790,0,count=1000)
 except Exception as e:error=str(e)
 expected=b''.join(cid[k:k+4][::-1] for k in range(0,16,4)).hex()
 assert serialized==[expected],(serialized,expected)
 assert boundary and error is None,(boundary,error)
 cases.append(dict(cid_context_bytes=cid.hex(),serialized_cid=serialized[0],boundary=boundary,steps=len(hits),error=error,instructions=listing))
r=dict(source_sha256=sha,script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),cases=cases,limits=['Diagnostic x86 entry with supplied object/context/stack; no full host application startup.','Execution stops BEFORE first unresolved call. No callback, transport, device status, or success is supplied.','CID serialization and command preparation do not establish persistence.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
for c in cases:print(json.dumps({k:v for k,v in c.items() if k!='instructions'}))
