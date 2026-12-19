"""038 real OVL1 loader segments and CID helpers; staged storage input only."""
from pathlib import Path
import ast,json,hashlib,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
row=next(x for x in cat['images'] if x['id']=='038')
b=(BASE/row['file']).read_bytes()
assert hashlib.sha256(b).hexdigest()==row['sha256']
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
u.mem_map(0,0x100000);u.mem_write(0x40000,b)
u.mem_map(0x20000000,0x80000);u.mem_map(0x21000000,0x10000)
u.mem_map(0x30000000,0x20000);u.mem_map(0x40004000,0x1000)
u.reg_write(UC_ARM_REG_SP,0x76800)
u.emu_start(0x40181,0x4025c,count=100000)
assert u.reg_read(UC_ARM_REG_PC)==0x4025c
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,0xf0001)
u.emu_start(0x5e3a1,0xf0000,count=20000)
assert u.reg_read(UC_ARM_REG_PC)==0xf0000
u.reg_write(UC_ARM_REG_SP,0x3001f000)
u.reg_write(UC_ARM_REG_R0,1);u.reg_write(UC_ARM_REG_R1,2);u.reg_write(UC_ARM_REG_R2,0)
u.emu_start(0x4a991,0x4a9f4,count=20000)
assert u.reg_read(UC_ARM_REG_PC)==0x4a9f4
descriptor=u.reg_read(UC_ARM_REG_R8)
dest,length,record=struct.unpack('<III',u.mem_read(descriptor,12))
assert descriptor==0x671cc and (dest,length)==(0x76800,0x1800)
source=u.reg_read(UC_ARM_REG_SL);assert source==0x21000000
payload=b[0x2b800:0x2b800+length];assert payload[:4]==b'OVL1'
u.mem_write(source,payload)
u.emu_start(0x4a9fb,0x4aa38,count=100000)
assert u.reg_read(UC_ARM_REG_PC)==0x4aa38
assert bytes(u.mem_read(dest,length))==payload
runtime=bytes(u.mem_read(0,0x100000))
frozen=(BASE/'evidence/scripts/execute_legacy_cid_helpers.py').read_bytes()
tree=ast.parse(frozen.decode('utf-8'))
scope={}
exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='crc7'],type_ignores=[]),'frozen_crc7','exec'),scope)
crc7=scope['crc7']
entry=0x76eaa;targets=[0x42538,0x42540,0x53310,0x5a442,0x5a940]
# Literal addresses belong to actual instructions, not guessed relocations.
def literal(at):
 h=struct.unpack_from('<H',runtime,at)[0];assert h&0xf800==0x4800
 return struct.unpack_from('<I',runtime,((at+4)&~3)+(h&255)*4)[0]
ptr=literal(entry+4)+4
state_base=literal(targets[0]);assert state_base==literal(targets[1])
assert literal(targets[4])==0x40000000
cases=[]
for state in (0,2,1,3,0x181):
 for vector in (bytes(range(16)),bytes(16),bytes([255])*16,bytes.fromhex('00112233445566778899aabbccddeeff')):
  t=Uc(UC_ARCH_ARM,UC_MODE_THUMB);t.mem_map(0,0x100000);t.mem_write(0,runtime)
  t.mem_map(0x30000000,0x20000);t.mem_map(0x40000000,0x1000)
  src,dst=0x30001000,0x30002000;sentinel=bytes([0xa5])*32
  t.mem_write(ptr,struct.pack('<I',dst));t.mem_write(state_base+0x68,struct.pack('<I',state))
  t.mem_write(src,vector);t.mem_write(dst,sentinel);t.mem_write(0x40000000,sentinel)
  t.reg_write(UC_ARM_REG_R0,src);t.reg_write(UC_ARM_REG_SP,0x3001f000)
  entered=[];done=[]
  def hook(uc,at,size,user):
   if at in targets:entered.append(at)
   if at in (entry+76,entry+80):done.append(at);uc.emu_stop()
  t.hook_add(UC_HOOK_CODE,hook);t.emu_start(entry|1,0xffffe,count=20000)
  accepted=bool(state&1);assert done==[entry+76 if accepted else entry+80],(state,done)
  expected=bytearray(vector)
  if accepted:expected[0]=(crc7(vector)<<1)|1
  assert entered==(targets if accepted else targets[:1]),entered
  assert bytes(t.mem_read(src,16))==bytes(expected)
  assert bytes(t.mem_read(dst,32))==(bytes(expected)+sentinel[16:] if accepted else sentinel)
  assert bytes(t.mem_read(0x40000000,32))==(bytes(expected)+sentinel[16:] if accepted else sentinel)
  assert struct.unpack('<I',t.mem_read(state_base+0x68,4))[0]==(state&~1 if accepted else state)
  cases.append(dict(state=hex(state),input=vector.hex(),accepted=accepted,executed_helpers=[hex(x) for x in entered]))
report=dict(id='038',source_sha256=row['sha256'],status='PASS_STAGED_RUNTIME_CID',entry=hex(entry),context_pointer=hex(ptr),state_base=hex(state_base),cases=cases,case_count=len(cases),overlay=dict(file_offset='0x2b800',runtime_address=hex(dest),length=length,record_field=hex(record),sha256=hashlib.sha256(payload).hexdigest()),crc_reference_sha256=hashlib.sha256(frozen).hexdigest(),helper_stubs=False,storage_read_executed=False,persistence_verified=False,hardware_operations=False,limits=['Original overlay bytes staged after skipped storage read; real descriptor setup, magic check and memcpy execute.','External scatter input is zero; MMIO is passive RAM.','CID entry and state are synthetic inputs; dispatcher/unlock command and persistence are not verified.'])
(BASE/'research/cid038_runtime.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(id='038',status=report['status'],cases=len(cases),context_pointer=hex(ptr))))
