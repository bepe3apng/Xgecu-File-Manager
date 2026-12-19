"""Real OVL1 loader segments for 037/081 and shared CID assertions from 038."""
from pathlib import Path
import ast,json,hashlib,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
reference=(BASE/'research/trace_cid038_runtime.py').read_bytes()
tree=ast.parse(reference.decode('utf-8'))
# Reuse only the test loop: no 038 startup, report writes or previous checks run.
test_node=next(n for n in tree.body if isinstance(n,ast.For) and isinstance(n.target,ast.Name) and n.target.id=='state')
test_code=compile(ast.Module(body=[test_node],type_ignores=[]),'shared_cid_cases','exec')
frozen=(BASE/'evidence/scripts/execute_legacy_cid_helpers.py').read_bytes()
crc_tree=ast.parse(frozen.decode('utf-8'))
exec(compile(ast.Module(body=[n for n in crc_tree.body if isinstance(n,ast.FunctionDef) and n.name=='crc7'],type_ignores=[]),'frozen_crc7','exec'))
rows=[]
for ident in ['037','081']:
 row=next(x for x in cat['images'] if x['id']==ident)
 b=(BASE/row['file']).read_bytes()
 assert hashlib.sha256(b).hexdigest()==row['sha256']
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
 u.mem_map(0,0x100000);u.mem_write(0x40000,b)
 u.mem_map(0x20000000,0x80000);u.mem_map(0x21000000,0x10000)
 u.mem_map(0x30000000,0x20000);u.mem_map(0x40004000,0x1000)
 u.reg_write(UC_ARM_REG_SP,0x75000)
 u.emu_start(0x40181,0x4025c,count=100000)
 assert u.reg_read(UC_ARM_REG_PC)==0x4025c
 u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,0xf0001)
 u.emu_start(0x5e689,0xf0000,count=20000)
 assert u.reg_read(UC_ARM_REG_PC)==0xf0000
 assert struct.unpack('<I',u.mem_read(0x6f6a4,4))[0]==0x67a44
 u.reg_write(UC_ARM_REG_SP,0x3001f000)
 u.reg_write(UC_ARM_REG_R0,1);u.reg_write(UC_ARM_REG_R1,2);u.reg_write(UC_ARM_REG_R2,0)
 u.emu_start(0x4b9d1,0x4ba30,count=20000)
 assert u.reg_read(UC_ARM_REG_PC)==0x4ba30
 descriptor=u.reg_read(UC_ARM_REG_SL)
 dest,length,record=struct.unpack('<III',u.mem_read(descriptor,12))
 assert descriptor==0x67a50 and (dest,length)==(0x75000,0x3000)
 source=u.reg_read(UC_ARM_REG_SB);assert source==0x21000000
 payload=b[0x2b800:0x2b800+length];assert payload[:4]==b'OVL1'
 u.mem_write(source,payload)
 u.emu_start(0x4ba37,0x4ba7a,count=100000)
 assert u.reg_read(UC_ARM_REG_PC)==0x4ba7a
 assert bytes(u.mem_read(dest,length))==payload
 runtime=bytes(u.mem_read(0,0x100000))
 entry=0x751ce
 targets=[0x438ba,0x438c2,0x56384,0x5aeb2,0x5b844] if ident=='037' else [0x438ba,0x438c2,0x563b0,0x5aee6,0x5b878]
 def literal(at):
  h=struct.unpack_from('<H',runtime,at)[0];assert h&0xf800==0x4800
  return struct.unpack_from('<I',runtime,((at+4)&~3)+(h&255)*4)[0]
 ptr=literal(entry+4)+4
 # The actual instruction selects the second CID pointer slot.
 assert runtime[entry+8:entry+10]==bytes.fromhex('4668')
 state_base=literal(targets[0]);assert state_base==literal(targets[1])
 assert literal(targets[4])==0x40000000
 cases=[]
 exec(test_code,globals())
 rows.append(dict(id=ident,source_sha256=row['sha256'],status='PASS_STAGED_RUNTIME_CID',entry=hex(entry),context_pointer=hex(ptr),state_base=hex(state_base),case_count=len(cases),cases=cases,overlay=dict(file_offset='0x2b800',runtime_address=hex(dest),length=length,record_field=hex(record),sha256=hashlib.sha256(payload).hexdigest()),helper_stubs=False,persistence_verified=False))
report=dict(images=rows,shared_cases_sha256=hashlib.sha256(reference).hexdigest(),crc_reference_sha256=hashlib.sha256(frozen).hexdigest(),hardware_operations=False,limits=['Storage reader skipped; original OVL1 bytes staged before real magic check and memcpy.','Scatter and descriptor initialization execute; MMIO and request/state inputs are synthetic.','No full dispatcher, unlock command, controller completion or persistent write is established.'])
(BASE/'research/cid037_081_runtime.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps([dict(id=r['id'],status=r['status'],cases=r['case_count']) for r in rows]))
