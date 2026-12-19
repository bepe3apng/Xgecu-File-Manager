"""Execute overlay selector/table setup and post-read magic/copy, with staged input.
Storage reads and allocation are deliberately not modeled or reported as executed.
"""
from pathlib import Path
import json,re,struct,hashlib
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
catalog=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
rows=[]
for ident in ['008','009','022','047','056','059','060','062','063','068','076','083']:
 row=next(x for x in catalog['images'] if x['id']==ident)
 b=(BASE/row['file']).read_bytes()
 assert hashlib.sha256(b).hexdigest()==row['sha256']
 hits=[m.start() for m in re.finditer(bytes.fromhex('49463846'),b) if 0xad00<m.start()<0xb300]
 assert len(hits)==1
 copy=hits[0]-4
 starts=[m.start() for m in re.finditer(bytes.fromhex('2de9f04f8bb0'),b[:copy])]
 entry=0xb080 if ident=='060' else starts[-1]
 ins=list(cs.disasm(b[entry:copy+12],entry+0x40000))
 alloc=next(i for k,i in enumerate(ins[:-1]) if i.mnemonic=='bl' and ins[k+1].mnemonic=='mov' and ins[k+1].op_str=='sb, r0')
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
 u.mem_map(0,0x100000);u.mem_write(0x40000,b)
 u.mem_map(0x30000000,0x20000)
 u.reg_write(UC_ARM_REG_SP,0x3001f000)
 u.reg_write(UC_ARM_REG_R0,0x73400)
 u.reg_write(UC_ARM_REG_R1,0);u.reg_write(UC_ARM_REG_R2,0)
 u.emu_start((entry+0x40000)|1,alloc.address,count=20000)
 assert u.reg_read(UC_ARM_REG_PC)==alloc.address
 assert u.reg_read(UC_ARM_REG_R5)==1
 sp=u.reg_read(UC_ARM_REG_SP)
 size,record=struct.unpack('<II',u.mem_read(sp+8,8))
 assert size==0x3800 and record==18
 source=0x30002000
 payload=b[0x1f800:0x1f800+size]
 assert len(payload)==size and payload[:4]==b'OVL1'
 u.mem_write(source,payload)
 u.reg_write(UC_ARM_REG_SB,source)
 # Resume after the unmodeled storage operation, before the real magic check.
 magic=copy-20 if ident=='076' else copy-24
 if ident=='076':
  table=b.find(b'OVL0')
  assert table>=0 and b[table+4:table+8]==b'OVL1'
  u.reg_write(UC_ARM_REG_FP,table+0x40000)
 else:
  u.reg_write(UC_ARM_REG_FP,sp)
 u.emu_start((magic+0x40000)|1,copy+12+0x40000,count=100000)
 assert u.reg_read(UC_ARM_REG_PC)==copy+12+0x40000
 assert bytes(u.mem_read(0x73400,size))==payload
 rows.append(dict(id=ident,source_sha256=row['sha256'],status='PASS_STAGED_OVERLAY_MAPPING',entry=hex(entry+0x40000),selector=1,table_size=size,table_record=record,file_offset='0x1f800',runtime_address='0x73400',length=size,payload_sha256=hashlib.sha256(payload).hexdigest(),copy_site=hex(copy+0x40000),storage_read_executed=False,allocator_executed=False,synthetic_source=hex(source),executed_segments=['selector and descriptor-table setup','post-read magic check and real memcpy']))
report=dict(images=rows,limits=['Staged bytes are original OVL1 bytes; storage reader and allocation are not executed.','This proves selector/table/copy placement with staged storage input, not a complete startup or hardware loading path.'],hardware_operations=False)
(BASE/'research/family_e_overlay.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(images=len(rows),passed=len(rows))))
