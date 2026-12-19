"""038: real scatter, descriptor init, loader prefix and staged post-read copy."""
from pathlib import Path
import json,hashlib,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
cat=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
row=next(x for x in cat['images'] if x['id']=='038')
b=(BASE/row['file']).read_bytes()
assert hashlib.sha256(b).hexdigest()==row['sha256']
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
u.mem_map(0,0x100000);u.mem_write(0x40000,b)
u.mem_map(0x20000000,0x80000)
u.mem_map(0x21000000,0x10000)
u.mem_map(0x30000000,0x20000)
u.mem_map(0x40004000,0x1000)
u.reg_write(UC_ARM_REG_SP,0x76800)
u.emu_start(0x40181,0x4025c,count=100000)
assert u.reg_read(UC_ARM_REG_PC)==0x4025c
descriptor=struct.unpack('<III',u.mem_read(0x671c0,12))
assert descriptor==(0x5b898,0x4768,0x31a)
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,0xf0001)
u.emu_start(0x5e3a1,0xf0000,count=20000)
assert u.reg_read(UC_ARM_REG_PC)==0xf0000
assert struct.unpack('<I',u.mem_read(0x7027c,4))[0]==0x671c0
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,0xf0001)
u.reg_write(UC_ARM_REG_R0,0);u.reg_write(UC_ARM_REG_R1,2);u.reg_write(UC_ARM_REG_R2,0)
u.emu_start(0x4a991,0x4a9f4,count=20000)
assert u.reg_read(UC_ARM_REG_PC)==0x4a9f4
assert u.reg_read(UC_ARM_REG_R6)==0 and u.reg_read(UC_ARM_REG_R8)==0x671c0
source=u.reg_read(UC_ARM_REG_SL)
assert source==0x21000000
dest,size,record=descriptor
payload=b[0x27000:0x27000+size]
assert payload[:4]==b'OVL0' and len(payload)==size
u.mem_write(source,payload)
# Resume on the post-read path; neither read nor its success response is emulated.
u.emu_start(0x4a9fb,0x4aa38,count=100000)
assert u.reg_read(UC_ARM_REG_PC)==0x4aa38
assert bytes(u.mem_read(dest,size))==payload
report=dict(images=[dict(id='038',source_sha256=row['sha256'],status='PASS_STAGED_OVERLAY_MAPPING',file_offset='0x27000',runtime_address=hex(dest),length=size,payload_sha256=hashlib.sha256(payload).hexdigest(),descriptor_address='0x671c0',descriptor_words=[hex(x) for x in descriptor],selector=0,storage_read_executed=False,synthetic_source=hex(source),scatter_executed=True,descriptor_init_executed=True,copy_site='0x4aa2e')],limits=['External scatter source 0x2003bc10 is synthetic zero memory; its contents are not established.','MMIO 0x40004000 is passive synthetic memory.','The storage operation and its return are skipped; original OVL0 bytes are explicitly staged before post-read magic/copy.','Full startup, controller completion and persistence are not verified.'],hardware_operations=False)
(BASE/'research/family_e_overlay038.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(id='038',status=report['images'][0]['status'],destination=hex(dest),length=size)))
