"""Source-bound startup/record/BOOT dependency chain plus strict diagnostic entries."""
from pathlib import Path
import json,hashlib,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from unicorn import UcError,UC_HOOK_CODE
from unicorn.arm_const import *
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
ROOT=Path(__file__).resolve().parents[1]
sha=lambda b:hashlib.sha256(b).hexdigest()
row=next(r for r in json.loads((ROOT/'catalog.json').read_text())['images'] if r['id']=='050')
raw=(ROOT/row['file']).read_bytes();assert sha(raw)==row['sha256']
meta=next(r for r in json.loads((ROOT/'research/container_parts94.json').read_text())['images'] if r['id']=='050');assert meta['source_sha256']==row['sha256']
parts=[]
for p in meta['parts']:
 at=int(p['file_offset'],16);b=raw[at:at+p['bytes']];assert sha(b)==p['sha256'];parts.append(b)
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
def one(index,base,pc):
 i=next(cs.disasm(parts[index][pc-base:pc-base+4],pc,count=1))
 return dict(pc=hex(pc),bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
checks=[]
def check(index,base,pc,mnemonic,operands):
 i=one(index,base,pc);assert (i['mnemonic'],i['operands'])==(mnemonic,operands),i;checks.append(i)
for pc,target in ((0x41328,0x5aa4e),(0x41332,0x5c762),(0x41350,0x5a82e),(0x4135c,0x5c666),(0x41368,0x4dfe2),(0x41398,0x5a738)):
 check(0,0x40000,pc,'bl',hex(target).replace('0x','#0x'))
for pc,m,o in ((0x4134e,'mov','r0, sp'),(0x41366,'add','r0, sp, #4'),(0x41354,'movs','r7, r0'),(0x41356,'beq','#0x41394')):check(0,0x40000,pc,m,o)
for pc,target in ((0x4dfec,0x5b170),(0x4e014,0x5a6c8)):check(1,0x414c8,pc,'bl',hex(target).replace('0x','#0x'))
for pc,m,o in ((0x4dff6,'cmp','r0, #1'),(0x4dff8,'beq','#0x4e004')):check(1,0x414c8,pc,m,o)
for pc,m,o in ((0x5a850,'ldr','r1, [r0, #0x34]'),(0x5a856,'adds','r1, r1, #1'),(0x5a85c,'movs','r0, #0'),(0x5a85e,'bl','#0x4c3b4'),(0x5a866,'ldr','r1, [r4]'),(0x5a868,'cmp','r1, r8'),(0x5a888,'mov','r3, r4'),(0x5a88a,'mov','r0, r2'),(0x5a88c,'bl','#0x4c3b4'),(0x5a8b6,'movs','r2, #0xc'),(0x5a8bc,'bl','#0x40aca'),(0x5a748,'bl','#0x5b0f6'),(0x5b13a,'bl','#0x44f72'),(0x5b164,'bl','#0x44f72'),(0x5b384,'ldr.w','r0, [sb]'),(0x5b388,'cmp','r0, r1'),(0x5b38a,'beq','#0x5b392')):check(2,0x5a480,pc,m,o)
def literal(pc):return struct.unpack_from('<I',parts[2],pc-0x5a480)[0]
assert literal(0x5a960)==0x20030000 and literal(0x5a964)==0x20091205 and literal(0x5a968)==0x673b0
assert literal(0x5b65c)==0x544f4f42
setup=Path(__file__).with_name('trace_container050_startup_dependencies.py')
setup_text=setup.read_text(encoding='utf-8').split('# Main transfer is explicitly staged')[0]
cases=[]
for entry in (0x5a82e,0x5a738):
 ns={'__file__':str(Path(__file__))};exec(compile(setup_text,str(setup),'exec'),ns)
 u=ns['u'];ns['active'][0]=(0x40000,parts[0][:0x14c8])
 for index,base in ((1,0x414c8),(2,0x5a480)):
  u.mem_write(base,parts[index]);ns['active'].append((base,parts[index]))
 ns['phase'][0]='diagnostic_bootstrap_entries'
 for init in (0x5133c,0x52a44,0x5aa4e):
  u.reg_write(UC_ARM_REG_SP,0x7f000);u.reg_write(UC_ARM_REG_LR,0x90001)
  u.ctl_remove_cache(0x40000,0x90000);u.emu_start(init|1,0x90000,count=100000)
  assert u.reg_read(UC_ARM_REG_PC)==0x90000 and not ns['events']
 u.reg_write(UC_ARM_REG_R0,0x80000);u.reg_write(UC_ARM_REG_R1,0x80010)
 u.reg_write(UC_ARM_REG_SP,0x7f000);u.reg_write(UC_ARM_REG_LR,0x90001)
 ns['events'].clear();ns['tail'].clear();before=ns['count'][0];reached=[]
 def mark(uc,pc,size,_):
  if pc in (0x4c3b4,0x5b0f6,0x44f72,0x5b170):reached.append(hex(pc))
 u.hook_add(UC_HOOK_CODE,mark);u.ctl_remove_cache(0x40000,0x90000);error=None
 try:u.emu_start(entry|1,0x90000,count=100000)
 except UcError as exc:error=str(exc)
 assert ns['events'],'No classified boundary; inspect instruction limit'
 cases.append(dict(entry=hex(entry),instructions=ns['count'][0]-before,stop_pc=hex(u.reg_read(UC_ARM_REG_PC)),events=list(ns['events']),reached=reached,error=error,tail=list(ns['tail'])))
r=dict(id='050',source_sha256=row['sha256'],script_sha256=sha(Path(__file__).read_bytes()),setup_sha256=sha(setup.read_bytes()),checked_instructions=checks,static_dataflow=dict(startup_order=['save metadata initializer','geometry producer/converter','record scanner','BOOT reader','RPMB context binding after BOOT reader returns1'],record_marker='0x20091205',record_destination='0x20030000',record_copy_bytes=12,scanner_output='startup stack+0',boot_table_argument='startup stack+4; two halfwords in copied record',descriptor_field='0x673b0+0x34, then +1',file_header_candidate_field34=hex(struct.unpack_from('<I',raw,0x34)[0]),boot_signature='0x544f4f42',fallback='0x5a738 calls 0x5b0f6, which calls save0x44f72; fallback is not independent cold-read'),cases=cases,limitations=['Static callsites/dataflow do not prove successful execution of the whole startup.','File header field0x34 is20; it is not asserted to be a cold RAM descriptor or a physical sector address.','Diagnostic entries after scatter and explicit staging; native bindings/allocator metadata/save initializer run separately.','No production geometry, record, BOOT content, MMIO response, IRQ, callback or completion supplied.','Fallback contains save callsites; their actual completion and durable effects remain unverified.','Persistent reset and independent cold-read remain unverified.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),checked_instructions=len(checks),static_dataflow=r['static_dataflow'],cases=cases),indent=2))
