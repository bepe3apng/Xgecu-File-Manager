"""Continue original reset with bounded, explicitly staged data prerequisites."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import UC_ARM_REG_PC,UC_ARM_REG_SP
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/boot005_prerequisites.json'
assert not output.exists(),'Preserve previous evidence'
cat=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
row=next(r for r in cat['images'] if r['id']=='005')
raw=(BASE/row['file']).read_bytes();assert hashlib.sha256(raw).hexdigest()==row['sha256']
parts=next(r for r in json.loads((BASE/'research/container_parts94.json').read_text())['images'] if r['id']=='005')['parts']
sel=next(r for r in json.loads((BASE/'research/container_selectors_runtime.json').read_text())['images'] if r['id']=='005')
cases=[]
for indexes in ((),(3,),(3,4)):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0x40000,0x40000)
 boot=parts[0];off=int(boot['file_offset'],16);u.mem_write(0x40000,raw[off:off+boot['bytes']])
 staged=[]
 if indexes:u.mem_map(0x20010000,0x30000)
 for index in indexes:
  part=parts[index];off=int(part['file_offset'],16);data=raw[off:off+part['bytes']]
  assert hashlib.sha256(data).hexdigest()==part['sha256']
  dest=int(next(s for s in sel['selections'] if s['index']==index)['selected_destination'],16)
  u.mem_write(dest,data);staged.append(dict(index=index,destination=hex(dest),bytes=len(data),sha256=part['sha256']))
 u.reg_write(UC_ARM_REG_SP,int.from_bytes(raw[int(boot['file_offset'],16):int(boot['file_offset'],16)+4],'little'))
 tail=[];seen=[];invalid=[];steps=[0]
 def code(uc,at,size,user):
  steps[0]+=1;tail.append(hex(at))
  if len(tail)>24:tail.pop(0)
  if at in (0x40180,0x40188,0x4025c,0x4128a,0x410ca,0x41bfc,0x4382c) and hex(at) not in seen:seen.append(hex(at))
 def bad(uc,access,at,size,value,user):
  invalid.append(dict(access=access,address=hex(at),size=size,pc=hex(uc.reg_read(UC_ARM_REG_PC))));return False
 u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,bad);error=None
 try:u.emu_start(0x40181,0x80000,count=250000)
 except UcError as exc:error=str(exc)
 case=dict(staged=staged,seen=seen,tail=tail,invalid=invalid,error=error,final_pc=hex(u.reg_read(UC_ARM_REG_PC)),steps=steps[0],status='OBSERVED_BOUNDARY')
 cases.append(case);print(json.dumps(case),flush=True)
report=dict(id='005',source_sha256=row['sha256'],status='PARTIAL_RESET_PREREQUISITES',case_count=len(cases),cases=cases,hardware_operations=False,storage_read_executed=False,helper_stubs=False,full_runtime_map_verified=False,persistence_verified=False,limits=['Only original reset and boot code execute; main and part2 are absent.','Part3/part4 bytes are manually staged at selector destinations; this does not establish how or when actual storage loading occurs.','Mapped prerequisite RAM outside supplied parts is zero-filled by Unicorn, not measured device state.','No peripheral MMIO completion or ROM helper is substituted. Invalid accesses and instruction limits are boundaries, not successful startup.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
