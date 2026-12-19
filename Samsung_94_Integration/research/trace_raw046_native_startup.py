"""Original046 reset/scatter provenance; no MMIO responses or helper substitution."""
from pathlib import Path
import json,hashlib,struct,collections
from unicorn import *
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
row=next(x for x in json.loads((ROOT/'catalog.json').read_text())['images'] if x['id']=='046')
image=(ROOT/row['file']).read_bytes();assert hashlib.sha256(image).hexdigest()==row['sha256']
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
u.mem_map(0x40000,0x41000);u.mem_write(0x40000,b'\xa5'*0x41000);u.mem_write(0x40000,image)
u.mem_map(0x20000000,0x80000);u.mem_write(0x20000000,b'\xa5'*0x80000)
u.reg_write(UC_ARM_REG_SP,struct.unpack_from('<I',image,0)[0])
records=[];events=[];tail=collections.deque(maxlen=24);count=[0];phase=['scatter']
def code(uc,a,size,data):
 count[0]+=1;tail.append(hex(a))
 if not (0x40000<=a and a+size<=0x40000+len(image)):
  events.append(dict(kind='outside_original_code',pc=hex(a)));uc.emu_stop();return
 if bytes(uc.mem_read(a,size))!=image[a-0x40000:a-0x40000+size]:
  events.append(dict(kind='instruction_changed',pc=hex(a)));uc.emu_stop();return
 if a==0x401a6:
  records.append(dict(source=hex(uc.reg_read(UC_ARM_REG_R0)),destination=hex(uc.reg_read(UC_ARM_REG_R1)),bytes=uc.reg_read(UC_ARM_REG_R2),dispatch=hex(uc.reg_read(UC_ARM_REG_R3))))
 if a==0x4025c:phase[0]='after_scatter'
 if a==0x41432:
  events.append(dict(kind='native_application_initializer_boundary',pc=hex(a)));uc.emu_stop()
def invalid(uc,access,address,size,value,data):
 events.append(dict(kind='unmodeled_access',pc=hex(uc.reg_read(UC_ARM_REG_PC)),access=access,address=hex(address),size=size));return False
u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
error=None
try:u.emu_start(struct.unpack_from('<I',image,4)[0],0x100000,count=500000)
except UcError as e:error=str(e)
snapshots=[]
for record in records:
 a=int(record['destination'],16);n=record['bytes']
 if 0<n<=0x80000:
  try:
   data=bytes(u.mem_read(a,n))
   snapshots.append(dict(destination=record['destination'],bytes=n,sha256=hashlib.sha256(data).hexdigest(),all_zero=not any(data),prefix=data[:32].hex()))
  except UcError:pass
report=dict(id='046',source_sha256=row['sha256'],entry=hex(struct.unpack_from('<I',image,4)[0]),phase=phase[0],instructions=count[0],pc=hex(u.reg_read(UC_ARM_REG_PC)),records=records,scatter_destinations=snapshots,events=events,tail=list(tail),error=error,limitations=['Original image explicitly staged at vector-derived0x40000; physical loading is not executed.','Mapped RAM initially poisoned; no ready metadata, geometry or controller state supplied.','Every executed instruction must match original file bytes; no substituted helpers and no MEM_WRITE hook.','Bounded execution stops before application initializer0x41432 or at first absent dependency.','No CID command, persistent RPMB reset or cold reload established.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
