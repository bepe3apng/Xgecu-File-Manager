"""Native046 field clear and separate save payload; explicitly discontinuous suffixes."""
from pathlib import Path
import json,hashlib,struct
from unicorn import *
from unicorn.arm_const import *
p=Path(__file__).with_name('trace_raw046_native_startup.py')
source=p.read_text(encoding='utf-8').split('snapshots=[]')[0]
exec(compile(source,str(Path(__file__)),'exec'))
assert u.reg_read(UC_ARM_REG_PC)==0x41432
startup=dict(pc=hex(u.reg_read(UC_ARM_REG_PC)),code_hook_hits=count[0],records=list(records))
glob=struct.unpack_from('<I',image,0x701c)[0]
runtime=struct.unpack_from('<I',image,0x7020)[0]
assert glob==0x62400 and runtime==0x6c568
assert bytes(u.mem_read(0x60000,4))==b'BOOT' and bytes(u.mem_read(glob,4))==b'GLOB'
# Distinct nonzero markers ensure the clear is observed, rather than checking preexisting zeros.
counter=glob+0x13c4;volatile=runtime+0x41c
u.mem_write(counter,struct.pack('<I',0x11223344))
u.mem_write(volatile,struct.pack('<I',0x55667788))
u.reg_write(UC_ARM_REG_R4,glob)
u.reg_write(UC_ARM_REG_SP,0x75000)
boundaries=[]
def bound(uc,a,size,data):
 if a in (0x46fba,0x44972):
  boundaries.append(hex(a));uc.emu_stop()
h=u.hook_add(UC_HOOK_CODE,bound);u.ctl_remove_cache(0x40000,0x80010)
u.emu_start(0x46fab,0x100000,count=100)
assert boundaries==['0x46fba']
assert bytes(u.mem_read(counter,4))==bytes(4)
assert bytes(u.mem_read(volatile,4))==bytes(4)
cleared=bytes(u.mem_read(glob,0x1400))
# Separate save-function entry: no completion/return of skipped read helper is injected.
buffer=0x20010000
u.mem_write(buffer,b'\xa5'*0x3400)
u.reg_write(UC_ARM_REG_SP,0x75000);u.reg_write(UC_ARM_REG_LR,0x100001)
for reg,value in [(UC_ARM_REG_R0,7),(UC_ARM_REG_R1,0),(UC_ARM_REG_R2,0),(UC_ARM_REG_R3,buffer)]:u.reg_write(reg,value)
u.ctl_remove_cache(0x40000,0x80010)
before_events=len(events)
u.emu_start(0x44f73,0x100000,count=30000)
assert boundaries==['0x46fba','0x44972'],(boundaries,events)
assert len(events)==before_events
packed=bytes(u.mem_read(buffer+0x2000,0x1400))
updated=bytes(u.mem_read(glob,0x1400))
assert packed==updated
assert packed[0x13c4:0x13c8]==bytes(4)
assert bytes(u.mem_read(buffer,0x2000))==b'\xa5'*0x2000
changes=[hex(i) for i,(a,b) in enumerate(zip(cleared,updated)) if a!=b]
report=dict(id='046',source_sha256=row['sha256'],native_scatter=startup,diagnostic_reset_suffix=dict(entry='0x46faa',boundary='0x46fba',glob=hex(glob),cleared_counter=hex(counter),cleared_runtime=hex(volatile),counter_marker='0x11223344',runtime_marker='0x55667788'),separate_save_entry=dict(entry='0x44f72',boundary='0x44972',arguments=dict(r0=7,r1=0,r2=0,r3=hex(buffer)),copied_bytes=0x1400,destination=hex(buffer+0x2000),sha256=hashlib.sha256(packed).hexdigest(),packed_matches_current_glob=True,counter_zero_in_packed_payload=True,save_changed_glob_byte_offsets=changes,untouched_buffer_prefix=True,write_helper_registers={name:hex(u.reg_read(reg)) for name,reg in [('r0',UC_ARM_REG_R0),('r1',UC_ARM_REG_R1),('r2',UC_ARM_REG_R2),('r3',UC_ARM_REG_R3)]}),limitations=['Original image/scatter establishes BOOT/GLOB memory placement after explicitly staging firmware; no physical load is executed.','Nonzero counter/runtime markers are diagnostic inputs, not real device data.','Reset entered at suffix0x46faa after prerequisite call0x46200; stops before allocator0x4ad9e. Prerequisite and read0x446bc were not completed or bypassed with fake return values.','Save0x44f72 entered separately with explicit buffer pointer; discontinuity is not a full reset/CID route.','Payload copied by native code; execution stops before write helper0x44972. No submit, controller completion, persistent storage or cold reload executed.','Field clear and serialization alone do not establish authenticated RPMB semantics or permanent key removal.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
