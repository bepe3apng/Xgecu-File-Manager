"""Source-bound boot split-layout proof from independent startup/BL/literal constraints."""
from pathlib import Path
import json,hashlib,struct
from capstone import *
from capstone.arm import *
from unicorn import *
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
sha=lambda b:hashlib.sha256(b).hexdigest()
row=next(x for x in json.loads((ROOT/'catalog.json').read_text())['images'] if x['id']=='050')
raw=(ROOT/row['file']).read_bytes();assert sha(raw)==row['sha256']
record=next(x for x in json.loads((ROOT/'research/container_parts94.json').read_text())['images'] if x['id']=='050');assert record['source_sha256']==row['sha256']
p=record['parts'][0];off=int(p['file_offset'],16);boot=raw[off:off+p['bytes']];assert sha(boot)==p['sha256']
SPLIT=0x14c8;BASE=0x60000;DELTA=BASE-(0x40000+SPLIT)
loader=boot[SPLIT:0x3bec]
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);cs.detail=True
def decode(runtime):
 i=next(cs.disasm(loader[runtime-BASE:runtime-BASE+4],runtime,count=1));return i
constraints=[]
for file_pc,target in [(0x43864,0x40bb8),(0x4399a,0x40aca)]:
 pc=file_pc+DELTA;i=decode(pc);assert i.mnemonic=='bl' and i.op_str==hex(target).replace('0x','#0x')
 constraints.append(dict(file_pc=hex(file_pc),runtime_pc=hex(pc),target=hex(target),bytes=i.bytes.hex()))
for startup_pc,target,file_pc in [(0x41312,0x6015c,0x41624),(0x4131a,0x6250c,0x439d4)]:
 i=next(cs.disasm(boot[startup_pc-0x40000:startup_pc-0x40000+4],startup_pc,count=1));assert i.mnemonic=='bl' and i.op_str=='#'+hex(target)
 assert file_pc+DELTA==target and decode(target).mnemonic.startswith('push')
 constraints.append(dict(startup_pc=hex(startup_pc),target=hex(target),source_file_pc=hex(file_pc),bytes=i.bytes.hex()))
assert struct.unpack_from('<I',loader,0x625c4-BASE)[0]==0x62714
assert BASE<=0x62714<BASE+len(loader)
# Execute selector continuously through its original memset into the request builder.
cases=[]
for index in (1,2,3,4,5):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);u.mem_map(0x40000,0x50000)
 u.mem_write(0x40000,boot[:SPLIT]);u.mem_write(BASE,loader)
 header=0x80000;u.mem_write(header,raw[:0x100])
 u.reg_write(UC_ARM_REG_SP,0x7f000);u.reg_write(UC_ARM_REG_LR,0x90001)
 for reg,value in [(UC_ARM_REG_R0,header),(UC_ARM_REG_R1,index),(UC_ARM_REG_R2,0),(UC_ARM_REG_R3,0)]:u.reg_write(reg,value)
 trace=[];boundary=[]
 def hook(uc,pc,size,_):
  expected=None
  if 0x40000<=pc and pc+size<=0x40000+SPLIT:expected=boot[pc-0x40000:pc-0x40000+size]
  if BASE<=pc and pc+size<=BASE+len(loader):expected=loader[pc-BASE:pc-BASE+size]
  assert expected is not None and bytes(uc.mem_read(pc,size))==expected,hex(pc)
  trace.append(hex(pc))
  if pc==0x622fc:
   boundary.append(dict(pc=hex(pc),r0=hex(uc.reg_read(UC_ARM_REG_R0)),r1=hex(uc.reg_read(UC_ARM_REG_R1)),slot=uc.reg_read(UC_ARM_REG_R2),units=uc.reg_read(UC_ARM_REG_R3),destination=hex(int.from_bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_SP),4),'little'))))
   uc.emu_stop()
 u.hook_add(UC_HOOK_CODE,hook);u.ctl_remove_cache(0x40000,0x90000);u.emu_start((0x4392a+DELTA)|1,0x90000,count=3000)
 assert u.reg_read(UC_ARM_REG_PC)==0x622fc and '0x40bb8' in trace
 part=record['parts'][index];assert boundary[0]['slot']==part['first_slot_number']
 cases.append(dict(index=index,instructions=len(trace),boundary=boundary[0],native_memset_executed=True,trace=trace))
r=dict(id='050',source_sha256=row['sha256'],script_sha256=sha(Path(__file__).read_bytes()),boot_sha256=sha(boot),layout=dict(prefix_file_offset='0x0',prefix_runtime='0x40000',prefix_bytes=SPLIT,loader_file_offset=hex(SPLIT),loader_runtime=hex(BASE),loader_bytes=len(loader),delta_from_flat_address=hex(DELTA),loader_sha256=sha(loader)),constraints=constraints,selector_runtime=hex(0x4392a+DELTA),cases=cases,findings=['Startup calls and two independent calls to original memory helpers agree on loader runtime base 0x60000.','Earlier flat boot selector addresses 0x4392a/0x4384a/0x437c4 correspond to runtime 0x62462/0x62382/0x622fc.','Earlier apparent ROM calls 0x22080 and 0x21f92 decode as native memset 0x40bb8 and memcpy 0x40aca at runtime.','All five original selectors execute native memset and reach request builder without helper substitution.'],limitations=['Split runtime placement is explicit and inferred from independent code constraints; host transfer placing the loader is not executed.','Original container header is diagnostic input; native cold header production remains unresolved.','Stop before request builder executes; no MMIO status, storage data, IRQ, completion or persistence supplied.','Historical flat-layout reports preserved and must not be used to infer runtime branch targets.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8');print(json.dumps({k:v if k!='cases' else [{kk:vv for kk,vv in c.items() if kk!='trace'} for c in v] for k,v in r.items()},indent=2))
