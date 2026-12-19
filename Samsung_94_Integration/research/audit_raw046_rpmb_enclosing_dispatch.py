"""Original enclosing RPMB dispatcher; stop before unmodelled save/other callees."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
row=next(x for x in json.loads((ROOT/'catalog.json').read_text())['images'] if x['id']=='046')
raw=(ROOT/row['file']).read_bytes();assert hashlib.sha256(raw).hexdigest()==row['sha256']
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
def word(a):return struct.unpack_from('<I',raw,a-0x40000)[0]
def literal(pc):
 i=next(cs.disasm(raw[pc-0x40000:pc-0x40000+4],pc,count=1))
 displacement=int(i.op_str.split('#')[1].split(']')[0],0)
 return word(((pc+4)&~3)+displacement)
slot=literal(0x432bc);framebase=literal(0x432f2);xor=literal(0x43304)
assert next(cs.disasm(raw[0x32e0:0x32e2],0x432e0)).op_str=='#0x432f0'
cases=[]
for direction,request,frame_result in [(0,1,0),(0,1,0x80),(0,1,1),(0,3,0),(1,1,0),(1,2,0),(1,4,0),(1,5,0)]:
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0x40000,raw)
 context=0x80000;result=0x81000;stop=0x90000
 # Map literal-addressed diagnostic RAM without inventing its startup contents.
 pages=set()
 for address,length in ((slot,4),(framebase,0xe4)):
  for page in range(address&~0xfff,(address+length+0xfff)&~0xfff,0x1000):
   if page>=0x100000 and page not in pages:
    u.mem_map(page,0x1000);pages.add(page)
 u.mem_write(slot,struct.pack('<I',context))
 u.mem_write(context,b'\xa5'*0x80)
 u.mem_write(context+0x42,struct.pack('<H',request))
 u.mem_write(context+0x40,struct.pack('<H',frame_result))
 words=[0x12340000+k for k in range(8)]
 u.mem_write(framebase+0xc4,struct.pack('<8I',*words))
 before=bytes(u.mem_read(context,0x80))
 u.reg_write(UC_ARM_REG_SP,0x8f000);u.reg_write(UC_ARM_REG_LR,stop|1)
 u.reg_write(UC_ARM_REG_R0,result);u.reg_write(UC_ARM_REG_R1,direction)
 trace=[];boundary=[]
 def hook(uc,pc,size,_):
  trace.append(hex(pc))
  if pc in (0x44604,0x43818,0x431d2,0x42f4c,0x42e5e):
   boundary.append(hex(pc));uc.emu_stop()
 u.hook_add(UC_HOOK_CODE,hook)
 u.emu_start(0x432b9,stop,count=1000)
 pc=u.reg_read(UC_ARM_REG_PC);after=bytes(u.mem_read(context,0x80))
 selected=direction==0 and request==1
 if selected:
  assert '0x432e0' in trace and '0x432f0' in trace
  if frame_result in (0,0x80):
   assert boundary==['0x44604']
   assert struct.unpack_from('<I',after)[0]==1
   assert list(struct.unpack_from('<8I',after,4))==[x^xor for x in words]
  else:assert pc==stop and after==before
 else:assert '0x432f0' not in trace
 cases.append(dict(direction=direction,request=request,frame_result=frame_result,stop_pc=hex(pc),boundary=boundary,trace=trace,context_before=before.hex(),context_after=after.hex(),returned_result=word(result) if False else int.from_bytes(u.mem_read(result,4),'little')))
report=dict(id='046',source_sha256=row['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),context_pointer_slot=hex(slot),frame_base=hex(framebase),xor_constant=hex(xor),cases=cases,correction='0x432f0 is an internal branch of enclosing entry 0x432b8; absence of a direct BL does not imply indirect-only reachability.',limits=['Supplied context, frame, stack and diagnostic entry; startup and outer caller not established.','Stops before save helper and other callees, no substituted return or completion.','Key programming branch is not a reset and no persistent write or cold load is modelled.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),slot=hex(slot),frame_base=hex(framebase),cases=[{k:v for k,v in c.items() if k not in ('trace','context_before','context_after')} for c in cases])))
