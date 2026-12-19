"""Run two-request gate sequences using each image's actual dispatcher table."""
from pathlib import Path
import hashlib,json,re,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1];output=BASE/'research/unlock_container_family_runtime.json'
assert not output.exists(),'Preserve previous report'
cat=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
parts_rows=json.loads((BASE/'research/container_parts94.json').read_text())['images']
selectors=json.loads((BASE/'research/container_selectors_runtime.json').read_text())['images']
cids=json.loads((BASE/'research/cid_container_family_runtime.json').read_text())['images']
cids.append(json.loads((BASE/'research/cid005_parts_runtime.json').read_text()))
ref=(BASE/next(r['file'] for r in cat['images'] if r['id']=='005')).read_bytes()
signature=ref[0xa800+0x42272-0x41410:0xa800+0x4227a-0x41410]
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB);rows=[]
for ident in ('005','020','043','050','072','073','077','078'):
 row=next(r for r in cat['images'] if r['id']==ident);b=(BASE/row['file']).read_bytes()
 assert hashlib.sha256(b).hexdigest()==row['sha256']
 parts_row=next(r for r in parts_rows if r['id']==ident);sel=next(r for r in selectors if r['id']==ident);cid=next(r for r in cids if r['id']==ident)
 assert all(r['source_sha256']==row['sha256'] for r in (parts_row,sel,cid))
 parts=parts_row['parts'];boot=parts[0];boff=int(boot['file_offset'],16);bootbytes=b[boff:boff+boot['bytes']]
 reset=struct.unpack_from('<I',bootbytes,4)[0]&~1
 startup=list(cs.disasm(bootbytes[reset-0x40000:reset-0x40000+8],reset))
 assert len(startup)==2 and all(i.mnemonic=='bl' for i in startup)
 scatter,stop=[int(i.op_str[1:],0) for i in startup]
 main=parts[1];mainoff=int(main['file_offset'],16);payload=b[mainoff:mainoff+main['bytes']]
 base=int(sel['selections'][0]['selected_destination'],16)
 hits=[m.start() for m in re.finditer(re.escape(signature),payload)];assert len(hits)==1,(ident,hits)
 dispatcher=base+hits[0]-2
 def setup():
  u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0x40000,bootbytes);u.reg_write(UC_ARM_REG_SP,0x75000)
  u.emu_start(scatter|1,stop,count=200000);assert u.reg_read(UC_ARM_REG_PC)==stop
  for index in (1,2,5):
   part=parts[index];selection=next(s for s in sel['selections'] if s['index']==index)
   off=int(part['file_offset'],16);data=b[off:off+part['bytes']]
   assert hashlib.sha256(data).hexdigest()==part['sha256']
   u.mem_write(int(selection['selected_destination'],16),data)
  return u
 def literal(u,at):
  h=int.from_bytes(u.mem_read(at,2),'little');assert h&0xf800==0x4800,(ident,hex(at),hex(h))
  return int.from_bytes(u.mem_read(((at+4)&~3)+(h&255)*4,4),'little')
 cases=[];error=None
 try:
  for valid_arm in (True,False):
   for token in (0xef50,0xcced82,0xef51):
    u=setup();table=literal(u,dispatcher);wrapper=int.from_bytes(u.mem_read(table+62*4,4),'little')&~1
    assert bytes(u.mem_read(wrapper,6))==bytes.fromhex('2de9f0410546'),(ident,hex(wrapper))
    arm=literal(u,wrapper+0x16);arm_at=literal(u,wrapper+6)-0x224+0x10
    state_at=int(cid['state_base'],16)+int(cid['state_offset'],16)
    assert int.from_bytes(u.mem_read(arm_at,4),'little')==0
    u.mem_map(0x40000000,0x20000)
    for at,value in [(0x4000004c,1),(0x4000005c,0x180),(int(cid['context_pointer'],16),0x60000)]:u.mem_write(at,struct.pack('<I',value))
    before=bytes(u.mem_read(table,268));stages=[];tail=[]
    def hook(uc,at,size,user):
     tail.append(hex(at))
     if len(tail)>12:tail.pop(0)
    u.hook_add(UC_HOOK_CODE,hook)
    for value in (arm if valid_arm else arm^1,token):
     u.mem_write(0x74000,struct.pack('<II',62,value))
     for reg,v in [(UC_ARM_REG_R0,0x74000),(UC_ARM_REG_SP,0x75000),(UC_ARM_REG_LR,0xf0001)]:u.reg_write(reg,v)
     u.emu_start(dispatcher|1,0xf0000,count=100000)
     assert u.reg_read(UC_ARM_REG_PC)==0xf0000,(ident,tail)
     stages.append(dict(value=hex(value),armed_state=hex(int.from_bytes(u.mem_read(arm_at,4),'little')),gate_state=int.from_bytes(u.mem_read(state_at,4),'little'),returned=True))
    assert stages[-1]['gate_state']==int(valid_arm and token in (0xef50,0xcced82)),(ident,stages)
    assert bytes(u.mem_read(table,268))==before
    cases.append(dict(valid_arm=valid_arm,token=hex(token),stages=stages,command_table_unchanged=True))
 except (AssertionError,UcError) as exc:error=str(exc)
 result=dict(id=ident,source_sha256=row['sha256'],status='PASS_STAGED_DISPATCH62_SEQUENCE' if error is None else 'BLOCKED_SEQUENCE',case_count=len(cases),cases=cases,error=error,dispatcher=hex(dispatcher),helper_stubs=False,persistence_verified=False)
 rows.append(result);print(json.dumps(dict(id=ident,status=result['status'],cases=len(cases),error=error)),flush=True)
report=dict(images=rows,hardware_operations=False,storage_read_executed=False,synthetic_mmio={'0x4000004c':1,'0x4000005c':'0x180'},limits=['Actual reset scatter and dispatcher execute; main/part2/OVL2 are manually staged at prior selector destinations.','Context pointer and ready/status MMIO are synthetic inputs. Response return in this model does not prove physical completion.','Armed state begins zero and is set by the first request, then gate by the second.','Internal command 62 does not establish physical command numbering. CID dispatch, continuous loading, persistent RPMB reset and cold reload remain unverified.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(images=len(rows),passed=sum(r['status'].startswith('PASS') for r in rows),cases=sum(r['case_count'] for r in rows))))
