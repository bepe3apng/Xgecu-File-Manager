"""Original050 boot scatter then staged main; stop before external/peripheral reads."""
from pathlib import Path
import json,hashlib,struct,collections
from capstone import *
from capstone.arm import *
from unicorn import *
from unicorn.arm_const import *
p=Path(__file__).with_name('audit_container050_rpmb_initializer.py');ns={'__file__':str(Path(__file__))}
exec(compile(p.read_text(encoding='utf-8').split('cases=[]')[0],str(p)+'[setup]','exec'),ns)
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
boot,main=ns['parts'][:2];active=[(0x40000,boot)]
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);u.mem_map(0x40000,0x50000);u.mem_write(0x40000,b'\xa5'*0x50000);u.mem_write(0x40000,boot)
u.reg_write(UC_ARM_REG_SP,struct.unpack_from('<I',boot)[0])
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);cs.detail=True
phase=['scatter'];count=[0];tail=collections.deque(maxlen=24);events=[];writes=[]
def reg(uc,r,pc):
 name=cs.reg_name(r)
 if name=='pc':return (pc+4)&~3
 alias={'sb':'r9','sl':'r10','fp':'r11','ip':'r12'};name=alias.get(name,name)
 return uc.reg_read(globals()['UC_ARM_REG_'+name.upper()]) if r else 0
def code(uc,pc,size,_):
 count[0]+=1;tail.append(hex(pc))
 if phase[0]=='scatter' and pc==0x4025c:uc.emu_stop();return
 expected=None
 for base,b in active:
  if base<=pc and pc+size<=base+len(b):expected=b[pc-base:pc-base+size]
 if expected is None or bytes(uc.mem_read(pc,size))!=expected:
  events.append(dict(kind='code_without_source_provenance',pc=hex(pc)));uc.emu_stop();return
 i=next(cs.disasm(expected,pc,count=1),None)
 if i and i.mnemonic.startswith(('ldr','vldr')):
  for o in i.operands:
   if o.type!=ARM_OP_MEM:continue
   if o.mem.index:
    index=reg(uc,o.mem.index,pc)
    if o.shift.type not in (ARM_SFT_INVALID,ARM_SFT_LSL):
     events.append(dict(kind='unhandled_index_shift',pc=hex(pc)));uc.emu_stop();return
    if o.shift.type==ARM_SFT_LSL:index<<=o.shift.value
   else:index=0
   address=(reg(uc,o.mem.base,pc)+o.mem.disp+(-index if o.subtracted else index))&0xffffffff
   if 0x20000000<=address<0x50000000 or 0xe0000000<=address:
    events.append(dict(kind='unsupplied_read_stopped_before_instruction',pc=hex(pc),address=hex(address),instruction=i.mnemonic,operands=i.op_str));uc.emu_stop();return
def invalid(uc,access,address,size,value,_):
 if access==UC_MEM_WRITE_UNMAPPED and (0x40000000<=address<0x50000000 or 0xe000e000<=address<0xe000f000):
  uc.mem_map(address&~0xfff,0x1000,UC_PROT_WRITE);writes.append(dict(first_write_pc=hex(uc.reg_read(UC_ARM_REG_PC)),address=hex(address),size=size));return True
 events.append(dict(kind='unmodeled_access',pc=hex(uc.reg_read(UC_ARM_REG_PC)),access=access,address=hex(address),size=size));return False
u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
u.emu_start(struct.unpack_from('<I',boot,4)[0],0x90000,count=100000)
assert u.reg_read(UC_ARM_REG_PC)==0x4025c and not events
scatter_instructions=count[0];scatter_slots={hex(a):bytes(u.mem_read(a,4)).hex() for a in (0x6730c,0x67568,0x67570,0x6d1e8)}
# Main transfer is explicitly staged after scatter to preserve the boot compressed source.
u.mem_write(0x414c8,main);active.append((0x414c8,main));phase[0]='after_scatter_staged_main';u.ctl_remove_cache(0x40000,0x90000)
error=None
try:u.emu_start(0x4025d,0x90000,count=200000)
except UcError as e:error=str(e)
assert events,'Bounded run did not expose a dependency; inspect before drawing conclusions'
r=dict(id='050',source_sha256=ns['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),scatter_instructions=scatter_instructions,scatter_slots=scatter_slots,instructions=count[0],stop_pc=hex(u.reg_read(UC_ARM_REG_PC)),events=events,write_only_pages=writes,tail=list(tail),error=error,limitations=['Boot staged at vector-derived base; main transfer explicitly staged after native scatter, not executed by physical loader.','No overlay is staged, no external RAM content, read response, geometry or readiness is supplied.','Peripheral first writes receive write-only pages without modeled effects; guarded loads stop before external/peripheral reads.','Indexed LDR handling is bounded to no shift/LSL; other dependencies stop without substitution.','No persistent operation or cold-read verified.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8');print(json.dumps(r,indent=2))
