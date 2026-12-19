"""Bounded straight-line constant propagation for queue-RAM aliases, not a CFG proof."""
from pathlib import Path
import hashlib,json,struct
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.arm import ARM_OP_REG,ARM_OP_IMM,ARM_OP_MEM,ARM_REG_PC
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_MEM_INVALID
from unicorn.arm_const import UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
BASE=Path(__file__).resolve().parents[1];output=BASE/'research/handshake019_alias_audit.json'
assert not output.exists(),'Preserve previous evidence'
cat=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'));row=next(r for r in cat['images'] if r['id']=='019')
raw=(BASE/row['file']).read_bytes();assert hashlib.sha256(raw).hexdigest()==row['sha256']
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB);u.mem_map(0,0x100000);u.mem_write(0x40000,raw)
u.mem_map(0x20000000,0x80000);u.mem_map(0x30000000,0x20000);u.mem_map(0xe000e000,0x1000)
invalid=[]
def bad(uc,access,at,size,value,user):
 invalid.append(dict(pc=hex(uc.reg_read(UC_ARM_REG_PC)),address=hex(at),access=access));return False
u.hook_add(UC_HOOK_MEM_INVALID,bad);u.reg_write(UC_ARM_REG_SP,int.from_bytes(raw[:4],'little'))
try:u.emu_start(int.from_bytes(raw[4:8],'little'),0x80000,count=50000)
except UcError:pass
assert invalid and invalid[0]['address']=='0x40004000'
u.reg_write(UC_ARM_REG_SP,0x3001f000);u.reg_write(UC_ARM_REG_LR,0xf0001)
u.emu_start(0x5384d,0xf0000,count=10000);assert u.reg_read(UC_ARM_REG_PC)==0xf0000
assert int.from_bytes(u.mem_read(0x20070e78,4),'little')==1
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB);cs.detail=True
candidates={};seeds=0;target=0x20070f14
# Only dereference mapped firmware/RAM snapshots. MMIO is deliberately absent.
def readword(at):
 if 0x40000<=at<=0x80000-4 or 0x20000000<=at<=0x20080000-4:
  return int.from_bytes(u.mem_read(at,4),'little')
 return None
def val(op,known):
 if op.shift.value:return None
 if op.type==ARM_OP_IMM:return op.imm&0xffffffff
 if op.type==ARM_OP_REG:return known.get(op.reg)
 return None
def address(ins,mem,known):
 if mem.index:return None
 base=((ins.address+4)&~3) if mem.base==ARM_REG_PC else known.get(mem.base)
 return None if base is None else (base+mem.disp)&0xffffffff
for offset in range(0,len(raw)-3,2):
 first=next(cs.disasm(raw[offset:offset+4],0x40000+offset,count=1),None)
 if not first or first.mnemonic not in ('ldr','ldr.w') or len(first.operands)!=2:continue
 if first.operands[1].type!=ARM_OP_MEM or first.operands[1].mem.base!=ARM_REG_PC:continue
 seeds+=1;known={};path=[]
 for ins in cs.disasm(raw[offset:offset+96],0x40000+offset,count=16):
  path.append(dict(pc=hex(ins.address),instruction=ins.mnemonic+' '+ins.op_str))
  ops=ins.operands;updates={};mn=ins.mnemonic.split('.')[0]
  if mn in ('str','strb','strh') and len(ops)>=2 and ops[1].type==ARM_OP_MEM:
   dest=address(ins,ops[1].mem,known)
   if dest is not None and target-0xa0<=dest<=target+8:
    key=(ins.address,dest);candidate=dict(pc=hex(ins.address),address=hex(dest),value=hex(known[ops[0].reg]) if ops[0].type==ARM_OP_REG and ops[0].reg in known else None,instruction=ins.mnemonic+' '+ins.op_str,seed=hex(first.address),path=path[:],exact_handshake=dest==target)
    if key not in candidates or len(path)<len(candidates[key]['path']):candidates[key]=candidate
  if len(ops)>=2 and ops[0].type==ARM_OP_REG:
   destreg=ops[0].reg;v=None
   if mn in ('ldr','ldrb','ldrh') and ops[1].type==ARM_OP_MEM:
    at=address(ins,ops[1].mem,known)
    if at is not None:
     v=readword(at)
     if v is not None and mn!='ldr':v&=255 if mn=='ldrb' else 65535
   elif mn in ('mov','movw'):v=val(ops[1],known)
   elif mn=='movt' and destreg in known and ops[1].type==ARM_OP_IMM:v=(known[destreg]&65535)|(ops[1].imm<<16)
   elif mn in ('add','adds','sub','subs'):
    a=known.get(destreg) if len(ops)==2 else val(ops[1],known)
    z=val(ops[-1],known)
    if a is not None and z is not None:v=(a+z if mn.startswith('add') else a-z)&0xffffffff
   if v is not None:updates[destreg]=v
  _,written=ins.regs_access()
  for reg in written:known.pop(reg,None)
  known.update(updates)
  if any(ins.group(g) for g in (CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET)):break
rows=sorted(candidates.values(),key=lambda r:int(r['pc'],16));exact=[r for r in rows if r['exact_handshake']]
report=dict(id='019',source_sha256=row['sha256'],status='PARTIAL_STRAIGHT_LINE_ALIAS_AUDIT',case_count=0,seed_count=seeds,queue_initialization='0x5384c',startup_boundary=invalid[0],target=hex(target),window=[hex(target-0xa0),hex(target+8)],candidates=rows,exact_candidates=exact,hardware_operations=False,storage_read_executed=False,persistence_verified=False,limits=['Scans each halfword for PC-literal loads and follows at most 16 decoded instructions/96 bytes, stopping at control flow. Data and instruction interiors can be decoded as code.','Pointer dereferences use a snapshot after partial real reset and explicitly invoked queue initialization; values can differ later.','Does not resolve register-indexed addresses, across-branch paths, call-return dataflow, DMA, external ROM or unknown MMIO. Absence of candidates is not proof of absence of writes.','IT predicates are not evaluated. A candidate is not an executed write. No firmware code is modified.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(seeds=seeds,candidates=len(rows),exact=[{k:r[k] for k in ('pc','address','value','instruction','seed')} for r in exact],output=str(output))))
