"""Extend the bounded CFG audit to constant register indexes and shifts."""
from pathlib import Path
import hashlib
BASE=Path(__file__).resolve().parents[1]
source=BASE/'research/audit_handshake019_cfg.py';text=source.read_text(encoding='utf-8')
override='''from capstone.arm import ARM_SFT_LSL,ARM_SFT_LSR,ARM_SFT_ASR
def shifted(value,shift):
 if value is None:return None
 if not shift.value:return value
 if shift.type==ARM_SFT_LSL:return (value<<shift.value)&0xffffffff
 if shift.type==ARM_SFT_LSR:return value>>shift.value
 if shift.type==ARM_SFT_ASR:
  signed=value if value<0x80000000 else value-0x100000000
  return (signed>>shift.value)&0xffffffff
 return None
def val(op,known):
 value=op.imm&0xffffffff if op.type==ARM_OP_IMM else known.get(op.reg) if op.type==ARM_OP_REG else None
 return shifted(value,op.shift)
def address(ins,mem,known):
 if ins.writeback:return None
 base=((ins.address+4)&~3) if mem.base==ARM_REG_PC else known.get(mem.base)
 if base is None:return None
 index=0
 if mem.index:
  operand=next((o for o in ins.operands if o.type==ARM_OP_MEM),None)
  if operand is None:return None
  index=shifted(known.get(mem.index),operand.shift)
  if index is None:return None
  index*=mem.scale
 return (base+index+mem.disp)&0xffffffff
'''
changes=[('handshake019_cfg_audit.json','handshake019_indexed_audit.json'),('cache={};hits={};seed_count=0;bounded=0',override+'\ncache={};hits={};seed_count=0;bounded=0'),('PARTIAL_BOUNDED_CFG_ALIAS_AUDIT','PARTIAL_BOUNDED_INDEXED_CFG_ALIAS_AUDIT'),('scenario_source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),','scenario_source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),engine_sha256='+repr(hashlib.sha256(source.read_bytes()).hexdigest())+','),('Register-indexed addresses, external code and DMA remain unresolved.','Constant register indexes and LSL/LSR/ASR are resolved; unknown indexes, writeback addressing, external code and DMA remain unresolved.')]
for old,new in changes:
 assert text.count(old)==1,(old,text.count(old))
 text=text.replace(old,new)
exec(compile(text,str(source)+'[indexed]','exec'),globals())
