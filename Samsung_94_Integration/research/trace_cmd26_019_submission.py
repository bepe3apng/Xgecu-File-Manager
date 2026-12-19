"""Extend gate matrix to passive storage boundary, preserving original report."""
from pathlib import Path
BASE=Path(__file__).resolve().parents[1]
source=BASE/"research/trace_cmd26_019_gate_matrix.py"
engine=source.read_text(encoding="utf-8")
assert engine.count("cmd26_019_gate_matrix.json")==1
engine=engine.replace("cmd26_019_gate_matrix.json","cmd26_019_submission.json")
old=" rows.append(dict(initial_synthetic_gate=gate,unlock_argument=hex(unlock),steps=steps))"
new=""" accepted=gate==0 and unlock in (0xcced82,0xef50)
 assert steps[1]["gate"]==("0x1" if accepted else hex(gate)),steps
 assert (steps[-1]["cid_after"]!=steps[-1]["cid_before"])==accepted,steps
 assert any(m["function"]=="save" for m in steps[-1]["milestones"])==accepted,steps
 probe=None
 if accepted:
  from unicorn.arm_const import UC_ARM_REG_R4,UC_ARM_REG_PC
  from unicorn import UcError
  desc=u.reg_read(UC_ARM_REG_R4)
  words=struct.unpack("<16I",u.mem_read(desc,64))
  assert words[6]==0x60000,(hex(desc),words)
  assert bytes(u.mem_read(0x60d3c,16)).hex()==steps[-1]["cid_after"]
  u.mem_map(0x40002000,0x1000);u.mem_map(0x4001a000,0x1000)
  ns["invalid"].clear();ns["seen"].clear()
  resume=u.reg_read(UC_ARM_REG_PC);err=None
  try:u.emu_start(resume|1,ns["STOP"],count=12000)
  except UcError as exc:err=str(exc)
  end=u.reg_read(UC_ARM_REG_PC)
  handshake=int.from_bytes(u.mem_read(0x20070f14,4),"little")
  assert end in (0x5537c,0x55380,0x55382) and handshake==0,(hex(end),handshake,ns["invalid"])
  probe=dict(descriptor_address=hex(desc),descriptor_words=[hex(x) for x in words],cid_in_first_source=True,resume_pc=hex(resume),end_pc=hex(end),handshake=handshake,error=err,invalid=list(ns["invalid"]),assumption="Two passive zero MMIO pages retaining writes; no completion semantics",persistence_verified=False)
 rows.append(dict(initial_synthetic_gate=gate,unlock_argument=hex(unlock),steps=steps,passive_storage_probe=probe))"""
assert engine.count(old)==1
engine=engine.replace(old,new).replace("PARTIAL_SYNTHETIC_METADATA_GATE_MATRIX","PARTIAL_CMD26_TO_STORAGE_HANDSHAKE")
exec(compile(engine,str(source)+"[submission]","exec"),globals())
