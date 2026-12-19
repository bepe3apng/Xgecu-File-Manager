"""Continuous original reset with passive MMIO; no controller responses."""
from pathlib import Path
import hashlib,json,struct
from collections import Counter,deque
from unicorn import Uc,UcError,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import UC_ARM_REG_SP,UC_ARM_REG_PC
BASE=Path(__file__).resolve().parents[1]
output=BASE/"research/reset019_passive.json"
assert not output.exists(),"Preserve previous evidence"
cat=json.loads((BASE/"catalog.json").read_text(encoding="utf-8"))
row=next(x for x in cat["images"] if x["id"]=="019")
raw=(BASE/row["file"]).read_bytes()
assert hashlib.sha256(raw).hexdigest()==row["sha256"]
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
for at,size in [(0,0x100000),(0x20000000,0x80000),(0x30000000,0x20000),(0x40000000,0x20000),(0xe000e000,0x1000)]:u.mem_map(at,size)
u.mem_write(0x40000,raw)
sp,entry=struct.unpack_from("<II",raw);u.reg_write(UC_ARM_REG_SP,sp)
counts=Counter();tail=deque(maxlen=24);invalid=[];milestones=[];changes=[];last=[0,0];prior=[None]
points={0x4025c:"post_scatter",0x4db84:"main_initializer",0x5384c:"queue_init",0x55342:"submission",0x5537c:"handshake_poll"}
def observe(uc):
 for n,at in enumerate((0x20070e78,0x20070f14)):
  value=int.from_bytes(uc.mem_read(at,4),"little")
  if value!=last[n]:changes.append(dict(address=hex(at),before=last[n],after=value,preceding_pc=hex(prior[0]) if prior[0] is not None else None));last[n]=value
def code(uc,at,size,user):
 observe(uc);counts[at]+=1;tail.append(hex(at));prior[0]=at
 if at in points and not any(x["pc"]==hex(at) for x in milestones):milestones.append(dict(pc=hex(at),name=points[at]))
def bad(uc,access,at,size,value,user):
 invalid.append(dict(pc=hex(uc.reg_read(UC_ARM_REG_PC)),address=hex(at),size=size,access=access));return False
u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,bad)
error=None
try:u.emu_start(entry,0xf0000,count=150000)
except UcError as exc:error=str(exc)
observe(u)
report=dict(id="019",source_sha256=row["sha256"],scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),status="PARTIAL_CONTINUOUS_RESET_PASSIVE_MMIO",case_count=1,entry=hex(entry),final_pc=hex(u.reg_read(UC_ARM_REG_PC)),instructions=sum(counts.values()),instruction_limit=150000,milestones=milestones,changes=changes,ready=last[0],handshake=last[1],tail=list(tail),hotspots=[dict(pc=hex(pc),count=n) for pc,n in counts.most_common(12)],invalid=invalid,error=error,hardware_operations=False,persistence_verified=False,storage_read_executed=False,limits=["Original firmware is unmodified and reset executes continuously; no helpers, setters or queue initialization are invoked manually.","MMIO 0x40000000..0x4001ffff and NVIC 0xe000e000..0xe000efff are passive zero-initialized RAM. Writes are retained; device responses, write-clear semantics, clocks, interrupts and DMA are not modeled.","150000 instruction limit. A loop or missing mapping is a boundary, not a hardware fault or proof of absence of a later path.","Queue ready and handshake changes are observed between instructions without a memory-write hook."])
output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
print(json.dumps(report,indent=2))
