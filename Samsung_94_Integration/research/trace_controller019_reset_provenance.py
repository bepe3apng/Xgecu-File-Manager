"""Execute every native reset/scatter record; do not supply a controller image."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parents[1]
output=BASE/'research/controller019_reset_provenance.json'
assert not output.exists(),'Preserve prior evidence'
catalog=json.loads((BASE/'catalog.json').read_text(encoding='utf-8'))
row=next(r for r in catalog['images'] if r['id']=='019')
raw=(BASE/row['file']).read_bytes()
assert hashlib.sha256(raw).hexdigest()==row['sha256']
table_anchor=0x401b4
table_begin=table_anchor+struct.unpack_from('<I',raw,table_anchor-0x40000)[0]
table_end=table_anchor+struct.unpack_from('<I',raw,table_anchor-0x40000+4)[0]
records=[struct.unpack_from('<4I',raw,a-0x40000) for a in range(table_begin,table_end,16)]
assert len(records)==5
buffer=0x20030400;size=0x2200
assert all(not (dest<buffer+size and buffer<dest+length) for source,dest,length,helper in records)
scenarios=[]
for fill in (0,0xa5):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
 u.mem_map(0,0x100000);u.mem_write(0x40000,raw)
 u.mem_map(0x20000000,0x80000);u.mem_map(0x30000000,0x20000)
 u.mem_map(0xe000e000,0x1000)
 # Only the reset scatter's MMIO destination is mapped; no read response generated.
 u.mem_map(0x40004000,0x1000)
 initial=bytes([fill])*size
 u.mem_write(buffer,initial)
 observed=[];invalid=[]
 def code(uc,pc,insn_size,user):
  if pc==0x401a6:
   values=tuple(uc.reg_read(reg) for reg in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3))
   observed.append(values)
 def bad(uc,access,address,width,value,user):
  invalid.append(dict(pc=hex(uc.reg_read(UC_ARM_REG_PC)),address=hex(address),access=access))
  return False
 u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,bad)
 sp,entry=struct.unpack_from('<II',raw)
 u.reg_write(UC_ARM_REG_SP,sp)
 u.emu_start(entry,0x4025c,count=100000)
 assert u.reg_read(UC_ARM_REG_PC)==0x4025c and not invalid
 assert observed==records,(observed,records)
 assert bytes(u.mem_read(buffer,size))==initial
 for source,dest,length,helper in records:
  if helper==0x40234:assert not any(u.mem_read(dest,length))
  if helper==0x40218:assert bytes(u.mem_read(dest,length))==raw[source-0x40000:source-0x40000+length]
 count=int.from_bytes(u.mem_read(0x6aa84,4),'little')
 parameter=int.from_bytes(u.mem_read(0x6aa80,4),'little')
 assert (count,parameter)==(4067,0x37)
 scenarios.append(dict(initial_fill=hex(fill),stop_pc='0x4025c',scatter_records_executed=len(observed),buffer_preserved=True,buffer_sha256=hashlib.sha256(bytes(u.mem_read(buffer,size))).hexdigest(),count=count,parameter=hex(parameter),decompressed_context_sha256=hashlib.sha256(bytes(u.mem_read(0x6a800,0x31c))).hexdigest(),passive_scatter_mmio_bytes=bytes(u.mem_read(0x40004000,8)).hex()))
report=dict(id='019',source_sha256=row['sha256'],status='PASS_FULL_RESET_SCATTER_BUFFER_PROVENANCE_BOUNDARY',scenario_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),table_begin=hex(table_begin),table_end=hex(table_end),scatter_records=[dict(source=hex(s),destination=hex(d),length=hex(n),helper=hex(h)) for s,d,n,h in records],controller_buffer=hex(buffer),controller_buffer_bytes=size,scenarios=scenarios,hardware_operations=False,persistence_verified=False,confirmed=['All five original scatter records executed before application entry 0x4025c.','Count4067 and parameter0x37 are initialized by original reset scatter.','The candidate controller buffer is preserved with both zero and nonzero initial fill; reset scatter does not populate or clear it.'],limits=['Passive mapping of 0x40004000 permits the original eight-byte scatter store; no peripheral behavior modeled.','Execution stops before application entry; later firmware code and external boot-ROM/host transfers are not excluded.','The nonzero fill is an explicit memory provenance probe, not a valid native startup image.','No controller candidate is staged, no controller program is executed and no handshake or persistence is supplied.','Absence of transfer in this bounded reset path does not prove its absence elsewhere.'])
output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(output),records=report['scatter_records'],scenarios=scenarios)))
