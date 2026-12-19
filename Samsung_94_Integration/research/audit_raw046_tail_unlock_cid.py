"""Original046 surviving tail unlock and CID suffix after native scatter."""
from pathlib import Path
import json,hashlib,struct
source=Path(__file__).with_name('trace_raw046_native_startup.py').read_text(encoding='utf-8').split('snapshots=[]')[0]
exec(compile(source,str(Path(__file__)),'exec'))
assert u.reg_read(UC_ARM_REG_PC)==0x41432
# Scatter clear ends at0x6f070. Verify surviving tail without restoring it.
lo,hi=0x70000,0x73000
before=bytes(u.mem_read(lo,hi-lo))
tail_bytes=image[lo-0x40000:hi-0x40000]
assert before==tail_bytes
assert 0x66f64+0x810c==0x6f070
def enter(entry,r0=0,limit=10000):
 u.reg_write(UC_ARM_REG_SP,0x75000);u.reg_write(UC_ARM_REG_LR,0x100001)
 u.reg_write(UC_ARM_REG_R0,r0)
 u.ctl_remove_cache(0x40000,0x80010)
 events.clear();n=count[0]
 u.emu_start(entry|1,0x100000,count=limit)
 assert not events,events
 return count[0]-n
assert enter(0x42792,limit=100)==6
assert struct.unpack('<I',bytes(u.mem_read(0x67300,4)))[0]==0x60d30
boundaries=[];visits=[]
def bound(uc,a,size,data):
 if a in (0x708c4,0x7090a,0x70b08,0x4b110,0x42a14,0x598cc):visits.append(hex(a))
 if a in (0x709b0,0x70c0c,0x5a8a2,0x59938):
  boundaries.append(hex(a));uc.emu_stop()
u.hook_add(UC_HOOK_CODE,bound)
original_cid=bytes(u.mem_read(0x60d30,16))
cases=[]
for label,arg,flags,expected in [('unlock',0xef50,0x40,0x41),('neighbor_control',0xef51,0x40,0x40),('gate_bit3_control',0xef50,0x48,0x48)]:
 u.mem_write(0x60050,struct.pack('<I',flags));boundaries.clear();visits.clear()
 hits=enter(0x70882,arg)
 result=struct.unpack('<I',bytes(u.mem_read(0x60050,4)))[0]
 assert result==expected,(label,hex(result))
 assert bytes(u.mem_read(0x60d30,16))==original_cid
 cases.append(dict(case=label,argument=hex(arg),flags_before=hex(flags),flags_after=hex(result),boundary=boundaries[:],visits=visits[:],code_hook_hits=hits))
# Generate the enabling flag by original unlock code again, not a forced0x41.
u.mem_write(0x60050,struct.pack('<I',0x40));boundaries.clear();visits.clear()
enter(0x70882,0xef50)
assert boundaries==['0x70c0c']
command,buffer=0x20018000,0x20010000
u.mem_write(command,struct.pack('<I',26));u.mem_write(buffer,bytes(range(16)))
u.mem_map(0x40000000,0x1000,UC_PROT_WRITE);u.mem_write(0x40000000,b'\xa5'*16)
u.reg_write(UC_ARM_REG_R9,command);u.reg_write(UC_ARM_REG_R7,buffer)
boundaries.clear();visits.clear()
cid_hits=enter(0x5a858)
assert boundaries==['0x5a8a2']
cid=bytes(u.mem_read(0x60d30,16))
assert cid==bytes(u.mem_read(buffer,16))==bytes(u.mem_read(0x40000000,16))
assert struct.unpack('<I',bytes(u.mem_read(0x60050,4)))[0]==0x40
assert u.reg_read(UC_ARM_REG_R0)==1
report=dict(
 id='046',source_sha256=row['sha256'],
 coordinate_space='Original firmware staged at0x40000; native scatter executed',
 tail_provenance=dict(start=hex(lo),end=hex(hi),bytes=len(tail_bytes),
  after_scatter_matches_original=True,sha256=hashlib.sha256(tail_bytes).hexdigest(),
  scatter_clear_end='0x6f070',post_scatter_restoration=False),
 unlock=dict(entry='0x70882',
  argument_derivation='(-0x040fee1f-0xfbef2291) mod2^32 =0xef50',cases=cases),
 following_cid_suffix=dict(entry='0x5a858',command=26,code_hook_hits=cid_hits,
  boundary=boundaries[:],visits=visits[:],
  context_matches_input_and_passive_register_backing=True,
  cid_sha256=hashlib.sha256(cid).hexdigest(),flags_after='0x40',return_value=1),
 limitations=[
  'Original firmware explicitly staged before reset; physical loading not executed. Native scatter preserves tail0x70000..0x73000 byte-exact; no restoration.',
  'Initializer0x42792 entered separately. Unlock0x70882 uses diagnostic argument; outer vendor dispatch not executed.',
  'Stop at0x70c0c before common epilogue touches runtime context; full unlock return not proved.',
  'Command26 suffix entered separately with prepared r9/r7. Unlock-generated flag retained; control flow discontinuous.',
  'Command region may be replaced by loader0x4e024; runtime equivalence not proved.',
  'CID writer uses passive MMIO write backing; no controller response, persistent storage or independent cold load.',
  'No full CID route, permanent CID change or authenticated RPMB reset established.'],
 hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
