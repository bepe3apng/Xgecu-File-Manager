"""Native reset to first peripheral instruction; track externally sourced startup blocks."""
from pathlib import Path
import json,hashlib,struct
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
source=Path(__file__).with_name('trace_raw046_native_startup.py').read_text(encoding='utf-8').split('snapshots=[]')[0]
assert source.count('if a==0x41432:')==1
source=source.replace('if a==0x41432:','if a==0x412a4:')
source=source.replace("kind='native_application_initializer_boundary'","kind='before_first_peripheral_write_sequence'")
needle="u.mem_write(0x20000000,b'\\xa5'*0x80000)"
assert source.count(needle)==1
cases=[]
for poison in (0xa5,0x5a):
 code=source.replace(needle,"u.mem_write(0x20000000,bytes([%d])*0x80000)"%poison)
 env={'__file__':__file__};exec(compile(code,__file__,'exec'),env)
 u=env['u'];assert u.reg_read(env['UC_ARM_REG_PC'])==0x412a4
 copied=[]
 for src,dst,n in [(0x20010000,0x6732c,0x84),(0x20010400,0x673b0,0x98)]:
  a=bytes(u.mem_read(src,n));b=bytes(u.mem_read(dst,n))
  assert a==b==bytes([poison])*n
  copied.append(dict(source=hex(src),destination=hex(dst),bytes=n,source_equals_destination=True,all_poison=True,sha256=hashlib.sha256(b).hexdigest()))
 descriptor=bytes(u.mem_read(0x673b0+4*12+0x38,12))
 assert descriptor==bytes([poison])*12
 cases.append(dict(initial_ram_poison=hex(poison),pc='0x412a4',code_hook_hits=env['count'][0],native_copies=copied,selected_loader_index4_words=[hex(x) for x in struct.unpack('<3I',descriptor)],events=env['events']))
report=dict(id='046',source_sha256=env['row']['sha256'],entry='original reset vector0x40181',cases=cases,findings=['Before any peripheral response, native startup copies0x84 bytes from0x20010000 to0x6732c through0x410f8.','Native startup copies0x98 bytes from0x20010400 to0x673b0 through0x412a0.','Selected loader descriptor index4 at0x67418 inherits the uninitialized source bytes; neither diagnostic pattern supplies a real descriptor.','Register0x4000a010 is not the only startup gap: startup consumes external RAM before the first peripheral write.'],limitations=['RAM patterns are diagnostic absence markers, not real startup inputs or candidate working configurations.','Firmware staged from original; physical loading and writer of source RAM blocks are not executed.','Source-byte equality and pattern propagation establish data provenance only, not field semantics or host ownership.','No storage data, controller response, IRQ or helper substitution supplied.','No full CID route, permanent RPMB reset or independent cold read established.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8');print(json.dumps(report,indent=2))
