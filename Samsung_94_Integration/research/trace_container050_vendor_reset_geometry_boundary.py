"""Diagnostic buffer extent and geometry arithmetic; no missing geometry is supplied."""
from pathlib import Path
import json,hashlib
from unicorn.arm_const import *
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
parent=Path(__file__).with_name('trace_container050_vendor_reset_owned_buffer.py')
prefix=parent.read_text(encoding='utf-8').split("cases=ns['cases']")[0]
assert prefix.count('0x1000,UC_PROT_READ|UC_PROT_WRITE')==1
prefix=prefix.replace('0x1000,UC_PROT_READ|UC_PROT_WRITE','0x4000,UC_PROT_READ|UC_PROT_WRITE')
observed=[]
def capture(uc,pc):
 if pc not in (0x461cc,0x461d0,0x49f70,0x49f80,0x49fc8):return
 record=dict(pc=hex(pc),registers={name:hex(uc.reg_read(reg)) for name,reg in [('r0',UC_ARM_REG_R0),('r1',UC_ARM_REG_R1),('r2',UC_ARM_REG_R2),('r5',UC_ARM_REG_R5),('r6',UC_ARM_REG_R6),('r9',UC_ARM_REG_R9),('r10',UC_ARM_REG_R10)]})
 if pc==0x461d0:
  assert int.from_bytes(uc.mem_read(0x2001f09c,2),'little')==0x3ff
  record['native_terminator_verified']=True
 if pc in (0x49f70,0x49f80):
  record['geometry']=bytes(uc.mem_read(0x6d1e4,0x40)).hex()
 observed.append(record)
extra_hook='def mark(uc,pc,size,_):\n  capture(uc,pc)'
needle='exec(compile(source,str(parent)'
assert prefix.count(needle)==1
prefix=prefix.replace("'setup_text':setup_text,", "'capture':capture,'setup_text':setup_text,")
prefix=prefix.replace(needle,"source=source.replace('def mark(uc,pc,size,_):', extra_hook)\nsource=source.replace(\"ns={'__file__':str(Path(__file__))}\", \"ns={'__file__':str(Path(__file__)),'capture':capture}\")\n"+needle)
env={'__file__':str(Path(__file__)),'capture':capture,'extra_hook':extra_hook}
exec(compile(prefix,str(parent)+'[buffer extent and register observations]','exec'),env)
cases=env['ns']['cases']
counter=next(c for c in cases if c['argument']=='0xfac0051' and c['gate']=='0x40')
assert counter['stop_pc']=='0x49fc8' and counter['error']=='Invalid memory read (UC_ERR_READ_UNMAPPED)',counter
assert counter['events'][0]['address']=='0x1015e8'
assert len(observed)==5,observed
for pc in ('0x49f70','0x49f80'):
 entry=next(x for x in observed if x['pc']==pc)
 assert entry['registers']['r1']=='0x0',entry
assert next(x for x in observed if x['pc']=='0x49fc8')['registers']['r1']=='0x1015e8'
for c in cases:
 if c is not counter:assert c['error'] is None,c
r=dict(id='050',source_sha256=env['ns']['ns']['ns']['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),parent_script_sha256=hashlib.sha256(parent.read_bytes()).hexdigest(),cases=cases,observations=observed,findings=['Native list terminator 0x3ff written and checked at 0x2001f09c.','Geometry divisors loaded from 0x6d1e8 and 0x6d1fc are both zero in this diagnostic, before native UDIV.','Execution reaches 0x49fc8 with computed r1=0x1015e8, then unmapped byte read stops.','This is a missing-geometry diagnostic path, not a valid production request or storage completion.'],limitations=['Parent diagnostic retains synthetic context/gate, explicitly staged parts and native metadata/context initializers; no continuous reset or BOOT load.','Scratch mapped over 0x2001c000..0x2001ffff for native writes. Only previously verified native-produced 16 bytes are permitted as external CPU reads.','No replacement geometry, NVIC state, device response, IRQ or completion is supplied.','UDIV with zero operands is observed emulator execution, not evidence that production firmware uses zero geometry.','Counter is cleared in RAM before prerequisite; GLOB save, persistent backend and independent cold read remain unverified.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),counter_stop=counter['stop_pc'],instructions=counter['instructions'],event=counter['events'],observations=observed),indent=2))
