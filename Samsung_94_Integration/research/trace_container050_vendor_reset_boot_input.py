"""Locate diagnostic marker reaching geometry translation; no BOOT or geometry substitution."""
from pathlib import Path
import json,hashlib
from unicorn.arm_const import *
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
p=Path(__file__).with_name('trace_container050_vendor_reset_geometry_boundary.py')
source=p.read_text(encoding='utf-8').split("exec(compile(prefix")[0]
state={'__file__':str(Path(__file__))}
exec(compile(source,str(p)+'[setup only]','exec'),state)
original_capture=state['capture'];inputs=[]
def capture(uc,pc):
 original_capture(uc,pc)
 if pc not in (0x4461a,0x44632,0x49f58):return
 r0=uc.reg_read(UC_ARM_REG_R0)
 row=dict(pc=hex(pc),r0=hex(r0),r1=hex(uc.reg_read(UC_ARM_REG_R1)),lr=hex(uc.reg_read(UC_ARM_REG_LR)))
 if pc in (0x4461a,0x44632):
  address=r0+(0x28 if pc==0x44632 else 0)
  row['source_address']=hex(address)
  row['source_halfword']=hex(int.from_bytes(uc.mem_read(address,2),'little'))
 inputs.append(row)
state['env']['capture']=capture
exec(compile(state['prefix'],str(p)+'[BOOT input observations]','exec'),state['env'])
cases=state['env']['ns']['cases']
assert [x['pc'] for x in inputs]==['0x4461a','0x44632','0x49f58'],inputs
assert inputs[1]['source_halfword']=='0xa5a5' and inputs[2]['r0']=='0xa5a5',inputs
assert next(c for c in cases if c['argument']=='0xfac0051' and c['gate']=='0x40')['stop_pc']=='0x49fc8'
r=dict(id='050',source_sha256=state['env']['ns']['ns']['ns']['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),parent_script_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),inputs=inputs,geometry_observations=state['observed'],cases=cases,limitations=['Diagnostic staged parts and synthetic context/gate retained. BOOT contents and geometry were not recovered from storage.','The 0xa5a5 value is diagnostic RAM fill, not a valid physical block or observed device response.','Native input dataflow is observed before the invalid geometry-derived read; no MMIO response, completion, persistent write or cold read is supplied.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(dict(output=str(OUT),inputs=inputs),indent=2))
