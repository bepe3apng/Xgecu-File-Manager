"""Original enclosing050 BOOT-reader prefix, stop before storage request execution."""
from pathlib import Path
import json,hashlib,struct
from unicorn import *
from unicorn.arm_const import *
p=Path(__file__).with_name('audit_container050_rpmb_initializer.py');ns={'__file__':str(Path(__file__))}
exec(compile(p.read_text(encoding='utf-8').split('cases=[]')[0],str(p)+'[setup]','exec'),ns)
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
placements=ns['placements'];cases=[]
for block in (0x123,0x456):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);u.mem_map(0x40000,0x50000)
 for base,b in placements:u.mem_write(base,b)
 # Explicit diagnostic geometry and input table, not reconstructed cold state.
 table=0x81000;u.mem_write(table,struct.pack('<2H',block,block+1));u.mem_write(0x6d1e8,struct.pack('<I',1))
 u.reg_write(UC_ARM_REG_SP,0x80000);u.reg_write(UC_ARM_REG_LR,0x90001);u.reg_write(UC_ARM_REG_R0,table)
 trace=[];request=[]
 def hook(uc,pc,size,_):
  expected=None
  for base,b in placements:
   if base<=pc and pc+size<=base+len(b):expected=b[pc-base:pc-base+size]
  assert expected is not None and bytes(uc.mem_read(pc,size))==expected,hex(pc)
  trace.append(hex(pc))
  if pc==0x4475e:
   req=bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_R0),8));word=int.from_bytes(req[:4],'little')
   request.append(dict(pc=hex(pc),return_address=hex(uc.reg_read(UC_ARM_REG_LR)),destination=hex(uc.reg_read(UC_ARM_REG_R1)),raw=req.hex(),block_field=(word>>10)&0xfff,page_field=(word>>2)&0xff,unit_count=req[5],bytes_from_builder_unit=req[5]<<10));uc.emu_stop()
 u.hook_add(UC_HOOK_CODE,hook);u.ctl_remove_cache(0x40000,0x90000);u.emu_start(0x4dfe3,0x90000,count=200)
 assert len(request)==1 and request[0]['destination']=='0x60000'
 assert request[0]['block_field']==block*2 and request[0]['unit_count']==9
 assert '0x5b170' in trace and '0x5b1f6' in trace
 cases.append(dict(diagnostic_block=hex(block),diagnostic_geometry_count=1,table=hex(table),trace=trace,request=request[0]))
r=dict(id='050',source_sha256=ns['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),cases=cases,findings=['Enclosing entry 0x4dfe2 reaches original reader and submits a nine-unit request with destination 0x60000.','Builder 0x4b452 advances its buffer by unit_count<<10, giving request extent 0x60000..0x62400; native RPMB context 0x60f50 lies within this candidate BOOT extent.'],limitations=['Geometry and block table are diagnostic inputs; native production and NAND mapping remain unresolved.','Stops before 0x4475e executes; no storage bytes, response, status, callback or IRQ supplied.','Buffer extent follows request encoding and builder arithmetic; actual DMA/controller interpretation requires verification.','No successful BOOT load, persistence or independent cold-read is claimed.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps({k:v if k!='cases' else [{kk:vv for kk,vv in c.items() if kk!='trace'} for c in v] for k,v in r.items()},indent=2))
