"""Original050 startup metadata-binding prefix without prepared metadata."""
from pathlib import Path
import json,hashlib,struct
from unicorn import *
from unicorn.arm_const import *
p=Path(__file__).with_name('audit_container050_rpmb_initializer.py')
ns={'__file__':str(Path(__file__))};exec(compile(p.read_text(encoding='utf-8').split('cases=[]')[0],str(p)+'[setup]','exec'),ns)
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
boot=ns['parts'][0];part2=ns['parts'][2]
assert boot[0x41328-0x40000:0x4132c-0x40000]==bytes.fromhex('19f091fb')
cases=[]
for initial_r0 in (0,0xdeadbeef):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);u.mem_map(0x40000,0x50000)
 for base,b in ns['placements']:u.mem_write(base,b)
 u.mem_write(0x67568,bytes(0x20));u.reg_write(UC_ARM_REG_SP,0x80000);u.reg_write(UC_ARM_REG_R0,initial_r0);u.reg_write(UC_ARM_REG_LR,0x90001)
 trace=[]
 def hook(uc,pc,size,_):
  assert 0x5a480<=pc and pc+size<=0x5a480+len(part2)
  assert bytes(uc.mem_read(pc,size))==part2[pc-0x5a480:pc-0x5a480+size]
  trace.append(hex(pc))
  if pc==0x5aa84:uc.emu_stop()
 u.hook_add(UC_HOOK_CODE,hook);u.ctl_remove_cache(0x40000,0x90000);u.emu_start(0x5aa4f,0x90000,count=40)
 assert u.reg_read(UC_ARM_REG_PC)==0x5aa84
 fields={hex(off):hex(int.from_bytes(u.mem_read(0x67568+off,4),'little')) for off in (8,12,16,20)}
 assert fields=={'0x8':'0x0','0xc':'0x60000','0x10':'0x62400','0x14':'0x63800'}
 assert bytes(u.mem_read(0x67568+4,2))==bytes(2)
 cases.append(dict(initial_r0=hex(initial_r0),trace=trace,fields=fields,metadata_flags_halfword='0x0',stop_pc='0x5aa84'))
r=dict(id='050',source_sha256=ns['row']['sha256'],script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),setup_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),static_startup_call=dict(pc='0x41328',target='0x5aa4e',source_part=0,bytes='19f091fb'),cases=cases,findings=['Part2 initializer binds BOOT/save buffers in metadata at 0x67568 without supplied metadata or helper arguments.','Native pointer offsets are +0x0c,+0x10,+0x14; +8 is not the BOOT buffer pointer.','Startup has an original direct call at 0x41328 to this initializer.'],limitations=['Original parts explicitly staged; entry is diagnostic at 0x5aa4e, not continuous reset.','Stops before BL 0x5dd12 at 0x5aa84. Remaining initialization, geometry, startup MMIO and overlay loading unresolved.','Pointer binding initializes no storage bytes and proves no read, write, completion or persistence.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8');print(json.dumps({k:v if k!='cases' else [{kk:vv for kk,vv in c.items() if kk!='trace'} for c in v] for k,v in r.items()},indent=2))
