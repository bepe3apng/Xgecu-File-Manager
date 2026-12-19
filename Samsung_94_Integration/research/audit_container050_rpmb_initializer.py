"""Container050 native RPMB binding wrapper; explicitly staged parts, no loader claim."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import *
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json');assert not OUT.exists()
sha=lambda b:hashlib.sha256(b).hexdigest()
row=next(x for x in json.loads((ROOT/'catalog.json').read_text())['images'] if x['id']=='050')
raw=(ROOT/row['file']).read_bytes();assert sha(raw)==row['sha256']
meta=next(x for x in json.loads((ROOT/'research/container_parts94.json').read_text())['images'] if x['id']=='050');assert meta['source_sha256']==row['sha256']
parts=[]
for p in meta['parts']:
 at=int(p['file_offset'],16);b=raw[at:at+p['bytes']];assert sha(b)==p['sha256'];parts.append(b)
placements=[(0x40000,parts[0]),(0x414c8,parts[1]),(0x5a480,parts[2])]
assert parts[2][0x248:0x24e]==bytes.fromhex('0148f0f716bd')
assert struct.unpack_from('<I',parts[2],0x250)[0]==0x6730c
references=[]
for index,b in enumerate(parts):
 for pointer in (0x5a6c8,0x5a6c9):
  needle=struct.pack('<I',pointer);at=0
  while True:
   at=b.find(needle,at)
   if at<0:break
   references.append(dict(part=index,offset=hex(at),value=hex(pointer),classification='literal occurrence; caller/table use not validated'));at+=1
cases=[]
for supplied in (0,0xdeadbeef):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);u.mem_map(0x40000,0x50000)
 for base,b in placements:u.mem_write(base,b)
 u.mem_write(0x6730c,bytes(4));u.mem_write(0x60f50,b'\xa5'*0x4c)
 u.reg_write(UC_ARM_REG_SP,0x80000);u.reg_write(UC_ARM_REG_LR,0x90001);u.reg_write(UC_ARM_REG_R0,supplied)
 trace=[]
 def hook(uc,pc,size,_):
  expected=None
  for base,b in placements:
   if base<=pc and pc+size<=base+len(b):expected=b[pc-base:pc-base+size]
  assert expected is not None and bytes(uc.mem_read(pc,size))==expected,hex(pc)
  trace.append(hex(pc))
 u.hook_add(UC_HOOK_CODE,hook);u.ctl_remove_cache(0x40000,0x90000)
 u.emu_start(0x5a6c9,0x90000,count=20)
 assert u.reg_read(UC_ARM_REG_PC)==0x90000
 assert int.from_bytes(u.mem_read(0x6730c,4),'little')==0x60f50
 assert bytes(u.mem_read(0x60f50,0x4c))==b'\xa5'*0x4c
 assert trace==['0x5a6c8','0x5a6ca','0x4b0fa','0x4b0fc','0x4b0fe']
 cases.append(dict(supplied_r0=hex(supplied),trace=trace,result_pointer='0x60f50',context_unchanged=True))
r=dict(id='050',source_sha256=row['sha256'],script_sha256=sha(Path(__file__).read_bytes()),staged_parts=[dict(part=i,base=hex(a),sha256=sha(b)) for i,(a,b) in zip((0,1,2),placements)],cases=cases,literal_references=references,findings=['Part2 wrapper supplies the RPMB slot address itself, then tail-calls original helper. Initial r0 does not affect the binding.','Wrapper initializes only a pointer; context contents are unchanged.'],limitations=['Parts are explicitly staged at candidate/native-layout addresses; physical loader and enclosing startup are not executed.','Literal references are discovery candidates, not proof of dispatch reachability.','Container050 overlay must not be substituted into raw046 without proving source applicability.','No persistent write, controller completion or independent cold-read established.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
print(json.dumps(r,indent=2))
