"""SHA-bound comparison: raw046 versus container050 boot/scatter and main parts."""
from pathlib import Path
import json, hashlib, struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_PC
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json'); assert not OUT.exists()
sha=lambda b:hashlib.sha256(b).hexdigest()
cat=json.loads((ROOT/'catalog.json').read_text())['images']
def original(ident):
 r=next(r for r in cat if r['id']==ident); b=(ROOT/r['file']).read_bytes(); assert sha(b)==r['sha256']; return r,b
r46,raw=original('046');r49,paged=original('049');r50,container=original('050')
assert len(paged)%528==0
pages=[paged[i:i+528] for i in range(0,len(paged),528)]
normalized=b''.join(p[:512] for p in pages)
assert b''.join(normalized[i*512:(i+1)*512]+p[512:] for i,p in enumerate(pages))==paged
parts_report=json.loads((ROOT/'research/container_parts94.json').read_text())
parts=next(r for r in parts_report['images'] if r['id']=='050');assert parts['source_sha256']==r50['sha256']
def part(index):
 p=parts['parts'][index];at=int(p['file_offset'],16);b=container[at:at+p['bytes']];assert sha(b)==p['sha256'];return b
boot=part(0);main=part(1)
assert raw[0x1488:0x14c8]==boot[0x1488:0x14c8]==normalized[0x1488:0x14c8]
# Independent decoder rejects references outside already produced output.
src=0x3fec;out=bytearray()
def byte():
 global src
 v=boot[src];src+=1;return v
while len(out)<0x364:
 tag=byte();lit=tag&7
 if not lit:lit=byte()
 run=tag>>4
 if not run:run=byte()
 assert lit>=1
 for _ in range(lit-1):out.append(byte())
 if tag&8:
  distance=byte();assert 0<distance<=len(out)
  for _ in range(run+2):out.append(out[-distance])
 else:out.extend(bytes(run))
 assert len(out)<=0x364
plain=bytes(out)
# Execute only the unmodified boot part, before application/loader execution.
u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);u.mem_map(0x40000,0x41000)
u.mem_write(0x40000,b'\xa5'*0x41000);u.mem_write(0x40000,boot);u.reg_write(UC_ARM_REG_SP,struct.unpack_from('<I',boot)[0])
count=[0]
def guard(uc,a,size,data):
 count[0]+=1
 assert 0x40000<=a and a+size<=0x40000+len(boot),hex(a)
 assert bytes(uc.mem_read(a,size))==boot[a-0x40000:a-0x40000+size],hex(a)
u.hook_add(UC_HOOK_CODE,guard)
u.emu_start(struct.unpack_from('<I',boot,4)[0],0x4025c,count=100000)
assert u.reg_read(UC_ARM_REG_PC)==0x4025c
assert bytes(u.mem_read(0x66c00,0x364))==plain
copy=boot[0x3bec:0x3fec]
assert bytes(u.mem_read(0x66800,0x400))==copy
assert copy==raw[0x26800:0x26c00]
table_matches=plain==raw[0x26c00:0x26f64]
table_differences=[dict(offset=hex(i),boot050=plain[i],raw046=raw[0x26c00+i]) for i in range(len(plain)) if plain[i]!=raw[0x26c00+i]]
main_matches=main==raw[0x14c8:0x14c8+len(main)]
# Byte equality is recorded for other parts without implying loading was executed.
comparisons=[]
for index,dest in ((1,0x414c8),(2,0x5a480),(4,0x5a480),(5,0x704c0)):
 b=part(index);candidate=raw[dest-0x40000:dest-0x40000+len(b)]
 comparisons.append(dict(part=index,candidate_destination=hex(dest),bytes=len(b),exact_equal=b==candidate,part_sha256=sha(b),candidate_sha256=sha(candidate)))
differences=[dict(offset=hex(i),raw046=raw[0x26c00+i],normalized049=normalized[0x26c00+i]) for i in range(0x364) if raw[0x26c00+i]!=normalized[0x26c00+i]]
report=dict(id='046',source_sha256=r46['sha256'],related_sources={'049':r49['sha256'],'050':r50['sha256']},normalized049=dict(bytes=len(normalized),sha256=sha(normalized),reversible=True,scatter_equal=True,table_differences=differences),container050=dict(boot_sha256=sha(boot),boot_bytes=len(boot),native_stop='0x4025c',native_instructions=count[0],independent_decode=dict(consumed_bytes=src-0x3fec,output_bytes=len(plain),sha256=sha(plain),self_contained=True,matches_native=True,matches_raw046_table=table_matches,table_differences=table_differences,slot62=hex(struct.unpack_from('<I',plain,0xfc)[0])),copy_matches_raw046=True,main_matches_raw046=main_matches,part_comparisons=comparisons),interpretation='Container050 boot scatter is independently decoded and compared byte by byte with raw046. Equality and differences are recorded explicitly; related-image equality does not establish the physical loading sequence or source identity.',limitations=['Only container050 boot reset/scatter executed; no actual part loader, storage operation, MMIO completion or cold read executed.','Related firmware bytes must not be substituted into raw046 execution without proving applicability.','External RAM startup data, dispatch readiness and persistence remain unresolved.'],hardware_enabled=False,persistence_verified=False)
OUT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps(report,indent=2))
