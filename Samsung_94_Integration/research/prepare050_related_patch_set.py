"""Prepare bounded offline reset patches for043/046/078/049; no USB imports or access."""
from pathlib import Path
import hashlib,json,struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_MODE_MCLASS,UC_HOOK_CODE
from unicorn.arm_const import *
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'candidates/050_related_offline'
sha=lambda b:hashlib.sha256(b).hexdigest()
rows=json.loads((ROOT/'catalog.json').read_text(encoding='utf-8'))['images']
ref=next(r for r in rows if r['id']=='050')
refraw=(ROOT/ref['file']).read_bytes();assert sha(refraw)==ref['sha256']
refplan=json.loads(next((ROOT/'candidates').glob('050*.nonzero.plan.json')).read_text(encoding='utf-8'))
assert refplan['source_sha256']==sha(refraw)
REF_START=0xc628
CS=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
def checksum(b):return (sum(struct.unpack('<%dI'%((len(b)-4)//4),b[:-4]))&0xffffffff)^struct.unpack_from('<I',b,16)[0]
def save(name,data):
 path=OUT/name
 if path.exists():assert path.read_bytes()==data,('existing different artifact',path)
 else:
  with path.open('xb') as f:f.write(data)
 assert path.read_bytes()==data
 return dict(file=path.relative_to(ROOT).as_posix(),bytes=len(data),sha256=sha(data))
def jsonbytes(obj):return (json.dumps(obj,indent=2,ensure_ascii=False)+'\n').encode('utf-8')
def cpu(image):
 u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS);u.mem_map(0,0x100000);u.mem_write(0,image)
 u.mem_map(0x20000000,0x40000);u.mem_map(0x200a0000,0x1000)
 u.reg_write(UC_ARM_REG_SP,0x2003f000)
 return u

def tests(original,patched,start,gate,tail,savepc):
 cases=[]
 # Direct diagnostic entry with explicit RAM fixtures. No helper skipping or synthetic return.
 for mode,image in [('original',original),('patched',patched)]:
  for count in (0,1,37,0xffffffff):
   u=cpu(image);ctx=0x20030000;slot=0x6730c
   initial=bytearray([0xa5]*0x200);struct.pack_into('<I',initial,0,1);struct.pack_into('<I',initial,0x24,count);initial[0x40:0x44]=bytes(4)
   u.mem_write(ctx,bytes(initial));u.mem_write(slot,struct.pack('<I',ctx));u.reg_write(UC_ARM_REG_R2,slot)
   words=tuple(0x12340000+i for i in range(8));u.mem_write(0x200a00c4,struct.pack('<8I',*words))
   request_before=bytes(u.mem_read(0x200a0000,512));seen=[]
   def hook(uc,pc,size,_):
    if pc==savepc:seen.append(pc);uc.emu_stop()
   u.hook_add(UC_HOOK_CODE,hook);u.emu_start(start|1,savepc+4,count=300)
   expected=bytearray(initial)
   if mode=='patched':expected[:0x28]=bytes(0x28)
   else:expected[:0x24]=struct.pack('<I8I',1,*[w^0x20130424 for w in words])
   assert seen==[savepc] and bytes(u.mem_read(ctx,len(initial)))==bytes(expected),(mode,count,'handler')
   assert bytes(u.mem_read(0x200a0000,512))==request_before
   cases.append(dict(test='handler_before_save',mode=mode,counter=count,pass_=True))
  # Only the key-present branch: stop immediately on either outgoing edge.
  for flag in (0,1):
   u=cpu(image);u.reg_write(UC_ARM_REG_R1,flag)
   u.emu_start((gate-2)|1,0x90000,count=2)
   expected=gate+2 if mode=='patched' or flag!=1 else tail+4
   assert u.reg_read(UC_ARM_REG_PC)==expected,(mode,flag,'gate')
   cases.append(dict(test='key_gate',mode=mode,key_present=flag,pass_=True))
  # Enter AFTER three validation helpers; test original field checks and counter guard only.
  field_start=tail-0x18
  ins=list(CS.disasm(image[field_start:field_start+4],field_start))
  assert ins[0].mnemonic=='ldr.w' and ins[0].op_str=='r0, [r4, #0x1f4]'
  for count in (0,1,37,0xffffffff):
   for bad in (None,0x1f4,0x1f8,0x1fa,0x1fc):
    u=cpu(image);frame=0x200a0000;ctx=0x20030000
    u.reg_write(UC_ARM_REG_R4,frame);u.reg_write(UC_ARM_REG_R6,ctx);u.reg_write(UC_ARM_REG_R7,0)
    u.mem_write(ctx+0x24,struct.pack('<I',count))
    if bad is not None:u.mem_write(frame+bad,b'\x01')
    u.emu_start(field_start|1,tail+6,count=40)
    assert u.reg_read(UC_ARM_REG_PC)==tail+6
    accepted=bad is None and (mode=='patched' or count==0)
    assert u.reg_read(UC_ARM_REG_R7)==(0 if accepted else 1),(mode,count,bad,'fieldguard')
    assert bytes(u.mem_read(ctx+0x24,4))==struct.pack('<I',count)
    cases.append(dict(test='fields_and_counter_after_helpers',mode=mode,counter=count,bad_field=hex(bad) if bad else None,accepted=accepted,pass_=True))
 return cases

OUT.mkdir(exist_ok=True)
records=[]
for ident in ('050','046','043','078','049'):
 row=next(r for r in rows if r['id']==ident);raw=(ROOT/row['file']).read_bytes();assert sha(raw)==row['sha256']
 interleaved=ident=='049';native=ident in ('050','043','078')
 if interleaved:
  assert len(raw)==512*528
  image=b''.join(raw[i:i+512] for i in range(0,len(raw),528))
  extra=[raw[i+512:i+528] for i in range(0,len(raw),528)]
  assert len(set(extra))==1
  start=0x32f0
 elif native:image=raw[:len(raw)//512*512];start=0xc628 if ident=='050' else 0xc624
 else:assert len(raw)==0x40010;image=raw[:0x40000];start=0x32f0
 patches=[];candidate=bytearray(image)
 for p in refplan['patches']:
  at=int(p['offset'],16)-REF_START+start;old=bytes.fromhex(p['old']);new=bytes.fromhex(p['new'])
  assert candidate[at:at+len(old)]==old,(ident,hex(at))
  candidate[at:at+len(new)]=new
  sourceat=(at//512)*528+at%512 if interleaved else at
  assert raw[sourceat:sourceat+len(old)]==old
  patches.append(dict(offset=hex(at),source_file_offset=hex(sourceat),old=old.hex(),new=new.hex()))
 delta=start-REF_START;gate=0xc6b2+delta;tail=0xc6e6+delta;savepc=0xc654+delta
 # Verify literal loading and unchanged original BL save in the normalized coordinate space.
 for pc,expected in ((start+2,0x200a0000),(start+0x48,0x6730c)):
  word=struct.unpack_from('<H',image,pc)[0];lit=((pc+4)&~3)+(word&255)*4
  assert struct.unpack_from('<I',image,lit)[0]==expected,(ident,hex(pc))
 assert image[savepc:savepc+4]==candidate[savepc:savepc+4]
 saveins=next(CS.disasm(image[savepc:savepc+4],savepc));assert saveins.mnemonic=='bl'
 checksum_edit=None
 if native:
  assert checksum(image)==struct.unpack_from('<I',image,len(image)-4)[0]
  old=bytes(candidate[-4:]);struct.pack_into('<I',candidate,len(candidate)-4,checksum(candidate))
  checksum_edit=dict(offset=hex(len(image)-4),old=old.hex(),new=bytes(candidate[-4:]).hex())
  assert checksum(candidate)==struct.unpack_from('<I',candidate,len(candidate)-4)[0]
 candidate=bytes(candidate)
 allowed=set()
 for p in patches:
  at=int(p['offset'],16);allowed.update(range(at,at+len(bytes.fromhex(p['old']))))
 if native:allowed.update(range(len(image)-4,len(image)))
 assert len(candidate)==len(image) and all(a==b or i in allowed for i,(a,b) in enumerate(zip(image,candidate)))
 checks=tests(image,candidate,start,gate,tail,savepc)
 record=dict(id=ident,source_file=row['file'],source_sha256=sha(raw),normalized_sha256=sha(image),format='native' if native else 'raw_512_plus_16_per_page' if interleaved else 'flat_dump_with_16_byte_trailer',patches=patches,checksum_patch=checksum_edit,save_call=dict(offset=hex(savepc),bytes=image[savepc:savepc+4].hex(),unchanged=True),tests=checks,artifacts=[],hardware_enabled=False,persistence_verified=False,load_protocol_verified=False)
 if ident=='050':
  record['reference_regression_only']=True;records.append(record);continue
 stem=Path(row['file']).stem
 if native:
  existing=next((ROOT/'candidates').glob(ident+'*.rpmb_nonzero.experimental.native.bin'))
  assert existing.read_bytes()==candidate
  record['status']='offline_native_candidate_revalidated'
  record['artifacts'] += [save(stem+'.rpmb_nonzero.experimental.native.bin',candidate),save(stem+'.stock.native.bin',image)]
 else:
  record['status']='research_dump_patch_only_NOT_FFU_IMAGE'
  record['artifacts'] += [save(stem+'.rpmb_nonzero.RESEARCH_ONLY.normalized.bin',candidate)]
  if interleaved:
   packed=b''.join(candidate[i*512:(i+1)*512]+extra[i] for i in range(512))
   assert len(packed)==len(raw)
   assert all(packed[i*528+512:(i+1)*528]==extra[i] for i in range(512))
   assert b''.join(packed[i:i+512] for i in range(0,len(packed),528))==candidate
   record['packaging']=dict(page_data_bytes=512,extra_bytes=16,pages=512,all_extra_bytes_preserved=True,normalized_literal_problem_resolved=True)
  else:packed=candidate+raw[len(image):];assert packed[-16:]==raw[-16:]
  sourceallowed=set()
  for p in patches:
   at=int(p['source_file_offset'],16);sourceallowed.update(range(at,at+len(bytes.fromhex(p['old']))))
  assert all(a==b or i in sourceallowed for i,(a,b) in enumerate(zip(raw,packed)))
  record['artifacts'] += [save(stem+'.rpmb_nonzero.RESEARCH_ONLY.source_layout.bin',packed)]
 record['artifacts'] += [save(stem+'.patch.json',jsonbytes({k:v for k,v in record.items() if k!='artifacts'}))]
 records.append(record)
limitations=['Direct local diagnostic execution with explicit RAM/context/request fixtures; no continuous startup or BOOT read is claimed.','Field validation starts after original helpers. Helpers are neither executed nor replaced with synthetic success.','Patches clear key-present flag, 32 RAM key bytes and internal counter together; they are NOT counter-only patches.','Original save BL is preserved but never executed in these bounded tests. No storage submission/completion, persistent erase or cold read is proven.','043/078 are checksum-valid experimental native images; generic service gate recognition remains unsupported.','046/049 are dump-layout research copies, NOT FFU upload images. Loader/header/checksum/recovery packaging remains unresolved.','049 normalization establishes512+16 structure and repairs file-coordinate literal interpretation; physical meaning of extra bytes is not asserted.','No T48 firmware, working44 implementation, catalog authorization flags or EXE were changed.']
manifest=dict(reference='050',script_sha256=sha(Path(__file__).read_bytes()),sources_checked=5,targets=4,test_cases=sum(len(r['tests']) for r in records),hardware_operations=False,hardware_enabled=False,persistence_verified=False,records=records,limitations=limitations)
save('manifest.json',jsonbytes(manifest))
report=['# Офлайн-патчи 046, 043, 078, 049 по образцу 050','','Все изменения находятся в candidates/050_related_offline. Оригиналы, работающие44 и EXE не изменены.','','| ID | Результат | Проверки |','|---|---|---:|']
for r in records:
 if r['id']!='050':report.append(f"| {r['id']} | {r['status']} | {len(r['tests'])} |")
report+=['','043/078: повторно построены из оригиналов и побайтово совпадают с существующими experimental.native.bin; исходные и итоговые checksum проверены.','','046: сохранены исходные flat-данные и хвост16 байт. Новый заголовок и неподтверждённая контрольная сумма не добавлялись.','','049: исходный файл имеет512 блоков528 байт. После выделения512 байт данных из каждого блока literal pool даёт0x200a0000 и0x6730c; прежнее0x2902d014 объясняется неверным плоским чтением упаковки. Подготовлены нормализованный вариант и вариант исходной упаковки; все16 дополнительных байт каждого блока сохранены. Совпадение всей прошивки с046 не утверждается.','','Патчи повторяют существующий nonzero-план050: обнуляют RAM-флаг ключа,32 байта ключевого материала и счётчик, сохраняя проверки полей запроса и исходный BL save. Это не вариант исключительно для счётчика.','',f"Всего {manifest['test_cases']} новых локальных проверок, включая регрессию050. Проверены исходные инструкции, допустимые изменённые байты, ветвь флага ключа, счётчики0/1/37/0xffffffff и повреждённые поля0x1f4/1f8/1fa/1fc. Helpers не подменялись: проверка полей начинается после них; обработчик останавливается перед save.",'','Постоянный сброс, загрузка/восстановление и физическое отключение питания не проверялись. 046/049 НЕ являются готовыми FFU-образами. Для043/078 checksum не устраняет отсутствие поддержки gate в общем сервисном патчере. Автоматическое выполнение и прошивка оборудования не производились. Полные хеши, offsets, результаты и ограничения — в manifest.json.']
save('README_RU.md',('\n'.join(report)+'\n').encode('utf-8'))
print(json.dumps(dict(output=str(OUT),tests=manifest['test_cases'],targets=[dict(id=r['id'],status=r.get('status'),tests=len(r['tests']),files=[a['file'] for a in r['artifacts']]) for r in records if r['id']!='050']),ensure_ascii=False,indent=2))
