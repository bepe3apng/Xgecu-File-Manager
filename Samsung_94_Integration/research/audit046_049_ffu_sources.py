"""Offline FFU provenance audit. Reads sources; writes only inside integration research."""
from pathlib import Path
import hashlib,json,struct
ROOT=Path(__file__).resolve().parents[1]
sha=lambda b:hashlib.sha256(b).hexdigest()
rows=json.loads((ROOT/'catalog.json').read_text(encoding='utf-8'))['images']
def original(i):
 r=next(r for r in rows if r['id']==i);b=(ROOT/r['file']).read_bytes()
 assert sha(b)==r['sha256']
 return b
ref=original('050');table=next(r for r in json.loads((ROOT/'research/container_parts94.json').read_text(encoding='utf-8'))['images'] if r['id']=='050')
parts=[]
for p in table['parts']:
 at=int(p['file_offset'],16);b=ref[at:at+p['bytes']]
 assert sha(b)==p['sha256'];parts.append(b)
targets=[]
for ident in ('046','049'):
 raw=original(ident)
 b=b''.join(raw[i:i+512] for i in range(0,len(raw),528)) if ident=='049' else raw[:0x40000]
 h=b[0x273b0:0x275b0]
 diff=[dict(offset=hex(i),native050=y,dump=x) for i,(x,y) in enumerate(zip(h,ref[:512])) if x!=y]
 matches=[dict(part=i,bytes=len(p),sha256=sha(p),exact_offset=hex(b.find(p)) if p in b else None) for i,p in enumerate(parts)]
 assert [m['part'] for m in matches if m['exact_offset'] is not None]==[1,4,5]
 assert h[:233]==ref[:233] and diff[0]['offset']=='0xe9'
 targets.append(dict(id=ident,source_sha256=sha(raw),normalized_sha256=sha(b),embedded_header_offset='0x273b0',header_equal_prefix_bytes=233,header512_differences=diff,parts=matches,boot_prefix_equal_bytes=0x14c8,boot_prefix_equal=b[:0x14c8]==parts[0][:0x14c8],status='blocked_missing_original_container_components',ffu_ready=False))
external=ROOT.parent/'firmware_database/emmc_fw/KMFN10012M-B214.bin'
e=external.read_bytes()
assert sha(e)=='abacb00dfb4de9af493bea1a5d35f0a22af9d6e6f1713f661adbc2bb9b1c66d2'
assert e[:0x3f000]==ref[:0x3f000]
native=e[:0x3f000]
calc=(sum(struct.unpack('<%dI'%((len(native)-4)//4),native[:-4]))&0xffffffff)^struct.unpack_from('<I',native,16)[0]
assert calc==struct.unpack_from('<I',native,len(native)-4)[0]
paths=sorted(set(list((ROOT/'originals').glob('*.bin'))+list((ROOT.parent/'firmware_database').rglob('*.bin'))))
scanned=[];skipped=[];hits=[]
for path in paths:
 size=path.stat().st_size
 if size>16*1024*1024:
  skipped.append(dict(path=str(path),bytes=size,reason='bounded audit: above 16 MiB'));continue
 data=path.read_bytes();digest=sha(data);found=[]
 for ix in (0,2,3):
  p=parts[ix];at=data.find(p)
  if at>=0:found.append(dict(part=ix,offset=hex(at),match='full_part'))
 # Anchors are diagnostic only, never sufficient to reconstruct a part.
 anchors=[]
 for ix in (0,2,3):
  p=parts[ix]
  for offset in (0,len(p)//2&~3,max(0,len(p)-64)):
   needle=p[offset:offset+64]
   if len(set(needle))<8:continue
   at=data.find(needle)
   if at>=0:anchors.append(dict(part=ix,part_offset=hex(offset),source_offset=hex(at),bytes=len(needle)))
 scanned.append(dict(path=str(path),bytes=size,sha256=digest))
 if found or anchors:hits.append(dict(path=str(path),sha256=digest,full_matches=found,anchor_matches=anchors))
result=dict(targets=targets,external_native=dict(path=str(external),sha256=sha(e),bytes=len(e),payload_bytes=len(native),payload_sha256=sha(native),payload_identical_to_050=True,checksum_key_offset=16,checksum_valid=True,trailer_hex=e[0x3f000:].hex(),trailer_ascii=''.join(chr(v) if 32<=v<127 else '.' for v in e[0x3f000:]),compatibility_with_049_proven=False),source_scan=dict(roots=[str(ROOT/'originals'),str(ROOT.parent/'firmware_database')],scanned_files=len(scanned),scanned=scanned,skipped=skipped,matches=hits),hardware_operations=False,hardware_enabled=False,persistence_verified=False,ffu_ready=False)
out=ROOT/'research/audit046_049_ffu_sources.json'
out.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
lines=['# Подготовка FFU для 046 и 049: проверка источников','',
'Статус: FFU-контейнеры для этих дампов пока не восстановлены. Исследовательские патчи сохранены; загрузочные BIN с неподтверждёнными частями не создавались.','',
'## Что установлено','',
'- 046: flat-дамп 0x40000 байт и хвост 16 байт. 049: 512 блоков по 512+16 байт; нормализация обратима.',
'- В обоих дампах по 0x273b0 первые 233 байта совпадают с native 050, включая таблицу шести частей. Первое отличие на +0xe9. Принадлежность последующих данных полному файловому заголовку не установлена.',
'- Полностью совпадают части 1, 4 и 5 контейнера 050. У boot part0 совпадает только проверенный префикс 0x14c8; полные part0, part2 и part3 в нормализованных дампах не найдены.',
'- Совпадение таблицы и main не доказывает совместимость недостающих частей с конкретным чипом. Подстановка частей 050 дала бы производный образ 050, а не доказанное восстановление 046/049.','',
'## Найденный KMFN10012M-B214.bin','',
'Внешний файл firmware_database/emmc_fw/KMFN10012M-B214.bin имеет 258096 байт. Его первые 0x3f000 байт точно равны native payload 050; контрольная сумма с ключом по offset 16 верна. Хвост 48 байт содержит строку KMFN10012M-B214. Это дополнительный экземпляр 050; независимое подтверждение его применимости к дампу 049 отсутствует. Для 046 применимость также не установлена.','',
'## Поиск доступных частей','',
f'Проверено файлов: {len(scanned)}; пропущено из-за размера выше 16 MiB: {len(skipped)}. Область поиска: originals и firmware_database. Полные совпадения и диагностические 64-байтные якоря перечислены в audit046_049_ffu_sources.json. Поиск проверяет байтовые копии; сжатые или преобразованные части таким способом не исключаются.','',
'## Что необходимо для продолжения','',
'Нужен исходный полный native/FFU-контейнер для точной ревизии 046/049 либо подтверждённая процедура восстановления отсутствующих part0/part2/part3 с исходными загрузочными данными. Для использования найденного 050 нужны отдельные данные о совместимости с целевым устройством; название модели в хвосте недостаточно. Общий сервисный патчер также пока не распознаёт gate 050.','',
'Аппаратные операции, запись и сборка EXE не выполнялись. hardware_enabled=False, persistence_verified=False. Работающие 44 не изменялись.']
(ROOT/'research/FFU046_049_STATUS_RU.md').write_text('\n'.join(lines)+'\n',encoding='utf-8')
print(json.dumps(dict(report=str(ROOT/'research/FFU046_049_STATUS_RU.md'),evidence=str(out),scanned_files=len(scanned),skipped=len(skipped),full_matches=[dict(path=h['path'],parts=[m['part'] for m in h['full_matches']]) for h in hits if h['full_matches']],ffu_ready=False),ensure_ascii=False,indent=2))
