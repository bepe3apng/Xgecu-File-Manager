"""Offline byte comparison of every catalog source against container050; no hardware or patch writes."""
from pathlib import Path
import hashlib,json
from collections import Counter
ROOT=Path(__file__).resolve().parents[1]
OUT=Path(__file__).with_suffix('.json')
REPORT=Path(__file__).with_name('COMPARE94_TO_050_RU.md')
sha=lambda b:hashlib.sha256(b).hexdigest()
rows=json.loads((ROOT/'catalog.json').read_text(encoding='utf-8'))['images']
assert len(rows)==94 and len({r['id'] for r in rows})==94
metadata=json.loads((ROOT/'research/container_parts94.json').read_text(encoding='utf-8'))['images']
tables={r['id']:r for r in metadata}
reference=next(r for r in rows if r['id']=='050')
source=(ROOT/reference['file']).read_bytes();assert sha(source)==reference['sha256']
t=tables['050'];assert t['source_sha256']==sha(source)
parts=[]
for p in t['parts']:
 b=source[int(p['file_offset'],16):int(p['file_offset'],16)+p['bytes']]
 assert sha(b)==p['sha256'];parts.append(b)
# Addresses are reference050 runtime addresses, NOT inferred runtime maps of other images.
specs=[('counter_clear_helpers',1,0x414c8,0x42e46,0x42e66),('counter_prerequisite',1,0x414c8,0x46200,0x46290),('counter_save_wrapper',1,0x414c8,0x46f9e,0x46fd8),('metadata_reader',1,0x414c8,0x44608,0x446bc),('glob_save',1,0x414c8,0x44f72,0x4500e),('storage_request',1,0x414c8,0x44972,0x44a38),('context_binding',2,0x5a480,0x5a6c8,0x5a6d2),('metadata_initializer_prefix',2,0x5a480,0x5aa4e,0x5aa7e),('vendor_entry_prefix',5,0x704c0,0x70882,0x70902)]
windows=[]
for name,index,base,start,end in specs:
 b=parts[index][start-base:end-base];assert len(b)==end-start
 windows.append(dict(name=name,part=index,reference_runtime=hex(start),reference_file_offset=hex(int(t['parts'][index]['file_offset'],16)+start-base),bytes=len(b),sha256=sha(b),data=b))
def occurrences(data,needle):
 result=[];pos=0
 while True:
  pos=data.find(needle,pos)
  if pos<0:return result
  result.append(hex(pos));pos+=1
results=[]
for r in rows:
 raw=(ROOT/r['file']).read_bytes();assert sha(raw)==r['sha256'],r['id']
 own=tables.get(r['id']);ownparts=[]
 if own:
  assert own['source_sha256']==r['sha256']
  for p in own.get('parts',[]):
   start=int(p['file_offset'],16);b=raw[start:start+p['bytes']]
   assert len(b)==p['bytes'] and sha(b)==p['sha256'],(r['id'],p['index'])
   ownparts.append((p,b))
 matches=[]
 for p,b in zip(t['parts'],parts):
  matches.append(dict(reference_part=p['index'],exact_occurrences=occurrences(raw,b)))
 wm={w['name']:occurrences(raw,w['data']) for w in windows}
 # Aligned-byte statistics are descriptive only; shifted code can lower them sharply.
 alignment=[]
 for p,b in ownparts:
  index=p['index']
  if index>=len(parts):continue
  ref=parts[index];n=min(len(ref),len(b))
  alignment.append(dict(part=index,bytes=len(b),reference_bytes=len(ref),same_size=len(ref)==len(b),exact=b==ref,equal_aligned_bytes=sum(x==y for x,y in zip(ref,b)),compared_bytes=n))
 results.append(dict(id=r['id'],label=r['label'],source_sha256=r['sha256'],format_marker=r['format_marker'],bytes=len(raw),validated_part_table=bool(own and own.get('status')=='PASS'),part_count=own.get('part_count') if own else None,exact_reference_parts=[m['reference_part'] for m in matches if m['exact_occurrences']],part_matches=matches,window_matches=wm,exact_window_count=sum(bool(v) for v in wm.values()),aligned_parts=alignment))
assert next(r for r in results if r['id']=='050')['exact_window_count']==len(windows)
assert next(r for r in results if r['id']=='050')['exact_reference_parts']==list(range(6))
summary=dict(images=len(results),reference='050',format_counts=dict(Counter(r['format_marker'] for r in results)),same_format_ids=[r['id'] for r in results if r['format_marker']==reference['format_marker']],same_part_count_ids=[r['id'] for r in results if r['part_count']==6],all_windows_exact_ids=[r['id'] for r in results if r['exact_window_count']==len(windows)],window_exact_ids={w['name']:[r['id'] for r in results if r['window_matches'][w['name']]] for w in windows},part_exact_ids={str(i):[r['id'] for r in results if i in r['exact_reference_parts']] for i in range(6)})
limitations=['Exact matches locate byte sequences in files; reachability, runtime placement, context provenance and persistence are not inferred.','Absence of an exact match can result from relocated BL/literals or equivalent instructions; it does not prove absence of a semantic route.','Same part count, format and aligned-byte similarity are not compatibility proofs.','Reference vendor overlay placement is diagnostic; no new runtime map is established.','No working44 implementation was changed or revalidated; no firmware candidates or hardware were modified.']
result=dict(summary=summary,reference_sha256=sha(source),script_sha256=sha(Path(__file__).read_bytes()),windows=[{k:v for k,v in w.items() if k!='data'} for w in windows],images=results,limitations=limitations,hardware_operations=False,persistence_verified=False)
OUT.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
lines=['# Сравнение всех 94 образов с контейнером 050','',f"Эталон: `{reference['label']}`, SHA-256 `{sha(source)}`. Проверены хеши всех 94 исходников и всех использованных частей. Работающие 44 образа в emmc_continue не изменялись.",'','Сравнение ищет точные байтовые совпадения шести частей и девяти выбранных окон RPMB-маршрута 050 по всему файлу каждого образа. Адреса runtime принадлежат только эталону.','', '## Совпадения с эталоном','']
for key,ids in summary['part_exact_ids'].items():lines.append(f"- Полная часть {key}: {', '.join(ids) or 'нет'}.")
lines+=['']
for name,ids in summary['window_exact_ids'].items():lines.append(f"- `{name}`: {', '.join(ids) or 'нет'}.")
lines+=['','## Матрица всех образов','','Окна: точные совпадения из 9; части: номера полностью совпавших частей 050. Совпадение короткого wrapper само по себе недостаточно.','','| ID | Формат | Частей по таблице | Полные части 050 | Окна / 9 |','|---|---|---:|---|---:|']
for r in results:lines.append(f"| {r['id']} | {r['format_marker']} | {r['part_count'] if r['part_count'] is not None else '—'} | {', '.join(map(str,r['exact_reference_parts'])) or '—'} | {r['exact_window_count']} |")
lines+=['','## Границы выводов','','Точное совпадение байтов подтверждает общий фрагмент, но не общий startup, размещение overlay или постоянный сброс. Отсутствие совпадения не исключает функционально эквивалентный код с другими BL, литералами и адресами. Сходство формата или числа частей не разрешает перенос патча. Следующий уровень — сопоставление функций и их графов вызовов с учётом релокаций для групп, выделенных этой матрицей.','','Аппаратные операции не выполнялись. Патчи и EXE не изменялись. Полные адреса совпадений и хеши окон сохранены в `compare94_to_container050.json`.']
REPORT.write_text('\n'.join(lines)+'\n',encoding='utf-8')
print(json.dumps(summary,ensure_ascii=False,indent=2))
print('REPORT',REPORT)
