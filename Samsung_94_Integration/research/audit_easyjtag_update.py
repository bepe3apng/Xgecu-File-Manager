"""Read-only installed EasyJTAG audit. No execution, DLL loading or device calls."""
from pathlib import Path
import ast,hashlib,json,re,pefile
ROOT=Path(__file__).resolve().parents[1]
INSTALL=Path(r'C:\Program Files\Z3X\EASYJTAG')
OUT=ROOT/'research'
sha=lambda b:hashlib.sha256(b).hexdigest()
catalog=json.loads((ROOT/'catalog.json').read_text(encoding='utf-8'))['images']
fw=INSTALL/'eMMC Firmware';listing=(fw/'ffu.txt').read_text()
listed={s.strip().lower() for s in listing.splitlines() if s.strip()}
installed_files=list(fw.glob('*.bin'));byhash={}
for p in installed_files:byhash.setdefault(sha(p.read_bytes()),[]).append(p.name)
sources=[]
for r in catalog:
 name=Path(r['file']).name[4:];p=fw/name
 sources.append(dict(id=r['id'],name=name,source_sha256=r['sha256'],same_name_present=p.exists(),same_name_sha256=sha(p.read_bytes()) if p.exists() else None,hash_matches=byhash.get(r['sha256'],[]),listed_in_ffu_txt=name.lower() in listed))
pot=INSTALL/'Languages/messages.pot';entries=[]
for block in pot.read_text(encoding='utf-8-sig').split('\n\n'):
 lines=block.splitlines();refs=[];value='';active=False
 for line in lines:
  if line.startswith('#:'):refs.extend(line[2:].strip().split())
  if line.startswith('msgid '):value=ast.literal_eval(line[6:]);active=True
  elif active and line.startswith('"'):value+=ast.literal_eval(line)
  elif line.startswith('msgstr'):active=False
 if any('EMMCWorkThreadMoviFirmware.cpp:' in ref for ref in refs) or (value and re.search(r'FFU|firmware update',value,re.I)):
  entries.append(dict(references=refs,message=value))
movi=[]
for e in entries:
 nums=[int(ref.rsplit(':',1)[1]) for ref in e['references'] if 'EMMCWorkThreadMoviFirmware.cpp:' in ref]
 if nums:movi.append(dict(source_lines=nums,message=e['message']))
movi.sort(key=lambda e:min(e['source_lines']))
binaries=[]
for name in ('EasyJtag.exe','EasyAPI.dll'):
 p=INSTALL/name;b=p.read_bytes();pe=pefile.PE(data=b)
 binaries.append(dict(name=name,bytes=len(b),sha256=sha(b),machine=hex(pe.FILE_HEADER.Machine),entry_rva=hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),sections=[dict(name=s.Name.rstrip(b'\0').decode(errors='replace'),rva=hex(s.VirtualAddress),virtual_bytes=s.Misc_VirtualSize,file_bytes=s.SizeOfRawData,entropy=round(s.get_entropy(),3)) for s in pe.sections],exports=[dict(name=e.name.decode(errors='replace') if e.name else None,rva=hex(e.address)) for e in getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[])]))
cfg=(fw/'FW_CFG.bin').read_bytes();models=[s.decode('ascii') for s in cfg.split(b'\0') if s]
assert len(sources)==94
assert all(next(x for x in sources if x['id']==i)['hash_matches'] for i in ('043','046','049','050','078'))
assert not next(x for x in sources if x['id']=='046')['listed_in_ffu_txt']
assert not next(x for x in sources if x['id']=='049')['listed_in_ffu_txt']
result=dict(installation=str(INSTALL),sources=sources,summary=dict(images=94,same_name_exact=sum(x['same_name_sha256']==x['source_sha256'] for x in sources),any_name_exact=sum(bool(x['hash_matches']) for x in sources),listed_in_ffu_txt=sum(x['listed_in_ffu_txt'] for x in sources)),metadata=dict(ffu_txt_sha256=sha((fw/'ffu.txt').read_bytes()),fw_cfg_sha256=sha(cfg),fw_cfg_models=models,messages_pot_sha256=sha(pot.read_bytes())),binaries=binaries,movi_messages=movi,update_messages=entries,limitations=['Translation source references are historical build metadata; their line order is not a recovered runtime call graph.','ffu.txt membership is inventory evidence only; its use as a runtime allowlist has not been established.','Packed executable and DLL have no raw .text bytes. Exact parsing, checksums, 512+16 transformation and CMD sequence are not recovered.','No program or DLL executed, no process attached, no hardware operation performed.'],hardware_enabled=False,persistence_verified=False)
(OUT/'audit_easyjtag_update.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
report=['# EasyJTAG: офлайн-проверка обновления Samsung eMMC','',
'## Происхождение образов','',
f"Из 94 оригиналов {result['summary']['same_name_exact']} точно совпадают по SHA-256 с одноимёнными файлами установленного EasyJTAG; {result['summary']['any_name_exact']} найдены по хешу при любом имени. В ffu.txt перечислены {result['summary']['listed_in_ffu_txt']} имени из наших 94.",'',
'| ID | Имя | Точное совпадение | В ffu.txt |','|---|---|---|---|']
for x in sources:
 if x['id'] in ('043','046','049','050','078'):report.append(f"| {x['id']} | {x['name']} | {'да' if x['hash_matches'] else 'нет'} | {'да' if x['listed_in_ffu_txt'] else 'нет'} |")
report+=['','046/049 присутствуют в папке прошивок, но не перечислены в ffu.txt. Отсутствие в списке само по себе не доказывает запрет загрузки: код использования списка не восстановлен. FW_CFG.bin — 1008 байт с 63 нуль-терминированными названиями моделей; в нём нет прямой таблицы преобразования дампов 046/049.','',
'## Видимые ветки и этапы','',
'Каталог Languages/messages.pot содержит ссылки на EasyJtagMainSDMMC.cpp и src/EMMCWorkThreadMoviFirmware.cpp. Он различает Samsung update, чтение firmware и JEDEC eMMC5.0 FFU. Сообщения Samsung показывают проверку CID, Firmware ID Hash, обычный и альтернативный режим обновления, применение режима и завершение. Есть отдельное сообщение распознавания FFU5 Signed Firmware. Эти строки описывают интерфейс и ошибки, но не доказывают исполнение конкретной последовательности команд.','',
'Важные привязки в EMMCWorkThreadMoviFirmware.cpp:','',
'- 1788–1790: предупреждение о CID вне семейства Samsung.',
'- 1839: Update Firmware ID Hash; 1841: вход в firmware update mode.',
'- 1848/1913/1929: ошибки normal update mode; 1864: ошибка setup; 1888: ошибка apply.',
'- 2109/2439: сообщение завершения обновления.',
'- 2145: распознавание FFU5 Signed Firmware; 2152–2154: обработка отсутствующей информации о файле.',
'- 2389–2414: открытие файла, выбранное имя и проверка доступности FFU.',
'',
'Номера взяты из каталога переводов и могут относиться к другой сборке. Это не исходники и не восстановленный граф вызовов.','',
'## Ограничение разбора реализации','',
'EasyJtag.exe и EasyAPI.dll упакованы: секции .text имеют ненулевой виртуальный размер, но нулевой размер данных в файле; основная сохранённая секция имеет высокую энтропию. Обычный поиск строк и дизассемблирование файла не раскрывают обработчик обновления. Экспорт EasyAPI содержит базовые операции eMMC, но отдельного экспортированного firmware update нет. Нельзя из этого заключить, что обновление реализовано именно в DLL.','',
'Не установлены: точные CMD и аргументы, парсер формата 046/049, преобразование 528→512 при обновлении, восстановление недостающих частей, алгоритм выбора профиля и проверки совместимости. Отсутствие стандартного native-заголовка не доказывает, что EasyJTAG не умеет загружать такие файлы своим vendor-маршрутом. Прежний статус «не готовы для нашего FFU-загрузчика» сохраняется; невозможность обновления через EasyJTAG не утверждается.','',
'Для точного воспроизведения нужен доступный код обработчика либо распакованный код/трасса обработки файла. В рамках этой проверки приложение, DLL и аппаратные операции не запускались.','',
'## Сообщения модуля Samsung по порядку исходных строк','']
for e in movi:report.append('- '+','.join(map(str,e['source_lines']))+': '+e['message'].replace('\n',' / '))
report+=['','Полные хеши, PE-секции, сопоставление всех 94 и сообщения с исходными ссылками: audit_easyjtag_update.json. Изменения сохранены только в Samsung_94_Integration.']
(OUT/'EASYJTAG_UPDATE_RU.md').write_text('\n'.join(report)+'\n',encoding='utf-8')
print(json.dumps(dict(summary=result['summary'],report=str(OUT/'EASYJTAG_UPDATE_RU.md'),movi_messages=movi),ensure_ascii=False,indent=2))
