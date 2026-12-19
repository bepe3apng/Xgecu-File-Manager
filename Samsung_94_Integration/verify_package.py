"""Integrity and bounded offline emulation. No USB imports or hardware operations."""
from pathlib import Path
import ast, hashlib, json, struct
from types import SimpleNamespace
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import *
BASE=Path(__file__).resolve().parent
def read(p):return json.loads(p.read_text(encoding="utf-8"))
def sha(b):return hashlib.sha256(b).hexdigest()
def js(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def instructions(b,start,end):return list(cs.disasm(b[start:end],start))
# Run only the two audited pure emulator functions from a frozen source snapshot.
tree=ast.parse((BASE/"evidence/scripts/build_remaining_nonzero_patches.py").read_text(encoding="utf-8"))
functions=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in ("validation","handler")]
assert len(functions)==2
scope=dict(globals());scope["a"]=SimpleNamespace(instructions=instructions)
exec(compile(ast.Module(body=functions,type_ignores=[]),"<frozen-bounded-emulators>","exec"),scope)
validation,handler=scope["validation"],scope["handler"]
catalog=read(BASE/"catalog.json");results=[]
for r in catalog["images"]:
    source=(BASE/r["file"]).read_bytes()
    assert sha(source)==r["sha256"]
    payload=source[:r["comparison_payload_bytes"]]
    assert sha(payload)==r["payload_sha256"]
    for artifact in r["artifacts"]:assert sha((BASE/artifact["file"]).read_bytes())==artifact["sha256"]
    row=dict(id=r["id"],source_integrity="PASS",artifact_integrity="PASS",virtual_execution="not_rerun",cases=0)
    plans=[x for x in r["artifacts"] if x["kind"]=="plan"]
    if plans:
        plan=read(BASE/plans[0]["file"])
        assert plan["source_sha256"]==r["sha256"] and plan["payload_sha256"]==r["payload_sha256"]
        patched=bytearray(payload);old_patched=bytearray(payload);allowed=set()
        for index,edit in enumerate(plan["patches"]):
            at=int(edit["offset"],16);before=bytes.fromhex(edit["old"]);after=bytes.fromhex(edit["new"])
            assert len(before)==len(after) and payload[at:at+len(before)]==before
            patched[at:at+len(after)]=after
            if index<len(plan["patches"])-1:old_patched[at:at+len(after)]=after
            allowed.update(range(at,at+len(after)))
        evidence=r["rpmb_ram_evidence"]
        tests={}
        for mode,image in (("original",payload),("key_clear_zero_only",bytes(old_patched)),("nonzero",bytes(patched))):
            tests[mode]=validation(image,evidence,mode)
        entries=handler(bytes(patched),payload,evidence)
        bins=[x for x in r["artifacts"] if x["kind"]=="file"]
        if bins:
            final=(BASE/bins[0]["file"]).read_bytes()
            assert len(final)==len(payload) and final[:-4]==patched[:-4]
            cp=plan["checksum_patch"];at=int(cp["offset"],16)
            assert payload[at:at+4].hex()==cp["old"] and final[at:at+4].hex()==cp["new"]
            key=plan["checksum_key_offset"]
            checksum=lambda b: (sum(struct.unpack("<%dI"%((len(b)-4)//4),b[:-4]))&0xffffffff)^struct.unpack_from("<I",b,key)[0]
            assert checksum(payload)==int.from_bytes(payload[-4:],"little") and checksum(final)==int.from_bytes(final[-4:],"little")
            allowed.update(range(len(final)-4,len(final)))
            tests["exported_nonzero"]=validation(final,evidence,"nonzero")
            entries+=handler(final,payload,evidence)
            assert all(a==b or i in allowed for i,(a,b) in enumerate(zip(payload,final)))
        row.update(virtual_execution="PASS",cases=sum(map(len,tests.values())),handler_cases=len(entries),
                   validation=tests,handler=entries,stopped_before_backend=True,validation_helpers_stubbed=True,
                   runtime_map_verified=False,persistence_verified=False)
    results.append(row)
snapshot=read(BASE/"software_snapshot.json")
for f in snapshot["files"]:assert sha((BASE/"software"/f["file"]).read_bytes())==f["sha256"]
assert len(results)==94
summary=dict(originals_verified=94,software_files_verified=len(snapshot["files"]),
             virtual_images=sum(x["virtual_execution"]=="PASS" for x in results),
             validation_cases=sum(x["cases"] for x in results),
             handler_cases=sum(x.get("handler_cases",0) for x in results),hardware_operations=False,
             vmx0_virtual_execution="historical evidence only; not rerun",full_load_and_persistence_verified=False)
js(BASE/"verification.json",dict(summary=summary,images=results))
# Individual cards are derived from verified identities and explicit evidence boundaries.
table=["# Матрица всех 94 образов","",
       "PASS здесь означает только перечисленные виртуальные проверки. Аппаратная загрузка и постоянное сохранение не подтверждены.",
       "","| ID | Образ | Группа | Приоритет | Новый виртуальный прогон | Карточка |","|---|---|---|---|---|---|"]
for r,v in zip(catalog["images"],results):
    r["verification"]["virtual_execution"]=v["virtual_execution"]
    js(BASE/"profiles"/(r["id"]+".json"),r)
    evidence_link="../evidence/reports/STATUS_RU.md"
    content=["# "+r["id"]+" — "+r["label"],"",
             "- Оригинал: [файл](../"+r["file"]+")",
             "- SHA256: "+r["sha256"],
             "- SHA256 секторного содержимого: "+r["payload_sha256"],
             "- Размер: "+str(r["bytes"])+" байт; хвост: "+str(r["tail_bytes"])+" байт.",
             "- Маркер формата: "+r["format_marker"]+" (сам по себе не доказывает формат загрузки).",
             "- Группа: "+r["group"]+"; приоритет: "+r["priority"]+".",
             "- Проверка оригинала и артефактов: PASS.",
             "- Новый виртуальный прогон: "+v["virtual_execution"]+"; validation: "+str(v["cases"])+"; входы до save: "+str(v.get("handler_cases",0))+".",
             "- Профиль: [JSON](../profiles/"+r["id"]+".json).",
             "","## Что подготовлено",""]
    content += ["- ["+a["kind"]+"]("+("../"+a["file"])+")" for a in r["artifacts"]] or ["Экспериментальный BIN не подготовлен: нет достаточного распознавания."]
    content+=["","## Блокеры",""]+["- "+b for b in r["blockers"]]
    content+=["","## Индивидуальные задачи",""]+["- "+s for s in r["next_steps"]]
    if r["group"]=="native_bin":
        content+=["","Сначала закрыть file/runtime-связь save и транспорт загрузки. Существующий патч очищает ключ вместе со счётчиком; отдельная операция сохранения счётчика не доказана."]
    elif r["id"]=="046":
        content+=["","Приоритетный разбор: getter 0x6fd8, reset 0x6f9e; три слагаемых счётчика, selector=7 отдельно от очистки ключа selector=5. Разобрать 0x6c850, 0xad9e, 0x4c66, 0xaca; после этого описать контейнер/checksum."]
    elif r["id"]=="044":
        content+=["","Проверить все четыре контекста и граничные индексы; сохранить соседние контексты и исходный BL; экспорт остановлен до установления контейнера/checksum."]
    elif r["group"]=="vmx0_offline":
        content+=["","Сверить vmx0_download_validator/install/startup_recovery/save-отчёты. Возобновлять с последней доказанной границы, не переносить профиль native автоматически."]
    else:
        content+=["","Сопоставить функции по графам вызовов с изученными представителями семейства. Наличие констант vendor62/unlock — поисковый признак; перенос адресов и патчей по имени запрещён."]
    content+=["","## Критерий готовности","",
              "Пройти M1–M6 общего плана с адресами, исходными/итоговыми байтами, трассами и перечнем заглушек. До этого — catalog_only или offline_experimental; hardware_enabled=false.",
              "","Исторические результаты: [статус]("+evidence_link+"); более точные сведения и адреса CID/RPMB сохранены в JSON-профиле. Полный маршрут и постоянное сохранение не считаются проверенными."]
    (BASE/"cards").mkdir(exist_ok=True)
    (BASE/"cards"/(r["id"]+".md")).write_text("\n".join(content)+"\n",encoding="utf-8")
    table.append("| "+r["id"]+" | "+r["label"]+" | "+r["group"]+" | "+r["priority"]+" | "+v["virtual_execution"]+" | [Открыть](cards/"+r["id"]+".md) |")
catalog["verification_summary"]=summary
js(BASE/"catalog.json",catalog)
(BASE/"MATRIX_94.md").write_text("\n".join(table)+"\n",encoding="utf-8")
print(json.dumps(summary,ensure_ascii=False))
