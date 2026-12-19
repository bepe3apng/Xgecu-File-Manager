"""Prepare an isolated offline integration dossier. Never imports USB."""
from pathlib import Path
import ast, collections, csv, hashlib, json, shutil, subprocess, sys
BASE = Path(__file__).resolve().parent
ROOT = BASE.parent
def sha(b): return hashlib.sha256(b).hexdigest()
def read(p): return json.loads(p.read_text(encoding="utf-8"))
def write(p,s):
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(s,encoding="utf-8")
def js(p,x): write(p,json.dumps(x,ensure_ascii=False,indent=2)+"\n")
def copy(src,dst):
    data=src.read_bytes()
    dst.parent.mkdir(parents=True,exist_ok=True)
    if dst.exists(): assert dst.read_bytes()==data, ("Existing different file",str(dst))
    else: dst.write_bytes(data)
    assert sha(dst.read_bytes())==sha(data)
    return sha(data)
sources=read(ROOT/"Samsung_Remaining_94_Originals/manifest.json")
patches=read(ROOT/"Samsung_Remaining_Patches_Experimental/manifest.json")
research=ROOT/"reverse/samsung_fw_research"
old=research/"remaining_rpmb_cid"
audit=read(old/"audit.json")
cid=read(old/"cid_routes.json")
aud={x.get("payload_sha256"):x for x in audit["files"] if x.get("payload_sha256")}
routes={x["payload_sha256"]:x for x in cid["files"]}
pat={x["source_file"]:x for x in patches["files"]}
assert len(sources["files"])==94 and len(pat)==94
# Preserve all reports and the offline analysis source as evidence, without running old main functions.
for p in old.iterdir():
    if p.is_file() and p.suffix in (".json",".md"):
        copy(p,BASE/"evidence/reports"/p.name)
for n in ("build_remaining_nonzero_patches.py","analyze_all_rpmb.py","audit_remaining_rpmb_cid.py"):
    copy(research/n,BASE/"evidence/scripts"/n)
copy(ROOT/"Samsung_Remaining_94_Originals/manifest.json",BASE/"evidence/original_manifest.json")
copy(ROOT/"Samsung_Remaining_Patches_Experimental/manifest.json",BASE/"evidence/patch_manifest.json")
# A working source snapshot, resources, existing fixtures and the confirmed distributable.
app=ROOT/"emmc_continue"
software_paths=[]
for p in app.iterdir():
    if p.is_file() and (p.suffix in (".py",".kv",".spec") or p.name in ("README.md","AGENTS.md","gpt.bin","gpt_table.bin","MT6768_Android_scatter.txt","MT6789_Android_scatter.xml")):
        if p.name.startswith(("probe_","build_t48_","decode_t48_")) or p.name=="alg_analyze.py": continue
        software_paths.append(p)
for folder in ("modes","assets","docs"):
    software_paths += [p for p in (app/folder).rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.suffix not in (".pyc",".pyo")]
for n in ("T48_eMMC.exe","T48_eMMC.build.json"):
    p=app/"dist"/n
    assert p.is_file(),p
    software_paths.append(p)
software_manifest=[]
for p in software_paths:
    rel=p.relative_to(app)
    digest=copy(p,BASE/"software"/rel)
    software_manifest.append(dict(file=rel.as_posix(),bytes=p.stat().st_size,sha256=digest))
js(BASE/"software_snapshot.json",dict(source=str(app),files=software_manifest,exclusions=["build caches","hardware dumps and probe logs","Ghidra projects","firmware_candidates","probe scripts","USB keys"],modified=False))
# Record installed versions without installing or changing the source environment.
q=subprocess.run([sys.executable,"-m","pip","freeze"],capture_output=True,text=True,check=True)
write(BASE/"environment/pip-freeze.txt",q.stdout)
js(BASE/"environment/python.json",dict(version=sys.version,executable=sys.executable,portable_environment_included=False))
records=[]
vm=ROOT/"Samsung_Remaining_Patches_Experimental/KMV3W_VMX0_Offline"
for item in sources["files"]:
    filename=item["file"]; number=filename[:3]
    data=(ROOT/"Samsung_Remaining_94_Originals"/filename).read_bytes()
    assert len(data)==item["bytes"] and sha(data)==item["sha256"],filename
    payload=data[:len(data)//512*512]
    assert sha(payload)==item["payload_sha256"],filename
    copy(ROOT/"Samsung_Remaining_94_Originals"/filename,BASE/"originals"/filename)
    entry=pat[filename]; evidence=aud[item["payload_sha256"]]
    assert entry["source_sha256"]==sha(data)
    artifacts=[]
    for field in ("plan","file","stock_file"):
        if field not in entry: continue
        p=ROOT/"Samsung_Remaining_Patches_Experimental"/entry[field]
        digest=copy(p,BASE/"candidates"/entry[field])
        if field=="file": assert digest==entry["sha256"]
        if field=="stock_file": assert digest==entry["stock_sha256"]
        artifacts.append(dict(kind=field,file="candidates/"+p.name,sha256=digest))
    header=next((tag.decode() for tag in (b"VMX0",b"VNC0",b"VNX1",b"VPX0",b"VHX1",b"VHX0",b"VH20") if tag in data[:256]),"unresolved")
    group="native_bin" if entry["status"]=="experimental_bin" else "plan_only" if entry["status"]=="plan_only" else "research"
    if sha(data)==read(vm/"manifest.json")["source_sha256"]:
        group="vmx0_offline"
        for p in vm.iterdir():
            if p.is_file():
                digest=copy(p,BASE/"candidates/KMV3W_VMX0_Offline"/p.name)
                artifacts.append(dict(kind="vmx0",file="candidates/KMV3W_VMX0_Offline/"+p.name,sha256=digest))
        assert sha((vm/"patched.bin").read_bytes())==read(vm/"manifest.json")["patched_sha256"]
    c=routes.get(item["payload_sha256"],{})
    next_steps=["M1: подтвердить карту секций и координаты file/runtime/overlay/ROM.",
                "M2: восстановить загрузчик, формат, checksum, проверку версии и возврат штатной firmware.",
                "M3: проследить CMD62/unlock → CMD26/CMD35 → CRC7 → сохранение CID.",
                "M4: проследить RPMB validation → выбранный контекст → backend счётчика и ключа.",
                "M5: выполнить полную виртуальную матрицу, включая ошибки загрузки и восстановления.",
                "M6: оформить адаптер профиля для software; аппаратный статус оставить unverified."]
    blockers=[entry.get("reason","Постоянное сохранение и транспорт загрузки не подтверждены."),
              c.get("profile_blocker","Полный маршрут CID не подтверждён."),
              "Тесты до save и подмена helpers не подтверждают NAND/ROM и холодный старт."]
    if number=="049": blockers.insert(0,"Ранее UC_ERR_WRITE_UNMAPPED; указатель 0x2902d014 не подтверждён картой секций. Не маскировать дополнительным mem_map.")
    if group=="vmx0_offline": blockers.insert(0,"VMX0: не применять native-загрузчик; правило checksum наблюдаемое, транспорт/версия требуют отдельного адаптера.")
    if group=="native_bin": priority="P1"
    elif number=="046": priority="P0"
    elif group in ("plan_only","vmx0_offline"): priority="P1"
    elif number=="049": priority="P2"
    else: priority="P3"
    r=dict(id=number,label=item["label"],file="originals/"+filename,bytes=len(data),sha256=sha(data),
           payload_sha256=sha(payload),comparison_payload_bytes=len(payload),tail_bytes=len(data)-len(payload),
           format_marker=header,group=group,priority=priority,aliases=item.get("aliases",[]),
           historical_status=entry["status"],rpmb_family=evidence.get("family"),
           rpmb_ram_evidence=evidence.get("rpmb_ram_evidence"),cid_evidence=c,
           artifacts=artifacts,blockers=blockers,next_steps=next_steps,
           integration=dict(catalog=True,offline_candidate=bool(artifacts),hardware_enabled=False,
                            load_protocol_verified=False,persistence_verified=False,hardware_verified=False),
           verification=dict(source_and_payload_sha256="PASS",artifact_copy_sha256="PASS",
                             virtual_execution="pending" if "plan" in entry else "not_rerun"))
    records.append(r)
    js(BASE/"profiles"/(number+".json"),r)
js(BASE/"catalog.json",dict(schema_version=1,images=records,counts=dict(collections.Counter(r["group"] for r in records))))
js(BASE/"integrity.json",dict(originals=94,originals_verified=94,unique_payloads=len(set(r["payload_sha256"] for r in records)),software_files=len(software_manifest),hardware_operations=False))
print(json.dumps(dict(directory=str(BASE),images=len(records),groups=dict(collections.Counter(r["group"] for r in records)),software_files=len(software_manifest)),ensure_ascii=False))
