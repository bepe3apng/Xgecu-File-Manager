"""Content-based offline inventory and bounded RPMB/CID analysis. Never imports USB."""
from pathlib import Path
import sys, json, hashlib, struct, collections, io, zipfile
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/"firmware_database"),str(ROOT/"emmc_continue")]
from deduplicate_originals import read_original
from modes.emmc.firmware import checksum, _gate
import analyze_all_rpmb as a
from complete_rpmb_report import full_handler
OUT=Path(__file__).parent/"remaining_rpmb_cid"
def sha(b): return hashlib.sha256(b).hexdigest()
def payload(b):
    # Sector-aligned content comparison only; does not establish a loadable format.
    return b[:len(b)//512*512]
def analyze(b,label):
    r=dict(label=label,source_sha256=sha(b),bytes=len(b),header=b[:32].hex(),
           payload_sha256=sha(payload(b)),hardware_verified=False,persistence_verified=False)
    native=payload(b)
    r["checksum_matches"]=[k for k in (16,24) if len(native)>=512 and checksum(native,k)==int.from_bytes(native[-4:],"little")]
    try:
        off,target,new=_gate(native)
        r["cid_gate"]=dict(offset=hex(off),target=hex(target),old=native[off:off+2].hex(),new=new.hex())
    except ValueError as exc:r["cid_gate_error"]=str(exc)
    r["native_header"]=b[:4]==bytes.fromhex("bebabeba")
    r["cid_native_candidate"]=r["native_header"] and bool(r["checksum_matches"]) and "cid_gate" in r
    found=[(kind,at) for kind,sig in [("single","714044f82010401c0828"),("multi","724041f82020401c0828"),("VNC0","784045f82100491c0829")] for at in a.hits(b,sig)]
    r["rpmb_signatures"]=[dict(kind=k,offset=hex(at)) for k,at in found]
    if len(found)!=1:return r
    kind,loop=found[0]
    family=("B" if b[loop-30:loop-28]==bytes.fromhex("70b5") else "A") if kind=="single" else "C" if kind=="multi" else "D"
    r["family"]=family
    try:
        start=loop-({"A":30,"B":32,"C":42,"D":28}[family])
        save=next(i for i in a.instructions(b,start,loop+28) if i.address==loop+16 and i.mnemonic=="bl")
        tails=a.hits(b,"786a00b101252846" if family=="D" else "686a00b10126304670bd")
        legacy=False
        if not tails and family=="D":
            tails=a.hits(b,"706a00b101273c46")
            legacy=True
        assert len(tails)==1,("counter-tail matches",len(tails))
        tail=tails[0]
        core=[i for at in range(tail-100,tail,2) for i in a.instructions(b,at,at+4)[:1]]
        if legacy:
            gates=[core[n+1] for n,i in enumerate(core[:-1])
                   if i.mnemonic=="cmp" and i.op_str=="r1, #1"
                   and core[n+1].mnemonic=="beq" and int(core[n+1].op_str[1:],0)==tail+4]
        else:
            gates=[i for i in core if i.mnemonic=="cbnz" and i.op_str.startswith(("r2,","r1,"))]
        assert len(gates)==1,("ambiguous key gate",len(gates))
        gate=gates[0].address
        entry=a.instructions(b,start-100,start+10) if family=="D" else a.instructions(b,start,start+10)
        opts=[i for i in entry if i.mnemonic=="ldr" and i.op_str.startswith("r2, [pc,")]
        ptr=a.lit(b,opts[-1]) if family=="D" and opts else a.lit(b,entry[0])
        assert ptr is not None,"context pointer unresolved"
        if family in ("B","C"):ptr-=8
        row=dict(label=label,family=family,key_loop=hex(loop),key_reject_branch=hex(gate),
                 counter_check=hex(tail),handler_start=hex(start),save_call=hex(save.address),
                 context_pointer=hex(ptr),request_offset=hex(0xc0 if family=="C" else 0x28))
        candidate,plan=a.ram_reset_candidate(b,loop,family,gate)
        row["original_loop"]=a.loop_emulation(b,loop,family,save.address)
        row["reset_loop"]=a.loop_emulation(candidate,loop,family,save.address,True)
        if legacy:
            from legacy_rpmb_validation import validate
            row["original_validation"]=validate(b,gate,tail)
            row["reset_validation"]=validate(candidate,gate,tail,True)
            row["validation_variant"]="legacy CMP/BEQ, r6 context, r7 result"
        else:
            row["original_validation"]=a.validation_emulation(b,gate,tail,family)
            row["reset_validation"]=a.validation_emulation(candidate,gate,tail,family,True)
        row["full_handler"]=full_handler(row,b,candidate)
        row["patches"]=plan
        row["backend_executed"]=False
        r["rpmb_ram_evidence"]=row
    except Exception as exc:r["rpmb_analysis_error"]=type(exc).__name__+": "+str(exc)
    return r
def main():
    catalog_path=ROOT/"firmware_database/catalog.json"
    rows=json.loads(catalog_path.read_text(encoding="utf-8"))["files"]
    known={}
    for row in json.loads((a.FOLDER/"catalog.json").read_text(encoding="utf-8")):
        b=(a.FOLDER/row["file"]).read_bytes()
        assert sha(b)==row["sha256"]
        known[sha(payload(b))]=row["label"]
    groups={}
    for row in rows:
        b=read_original(row)  # verifies canonical storage and reconstructed source SHA
        auxiliary=row["name"].lower() in ("ffu.txt","fw_cfg.bin")
        items=[(row["name"],b,auxiliary)]
        if b[:4]==b"PK\x03\x04":
            with zipfile.ZipFile(io.BytesIO(b)) as z:
                items=[(row["name"]+"!"+n,z.read(n),False) for n in z.namelist() if n.lower().endswith(".bin")]
        for label,data,aux in items:
            digest=sha(data) if aux else sha(payload(data))
            if digest not in groups:
                groups[digest]=analyze(data,label) if not aux else dict(label=label,auxiliary=True,source_sha256=sha(data),bytes=len(data))
                groups[digest]["aliases"]=[]
            groups[digest]["aliases"].append(dict(name=label,source_set=row["source_set"],original_path=row["original_path"],source_sha256=sha(data)))
            if digest in known:groups[digest]["known44"]=known[digest]
    files=list(groups.values())
    firmware=[r for r in files if not r.get("auxiliary")]
    remaining=[r for r in firmware if "known44" not in r]
    summary=dict(source_records=len(rows),source_integrity_checks=len(rows),unique_sector_payloads=len(firmware),
                 auxiliary=len(files)-len(firmware),known44=sum("known44" in r for r in firmware),remaining=len(remaining),
                 remaining_cid_native_candidates=sum(r.get("cid_native_candidate",False) for r in remaining),
                 remaining_rpmb_signature=sum(bool(r.get("rpmb_signatures")) for r in remaining),
                 remaining_ram_verified=sum("rpmb_ram_evidence" in r for r in remaining))
    OUT.mkdir(exist_ok=True)
    result=dict(summary=summary,catalog_sha256=sha(catalog_path.read_bytes()),files=files,
                limits=["Sector trimming is for identity only, not container validation.","CID gate alone does not prove CMD62 CID programming.","RAM tests stop before save; helpers return synthetic success.","No hardware access or GUI support added."])
    (OUT/"audit.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
    lines=["# Оставшаяся база eMMC: RPMB и CID","",json.dumps(summary,ensure_ascii=False),"",
           "Все 364 исходные записи проверены по SHA с реконструкцией упаковочных хвостов. Сравнение payload по секторам не доказывает пригодность контейнера для загрузки.",
           "RPMB: эмуляция ограничена RAM до save; helpers validation подменены успехом. Постоянное сохранение не проверено. CID: найденный gate не подтверждает весь маршрут записи CID.","",
           "| Образ | Байты | CID native/gate | RPMB |","|---|---:|---|---|"]
    for r in remaining:
        state="RAM PASS" if "rpmb_ram_evidence" in r else r.get("rpmb_analysis_error","Сигнатура не найдена")
        lines.append(f"| {r['label']} | {r['bytes']} | {r.get('cid_native_candidate',False)} / {'cid_gate' in r} | {state} |")
    (OUT/"REPORT_RU.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
    print(json.dumps(summary))
    for r in remaining:
        if r.get("rpmb_signatures"):print(r["label"],"PASS" if "rpmb_ram_evidence" in r else r.get("rpmb_analysis_error"))
if __name__=="__main__":main()
