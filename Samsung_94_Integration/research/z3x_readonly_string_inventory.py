from pathlib import Path
import re, json, hashlib
roots = [
    Path(r"C:\Program Files\Z3X\EASYJTAG"),
    Path(r"F:\XGecu_prog\reverse\samsung_fw_research"),
]
terms = re.compile(r"rpmb|cmd25|cmd26|ext.?csd|auth|counter|e?mmc|secure|partition|frame|write", re.I)
rows = []
for root in roots:
    if not root.exists():
        continue
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if p.suffix.lower() not in {".dll",".exe",".bin",".dpr",".chm",".sys",".txt",".ini",".xml"}:
            continue
        try:
            data = p.read_bytes()
        except OSError:
            continue
        hits = set()
        for enc in ("ascii", "utf-16le"):
            text = data.decode(enc, errors="ignore")
            for m in terms.finditer(text):
                hits.add(text[max(0,m.start()-48):m.end()+96].replace("\x00"," "))
        if hits:
            rows.append({
                "path": str(p),
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "matches": sorted(hits)[:80],
            })
out = Path("research/z3x_readonly_string_inventory.json")
assert not out.exists()
out.write_text(json.dumps({"roots":[str(x) for x in roots], "files":rows}, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
print(json.dumps({"files_with_matches":len(rows), "output":str(out)}))
