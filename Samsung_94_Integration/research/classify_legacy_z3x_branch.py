from pathlib import Path
import hashlib, json, collections

BASE = Path(__file__).resolve().parents[1]
INSTALL = Path(r"C:\Program Files\Z3X\EASYJTAG\eMMC Firmware")
CATALOG = json.loads((BASE / "catalog.json").read_text(encoding="utf-8"))["images"]
installed = list(INSTALL.glob("*.bin"))
by_hash = {}
for path in installed:
    by_hash.setdefault(hashlib.sha256(path.read_bytes()).hexdigest(), []).append(path.name)
rows = []
for row in CATALOG:
    source = BASE / row["file"]
    data = source.read_bytes()
    installed_name = Path(row["file"]).name[4:]
    hash_matches = by_hash.get(row["sha256"], [])
    rows.append({
        "id": row["id"],
        "label": row["label"],
        "bytes": len(data),
        "tail_bytes": row.get("tail_bytes"),
        "format_marker": row.get("format_marker"),
        "installed_name": installed_name,
        "same_name": any(p.name.lower() == installed_name.lower() for p in installed),
        "hash_match": bool(hash_matches),
        "installed_files_by_hash": hash_matches,
        "head16": data[:16].hex(),
        "tail32": data[-32:].hex(),
    })
summary = {
    "images": len(rows),
    "exact_hash_matches": sum(r["hash_match"] for r in rows),
    "same_name_files": sum(r["same_name"] for r in rows),
    "size_counts": dict(collections.Counter(r["bytes"] for r in rows)),
    "branch_policy": "Точное совпадение SHA256 с установленным EasyJTAG-файлом подтверждает принадлежность к его базе; ветка Z3X Signed Firmware/FFU5 требует отдельного распознавания загрузчиком.",
}
out = {"summary": summary, "rows": rows}
(BASE / "research" / "legacy_z3x_branch_candidates.json").write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
report = ["# 94 образа: принадлежность к базе EasyJTAG", "", "Точный SHA256-факт отделён от предположения о runtime-ветке.", "", f"- Образов: {len(rows)}", f"- Точных совпадений SHA256: {summary['exact_hash_matches']}", f"- Совпадений по имени: {summary['same_name_files']}", "", "| ID | Размер | SHA256 в EasyJTAG | Имя в каталоге | Файл EasyJTAG |", "|---|---:|---|---|---|"]
for r in rows:
    report.append(f"| {r['id']} | {r['bytes']} | {'да' if r['hash_match'] else 'нет'} | {'да' if r['same_name'] else 'нет'} | {', '.join(r['installed_files_by_hash']) or '-'} |")
report += ["", "Точное совпадение SHA256 означает, что EasyJTAG содержит тот же байтовый файл. Оно не раскрывает без трассы, относится ли файл к старой ветке Z3X Signed Firmware или к FFU5 Signed Firmware."]
(BASE / "research" / "LEGACY_Z3X_BRANCH_RU.md").write_text("\n".join(report) + "\n", encoding="utf-8")
print(json.dumps(summary, ensure_ascii=False))
