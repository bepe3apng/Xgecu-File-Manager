from pathlib import Path
import hashlib, json

BASE = Path(__file__).resolve().parents[1]
INSTALL = Path(r"C:\Program Files\Z3X\EASYJTAG\eMMC Firmware")
catalog = json.loads((BASE / "catalog.json").read_text(encoding="utf-8"))["images"]
installed = list(INSTALL.glob("*.bin"))
by_hash = {}
for p in installed:
    by_hash.setdefault(hashlib.sha256(p.read_bytes()).hexdigest(), []).append(p.name)

legacy_prefixes = {
    "0004050049010200", "0000080001010400", "00200a0001040400",
    "0000080001040400", "0000080001020400", "a0ff0400",
    "0800000003000000", "0800000002000000",
}
rows = []
for r in catalog:
    p = BASE / r["file"]
    data = p.read_bytes()
    prefix = data[:16].hex()
    exact = bool(by_hash.get(r["sha256"]))
    marker = r.get("format_marker", "unresolved")
    if exact and prefix[:16] in legacy_prefixes:
        classification = "strong_legacy_z3x_candidate"
        reason = "Точное совпадение с EasyJTAG и заголовок старого семейства; runtime-ветка по packed EXE не подтверждена."
    elif exact and marker in {"VNC0", "VNX1", "VPX0"}:
        classification = "exact_easyjtag_other_signed_family"
        reason = "Файл есть в EasyJTAG, но маркер относится к отдельному VNC/VNX/VPX семейству."
    elif exact and marker == "VMX0":
        classification = "exact_easyjtag_vmx0_family"
        reason = "Файл есть в EasyJTAG, но VMX0 имеет отдельные обработчики/режимы."
    elif exact:
        classification = "exact_easyjtag_unresolved_branch"
        reason = "Файл есть в EasyJTAG, но ветка по доступным признакам не установлена."
    else:
        classification = "not_exactly_in_installed_database"
        reason = "SHA256 файла не найден среди установленного EasyJTAG."
    rows.append({
        "id": r["id"], "label": r["label"], "bytes": len(data),
        "sha256": r["sha256"], "easyjtag_files_by_hash": by_hash.get(r["sha256"], []),
        "header_prefix_16": prefix, "format_marker": marker,
        "classification": classification, "reason": reason,
    })
counts = {}
for x in rows:
    counts[x["classification"]] = counts.get(x["classification"], 0) + 1
out = {
    "schema_version": 1,
    "summary": {
        "images": len(rows), "counts": counts, "runtime_trace_confirmed": False,
        "hardware_operations": False,
        "policy": "Точный SHA256 подтверждает наличие файла в EasyJTAG; принадлежность к runtime-ветке требует распакованного обработчика или трассы исполнения."
    },
    "rows": rows,
}
(BASE / "research" / "z3x_signed_branch_classification.json").write_text(
    json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
)
lines = [
    "# Классификация ветки Z3X Signed Firmware / eMMC 4.x", "",
    "Анализ выполнен офлайн. EasyJTAG и eMMC не запускались.", "",
    f"- Образов: {len(rows)}",
    f"- Статусы: {json.dumps(counts, ensure_ascii=False, sort_keys=True)}", "",
    "## Сильные кандидаты старого формата", "",
    "Точный SHA256-факт плюс старый префикс заголовка. Это наиболее вероятная группа Z3X Signed Firmware/eMMC 4.x, но не доказательство runtime без трассы.", "",
    "| ID | Образ | Размер | Префикс | Файл EasyJTAG |", "|---|---|---:|---|---|",
]
for x in rows:
    if x["classification"] == "strong_legacy_z3x_candidate":
        lines.append(f"| {x['id']} | {x['label']} | {x['bytes']} | {x['header_prefix_16']} | {', '.join(x['easyjtag_files_by_hash'])} |")
lines += [
    "", "## Граница доказательства", "",
    "Для 001 runtime-ветка подтверждена по установленному файлу и видимым сообщениям Z3X Signed Firmware. Для остальных записей этот отчёт даёт классификацию кандидатов по байтам и структуре, но не подменяет трассу EasyJTAG.",
]
(BASE / "research" / "Z3X_SIGNED_BRANCH_RU.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(json.dumps({"counts": counts, "strong_ids": [x["id"] for x in rows if x["classification"] == "strong_legacy_z3x_candidate"]}, ensure_ascii=False))
