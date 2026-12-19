"""Безопасная офлайн-классификация 94 образов Samsung/eMMC.

Модуль не создаёт и не изменяет FFU-контейнеры и не выполняет USB-операций.
Статус ffu_verified возможен только при явном подтверждении обоих заголовков,
payload offset 0x250 и секторной геометрии; эвристика сама такой статус не выдаёт.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

BASE = Path(__file__).resolve().parent
WORK_ROOT = BASE / "work" / "originals"
SOURCE_ROOT = WORK_ROOT if WORK_ROOT.is_dir() else BASE / "originals"
PAYLOAD_OFFSET = 0x250
SECTOR_SIZE = 0x200
HEADER1_WINDOW = (0x00, 0x100)
HEADER2_WINDOW = (0x100, 0x250)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def nonzero(window: bytes) -> bool:
    return bool(window) and any(window)


def classify(row: dict[str, Any], source: bytes) -> dict[str, Any]:
    declared_payload_bytes = int(row["comparison_payload_bytes"])
    actual_payload = source[:declared_payload_bytes]
    size_ok = len(source) >= PAYLOAD_OFFSET + SECTOR_SIZE
    payload_size_ok = declared_payload_bytes > 0 and declared_payload_bytes % SECTOR_SIZE == 0
    source_size_aligned = len(source) % SECTOR_SIZE == 0
    offset_present = len(source) > PAYLOAD_OFFSET
    header1_present = offset_present and nonzero(source[HEADER1_WINDOW[0]:HEADER1_WINDOW[1]])
    header2_present = offset_present and nonzero(source[HEADER2_WINDOW[0]:HEADER2_WINDOW[1]])
    explicit_container = bool(row.get("ffu_evidence", {}).get("container_verified", False))
    explicit_headers = bool(row.get("ffu_evidence", {}).get("headers_verified", False))
    explicit_offset = row.get("ffu_evidence", {}).get("payload_offset") == PAYLOAD_OFFSET
    container_verified = (
        explicit_container and explicit_headers and explicit_offset
        and payload_size_ok and size_ok
    )

    aliases = row.get("aliases", [])
    has_easyjtag_origin = any(a.get("source_set") == "easyjtag" for a in aliases)
    id_ = row["id"]
    if container_verified:
        status = "ffu_verified"
        reason = "Явное evidence-подтверждение контейнера, заголовков и payload offset."
    elif id_ in {"046", "049"}:
        status = "research_dump"
        reason = "Для 046/049 найдены связанные фрагменты, но полный FFU-контейнер не подтверждён."
    elif has_easyjtag_origin and not row.get("ffu_evidence"):
        status = "easyjtag_match_unlisted"
        reason = "Есть происхождение EasyJTAG, но нет подтверждения полного FFU-контейнера."
    else:
        status = "payload_only"
        reason = "Секторный payload распознан для сравнения; контейнер FFU не доказан."

    return {
        "id": id_,
        "label": row["label"],
        "status": status,
        "reason": reason,
        "source": {
            "file": row["file"],
            "bytes": len(source),
            "sha256": sha256(source),
            "declared_sha256": row["sha256"],
            "sha256_match": sha256(source) == row["sha256"],
            "origin_sets": sorted({a.get("source_set", "unknown") for a in aliases}),
        },
        "payload": {
            "offset": PAYLOAD_OFFSET,
            "declared_bytes": declared_payload_bytes,
            "actual_prefix_sha256": sha256(actual_payload),
            "declared_payload_sha256": row["payload_sha256"],
            "payload_sha256_match": sha256(actual_payload) == row["payload_sha256"],
            "sector_size": SECTOR_SIZE,
            "size_aligned": payload_size_ok,
        },
        "container_checks": {
            "source_size_aligned": source_size_aligned,
            "minimum_size_for_offset": size_ok,
            "payload_offset_present": offset_present,
            "header1_window_nonzero": header1_present,
            "header2_window_nonzero": header2_present,
            "headers_verified": explicit_headers,
            "container_verified": container_verified,
            "automatic_ffu_ready": False if not container_verified else True,
        },
        "decision_boundary": (
            "Полные magic/checksum/signature Header 1/Header 2 не восстановлены; "
            "наличие BIN, SHA256 или совпадающего payload не является FFU-ready."
        ),
    }


def main() -> None:
    catalog_path = BASE / "catalog.json"
    catalog = load_json(catalog_path)
    results = []
    for row in catalog["images"]:
        source_path = SOURCE_ROOT / Path(row["file"]).relative_to("originals")
        source = source_path.read_bytes()
        result = classify(row, source)
        results.append(result)
        row["ffu_classification"] = {
            "status": result["status"],
            "reason": result["reason"],
            "container_checks": result["container_checks"],
            "payload_offset": PAYLOAD_OFFSET,
            "sector_size": SECTOR_SIZE,
            "automatic_ffu_ready": result["container_checks"]["automatic_ffu_ready"],
        }

    counts: dict[str, int] = {}
    for result in results:
        counts[result["status"]] = counts.get(result["status"], 0) + 1
    summary = {
        "schema_version": 1,
        "payload_offset": PAYLOAD_OFFSET,
        "sector_size": SECTOR_SIZE,
        "images": len(results),
        "status_counts": counts,
        "hardware_operations": False,
        "ffu_ready_policy": "Только явное evidence-подтверждение контейнера, Header 1/2 и offset 0x250.",
    }
    output = {"summary": summary, "images": results}
    (BASE / "ffu_classification.json").write_text(
        json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    catalog["ffu_classification_summary"] = summary
    catalog_path.write_text(json.dumps(catalog, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# Офлайн-классификация FFU",
        "",
        "Проверка выполнена без USB и без изменения аппаратных флагов.",
        "",
        f"- Образов: {len(results)}",
        f"- Payload offset: 0x{PAYLOAD_OFFSET:x}",
        f"- Размер сектора: 0x{SECTOR_SIZE:x}",
        f"- Статусы: {json.dumps(counts, ensure_ascii=False, sort_keys=True)}",
        "",
        "| ID | Статус | SHA256 | Payload | Выравнивание | Header 1/2 |",
        "|---|---|---|---|---|---|",
    ]
    for result in results:
        checks = result["container_checks"]
        lines.append(
            f"| {result['id']} | {result['status']} | "
            f"{'PASS' if result['source']['sha256_match'] else 'FAIL'} | "
            f"{'PASS' if result['payload']['payload_sha256_match'] else 'FAIL'} | "
            f"{'PASS' if result['payload']['size_aligned'] else 'FAIL'} | "
            f"{'PASS' if checks['headers_verified'] else 'UNVERIFIED'} |"
        )
    lines += [
        "",
        "Статус ffu_verified не выставляется по размеру, наличию BIN, SHA256 или совпадению payload.",
        "046 и 049 сохранены как research_dump; их совместимость с полным контейнером не доказана.",
    ]
    (BASE / "FFU_CLASSIFICATION_RU.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
