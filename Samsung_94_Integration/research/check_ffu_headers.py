"""Воспроизводимая проверка встроенного окна Header 1/2 для 046 и 049.

Только чтение рабочих копий; контейнеры и исходные BIN не изменяются.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
WORK = BASE / "work" / "originals"
SOURCE = WORK if WORK.is_dir() else BASE / "originals"
EMBEDDED_OFFSET = 0x273B0
WINDOW_BYTES = 512
REFERENCE_ID = "050"
TARGETS = ("046", "049")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_catalog() -> dict:
    return json.loads((BASE / "catalog.json").read_text(encoding="utf-8"))


def source_path(row: dict) -> Path:
    return SOURCE / Path(row["file"]).relative_to("originals")


def main() -> None:
    catalog = load_catalog()
    rows = {row["id"]: row for row in catalog["images"]}
    reference = source_path(rows[REFERENCE_ID]).read_bytes()
    reference_window = reference[EMBEDDED_OFFSET:EMBEDDED_OFFSET + WINDOW_BYTES]
    results = []
    for image_id in TARGETS:
        data = source_path(rows[image_id]).read_bytes()
        window = data[EMBEDDED_OFFSET:EMBEDDED_OFFSET + WINDOW_BYTES]
        equal_prefix = 0
        for left, right in zip(window, reference_window):
            if left != right:
                break
            equal_prefix += 1
        differences = sum(left != right for left, right in zip(window, reference_window))
        results.append({
            "id": image_id,
            "source_sha256": sha256(data),
            "reference_id": REFERENCE_ID,
            "embedded_header_offset": hex(EMBEDDED_OFFSET),
            "window_bytes": len(window),
            "reference_window_bytes": len(reference_window),
            "equal_prefix_bytes": equal_prefix,
            "different_bytes": differences,
            "full_window_equal": window == reference_window,
            "ffu_ready": False,
        })
    output = {
        "schema_version": 1,
        "source_root": str(SOURCE.relative_to(BASE)),
        "read_only": True,
        "results": results,
        "decision": "Неполное совпадение встроенного окна не подтверждает полный FFU-контейнер.",
    }
    (BASE / "research" / "ffu_header_checks.json").write_text(
        json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(output, ensure_ascii=False))


if __name__ == "__main__":
    main()
