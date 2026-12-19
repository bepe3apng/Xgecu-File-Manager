"""Проверка офлайн-доказательств для образа 001.

Не выполняет CID/RPMB и не меняет исходный BIN.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent
WORK = BASE / "work" / "originals"
SOURCE = WORK if WORK.is_dir() else BASE / "originals"
EXPECTED_SOURCE = "e065eba9fafba8bb2ad572c1c766968029e631ddf16102c2d74de019fbf6f68f"
EXPECTED_PAYLOAD = "4dca0168730b1f88735f01a6d03ed4ab9645e38713e2237fd0688a0445742d2f"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> None:
    catalog = json.loads((BASE / "catalog.json").read_text(encoding="utf-8"))
    row = next(item for item in catalog["images"] if item["id"] == "001")
    path = SOURCE / Path(row["file"]).relative_to("originals")
    data = path.read_bytes()
    payload = data[: int(row["comparison_payload_bytes"])]
    route = json.loads((BASE / "research" / "routes94" / "001.json").read_text(encoding="utf-8"))
    result = {
        "id": "001",
        "source_file": str(path.relative_to(BASE)),
        "source_sha256": sha(data),
        "source_sha256_expected": EXPECTED_SOURCE,
        "source_sha256_pass": sha(data) == EXPECTED_SOURCE,
        "payload_sha256": sha(payload),
        "payload_sha256_expected": EXPECTED_PAYLOAD,
        "payload_sha256_pass": sha(payload) == EXPECTED_PAYLOAD,
        "vendor_entry_candidate": route["literal_load_candidates"],
        "cid_unlock_present": bool(row["cid_evidence"].get("constants", {}).get("cid_unlock")),
        "cid_route_verified": bool(row["cid_evidence"].get("cid_route_verified")),
        "rpmb_handler_present": route.get("rpmb_handler") is not None,
        "rpmb_save_call_present": route.get("rpmb_save_call") is not None,
        "hardware_enabled": bool(row["integration"].get("hardware_enabled")),
        "persistence_verified": bool(row["integration"].get("persistence_verified")),
        "cid_change_ready": False,
        "rpmb_reset_ready": False,
        "decision": "Кандидат vendor entry не является подтверждённым CID unlock или RPMB маршрутом.",
    }
    (BASE / "verification_001_offline.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    assert result["source_sha256_pass"] and result["payload_sha256_pass"]
    assert not result["cid_change_ready"] and not result["rpmb_reset_ready"]
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
