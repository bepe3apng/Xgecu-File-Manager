"""Строит офлайн-реестр готовности CID/RPMB для 94 образов.

Только чтение каталога. Не меняет BIN, не создаёт FFU и не выполняет USB.
"""
from __future__ import annotations

import json
from pathlib import Path

BASE = Path(__file__).resolve().parent


def main() -> None:
    catalog = json.loads((BASE / "catalog.json").read_text(encoding="utf-8"))
    rows = []
    for image in catalog["images"]:
        cid = image.get("cid_evidence") or {}
        integration = image.get("integration") or {}
        artifacts = image.get("artifacts") or []
        has_plan = any(a.get("kind") == "plan" for a in artifacts)
        cid_verified = bool(cid.get("cid_route_verified"))
        hardware_verified = bool(integration.get("hardware_verified"))
        persistence_verified = bool(integration.get("persistence_verified"))
        if hardware_verified and cid_verified:
            cid_status = "hardware_verified"
        elif cid_verified:
            cid_status = "virtual_route_verified"
        else:
            cid_status = "blocked"
        if hardware_verified and persistence_verified:
            rpmb_status = "hardware_verified"
        elif has_plan and persistence_verified:
            rpmb_status = "virtual_route_verified"
        elif has_plan:
            rpmb_status = "offline_experimental"
        else:
            rpmb_status = "blocked"
        rows.append({
            "id": image["id"],
            "label": image["label"],
            "group": image.get("group"),
            "cid_status": cid_status,
            "rpmb_status": rpmb_status,
            "hardware_enabled": bool(integration.get("hardware_enabled")),
            "cid_route_verified": cid_verified,
            "persistence_verified": persistence_verified,
            "hardware_verified": hardware_verified,
            "has_offline_plan": has_plan,
            "blockers": image.get("blockers", []),
        })
    counts = {}
    for row in rows:
        key = row["cid_status"] + "/" + row["rpmb_status"]
        counts[key] = counts.get(key, 0) + 1
    output = {
        "schema_version": 1,
        "images": len(rows),
        "hardware_operations": False,
        "cid_change_ready": False,
        "rpmb_reset_ready": False,
        "status_counts": counts,
        "images_detail": rows,
        "policy": "Готовность требует отдельно доказанных CID/RPMB маршрутов, transport status, persistence и hardware verification.",
    }
    (BASE / "cid_rpmb_readiness.json").write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Реестр готовности смены CID и сброса RPMB",
        "",
        "Реестр построен офлайн. USB, запись eMMC, смена CID и сброс RPMB не выполнялись.",
        "",
        f"- Образов: {len(rows)}",
        "- CID change ready: **нет**",
        "- RPMB reset ready: **нет**",
        f"- Комбинированные статусы: `{json.dumps(counts, ensure_ascii=False, sort_keys=True)}`",
        "",
        "| ID | CID | RPMB | Offline plan | Hardware enabled | Blockers |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        blockers = "; ".join(row["blockers"][:2]).replace("|", "/")
        lines.append(f"| {row['id']} | {row['cid_status']} | {row['rpmb_status']} | {'да' if row['has_offline_plan'] else 'нет'} | {'да' if row['hardware_enabled'] else 'нет'} | {blockers} |")
    lines += [
        "",
        "## Условия перехода к аппаратному этапу",
        "",
        "1. Для каждого образа подтвердить точный CID-маршрут и RPMB backend по исходному SHA256.",
        "2. Восстановить транспорт, completion/status, recovery и холодный старт.",
        "3. Проверить persistence на отдельном стенде чтением после перезапуска.",
        "4. Только после этого включать аппаратный профиль для конкретного образа; общий флаг включать нельзя.",
        "",
        "До выполнения этих условий реестр является планом и доказательством границ, а не инструментом прошивки.",
    ]
    (BASE / "CID_RPMB_READINESS_RU.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"images": len(rows), "status_counts": counts, "cid_change_ready": False, "rpmb_reset_ready": False}, ensure_ascii=False))


if __name__ == "__main__":
    main()
