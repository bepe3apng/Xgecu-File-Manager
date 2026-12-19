"""Read-only research registry. No USB imports or firmware preparation."""
from pathlib import Path
import hashlib
import json


class ResearchRegistry:
    def __init__(self, root=None):
        self.root = Path(root) if root else Path(__file__).resolve().parents[2] / "assets/samsung94"
        self.document = json.loads((self.root / "registry.json").read_text(encoding="utf-8"))
        rows = self.document["images"]
        self.entries = {r["id"]: r for r in rows}
        if self.document.get("schema_version") != 1 or len(rows) != 94 or len(self.entries) != 94:
            raise ValueError("Некорректный реестр Samsung 94")
        for row in rows:
            if row.get("hardware_enabled") is not False or row.get("persistence_verified") is not False:
                raise ValueError("Исследовательский реестр не разрешает аппаратные операции")

    def _read(self, name, sha256):
        relative = Path(name)
        path = (self.root / relative).resolve()
        if relative.is_absolute() or not path.is_relative_to(self.root.resolve()):
            raise ValueError("Путь выходит за пределы реестра")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256:
            raise ValueError("SHA256 не совпал: " + name)
        return data

    def verify(self, ident):
        row = self.entries[ident]
        source = self._read(row["file"], row["sha256"])
        if len(source) != row["bytes"]:
            raise ValueError("Размер оригинала не совпал")
        payload = source[:row["comparison_payload_bytes"]]
        if hashlib.sha256(payload).hexdigest() != row["payload_sha256"]:
            raise ValueError("SHA256 payload не совпал")
        for item in row["evidence"]:
            self._read(item["file"], item["sha256"])
        return row

    def describe(self, ident):
        row = self.verify(ident)
        lines = [row["id"] + " — " + row["label"], "SHA256: " + row["sha256"],
                 "Только офлайн. Постоянный сброс и полный CID-маршрут не подтверждены."]
        for item in row["evidence"]:
            lines.append(item["kind"] + ": " + item["status"] +
                         " | сценариев: " + str(item["cases"]) +
                         " | " + str(item.get("coordinate_space") or "см. отчёт"))
        lines.extend(row["blockers"])
        lines.append("Исторические блокеры (могут быть частично разрешены):")
        lines.extend(row["historical_blockers"])
        return "\n".join(lines)

    def export(self, ident, destination):
        row = self.verify(ident)
        # Collect and verify every byte before creating the output directory.
        files = {row["file"]: self._read(row["file"], row["sha256"])}
        for item in row["evidence"]:
            files[item["file"]] = self._read(item["file"], item["sha256"])
        files["profile.json"] = (json.dumps(row, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        files["README_RU.txt"] = (self.describe(ident) +
            "\n\nЭкспорт содержит неизменённый оригинал и отчёты исследований.\n"
            "Это не загрузочный патч. Аппаратная запись этим модулем не выполняется.\n").encode("utf-8")
        destination = Path(destination)
        destination.mkdir(parents=True, exist_ok=False)
        for name, data in files.items():
            path = destination / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return destination
