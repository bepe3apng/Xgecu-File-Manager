"""T48 SD CID research kit. No CID-writing or firmware-flashing entry point."""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import platform
import struct
import sys
import uuid

ARTIFACT = Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve()
ROOT = ARTIFACT.parent
R1_ERRORS = 0xFDF94080


def crc7_end(data):
    crc = 0
    for value in data:
        for shift in range(7, -1, -1):
            feedback = ((crc >> 6) ^ (value >> shift)) & 1
            crc = (crc << 1) & 0x7F
            if feedback:
                crc ^= 0x09
    return (crc << 1) | 1


def parse_cid(value, serial=None):
    if len(value) not in (30, 32) or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise ValueError("CID: ровно 30 или 32 hex-символа без пробелов и 0x")
    cid = bytearray.fromhex(value[:30])
    if serial is not None:
        number = int(serial, 16 if serial.lower().startswith("0x") else 10)
        if not 0 <= number <= 0xFFFFFFFF:
            raise ValueError("Serial вне диапазона uint32")
        cid[9:13] = number.to_bytes(4, "big")
    end = crc7_end(cid)
    if len(value) == 32 and serial is None and int(value[30:], 16) != end:
        raise ValueError("Неверный CRC7/end bit CID; передайте 30 символов для пересчёта")
    return bytes(cid) + bytes([end])


def command_packet(opcode, argument):
    if not 0 <= opcode <= 63 or not 0 <= argument <= 0xFFFFFFFF:
        raise ValueError("Некорректная команда/аргумент")
    return bytes([0x27, opcode, 0, 0]) + struct.pack("<I", argument)


def cid_packet(cid):
    if len(cid) != 16 or crc7_end(cid[:15]) != cid[15]:
        raise ValueError("Нужны 16 байт CID с корректным CRC7")
    request = bytearray(32)
    request[0] = 0x0A
    struct.pack_into("<H", request, 10, 16)
    struct.pack_into("<H", request, 12, 26)
    request[16:32] = cid
    return bytes(request)


def make_plan(cid):
    return {
        "kind": "offline_candidate_only",
        "hardware_verified": False,
        "cid": cid.hex(),
        "commands": [
            {"sd_command": 62, "argument": hex(arg), "usb_request": command_packet(62, arg).hex(),
             "requires": "Reliable transport status and DAT0 busy completion; unresolved"}
            for arg in (0xEFAC62EC, 0xEF50, 0x00DECCEE)
        ] + [{"sd_command": 26, "argument": 0, "usb_request": cid_packet(cid).hex(),
              "requires": "Native USB0A internally issues CMD16(16); compatibility unresolved"}],
        "success_criterion": "Fresh CID after full power removal; this tool cannot verify persistence",
        "blockers": ["Exact SD init/power profile", "USB27 status is overwritten",
                     "CMD62 R1b busy handling", "CMD16(16) compatibility",
                     "Bounded completion and full R1 validation"],
    }


def r1_hint(raw):
    if len(raw) != 8 or raw[0] != 0x27:
        raise ValueError("Ожидался 8-байтовый ответ USB27 с byte[0]=0x27")
    r1 = int.from_bytes(raw[4:8], "little")
    return {"raw": raw.hex(), "r1": hex(r1), "error_bits": hex(r1 & R1_ERRORS),
            "current_state": (r1 >> 9) & 15, "ready_for_data": bool(r1 & 0x100),
            "usb_status_byte": raw[1], "transport_status_trustworthy": False,
            "interpretation": "Hint only: response register can be stale"}


def new_log(folder, prefix):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    name = prefix + "_" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return folder / (name + "_" + uuid.uuid4().hex[:8] + ".jsonl")


def emit(file, event, **fields):
    file.write(json.dumps({"utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                           "event": event, **fields}, ensure_ascii=False) + "\n")
    file.flush()


def probe(args):
    if not args.prepared_sd:
        raise ValueError("Нужна --prepared-sd: SD уже настроена штатной программой, обмен Xgpro остановлен")
    if not 1 <= args.rca <= 65535:
        raise ValueError("Нужен фактический RCA карты из захвата, от 1 до 65535")
    path = new_log(args.logs, "probe")
    print("Журнал:", path)
    with path.open("x", encoding="utf-8") as journal:
        emit(journal, "start", python=sys.version, platform=platform.platform(),
             operator_context=args.context, rca=hex(args.rca),
             tool_sha256=hashlib.sha256(ARTIFACT.read_bytes()).hexdigest(),
             mode="CMD13 only; no init, power-off, CID write or firmware update")
        device = None
        try:
            # Deferred import: plan, capture analysis and tests never load USB.
            from vendor import t48_usb
            paths = t48_usb.find_all_xgecu_paths()
            emit(journal, "discovery", path_count=len(paths))
            if len(paths) != 1:
                raise RuntimeError("Требуется ровно один интерфейс T48; найдено: " + str(len(paths)))
            device = t48_usb.XGecuT48()
            if not device.open():
                raise RuntimeError("Не удалось открыть T48 через WinUSB")
            request = command_packet(13, args.rca << 16)
            emit(journal, "request", endpoint="01", hex=request.hex())
            device.write_pipe(0x01, request)
            raw = device.read_pipe(0x81, 64)
            emit(journal, "response", endpoint="81", hex=raw.hex(), length=len(raw))
            hint = r1_hint(raw)
            emit(journal, "r1_hint", **hint)
            print(json.dumps(hint, ensure_ascii=False, indent=2))
            emit(journal, "end", result="INCONCLUSIVE", hardware_requests=1)
            print("INCONCLUSIVE: ответ сохранён; успех SD/CID по нему не установлен.")
            return 2
        except Exception as exc:
            emit(journal, "error", type=type(exc).__name__, message=str(exc))
            print("Ошибка:", exc, file=sys.stderr)
            return 1
        finally:
            if device is not None:
                device.close()
            # Preserve inherited card state. Power removal is performed manually.
            emit(journal, "closed", power_off_sent=False)


def analyze_capture(path):
    records = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(records, list):
        raise ValueError("Ожидается JSON-массив пар request_hex/response_hex")
    if len(records) > 10000:
        raise ValueError("Слишком большой захват; оставьте этап SD init")
    findings = []
    for index, record in enumerate(records):
        raw = bytes.fromhex(record["request_hex"])
        if not raw:
            raise ValueError("Пустой request")
        item = {"index": index, "usb_opcode": hex(raw[0]), "request_bytes": len(raw)}
        if raw[0] == 3 and len(raw) >= 64:
            item.update(family=hex(raw[1]), mode=hex(raw[6]),
                        sd_candidate=(raw[1] == 0x31 and raw[6] == 0xA3),
                        profile_hex=raw.hex())
        if raw[0] == 0x27 and len(raw) >= 8:
            item.update(sd_command=raw[1] & 63,
                        argument=hex(int.from_bytes(raw[4:8], "little")))
        if record.get("response_hex"):
            response = bytes.fromhex(record["response_hex"])
            item["response_bytes"] = len(response)
            if raw[0] == 0x27:
                item["hint"] = r1_hint(response)
        findings.append(item)
    return {"source_sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(),
            "findings": findings, "replay_performed": False,
            "note": "Candidate fields only; no electrical/profile validation"}


def main():
    parser = argparse.ArgumentParser(description="T48 SD CID: диагностический комплект первого этапа")
    sub = parser.add_subparsers(dest="action", required=True)
    plan = sub.add_parser("plan", help="Создать план CMD62/CMD26 без USB")
    plan.add_argument("--cid", required=True)
    plan.add_argument("--serial")
    plan.add_argument("--output", required=True)
    capture = sub.add_parser("analyze-capture", help="Разобрать JSON USB-пар без USB и без replay")
    capture.add_argument("path")
    hw = sub.add_parser("probe", help="Один CMD13 на уже инициализированной SD; результат диагностический")
    hw.add_argument("--prepared-sd", action="store_true")
    hw.add_argument("--rca", type=lambda x: int(x, 0), required=True)
    hw.add_argument("--context", required=True, help="Версия T48/Xgpro, карта, адаптер, условия питания")
    hw.add_argument("--logs", default=str(ROOT / "results"))
    args = parser.parse_args()
    try:
        if args.action == "plan":
            result = make_plan(parse_cid(args.cid, args.serial))
            with Path(args.output).open("x", encoding="utf-8") as file:
                json.dump(result, file, ensure_ascii=False, indent=2)
                file.write("\n")
            print("Офлайн-план сохранён:", args.output)
            return 0
        if args.action == "analyze-capture":
            print(json.dumps(analyze_capture(args.path), ensure_ascii=False, indent=2))
            return 0
        return probe(args)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print("Ошибка:", exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
