"""Separate research stages for SHA-bound VMX0 kits; no automatic entry point.

Call run_trial only from the serialized service worker after chip-specific
hardware authorization. Preparing a kit/profile is not such authorization.
"""
import hashlib
import json
import struct
from pathlib import Path

from . import rpmb
from .registers import dword_swap
from .service import ServiceSession, _phase
from .vmx0_service import download, PAYLOAD_BYTES

ACTIONS = ("stock_transport", "patched_transport", "counter_only")


def require(ok, message):
    if not ok:
        raise ValueError("VMX0 trials: " + message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_kit(folder, profile):
    folder = Path(folder)
    m = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    require(m["id"] in "004 017 018 019 026 034 035 069 070 079 084 086".split(),
            "образ заблокирован или не относится к разрешённому комплекту")
    require(m["patch_exported"] is True and m["original_checksum_valid"] is True,
            "исходник/экспорт не прошёл проверку")
    if profile is not None:
        require(profile.get("reviewed") is True and
                isinstance(profile.get("compatibility_evidence"), str) and
                profile["compatibility_evidence"].strip(),
                "нужны проверенный профиль и независимое основание совместимости")
        require(profile.get("id") == m["id"] and
                profile.get("source_sha256") == m["source_sha256"], "профиль другого образа")
    stock = (folder / "stock.bin").read_bytes()
    patched = (folder / "patched.bin").read_bytes()
    require(len(stock) in (PAYLOAD_BYTES + 16, PAYLOAD_BYTES + 32) and
            len(patched) == len(stock) and stock[0x1c:0x20] == b"VMX0", "формат контейнера")
    require(sha(stock) == m["source_sha256"] and
            sha(patched) == m["patched_container_sha256"], "SHA256 контейнера")
    for name, data in (("stock", stock), ("patched", patched)):
        payload = data[:PAYLOAD_BYTES]
        require(sha(payload) == m[name + "_payload_sha256"], "SHA256 payload")
        require((folder / (name + ".payload.bin")).read_bytes() == payload,
                "payload отличается от контейнера")
        calculated = (sum(struct.unpack("<35839I", payload[:-4])) & 0xffffffff) ^ struct.unpack_from("<I", payload, 0x24)[0]
        require(calculated == struct.unpack_from("<I", payload, PAYLOAD_BYTES-4)[0],
                "checksum " + name)
    hits = [p for p in range(0x20200, 0x228f0, 2)
            if stock[p:p+4] == bytes.fromhex("11f4c07f")]
    require(len(hits) == 1, "неоднозначная входная проверка")
    branch = hits[0] + 4
    require(stock[branch+1] == 0xd0 and patched[branch:branch+2] == b"\x00\xbf",
            "BEQ -> NOP не подтверждён")
    require(stock[PAYLOAD_BYTES:] == patched[PAYLOAD_BYTES:] and
            all(p in (branch, branch+1, *range(PAYLOAD_BYTES-4, PAYLOAD_BYTES))
                for p, (a, b) in enumerate(zip(stock, patched)) if a != b),
            "изменения за пределами gate/checksum")
    return m, stock[:PAYLOAD_BYTES], patched[:PAYLOAD_BYTES]


def check_snapshot(actual, expected, profile):
    require(all(actual[k] == expected[k] for k in ("cid", "csd_response", "firmware")),
            "CID/CSD/firmware изменились")
    ext = bytes.fromhex(actual["ext_csd"])
    require(len(ext) == 512, "неполный EXT_CSD")
    csd = dword_swap(bytes.fromhex(actual["csd_response"])[8:24]).hex()
    wanted = dict(firmware=actual["firmware"], csd=csd,
                  sec_count=int.from_bytes(ext[212:216], "little"),
                  boot_size_mult=ext[226], rpmb_size_mult=ext[168], ext_csd_rev=ext[192])
    if profile is not None:
        require(all(profile.get(k) == value for k, value in wanted.items()),
                "регистры не совпали с проверенным профилем")
    else:
        baseline = bytes.fromhex(expected["ext_csd"])
        require(len(baseline) == 512 and
                all(ext[p] == baseline[p] for p in (168, 192, 226, 212, 213, 214, 215)),
                "геометрия или ревизия изменились после чтения")
        require(wanted["sec_count"] > 0, "нулевая ёмкость")
    require(ext[183] == 0 and not ext[169] & 1 and ext[493] & 1,
            "1-bit/доступ к обновлению не подтверждён")
    return actual


def run_trial(log, folder, expected, kit_folder, profile, action,
              previous_report=None, abort_check=None):
    """One explicitly requested stage; never clear key-state or send CMD26.

    Profiles are supplied by a human review of independent compatibility evidence.
    Counter observations are unauthenticated; key preservation remains unverified.
    """
    require(action in ACTIONS, "неизвестный этап")
    profile, expected = dict(profile), dict(expected)
    manifest, stock, patched = load_kit(kit_folder, profile)
    check_snapshot(expected, expected, profile)
    if action != "stock_transport":
        require(previous_report is not None, "нужен отчёт предыдущего этапа")
        prior = json.loads(Path(previous_report).read_text(encoding="utf-8"))
        wanted = "stock_transport" if action == "patched_transport" else "patched_transport"
        require(prior.get("ok") is True and prior.get("operation") == "vmx0_trial" and
                prior.get("trial_action") == wanted and
                prior.get("source_sha256") == manifest["source_sha256"] and
                prior.get("before", {}).get("cid") == expected["cid"] and
                prior.get("after", {}).get("cid") == expected["cid"] and
                prior.get("stock_restore_sequence_completed") is True,
                "предыдущий этап не завершён для этого CID/образа")
    service = ServiceSession(log, folder, abort_check)
    r = service.result
    r.update(operation="vmx0_trial", trial_action=action, image_id=manifest["id"],
             source_sha256=manifest["source_sha256"], profile=profile,
             previous_report=str(previous_report) if previous_report else None,
             stock_restore_sequence_completed=False, stock_restore_verified=False,
             installed_code_identity_verified=False, counter_hmac_verified=False,
             key_preservation_verified=False, physical_power_removal_measured=False)
    failure, writing = None, False
    check = lambda actual: check_snapshot(actual, expected, profile)

    def counter(label, wanted=None):
        item = rpmb.counter(service, label)
        require(item["result"] == 0 and (wanted is None or item["counter"] == wanted),
                "RPMB counter не подтвердил ожидаемое состояние: " + label)
        return item["counter"]

    def transfer(payload, label, cycles):
        download(service, payload, _phase(service, label))
        actual = None
        for _ in range(cycles):
            actual = check(service.cycle())
        return actual

    try:
        r["before"] = check(service.open())
        baseline = None
        if action == "counter_only":
            rpmb.require_transport(service)
            baseline = counter("baseline")
            require(baseline > 0, "для counter_only нужен ненулевой исходный counter")
            r["initial_counter"] = baseline
        service.save()
        service.begin()
        writing = True
        if action == "stock_transport":
            actual = transfer(stock, "stock_transport", 3)
        else:
            transfer(patched, "patched_transport", 2)
            if action == "counter_only":
                # No 0x0FAC0050: preserve key-state command path.
                require(counter("before_reset") == baseline, "counter изменился до reset")
                phase = _phase(service, "counter_only")
                service.cmd(62, 0xEFAC62EC)
                service.cmd(62, 0x0FAC0051)
                service.ready()
                for n in range(2):
                    check(service.cycle())
                    counter("counter_restart_" + str(n+1), 0)
                phase["status"] = "counter_zero_readback"
            actual = transfer(stock, "restore_stock", 3)
            if action == "counter_only":
                counter("counter_after_stock", 0)
                r["counter_zero_readback_verified"] = True
        r.update(ok=True, after=actual, stock_restore_sequence_completed=True)
        service.save()
        return dict(actual, report=str(service.path),
                    stock_restore_sequence_completed=True, stock_restore_verified=False,
                    key_preservation_verified=False)
    except Exception as error:
        # No automatic recovery downloads: an error requires review of the journal.
        failure = error
        raise
    finally:
        r["experimental_firmware_may_remain"] = writing and action != "stock_transport"
        service.finish(failure)
