"""Explicit experimental VMX0 operations; invoked by the standalone worker."""
from . import rpmb
from .service import ServiceSession, _phase, parse_cid, cid_equal
from .vmx0_service import download
from .vmx0_trials import load_kit, check_snapshot, require

ACTIONS = ("stock", "counter", "key", "cid")


def run_operation(log, folder, expected, kit, profile, action, cid_text="", abort_check=None):
    require(action in ACTIONS, "неизвестная операция")
    profile, expected = dict(profile) if profile is not None else None, dict(expected)
    manifest, stock, patched = load_kit(kit, profile)
    check_snapshot(expected, expected, profile)
    target = parse_cid(cid_text, bytes.fromhex(expected["cid"])) if action == "cid" else None
    service = ServiceSession(log, folder, abort_check)
    result = service.result
    result.update(operation="vmx0_standalone", action=action, image_id=manifest["id"],
                  source_sha256=manifest["source_sha256"], profile=profile,
                  stock_restore_sequence_completed=False, stock_restore_verified=False,
                  installed_code_identity_verified=False, key_preservation_verified=False,
                  physical_power_removal_measured=False, experimental=True)
    failure, writing = None, False
    wanted = dict(expected)

    def check(actual):
        if target is not None and wanted["cid"] == target.hex():
            require(cid_equal(bytes.fromhex(actual["cid"]), target), "CID не совпал")
            actual = dict(actual, cid=target.hex())
        return check_snapshot(actual, wanted, profile)

    def cycles(count):
        actual = None
        for _ in range(count):
            actual = check(service.cycle())
        return actual

    def probe(label, zero=False, absent=False):
        item = rpmb.counter(service, label)
        require(item["result"] == (7 if absent else 0), "RPMB result: " + label)
        if zero:
            require(item["counter"] == 0, "счётчик не нулевой: " + label)
        return item

    try:
        result["before"] = check(service.open())
        if action in ("counter", "key"):
            rpmb.require_transport(service)
            baseline = rpmb.counter(service, "baseline")
            require(baseline["result"] in (0, 7), "исходная ошибка RPMB")
            if action == "counter":
                require(baseline["result"] == 0 and baseline["counter"] > 0,
                        "нужен доступный ненулевой counter")
            result["baseline"] = baseline
        service.save()
        service.begin()
        writing = True
        download(service, stock if action == "stock" else patched,
                 _phase(service, "stock" if action == "stock" else "patched"))
        actual = cycles(2)
        if action in ("counter", "key", "cid"):
            _phase(service, action)
            service.cmd(62, 0xEFAC62EC)
            service.cmd(62, {"counter": 0x0FAC0051, "key": 0x0FAC0050,
                             "cid": 0x00CCED82}[action])
            if action == "cid":
                service.cmd(26, data=target)
                wanted["cid"] = target.hex()
            service.ready()
            actual = cycles(2)
            if action in ("counter", "key"):
                probe("after_command_restart", zero=action == "counter", absent=action == "key")
            download(service, stock, _phase(service, "restore_stock"))
            actual = cycles(3)
            if action in ("counter", "key"):
                probe("after_stock_restart", zero=action == "counter", absent=action == "key")
        result.update(ok=True, after=actual, stock_restore_sequence_completed=True,
                      counter_zero_readback_verified=action == "counter",
                      key_absence_readback_verified=action == "key",
                      cid_readback_verified=action == "cid")
        service.save()
        return dict(actual, report=str(service.path))
    except Exception as error:
        failure = error
        raise
    finally:
        result["experimental_firmware_may_remain"] = writing and action != "stock"
        service.finish(failure)
