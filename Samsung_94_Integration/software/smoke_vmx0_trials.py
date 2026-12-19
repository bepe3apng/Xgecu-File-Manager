"""VMX0 group trial guards and stages on mocks; no USB."""
import copy
import io
import json
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from modes.emmc import vmx0_trials as t
from modes.emmc.service import ServiceSession
from smoke_vmx0_service import FakeService, snapshot, counter

KIT = Path(__file__).resolve().parents[1] / "candidates" / "VMX0_Trials"


def profile(manifest):
    # Synthetic fixture only: never export these values as chip compatibility.
    return dict(id=manifest["id"], source_sha256=manifest["source_sha256"],
                reviewed=True, compatibility_evidence="MOCK ONLY",
                firmware=t.EXPECTED_FIRMWARE if hasattr(t, "EXPECTED_FIRMWARE") else snapshot()["firmware"],
                csd="d02701320f5903fff6dbffef8e40400c", sec_count=30777344,
                boot_size_mult=32, rpmb_size_mult=4, ext_csd_rev=7)


def rejected(call):
    try:
        call()
    except (ValueError, RuntimeError):
        return
    raise AssertionError("invalid trial accepted")


def finish_checks():
    for active in (True, False):
        events = []
        service = SimpleNamespace(
            result={"phases": [{"stream_active": active}]}, critical=True,
            session=SimpleNamespace(
                close=lambda: events.append("power_off_and_close"),
                dev=SimpleNamespace(close=lambda: events.append("close_only"),
                                    end_write=lambda: events.append("end_write"))),
            save=lambda: None, journal=io.StringIO(), log=lambda text: None,
            path="mock.json")
        ServiceSession.finish(service, RuntimeError("lost ACK"))
        assert events == [("close_only" if active else "power_off_and_close"), "end_write"]
        assert service.journal.closed
        assert service.result.get("power_off_skipped_unknown_stream", False) == active


def main():
    summary = json.loads((KIT / "manifest.json").read_text(encoding="utf-8"))
    assert summary["blocked_ids"] == ["058"] and len(summary["exported_ids"]) == 12
    for ident in summary["exported_ids"]:
        folder = KIT / ident
        manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
        p = profile(manifest)
        t.load_kit(folder, p)
        for key, value in (("reviewed", False), ("source_sha256", "0"*64),
                           ("compatibility_evidence", "")):
            bad = dict(p); bad[key] = value
            rejected(lambda: t.load_kit(folder, bad))
        with tempfile.TemporaryDirectory() as output:
            FakeService.fault, FakeService.initial_result = None, 0
            with patch.object(t, "ServiceSession", FakeService), patch.object(t.rpmb, "require_transport"), patch.object(t.rpmb, "counter", side_effect=counter):
                rejected(lambda: t.run_trial(print, output, snapshot(), folder, p, "counter_only"))
                previous = None
                for action in t.ACTIONS:
                    result = t.run_trial(lambda text: None, output, snapshot(), folder, p,
                                         action, previous_report=previous)
                    s = FakeService.latest
                    assert s.result["ok"] and s.result["stock_restore_sequence_completed"]
                    assert not result["stock_restore_verified"] and not result["key_preservation_verified"]
                    assert s.cycles == {"stock_transport": 3, "patched_transport": 5, "counter_only": 7}[action]
                    vendor = [arg for num,arg,count in s.commands if num == 62]
                    assert vendor == ([0xefac62ec, 0x0fac0051] if action == "counter_only" else [])
                    assert not any(num == 26 for num,arg,count in s.commands)
                    previous = result["report"]
    folder = KIT / "086"
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    p = profile(manifest)
    rejected(lambda: t.load_kit(KIT / "058", p))
    with tempfile.TemporaryDirectory() as output:
        with patch.object(t, "ServiceSession", FakeService):
            rejected(lambda: t.run_trial(print, output, snapshot(), folder, p,
                                        "stock_transport", abort_check=lambda: True))
            assert FakeService.latest.downloads == 0
            FakeService.fault = "stream"
            rejected(lambda: t.run_trial(print, output, snapshot(), folder, p, "stock_transport"))
            assert FakeService.latest.cycles == 0 and FakeService.latest.downloads == 1
            assert FakeService.latest.result["phases"][0]["stream_active"]
            FakeService.fault = "identity"
            rejected(lambda: t.run_trial(print, output, snapshot(), folder, p, "stock_transport"))
            assert FakeService.latest.downloads == 1
            FakeService.fault = None
    bad = snapshot()
    ext = bytearray.fromhex(bad["ext_csd"]); ext[226] = 16; bad["ext_csd"] = ext.hex()
    rejected(lambda: t.check_snapshot(bad, bad, p))
    with tempfile.TemporaryDirectory() as output:
        clone = Path(output) / "kit"
        shutil.copytree(folder, clone)
        payload = clone / "patched.payload.bin"
        data = bytearray(payload.read_bytes()); data[100] ^= 1; payload.write_bytes(data)
        rejected(lambda: t.load_kit(clone, p))
    finish_checks()
    print("PASS: 12 kits, 36 mocked stages, profile/SHA/geometry/prior-stage guards, blocked 058, STOP, stream/identity failure, no key-clear/CMD26, unknown-stream cleanup; no USB")


if __name__ == "__main__":
    main()
