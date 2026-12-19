"""Standalone GUI and operation fault checks; no USB."""
import copy
import json
import tempfile
import tkinter as tk
from pathlib import Path
from unittest.mock import patch
from modes.emmc import vmx0_operations as op
from smoke_vmx0_service import FakeService, snapshot, counter
from smoke_vmx0_trials import KIT, profile
from vmx0_gui import Vmx0Window

class Device(FakeService):
    def cmd(self, number, argument=0, count=0, data=None):
        if number == 26:
            self.commands.append((26, argument, count))
            if self.fault != "cid":
                self.current["cid"] = data.hex()
            return 0
        return super().cmd(number, argument, count, data)

def main():
    manifest = json.loads((KIT/"086"/"manifest.json").read_text(encoding="utf-8"))
    p = None
    for action in op.ACTIONS:
        for fault in (None, "stream", "identity") + (("cid",) if action == "cid" else ()):
            Device.fault, Device.initial_result = fault, 0
            with tempfile.TemporaryDirectory() as folder:
                with patch.object(op, "ServiceSession", Device), patch.object(op.rpmb, "require_transport"), patch.object(op.rpmb, "counter", side_effect=counter):
                    try:
                        op.run_operation(lambda text: None, folder, snapshot(), KIT/"086", p,
                                         action, "1501003030584d56300001400322bfe4")
                    except (RuntimeError, ValueError):
                        assert fault
                        assert not Device.latest.result.get("ok")
                    else:
                        assert fault is None
                        commands = [arg for num,arg,count in Device.latest.commands if num == 62]
                        expected = {"stock": [], "counter": [0xefac62ec,0x0fac0051],
                                    "key": [0xefac62ec,0x0fac0050], "cid": [0xefac62ec,0x00cced82]}
                        assert commands == expected[action]
                        assert Device.latest.result["stock_restore_sequence_completed"]
                        assert not Device.latest.result["stock_restore_verified"]
                    assert Device.latest.closed
                    if fault == "stream":
                        assert Device.latest.cycles == 0 and Device.latest.downloads == 1
    root = tk.Tk()
    window = Vmx0Window(root)
    root.update()
    assert len(window.entries) == 12 and len(window.buttons) == 4
    assert all(item["id"] != "058" for item in window.entries.values())
    window.snapshot = snapshot()
    assert not hasattr(window, "profile")
    window.update_controls()
    assert all(str(b["state"]) == "normal" for b in window.buttons)
    window.snapshot = None
    window.update_controls()
    assert all(str(b["state"]) == "disabled" for b in window.buttons)
    window.close()
    print("PASS: standalone GUI, stock/counter/key/CID dispatch, stream/identity/CID failures; no USB")

if __name__ == "__main__":
    main()
