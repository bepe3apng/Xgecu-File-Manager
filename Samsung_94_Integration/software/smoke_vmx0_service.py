"""VMX0 full service fault checks with transport/session mocks; never opens USB."""
import copy
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from modes.emmc import vmx0_service as v
from modes.emmc.registers import dword_swap
from modes.emmc.service import run_service


def snapshot():
    ext = bytearray(512)
    ext[212:216] = (30777344).to_bytes(4, "little")
    ext[226], ext[168], ext[192], ext[493] = 32, 4, 7, 1
    ext[254:262] = bytes.fromhex(v.EXPECTED_FIRMWARE)
    csd = bytes(8) + dword_swap(bytes.fromhex(v.EXPECTED_CSD))
    return dict(cid="1501003030584d56300001400312bfe4", csd_response=csd.hex(),
                firmware=v.EXPECTED_FIRMWARE, ext_csd=ext.hex(), ffu_status=0)


class FakeService:
    latest = None
    fault = None
    initial_result = 0

    def __init__(self, log, folder, abort_check=None):
        type(self).latest = self
        self.log, self.abort_check = log, abort_check
        self.path = Path(folder) / "service.json"
        self.result = {"phases": [], "readbacks": []}
        self.journal = io.StringIO()
        self.current = snapshot()
        self.ext = bytearray.fromhex(self.current["ext_csd"])
        self.commands, self.cycles, self.downloads = [], 0, 0
        self.flag, self.value = (1 if self.initial_result == 0 else 0), 37
        self.critical = self.closed = False
        self.session = SimpleNamespace(write_extcsd_byte=self.switch,
            read_extcsd=lambda: bytes(self.ext))

    def save(self):
        self.path.write_text(json.dumps(self.result), encoding="utf-8")

    def open(self):
        return copy.deepcopy(self.current)

    def begin(self):
        if self.abort_check and self.abort_check():
            raise RuntimeError("cancelled")
        self.critical = True

    def switch(self, index, value):
        assert (index, value) == (133, 1)
        self.ext[index] = value
        self.downloads += 1

    def ready(self):
        pass

    def cycle(self):
        self.cycles += 1
        actual = copy.deepcopy(self.current)
        if self.fault == "identity" and self.cycles == 1:
            actual["cid"] = "00" * 16
        return actual

    def cmd(self, number, argument=0, count=0, data=None):
        if number != 61:
            self.commands.append((number, argument, count))
        if number == 25:
            assert argument == 0xc7810000 and count == v.PAYLOAD_BYTES // 512
        if number == 61:
            assert len(data) == 16
            if self.fault == "stream" and argument == 32:
                raise RuntimeError("stream transport failed")
            if argument + 16 == v.PAYLOAD_BYTES:
                self.ext[253] = 3 if self.fault == "install" else 1
            return argument + 16
        if number == 62 and argument == 0x0fac0051:
            if self.fault != "counter":
                self.value = 0
        if number == 62 and argument == 0x0fac0050:
            self.flag = 0
        return 0

    def finish(self, error=None):
        self.closed = True
        self.result["error"] = str(error) if error else None
        self.save()


def counter(service, label):
    result = 0 if service.flag else 7
    if service.fault == "key_after_restore" and label == "stock_restart_2":
        result = 0
    return dict(result=result, counter=service.value)


def run(fault=None, initial=0, cancel=False):
    FakeService.fault, FakeService.initial_result = fault, initial
    with tempfile.TemporaryDirectory() as folder:
        with patch.object(v, "ServiceSession", FakeService), patch.object(v.rpmb, "require_transport"), patch.object(v.rpmb, "counter", side_effect=counter):
            try:
                result = run_service(print, "vmx0_reset", folder, snapshot(), abort_check=lambda: cancel)
            except RuntimeError:
                assert fault or cancel
                result = None
            else:
                assert not fault and not cancel
        service = FakeService.latest
        assert service.closed
        if not fault and not cancel:
            assert result["vmx0_sequence_completed"] and result["key_absence_verified"]
            assert result["counter_zero_readback_verified"] == (initial == 0)
            assert service.downloads == 2 and service.cycles == 8
            assert service.result["counter_hmac_verified"] is False
            assert service.result["counter_after_key_clear_verifiable"] is False
            cmds = [arg for num, arg, count in service.commands if num == 62]
            assert cmds == [0xefac62ec, 0x0fac0051, 0xefac62ec, 0x0fac0050]
        if fault == "stream":
            assert service.downloads == 1 and service.cycles == 0
            assert service.result["experimental_firmware_may_remain"]
        if fault in ("counter", "identity"):
            assert not any(num == 62 and arg == 0x0fac0050 for num, arg, count in service.commands)
        if fault == "counter":
            assert service.result["stock_restore_sequence_completed"]
            assert not service.result["stock_restore_verified"]
        if fault == "key_after_restore":
            assert not service.result["stock_restore_verified"]
        if cancel:
            assert service.downloads == 0


def transport_checks(image):
    from modes.emmc.service import ServiceSession
    # Exercise real download state transitions, including loss of final ACK.
    for fault in (None, "start", "last_ack", "ack_value", "ready", "short_ext"):
        with tempfile.TemporaryDirectory() as folder:
            FakeService.fault, FakeService.initial_result = None, 0
            service = FakeService(print, folder)
            original_cmd = service.cmd
            def cmd(number, argument=0, count=0, data=None):
                if number == 25 and fault == "start":
                    raise RuntimeError("start response lost")
                value = original_cmd(number, argument, count, data)
                if number == 61 and argument + 16 == len(image):
                    if fault == "last_ack":
                        raise RuntimeError("last ACK lost")
                    if fault == "ack_value":
                        return value - 16
                return value
            service.cmd = cmd
            def ready():
                if service.ext[253] and fault == "ready":
                    raise RuntimeError("ready timeout")
            service.ready = ready
            service.session.read_extcsd = lambda: (
                bytes(32) if fault == "short_ext" and service.ext[253] else bytes(service.ext))
            phase = {}
            try:
                v.download(service, image, phase)
            except RuntimeError:
                assert fault
            else:
                assert fault is None
            complete = fault in (None, "ready", "short_ext")
            assert phase["stream_active"] == (not complete)
            assert phase["transport_completion_verified"] == complete
            assert phase["install_status_verified"] == (fault is None)
            if fault is None:
                assert not phase["installed_code_identity_verified"]
    # Run the actual cycle method; failed sends must close USB without reopening.
    for fault in ("short_write", "write_121", "read_121", "read_other", "empty", None):
        events = []
        def write(pipe, data):
            events.append("write")
            if fault == "write_121":
                raise OSError(121, "send failed")
            return 7 if fault == "short_write" else 8
        def read(pipe, size):
            events.append("read")
            if fault in ("read_121", "read_other"):
                raise OSError(121 if fault == "read_121" else 5, "read failed")
            return b"" if fault == "empty" else bytes(16)
        dev = SimpleNamespace(write_pipe=write, read_pipe=read,
                              close=lambda: events.append("close"))
        session = SimpleNamespace(dev=dev,
            open=lambda: events.append("open") or True,
            init_hw=lambda *args: events.append("init"))
        service = SimpleNamespace(session=session, log=lambda text: None,
            result={"readbacks": []}, read=snapshot, save=lambda: None)
        with patch("modes.emmc.service.time.sleep"):
            try:
                actual = ServiceSession.cycle(service)
            except (OSError, RuntimeError):
                assert fault in ("short_write", "write_121", "read_other", "empty")
                assert "open" not in events
            else:
                assert fault in (None, "read_121") and actual == snapshot()
                assert events.index("close") < events.index("open")
        assert events.count("close") == 1


def main():
    image, stock = v.prepare(snapshot())
    transport_checks(image)
    assert len(image) == len(stock) == 0x23000 and image != stock
    bad = snapshot()
    ext = bytearray.fromhex(bad["ext_csd"]); ext[226] = 16
    bad["ext_csd"] = ext.hex()
    try:
        v.prepare(bad)
    except ValueError:
        pass
    else:
        raise AssertionError("wrong geometry accepted")
    for fault in (None, "stream", "install", "counter", "identity", "key_after_restore"):
        run(fault)
    run(initial=7)
    run(cancel=True)
    print("PASS: VMX0 sequence, tail exclusion, key already absent, geometry, STOP, stream/install/counter/identity/restore faults; no USB")


if __name__ == "__main__":
    main()
