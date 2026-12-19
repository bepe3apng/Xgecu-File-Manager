"""Offline firmware/CID regression. No real USB is opened."""
from pathlib import Path
import hashlib
import json
import struct
from tempfile import TemporaryDirectory
from unittest.mock import patch

from modes.emmc import service as S
from modes.emmc.registers import dword_swap

CID = bytes.fromhex("150100434a5444345204a2a6bc609782")
TARGET = bytes.fromhex("0353445355363447801013d98600d6d3")
EXT = bytearray(512)
EXT[192] = 8
EXT[493] = 3
EXT[487:491] = (0xc7810000).to_bytes(4, "little")
EXT[212:216] = (122142720).to_bytes(4, "little")
EXT[254:262] = bytes.fromhex("0300000000000000")
SOURCE = Path(r"C:\Program Files\Z3X\EASYJTAG\eMMC Firmware\KLMCG4JETD-B041_D7353DCE.bin")
SNAPSHOT03 = dict(firmware="0300000000000000")
SNAPSHOT04 = dict(firmware="0400000000000000")
PATCHED = S.prepare_firmware(SOURCE, snapshot=SNAPSHOT03)
STOCK = S.prepare_firmware(SOURCE, vendor_patch=False, snapshot=SNAPSHOT03)
assert hashlib.sha256(S.prepare_firmware(SOURCE, snapshot=SNAPSHOT04)).hexdigest() == S.PATCHED_SHA
assert hashlib.sha256(S.prepare_firmware(SOURCE, vendor_patch=False, snapshot=SNAPSHOT04)).hexdigest() == S.STOCK_GATE_SHA
assert S.prepare_firmware(SOURCE) == S.prepare_firmware(SOURCE, snapshot=SNAPSHOT04)
assert STOCK == SOURCE.read_bytes()[:-16]
for snapshot in (SNAPSHOT03, SNAPSHOT04):
    for patched in (False, True):
        image = S.prepare_firmware(SOURCE, vendor_patch=patched, snapshot=snapshot)
        assert struct.unpack_from("<I", image, 12)[0] == S.firmware_header_version(snapshot)
        assert struct.unpack_from("<I", image, len(image)-4)[0] == ((sum(struct.unpack("<76799I", image[:-4])) & 0xffffffff) ^ struct.unpack_from("<I", image, 24)[0])
assert STOCK[0x375be:0x375c0] == bytes.fromhex("07d5")
assert struct.unpack_from("<I", STOCK, 12)[0] == 3


class FakeSession:
    source = SOURCE
    firmware_version = 3
    ffu_argument = 0xc7810000
    instances = []
    capability = S.SCV3
    fail62 = mismatch = wrong_card = stop_during = False
    fail_restore = lose_cid_restore = bad_crc_restore = change_geometry = ffu_disabled = False
    rstn = False
    initial_rstn = 1
    rstn_fail = ""
    initial_fw04 = False
    initial_ffu_status = 0
    download_ffu_status = 0
    restore_ffu_status = None

    def __init__(self, **kwargs):
        self.dev = self
        self.active = self.cancelled = False
        self.closed = True
        self.cid = CID if not self.wrong_card else TARGET
        self.ext = bytearray(EXT)
        if self.rstn:
            self.ext[162] = self.initial_rstn
        self.ext[26] = self.initial_ffu_status
        self.ext[254:262] = self.firmware_version.to_bytes(8, "little")
        self.ext[487:491] = self.ffu_argument.to_bytes(4, "little")
        if self.initial_fw04:
            self.ext[254] = 4
        if self.ffu_disabled:
            self.ext[493] = 0
        snapshot = dict(firmware=bytes(self.ext[254:262]).hex())
        self.patched = S.prepare_firmware(self.source, snapshot=snapshot, vendor_patch=not self.rstn, rstn_patch=self.rstn)
        self.stock = S.prepare_firmware(self.source, vendor_patch=False, snapshot=snapshot)
        self.commands = []
        self.data = bytearray()
        self.current_image = bytearray()
        self.downloads = []
        self.transfers_started = self.cycles = self.begin_calls = 0
        FakeSession.instances.append(self)

    def open(self):
        assert self.active or not self.cancelled, "STOP interrupted verification"
        self.closed = False
        return True

    def init_hw(self, voltage, width):
        assert voltage and width == "1-bit"

    def wake_registers(self, width):
        cid = bytes(16) if self.mismatch and self.cycles else self.cid
        if self.lose_cid_restore and self.cycles >= 5:
            cid = CID
        if self.bad_crc_restore and self.cycles >= 5:
            cid = cid[:15] + bytes((cid[15] ^ 2,))
        ext = bytearray(self.ext)
        if self.rstn and ((self.rstn_fail == "cycle" and self.cycles >= 3) or (self.rstn_fail == "restore" and self.cycles >= 5)):
            ext[162] = 1
        if self.change_geometry and self.cycles:
            ext[212:216] = (123456).to_bytes(4, "little")
        return b"\x07\x00" + bytes(6) + dword_swap(cid) + bytes(8), bytes(24), bytes(ext)

    def read_extcsd(self):
        return bytes(self.ext)

    def write_extcsd_byte(self, index, value):
        assert self.rstn and self.active and self.cycles == 2
        assert (index, value) == (162, 0) and self.downloads == [self.patched]
        self.commands.append((6, 0x03a20000))
        if self.rstn_fail == "transport":
            raise RuntimeError("Injected RST_n CMD6 failure")
        if self.rstn_fail != "immediate":
            self.ext[index] = value

    def begin_write(self):
        assert not self.cancelled
        self.begin_calls += 1
        self.active = True

    def end_write(self):
        self.active = False

    def close(self):
        self.closed = True

    def write_pipe(self, ep, q):
        assert self.active or not self.cancelled
        self.request = q
        if q[0] == 4:
            self.cycles += 1
        else:
            cmd = q[1]
            arg = int.from_bytes(q[4:8], "little")
            self.commands.append((cmd, arg))
            if cmd == 6:
                self.ext[30] = 1
            if cmd == 25:
                self.transfers_started += 1
                if self.transfers_started == 2:
                    assert self.cycles == 4 and S.cid_equal(self.cid, CID if self.rstn else TARGET), "Restore before CID verification"
                    if self.fail_restore:
                        raise RuntimeError("Injected restore transport failure")
                self.current_image = bytearray()
            if cmd == 61:
                assert self.active and arg == len(self.current_image)
                self.current_image.extend(q[16:])
                self.data.extend(q[16:])
                if len(self.current_image) == len(self.patched):
                    blob = bytes(self.current_image)
                    assert blob == (self.patched if not self.downloads else self.stock)
                    self.downloads.append(blob)
                    self.ext[26] = self.restore_ffu_status if self.transfers_started == 2 and self.restore_ffu_status is not None else self.download_ffu_status
                    self.ext[254:262] = bytes.fromhex(S.inspect_firmware(self.source)[1]["expected_firmware"])
            if cmd == 26:
                assert self.active and self.downloads == [self.patched] and self.cycles == 2
                self.cid = q[16:31] + bytes((q[31] & 254,))
            if self.stop_during and cmd in (26, 61):
                self.cancelled = True
        return len(q)

    def read_pipe(self, ep, count):
        if self.request[0] == 4:
            self.ext[30] = 0
            return bytes(16)
        cmd = self.request[1]
        arg = int.from_bytes(self.request[4:8], "little")
        value = self.capability if cmd == 63 else (0x10d if cmd == 60 else 0x900)
        if cmd == 61:
            value = arg + 16
        if cmd == 62 and self.fail62:
            value = 0x80900
        return b"\x27\x00\x00\x00" + struct.pack("<I", value)


def reset(**flags):
    for name in ("fail62", "mismatch", "wrong_card", "stop_during", "fail_restore",
                 "lose_cid_restore", "bad_crc_restore", "change_geometry", "ffu_disabled", "initial_fw04", "rstn"):
        setattr(FakeSession, name, flags.get(name, False))
    FakeSession.capability = flags.get("capability", S.SCV3)
    FakeSession.instances.clear()


def expect_error(fn):
    try:
        fn()
    except (ValueError, RuntimeError, OSError) as error:
        return error
    raise AssertionError("Expected guarded failure")


def latest_report(folder):
    return json.loads(sorted(Path(folder).glob("emmc_service_*.json"))[-1].read_text(encoding="utf-8"))


assert S.crc7(bytes.fromhex("150100434a5444345203aa41fa72a4")) == 0xd9
assert S.parse_cid(TARGET.hex(), CID)[10:14] == TARGET[10:14]
expect_error(lambda: S.parse_cid(CID.hex(), CID))
expect_error(lambda: S.parse_cid("00" * 15, CID))
expect_error(lambda: S.parse_cid("invalid", CID))
for snapshot in ({}, dict(firmware="garbage"), dict(firmware="0000000001000000")):
    expect_error(lambda: S.prepare_firmware(SOURCE, snapshot=snapshot))
with TemporaryDirectory() as folder, patch.object(S, "EmmcSession", FakeSession), patch.object(S.time, "sleep"):
    reset()
    result = S.run_service(lambda m: None, "probe", folder)
    expected = dict(result)
    assert result["cid"] == CID.hex() and FakeSession.instances[-1].closed

    def change_cid(snapshot=expected, **kwargs):
        return S.run_service(lambda m: None, "cid", folder, snapshot, firmware_path=str(SOURCE), cid_text=TARGET.hex(), **kwargs)

    reset(stop_during=True)
    result = change_cid()
    device = FakeSession.instances[-1]
    assert device.cancelled and device.cycles == 6 and device.begin_calls == 1
    assert not device.active and device.closed
    assert device.downloads == [PATCHED, STOCK] and bytes(device.data) == PATCHED + STOCK
    assert [n for n,a in device.commands if n in (25, 62, 26)] == [25, 62, 62, 26, 25]
    assert [a for n,a in device.commands if n == 23] == [600, 600]
    assert not any(n == 12 for n,a in device.commands)
    evidence = json.loads(Path(result["report"]).read_text(encoding="utf-8"))
    assert result["stock_restore_verified"] and evidence["ok"] and evidence["stock_restore_verified"]
    assert len(evidence["readbacks"]) == 6
    assert [p["name"] for p in evidence["phases"]] == ["patched_firmware", "program_cid", "stock_gate_firmware"]
    assert all(p["status"] == "verified" and len(p["readbacks"]) == 2 for p in evidence["phases"])
    assert Path(evidence["candidate"]).read_bytes() == PATCHED
    assert Path(evidence["stock_gate_candidate"]).read_bytes() == STOCK

    assert evidence["header_version"] == 3
    assert evidence["candidate_sha256"] == hashlib.sha256(PATCHED).hexdigest()
    assert evidence["stock_gate_sha256"] == hashlib.sha256(STOCK).hexdigest()
    reset(initial_fw04=True)
    result = change_cid(dict(expected, firmware="0400000000000000"))
    assert result["firmware"] == "0300000000000000" and result["stock_restore_verified"]
    device = FakeSession.instances[-1]
    assert all(struct.unpack_from("<I", image, 12)[0] == 4 for image in device.downloads)
    report04 = json.loads(Path(result["report"]).read_text(encoding="utf-8"))
    assert report04["header_version"] == 4
    assert report04["candidate_sha256"] == S.PATCHED_SHA and report04["stock_gate_sha256"] == S.STOCK_GATE_SHA

    # A previous failed update is not a permanent FFU-disable bit.
    for action in ("firmware", "cid"):
        reset(initial_fw04=True)
        with patch.object(FakeSession, "initial_ffu_status", 0x10):
            retry_expected = S.run_service(lambda m: None, "probe", folder)
            assert retry_expected["ffu_status"] == 0x10
            result = S.run_service(lambda m: None, action, folder, retry_expected,
                                   firmware_path=str(SOURCE), cid_text=TARGET.hex())
            retry_report = json.loads(Path(result["report"]).read_text(encoding="utf-8"))
            assert retry_report["ok"] and retry_report["previous_ffu_status"] == 0x10
            assert retry_report["before"]["ffu_status"] == 0x10 and result["ffu_status"] == 0
            device = FakeSession.instances[-1]
            assert device.closed and not device.active
            assert all(struct.unpack_from("<I", b, 12)[0] == 4 for b in device.downloads)
            assert device.cycles == (6 if action == "cid" else 2)

    # Current errors remain fatal in both downloads; no automatic further writes.
    for phase, flag in (("patched_firmware", "download_ffu_status"), ("stock_gate_firmware", "restore_ffu_status")):
        reset(initial_fw04=True)
        with patch.object(FakeSession, "initial_ffu_status", 0x10), patch.object(FakeSession, flag, 0x10):
            error = expect_error(lambda: change_cid(dict(expected, firmware="0400000000000000")))
            report = latest_report(folder)
            assert not report["ok"] and not report["stock_restore_verified"]
            assert report["phase"] == phase and report["previous_ffu_status"] == 0x10
            assert "FFU_STATUS=0x10" in str(error)
            device = FakeSession.instances[-1]
            assert device.closed and not device.active
            assert device.transfers_started == (1 if phase == "patched_firmware" else 2)
            if phase == "patched_firmware":
                assert not any(n in (26,62) for n,a in device.commands)

    reset(fail62=True)
    expect_error(change_cid)
    assert not any(n == 26 for n,a in FakeSession.instances[-1].commands)
    assert FakeSession.instances[-1].downloads == [PATCHED]
    assert not latest_report(folder)["stock_restore_verified"]

    for flags in (dict(mismatch=True), dict(change_geometry=True)):
        reset(**flags)
        expect_error(change_cid)
        assert not any(n in (26,62) for n,a in FakeSession.instances[-1].commands)

    for flags in (dict(fail_restore=True), dict(lose_cid_restore=True), dict(bad_crc_restore=True)):
        reset(**flags)
        error = expect_error(change_cid)
        report = latest_report(folder)
        assert not report["ok"] and not report["stock_restore_verified"]
        assert report["phase"] == "stock_gate_firmware" and "gate" in str(error)
        assert FakeSession.instances[-1].closed and not FakeSession.instances[-1].active

    reset(ffu_disabled=True)
    expect_error(change_cid)
    assert not any(n in (6,25,26,62) for n,a in FakeSession.instances[-1].commands)
    reset(capability=0)
    expect_error(lambda: S.run_service(lambda m: None, "probe", folder))
    reset(wrong_card=True)
    renamed = S.run_service(lambda m: None, "probe", folder)
    assert renamed["cid"] == TARGET.hex()
    other_ext = bytearray(EXT)
    other_ext[212:216] = (123456).to_bytes(4, "little")
    assert S._snapshot(bytes(8) + dword_swap(TARGET), bytes(24), bytes(other_ext))["cid"] == TARGET.hex()
    # Opaque FW_VERSION must not turn a successful register read into a failure.
    for raw_version in (bytes(8), b"FW123456", bytes.fromhex("0000000001000000")):
        other_ext[254:262] = raw_version
        opaque = S._snapshot(bytes(8) + dword_swap(TARGET), bytes(24), bytes(other_ext))
        assert opaque["cid"] == TARGET.hex() and opaque["firmware"] == raw_version.hex()
        assert opaque["ext_csd"] == bytes(other_ext).hex() and opaque["header_version"] is None
        expect_error(lambda: S.prepare_firmware(SOURCE, snapshot=opaque))
    other_ext[212:216] = bytes(4)
    expect_error(lambda: S._snapshot(bytes(8) + dword_swap(TARGET), bytes(24), bytes(other_ext)))
    reset()
    expect_error(lambda: change_cid(dict(expected, firmware="0400000000000000")))
    assert not any(n in (6,25,62,26) for n,a in FakeSession.instances[-1].commands)
    reset()
    expect_error(lambda: change_cid(abort_check=lambda: True))
    assert not any(n in (6,25,62,26) for n,a in FakeSession.instances[-1].commands)

    reset()
    expect_error(lambda: S.run_service(lambda m: None,"cid",folder,expected,cid_text=TARGET.hex()))
    assert not FakeSession.instances, "Missing source must fail before hardware open"
    real_prepare = S.prepare_firmware
    def fail_stock(path, **kwargs):
        if kwargs.get("vendor_patch") is False:
            raise ValueError("Stock candidate validation failed")
        return real_prepare(path, **kwargs)
    with patch.object(S,"prepare_firmware",side_effect=fail_stock):
        expect_error(change_cid)
    assert not FakeSession.instances, "Invalid restore image must fail before hardware open"

    reset(stop_during=True)
    result = S.run_service(lambda m: None, "firmware", folder, expected, firmware_path=str(SOURCE))
    device = FakeSession.instances[-1]
    assert device.downloads == [PATCHED] and device.cycles == 2 and not device.active
    assert [x for x in device.commands if x[0] in (23,25)] == [(23,600),(25,0xc7810000)]
    assert not any(n in (12,26,62) for n,a in device.commands)
    # Unlisted image/model, source FW07, chip FW09, 8 sectors and another FFU_ARG.
    from smoke_firmware import make_image
    with TemporaryDirectory() as images:
        other_source = Path(images) / "other_model.bin"
        other_source.write_bytes(make_image(version=7))
        with patch.object(FakeSession, "source", other_source), patch.object(FakeSession, "firmware_version", 9), patch.object(FakeSession, "ffu_argument", 0x12340000):
            reset()
            other_expected = S.run_service(lambda m: None, "probe", folder)
            result = S.run_service(lambda m: None, "cid", folder, other_expected, firmware_path=str(other_source), cid_text=TARGET.hex())
            device = FakeSession.instances[-1]
            assert result["firmware"] == (7).to_bytes(8, "little").hex()
            assert result["stock_restore_verified"] and device.cycles == 6
            assert [a for n,a in device.commands if n == 23] == [8,8]
            assert [a for n,a in device.commands if n == 25] == [0x12340000,0x12340000]
            assert all(struct.unpack_from("<I", b, 12)[0] == 9 for b in device.downloads)
            report = json.loads(Path(result["report"]).read_text(encoding="utf-8"))
            assert report["header_version"] == 9
            assert report["firmware_profile"]["source_version"] == 7
            assert report["source_sha256"] == hashlib.sha256(other_source.read_bytes()).hexdigest()
    # RST_n reset: exact native image, stock CMD6, six readbacks and deferred STOP.
    for initial in (1, 2):
        reset(rstn=True, stop_during=True)
        with patch.object(FakeSession, "initial_rstn", initial):
            rst_expected = S.run_service(lambda m: None, "probe", folder)
            result = S.run_service(lambda m: None, "rstn", folder, rst_expected, firmware_path=str(SOURCE))
            device = FakeSession.instances[-1]
            report = json.loads(Path(result["report"]).read_text(encoding="utf-8"))
            assert result["rstn_reset_verified"] and result["stock_restore_verified"]
            assert bytes.fromhex(result["ext_csd"])[162] == 0 and S.cid_equal(bytes.fromhex(result["cid"]), CID)
            assert device.downloads == [device.patched, STOCK] and device.cycles == 6
            assert device.cancelled and device.begin_calls == 1 and device.closed and not device.active
            assert device.patched[0x375be:0x375c0] == STOCK[0x375be:0x375c0]
            assert device.patched[0x3e24e:0x3e250] == bytes.fromhex("00bf")
            assert [p["name"] for p in report["phases"]] == ["patched_firmware", "reset_rstn", "stock_gate_firmware"]
            assert all(p["status"] == "verified" for p in report["phases"])
            assert not any(n in (26, 62) for n, a in device.commands)
    rst_ext = bytearray.fromhex(rst_expected["ext_csd"]); rst_ext[162] = 1
    rst_expected["ext_csd"] = rst_ext.hex()
    for failure in ("transport", "immediate", "cycle", "restore"):
        reset(rstn=True)
        with patch.object(FakeSession, "rstn_fail", failure):
            error = expect_error(lambda: S.run_service(lambda m: None, "rstn", folder, rst_expected, firmware_path=str(SOURCE)))
            report = latest_report(folder)
            assert not report["ok"] and not report["stock_restore_verified"] and "gate" in str(error)
            device = FakeSession.instances[-1]
            assert device.transfers_started == (2 if failure == "restore" else 1)
            assert device.closed and not device.active
    reset(rstn=True)
    changed = dict(rst_expected)
    ext = bytearray.fromhex(changed["ext_csd"]); ext[162] = 2
    changed["ext_csd"] = ext.hex()
    expect_error(lambda: S.run_service(lambda m: None, "rstn", folder, changed, firmware_path=str(SOURCE)))
    assert FakeSession.instances[-1].begin_calls == 0
    reset()
    expect_error(lambda: S.run_service(lambda m: None, "rstn", folder, expected, firmware_path=str(SOURCE)))
    assert not FakeSession.instances
    print("PASS: RST_n 1/2 -> 0, CID preservation, restoration, STOP and transport/readback failures; no USB")
print("PASS: patch -> CID -> stock gate; six readbacks, exact images, deferred STOP, FW04, failures, CRC/CSD/geometry guards; no USB")

# Actual widget tree, bindings and confirmation, without device access.
import gui
from kivy.clock import Clock
from kivy.lang import Builder
from ui_emmc_service import EmmcServicePopup
Builder.load_file("gui.kv")
screen = gui.MainScreen()
popup = EmmcServicePopup(screen=screen)
popup.open()
Clock.tick()
Builder.sync()
assert "btn_emmc_service" in screen.ids and "service_cid" in popup.ids
assert len(popup.firmware_options) == 44
with patch.object(screen, "start_analyze") as init:
    popup.init_emmc()
    assert init.call_args.kwargs["result_cb"] == popup._init_result
assert popup.ids.service_init.text == "\u0418\u043d\u0438\u0442 eMMC"
assert not any(getattr(w, "text", "").startswith("\u0417\u0430\u0433\u0440\u0443\u0437\u0438\u0442 firmware") for w in popup.walk())
popup.choose_firmware(next(label for label in popup.firmware_options if "KLMCG4JETD-B041_D7353DCE" in label))
assert popup.prepared_images is None, "No patch plan before reading chip registers"
popup._result(dict(expected, report="test.json"))
assert popup.prepared_images["header_version"] == 3
popup.choose_firmware(next(label for label in popup.firmware_options if "KLMCG4JETD-B041_D7353DCE" in label))
assert popup.prepared_images["patched"] == PATCHED
Clock.tick()
assert popup.ids.service_cid.text == expected["cid"]
popup.firmware_path = str(SOURCE)
popup._result(dict(expected, report="test.json"))
assert popup.prepared_images["patched"] == PATCHED and popup.prepared_images["stock"] == STOCK
assert popup.prepared_images["header_version"] == 3
popup._result(dict(expected, firmware="0400000000000000", report="test.json"))
assert popup.prepared_images["header_version"] == 4
popup._result(dict(expected, report="test.json"))
popup.ids.service_cid.text = TARGET.hex()
with patch("ui_emmc_service.tk.Tk"), patch("ui_emmc_service.messagebox.askyesno", return_value=False) as confirm:
    popup.start("cid")
    assert confirm.called and "3." in confirm.call_args.args[1] and "gate" in confirm.call_args.args[1]
# RAW file wins over empty, valid or invalid manual input; dispatch uses its bytes.
from unittest.mock import Mock
with TemporaryDirectory() as cid_folder:
    cid_file = Path(cid_folder) / "CID.bin"
    cid_file.write_bytes(TARGET)
    with patch("ui_emmc_service.tk.Tk"), patch("ui_emmc_service.filedialog.askopenfilename", return_value=str(cid_file)):
        popup.choose_cid_file()
    assert popup.cid_file_path == str(cid_file)
    for manual in ("", CID.hex(), "invalid manual input"):
        popup._result(dict(expected, report="test.json"))
        popup.ids.service_cid.text = manual
        with patch("ui_emmc_service.tk.Tk"), patch("ui_emmc_service.messagebox.askyesno", return_value=True) as confirm, patch("ui_emmc_service.App.get_running_app", return_value=Mock(user_data_dir=cid_folder)), patch.object(screen.orchestrator, "run_emmc_service", return_value=False) as run:
            popup.start("cid")
            assert run.call_args.kwargs["cid_text"] == S.parse_cid(TARGET.hex(), CID).hex()
            assert str(cid_file) in confirm.call_args.args[1]
            assert "RAW-файл" in confirm.call_args.args[1]

    # Bad selected files stop before confirmation/dispatch despite valid manual input.
    for data in (b"", TARGET[:-1], TARGET + b"X", b"0" * 32):
        cid_file.write_bytes(data)
        popup._result(dict(expected, report="test.json"))
        popup.ids.service_cid.text = TARGET.hex()
        with patch("ui_emmc_service.messagebox.askyesno") as confirm, patch.object(screen.orchestrator, "run_emmc_service") as run:
            popup.start("cid")
            assert "16" in popup.status and not confirm.called and not run.called
    cid_file.unlink()
    with patch("ui_emmc_service.messagebox.askyesno") as confirm, patch.object(screen.orchestrator, "run_emmc_service") as run:
        popup.start("cid")
        assert "RAW CID" in popup.status and not confirm.called and not run.called
    popup.clear_cid_file()
    assert not popup.cid_file_path and popup.ids.service_cid.text == TARGET.hex()
    with patch("ui_emmc_service.tk.Tk"), patch("ui_emmc_service.messagebox.askyesno", return_value=False) as confirm:
        popup.start("cid")
        assert "Ручной ввод" in confirm.call_args.args[1]
        assert S.parse_cid(TARGET.hex(), CID).hex() in confirm.call_args.args[1]
print("PASS: RAW CID priority, exact size, missing file, source confirmation, dispatch and manual fallback after clear; no USB")
# The real VMX0 dialog lists the whole group and blocks 058/profile-less starts.
from kivy.core.window import Window
from kivy.uix.spinner import Spinner
from kivy.uix.button import Button
assert "service_vmx0_trials" in popup.ids
screen.operation_running = False
popup.open_vmx0_trials()
Clock.tick()
trial_popup = next(w for w in Window.children if getattr(w, "title", "") == "VMX0 — поэтапные испытания группы")
widgets = list(trial_popup.content.walk())
selector = next(w for w in widgets if isinstance(w, Spinner) and len(w.values) == 13)
stage = next(w for w in widgets if isinstance(w, Spinner) and len(w.values) == 3)
run_button = next(w for w in widgets if isinstance(w, Button) and w.text == "Проверить и запустить выбранный этап")
selector.text = next(label for label in selector.values if label.startswith("058"))
assert run_button.disabled
selector.text = next(label for label in selector.values if label.startswith("086"))
assert not run_button.disabled
with patch.object(screen.orchestrator, "run_emmc_service") as trial_run:
    run_button.dispatch("on_release")
    assert not trial_run.called
trial_popup.dismiss()
print("PASS: VMX0 GUI lists 13 images/three stages, blocks 058 and missing profile; no USB")
assert "service_rstn" in popup.ids
popup._result(dict(rst_expected, report="test.json"))
with patch("ui_emmc_service.tk.Tk"), patch("ui_emmc_service.messagebox.askyesno", return_value=False) as confirm:
    popup.start("rstn")
    assert confirm.called and "RST_N_FUNCTION: 1 → 0" in confirm.call_args.args[1]
    assert "[162]=0" in confirm.call_args.args[1]
assert popup.prepared_images["patched"][0x3e24e:0x3e250] == bytes.fromhex("00bf")
popup._result(dict(rst_expected, report="test.json"))
with patch("ui_emmc_service.tk.Tk"), patch("ui_emmc_service.messagebox.askyesno", return_value=True), patch("ui_emmc_service.App.get_running_app", return_value=Mock(user_data_dir=".")), patch.object(screen.orchestrator, "run_emmc_service", return_value=False) as run:
    popup.start("rstn")
    assert run.call_args.args[0] == "rstn"
popup._result(dict(expected, report="test.json", rstn_reset_verified=True, stock_restore_verified=True))
assert "RST_N_FUNCTION=0" in popup.status
popup._result(dict(expected, report="test.json", stock_restore_verified=True))
assert "gate" in popup.status
screen.operation_running = True
Clock.tick()
assert popup.ids.service_cid.disabled and screen.ids.btn_emmc_service.disabled
assert popup.on_dismiss()
screen.operation_running = False
popup._invalidate()
assert popup.snapshot is None and popup.prepared_images is None and not screen.extcsd_chip_ready
popup.dismiss()
print("PASS: service popup, three-stage confirmation, stock restoration status, busy state and invalidation; no USB")
