"""Read-only auto detection: ordered selection, fallback, identity, STOP and GUI."""
from types import SimpleNamespace
from threading import Event
from unittest.mock import Mock
from modes.emmc.autoconfig import detect, remembered, forget
from modes.emmc import protocol as P

STANDARD = next(p for p in P.PRESET_SETUP if p != "THGA")
BASE = (STANDARD, 8, False)
ORDER = [("THGA", 30, True), (STANDARD, 30, False),
         (STANDARD, 20, False), BASE]


class FakeSession:
    def __init__(self, mode="ok"):
        self.preset, self.clock_mhz, self.legacy_30 = "Авто", 30, False
        self.dev = SimpleNamespace(stop_event=Event(), power_off=lambda: None)
        self.mode = mode
        self.attempts = []
        self.reads = []
        self.logs = []
        self.log = self.logs.append

    @property
    def config(self):
        return self.preset, self.clock_mhz, self.legacy_30

    def init_hw(self, voltage, width):
        self.attempts.append(self.config)
        if self.mode == "cancel":
            self.dev.stop_event.set()
            raise RuntimeError("cancel")
        if self.mode == "none":
            raise RuntimeError("init failed")
        if self.clock_mhz == 30:
            if self.mode == "usb":
                raise OSError(121, "USB timeout")
            if self.mode in ("20", "8") or (
                    self.mode == "standard" and self.legacy_30):
                raise RuntimeError("unstable")
        if self.mode == "8" and self.clock_mhz == 20:
            raise RuntimeError("unstable")

    def wake_registers(self, width):
        ext = bytearray(512)
        ext[212:216] = (4096).to_bytes(4, "little")
        cid = b"other" if self.mode == "identity" and self.clock_mhz > 8 else b"cid"
        return cid, b"csd", bytes(ext)

    def select_user(self):
        pass

    def read_single_sector(self, lba):
        if self.mode == "dirty" and self.clock_mhz > 8:
            if lba != 0:
                raise AssertionError("Must stop after first corrupt CMD17")
            return b"x" * 512
        return b"a" * 512

    def read_sectors(self, lba, sectors):
        self.reads.append((self.config, lba, sectors))
        if self.mode == "dirty" and self.clock_mhz > 8:
            raise AssertionError("Corrupt CMD17 must prevent streaming")
        if self.mode == "short_mismatch" and self.clock_mhz > 8 and sectors > 32:
            return b"x" * (sectors * 512)
        return b"a" * (sectors * 512)


for mode, index in (("ok", 0), ("standard", 1), ("20", 2), ("8", 3),
                    ("dirty", 3), ("identity", 3), ("short_mismatch", 3)):
    s = FakeSession(mode)
    detect(s, True, "4-bit")
    assert s.config == ORDER[index], (mode, s.attempts)
    assert s.attempts == [BASE] + ORDER[:index + 1] + [ORDER[index]], (mode, s.attempts)
    assert remembered(True, "4-bit") == ORDER[index]
    assert remembered(False, "4-bit") is None
    assert remembered(True, "1-bit") is None
    assert max(n for _, _, n in s.reads) <= 2048
    if mode == "dirty":
        assert any("CMD17" in log for log in s.logs)
s = FakeSession()
detect(s, False, "4-bit")
assert s.attempts == [BASE, ORDER[2], ORDER[2]]
for mode, index in (("ok", 0), ("standard", 1), ("20", 2), ("8", 3)):
    s = FakeSession(mode)
    detect(s, True, "1-bit")
    assert s.config == ORDER[index]
    assert max(n for _, _, n in s.reads) == P.CHUNK_SECTORS
for mode, error in (("none", RuntimeError), ("cancel", RuntimeError), ("usb", OSError)):
    s = FakeSession(mode)
    try:
        detect(s, True, "4-bit")
    except error:
        pass
    else:
        raise AssertionError(mode)
    assert s.preset == "Авто" and remembered(True, "4-bit") is None
    assert len(s.attempts) == (2 if mode == "usb" else 1)
forget()
print("PASS: exact candidate order, first valid selection, 20/8 fallback, 1-bit, voltage, identity, 1MiB mismatch, cache, STOP and USB failure")

from modes.emmc.session import EmmcSession
packet = bytes(8) + bytes(range(256)) * 2
s = EmmcSession(preset="THGA", clock_mhz=8)
s.dev = Mock()
s.dev.write_pipe.return_value = 8
s.dev.read_pipe.side_effect = [packet[:512], packet[512:]]
s._sector_addressed = False
assert s.read_single_sector(32) == packet[8:]
assert s.dev.write_pipe.call_args.args[1] == P.single_read_cmd(32 * 512)
s.dev.read_pipe.side_effect = [b"\x00\x01" + packet[2:512], packet[512:]]
try:
    s.read_single_sector(0)
except RuntimeError:
    pass
else:
    raise AssertionError("CMD17 status must be checked")
print("PASS: corrupt CMD17 rejected before stream; framing, byte address and transport status")

from kivy.lang import Builder
from kivy.clock import Clock
from gui import MainScreen
Builder.load_file("gui.kv")
screen = MainScreen()
screen.set_emmc_preset("стандартный")
screen.set_emmc_clock("16 МГц")
standard = screen.emmc_clock
screen.set_emmc_preset("THGA")
screen.set_emmc_clock("20 МГц")
screen.set_emmc_preset("Авто")
for _ in range(3):
    Clock.tick()
assert P.DEFAULT_PRESET == "Авто"
assert screen.emmc_clock == "Авто" and screen.ids.spin_clock.disabled
assert "Авто" in screen.ids.spin_preset.values
screen.set_emmc_preset("THGA")
assert screen.emmc_clock != "Авто"
screen.set_emmc_preset("стандартный")
assert screen.emmc_clock == standard
print("PASS: auto preset GUI, disabled manual frequency and independent manual settings")
