"""Safe HS startup ordering and failures; no USB access."""
from unittest.mock import patch
from modes.emmc.session import EmmcSession
from modes.emmc import protocol as P


class Device:
    def __init__(self, fault=None, rev=7):
        self.commands = []
        self.pending = b""
        self.ext = bytearray(512)
        self.ext[192], self.ext[196] = rev, 3
        self.ext[212:216] = (4096).to_bytes(4, "little")
        if fault == "capability":
            self.ext[196] = 1  # 26 MHz only cannot support nominal 30 MHz.
        self.fault = fault
        self.packet = b""

    def set_command_timeout(self, value):
        pass

    def write_pipe(self, endpoint, command):
        self.commands.append(command)
        self.pending = command
        if command == P.switch_byte_cmd(185, 1) and self.fault != "readback":
            self.ext[185] = 1
        if command == bytes.fromhex("0848000200000000"):
            self.packet = bytes(8) + bytes(self.ext)
        return len(command)

    def read_pipe(self, endpoint, size):
        if endpoint == P.EP_BULK_IN:
            result, self.packet = self.packet[:size], self.packet[size:]
            return result
        if self.pending == P.switch_byte_cmd(185, 1):
            return bytes([0x27, 1 if self.fault == "switch" else 0]) + bytes(6)
        if self.pending[0] == 5:
            return b"\x07\x00" + bytes(30)
        if self.pending[0] == 6:
            return b"\x06\x00" + bytes(22)
        if self.pending[0] == 0x21:
            return b"\x21\x00" + bytes(6)
        return bytes(size)


def run(rev, width, fault=None, clock=30):
    with patch("modes.emmc.session.XGecuT48", return_value=Device(fault, rev)), patch("modes.emmc.session.time.sleep"):
        session = EmmcSession(lambda _: None, clock_mhz=clock, legacy_30=False, preset="THGA")
        session.init_hw(True, width)
        try:
            session.wake_registers(width)
        except RuntimeError:
            assert fault
            assert bytes.fromhex(P.wake_csd_cmd(width, 30)) not in session.dev.commands
        else:
            assert fault is None
            commands = session.dev.commands
            assert bytes.fromhex(P.bus_mode_cmd(width, 8)) in commands
            assert bytes.fromhex(P.wake_cid_cmd(width, 8)) in commands
            if clock == 30:
                switch = commands.index(P.switch_byte_cmd(185, 1))
                csd = commands.index(bytes.fromhex(P.wake_csd_cmd(width, 30)))
                assert switch < csd
                assert commands[switch - 1] == bytes.fromhex("0848000200000000")
                assert commands[switch + 1] == bytes.fromhex("0848000200000000")
            else:
                assert P.switch_byte_cmd(185, 1) not in commands


for rev in (5, 7):  # EXT_CSD revisions for eMMC 4.4 and 5.0.
    for width in ("1-bit", "4-bit"):
        run(rev, width)
        run(rev, width, clock=8)
        for fault in ("capability", "switch", "readback"):
            run(rev, width, fault)
print("PASS: eMMC 4.4/5.0 safe HS order, 8 MHz unchanged, capability/SWITCH/readback failures; no USB")
