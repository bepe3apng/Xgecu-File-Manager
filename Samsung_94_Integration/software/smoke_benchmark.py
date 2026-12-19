"""Offline benchmark tests. Never opens USB."""
from unittest.mock import patch, Mock
from modes.emmc import benchmark as B
from modes.emmc import protocol as P

class Session:
    instances = []
    short = False
    timeout = False
    stop = None

    def __init__(self, log):
        self.writes = []
        self.closed = False
        self.instances.append(self)

    def open(self):
        return True

    def init_hw(self, *args):
        pass

    def wake_registers(self, *args):
        ecsd = bytearray(512)
        ecsd[212:216] = (96 * P.CHUNK_SECTORS).to_bytes(4, "little")
        return b"cid", b"csd", ecsd

    def select_partition(self, part):
        assert part == "USER"

    def start_read(self, lba, count):
        pass

    def iter_read_chunks(self, count):
        for _ in range(count):
            yield bytes(1 if self.short else P.CHUNK_BYTES)

    def start_write(self, lba, count, bus):
        self.writes.append([lba, count, 0])

    def send_write_chunk(self, index, lba, data):
        assert len(data) == P.CHUNK_BYTES
        self.writes[-1][2] += 1
        if self.stop:
            self.stop[0] = True

    def wait_write_complete(self):
        assert self.writes[-1][1] == self.writes[-1][2]
        return not self.timeout

    def close(self):
        self.closed = True

with patch.object(B, "EmmcSession", Session), patch.object(B, "_erase_before_write", return_value=True) as erase:
    samples = []
    assert B.run_benchmark(print, True, "4-bit", "read", lambda *s: samples.append(s), lambda: False)
    assert samples[-1][2] == 100 and len(samples) == 2
    erase.assert_not_called()
    assert Session.instances[-1].closed

    assert B.run_benchmark(print, True, "4-bit", "write", lambda *s: None, lambda: False)
    assert Session.instances[-1].writes == [[0, 64, 64], [64 * P.CHUNK_SECTORS, 32, 32]]
    erase.assert_called_once()

    erase.return_value = False
    assert not B.run_benchmark(print, True, "4-bit", "write", lambda *s: None, lambda: False)
    assert not Session.instances[-1].writes
    erase.return_value = True

    Session.stop = [False]
    assert not B.run_benchmark(print, True, "4-bit", "write", lambda *s: None, lambda: Session.stop[0])
    assert len(Session.instances[-1].writes) == 1
    assert Session.instances[-1].writes[0][2] == 64
    Session.stop = None

    for field, kind in (("short", "read"), ("timeout", "write")):
        setattr(Session, field, True)
        try:
            B.run_benchmark(print, True, "4-bit", kind, lambda *s: None, lambda: False)
        except RuntimeError:
            assert Session.instances[-1].closed
        else:
            raise AssertionError("Expected I/O failure")
        setattr(Session, field, False)
print("PASS: benchmark coverage, erase failure, bounded STOP, short read, write timeout, cleanup")

from gui import FlasherApp
from kivy.clock import Clock
app = FlasherApp()
screen = app.build()
screen.switch_emmc_tab("sub_tests")
Clock.tick()
assert screen.ids.emmc_sub_tabs.current == "sub_tests"
graph = screen.ids.test_graph
graph.samples = [(0, 0), (1, 5), (2, 3)]
graph.redraw()
with patch("tkinter.Tk") as dialog, patch("tkinter.messagebox.askyesno", return_value=False) as confirm, patch.object(screen.orchestrator, "run_task") as run:
    screen.start_benchmark()
    run.assert_not_called()
    assert confirm.call_args.kwargs["default"] == "no"
    assert "ВСЕ ДАННЫЕ" in confirm.call_args.args[1]
    dialog.return_value.destroy.assert_called_once()
print("PASS: tests tab, graph canvas, declined confirmation starts no operation")
