"""Sequential User Area throughput tests; no image files or skipped fill blocks."""
import ctypes
import os
import time
from contextlib import contextmanager, nullcontext
from ctypes import wintypes

from modes.emmc import protocol as P
from modes.emmc.session import EmmcSession
from modes.emmc.operations import _erase_before_write


@contextmanager
def _read_thread_priority(log):
    if os.name != "nt":
        yield
        return

    kernel = ctypes.WinDLL("kernel32")
    kernel.GetCurrentThread.argtypes = []
    kernel.GetCurrentThread.restype = wintypes.HANDLE
    kernel.GetThreadPriority.argtypes = [wintypes.HANDLE]
    kernel.GetThreadPriority.restype = ctypes.c_int
    kernel.SetThreadPriority.argtypes = [wintypes.HANDLE, ctypes.c_int]
    kernel.SetThreadPriority.restype = wintypes.BOOL

    above_normal = 1  # THREAD_PRIORITY_ABOVE_NORMAL
    error_return = 0x7fffffff  # THREAD_PRIORITY_ERROR_RETURN
    thread = kernel.GetCurrentThread()
    original = kernel.GetThreadPriority(thread)
    changed = False
    if original == error_return:
        log("[!] Не удалось узнать приоритет потока. Тест продолжится с текущим приоритетом.")
    elif original < above_normal:
        changed = bool(kernel.SetThreadPriority(thread, above_normal))
        if not changed:
            log("[!] Не удалось повысить приоритет потока. Тест продолжится с текущим приоритетом.")

    try:
        yield
    finally:
        if changed and not kernel.SetThreadPriority(thread, original):
            log("[!] Не удалось восстановить прежний приоритет потока теста.")


def run_benchmark(log, is_18v, bus_width, kind, sample, abort_check):
    if kind not in ("read", "write"):
        raise ValueError("Unknown benchmark")
    priority = _read_thread_priority(log) if kind == "read" else nullcontext()
    with priority:
        return _run_benchmark(log, is_18v, bus_width, kind, sample, abort_check)


def _run_benchmark(log, is_18v, bus_width, kind, sample, abort_check):
    session = EmmcSession(log)
    if not session.open():
        raise RuntimeError("T48 недоступен")
    try:
        session.init_hw(is_18v, bus_width)
        _, csd_raw, ecsd = session.wake_registers(bus_width)
        from .registers import user_sector_count
        sectors = user_sector_count(ecsd, csd_raw)
        if sectors <= 0 or sectors % P.CHUNK_SECTORS:
            raise ValueError("Некорректная геометрия User Area")
        if abort_check():
            return False
        session.select_partition("USER")
        if kind == "write":
            erased = 0xFF if ecsd[181] & 1 else 0x00
            if not _erase_before_write(session, log, "USER", 0, sectors - 1,
                                       abort_check, erased):
                return False
        phase = getattr(log, "phase", None)
        if phase:
            phase("чтения" if kind == "read" else "записи")
        # Generated once, outside measured I/O; every byte is transferred.
        pattern = os.urandom(P.CHUNK_BYTES) if kind == "write" else None
        total = sectors * P.SECTOR_SIZE
        done = reported_bytes = 0
        started = last_sample = time.perf_counter()
        for lba in range(0, sectors, P.SYNC_EVERY_CHUNKS * P.CHUNK_SECTORS):
            if abort_check():
                if kind == "write":
                    log("[!] Тест остановлен. Выполненные изменения не отменены.")
                return False
            count = min(P.SYNC_EVERY_CHUNKS, (sectors - lba) // P.CHUNK_SECTORS)
            if kind == "read":
                session.start_read(lba, count)
                if session.count_read_chunks(count) != count:
                    raise RuntimeError("Неполный поток чтения")
            else:
                session.start_write(lba, count, bus_width)
                for index in range(count):
                    session.send_write_chunk(index, lba + index * P.CHUNK_SECTORS, pattern)
                if not session.wait_write_complete():
                    raise RuntimeError("Тайм-аут завершения записи")
            now = time.perf_counter()
            done += count * P.CHUNK_BYTES
            interval = now - last_sample
            # Aggregate transferred bytes before posting a graph and progress update.
            if interval >= 0.2 or done == total:
                speed = (done - reported_bytes) / max(interval, 1e-9) / (1024 * 1024)
                sample(now - started, speed, done * 100.0 / total)
                last_sample = now
                reported_bytes = done
        if abort_check():
            if kind == "write":
                log("[!] Тест остановлен.")
            return False
        elapsed = max(time.perf_counter() - started, 1e-9)
        log(f"[+] Тест завершён: {done / (1024 * 1024):.2f} МиБ, "
            f"{elapsed:.2f} с, средняя {done / elapsed / (1024 * 1024):.2f} МиБ/с.")
        if kind == "write":
            log("[*] Это тест скорости записи; проверка сохранённых данных не выполнялась.")
        return True
    finally:
        session.close()
