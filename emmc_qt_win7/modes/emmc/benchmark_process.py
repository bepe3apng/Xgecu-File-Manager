"""Run the read benchmark away from the Qt interpreter."""
import multiprocessing

from modes.emmc import autoconfig, protocol as P
from modes.emmc.benchmark import run_benchmark


def _read_worker(output, stop_reader, voltage, bus, settings, remembered):
    def stop_requested():
        # The parent requests STOP by closing its end. This also covers parent exit.
        try:
            return stop_reader.poll(0)
        except (EOFError, BrokenPipeError):
            return True

    class Reporter:
        def __call__(self, message):
            output.send(("log", message))

        def phase(self, name):
            output.send(("phase", name))

    def sample(elapsed, speed, percent):
        output.send(("sample", (elapsed, speed, percent)))

    P.DEFAULT_PRESET, P.DEFAULT_CLOCK_MHZ, P.DEFAULT_LEGACY_30 = settings
    if remembered is not None:
        autoconfig.remember(voltage, bus, remembered)
    with output, stop_reader:
        try:
            # STOP is checked between USB exchanges. Aborting a WinUSB read can
            # leave the T48 sending the remainder of the announced batch.
            result = False
            if not stop_requested():
                result = run_benchmark(Reporter(), voltage, bus, "read", sample,
                                       stop_requested)
            if not result:
                output.send(("log", "[!] Тест чтения остановлен."))
            selection = autoconfig.remembered(voltage, bus) if settings[0] == "Авто" else None
            output.send(("result", (result, selection)))
        except Exception as error:
            output.send(("error", str(error)))


def run_read_benchmark(log, voltage, bus, settings, sample, stop_event):
    """Forward samples while holding the orchestrator's operation slot."""
    if stop_event.is_set():
        log("[!] Тест чтения остановлен.")
        return False

    context = multiprocessing.get_context("spawn")
    stop_reader, stop_writer = context.Pipe(duplex=False)
    reader, writer = context.Pipe(duplex=False)
    remembered = autoconfig.remembered(voltage, bus) if settings[0] == "Авто" else None
    process = context.Process(target=_read_worker, name="T48 read benchmark",
                              args=(writer, stop_reader, voltage, bus, settings, remembered))
    result = error = None
    handlers = {"log": log, "phase": getattr(log, "phase", None),
                "sample": lambda values: sample(*values)}
    with reader, writer, stop_reader, stop_writer:
        try:
            process.start()
        except BaseException:
            if process.pid is not None:
                stop_writer.close()
                reader.close()
                process.join()
            process.close()
            raise

        writer.close()
        stop_reader.close()
        try:
            while True:
                if stop_event.is_set():
                    stop_writer.close()
                try:
                    if not reader.poll(0.05):
                        if not process.is_alive():
                            break
                        continue
                    event, value = reader.recv()
                except (EOFError, BrokenPipeError):
                    # Windows can report the closed writer from poll() itself.
                    break
                if event == "result":
                    result = value
                elif event == "error":
                    error = value
                else:
                    handler = handlers[event]
                    if handler is not None:
                        handler(value)
        finally:
            # A failure forwarding an event must not leave a USB worker running.
            stop_writer.close()
            reader.close()
            process.join()
            exit_code = process.exitcode
            process.close()

    if exit_code != 0 or (result is None and error is None):
        raise RuntimeError(f"Процесс теста чтения завершился без результата (код {exit_code})")
    if error is not None:
        raise RuntimeError(error)
    completed, selection = result
    if selection is not None:
        autoconfig.remember(voltage, bus, selection)
    return completed
