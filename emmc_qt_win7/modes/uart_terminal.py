"""Обмен с прошивкой Uart5 через WinUSB."""
import struct
from queue import Empty

from .t48_capabilities import TRANSPORT_QUERY, UART5, transport_signature

INFO, OPEN, READ, SEND, CLOSE = range(5)
CLOSED = 21

# Nominal APB1 clock from the T48 startup path with an 8 MHz HSE.
UART_CLOCK_HZ = 120_000_000
BAUD_RATES = (9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600)
FRAME_CODES = {
    "8N1": 0, "8E1": 6, "8O1": 7, "7E1": 2, "7O1": 3,
    "8N2": 8, "8E2": 14, "8O2": 15, "7E2": 10, "7O2": 11,
}


def baud_divider(baud):
    if baud not in BAUD_RATES:
        raise ValueError("Неподдерживаемая скорость UART4")
    return (UART_CLOCK_HZ + baud // 2) // baud


class UARTExchangeError(RuntimeError):
    """Ответ на команду USB потерян или не прошёл проверку."""


def _request(device, op, *, divider=0, frame_code=0, data=b""):
    packet = bytearray(32)
    packet[:4] = b"\x27\x3aCS"
    struct.pack_into("<HH", packet, 4, divider, frame_code)
    packet[9] = op
    packet[10] = len(data)
    packet[12:16] = b"UART"
    packet[16:16 + len(data)] = data
    return _usb_request(device, bytes(packet))


def _usb_request(device, packet):
    try:
        if device.write_pipe(1, packet) != len(packet):
            raise RuntimeError("Неполный USB-запрос")
        answer = device.read_pipe(0x81, 8)
    except (OSError, RuntimeError) as exc:
        raise UARTExchangeError(f"Ошибка USB: {exc}") from exc
    if len(answer) != 8 or answer[0] != 0x27:
        raise UARTExchangeError("Некорректный ответ T48")
    return answer


def _check(answer):
    code = answer[1]
    if code:
        message = {
            6: "Неверные параметры UART",
            7: "T48 или выводы UART заняты",
            18: f"Тайм-аут TX. Подтверждено байт в последнем пакете: {answer[2]}",
            CLOSED: "Сессия UART закрыта прошивкой",
        }.get(code, f"Ошибка UART ({code})")
        raise RuntimeError(message)


def _close_uart(device):
    answer = _request(device, CLOSE)
    if answer[1] != CLOSED:
        _check(answer)


def _exchange(device, outbound, stop, on_receive, on_send):
    pending = b""
    while not stop.is_set():
        if not pending:
            try:
                pending = outbound.get_nowait()
            except Empty:
                pass
        if pending:
            chunk, pending = pending[:16], pending[16:]
            answer = _request(device, SEND, data=chunk)
            sent = answer[2]
            if sent > len(chunk):
                raise RuntimeError("Некорректный счётчик TX от T48")
            if sent:
                on_send(chunk[:sent])
            _check(answer)
            if sent != len(chunk):
                raise RuntimeError("T48 подтвердил неполную передачу")
            if stop.is_set():
                break
        answer = _request(device, READ)
        _check(answer)
        count, flags = answer[2:4]
        if count > 4 or flags & ~31:
            raise RuntimeError("Некорректный статус RX от T48")
        if count or flags:
            on_receive(answer[4:4 + count], flags)
        if not pending and count < 4 and outbound.empty():
            stop.wait(0.005)


def run_terminal(divider, outbound, stop, on_open, on_receive, on_send, device_factory=None, *, frame="8N1"):
    """Владелец USB-дескрипторов выполняет полную сессию в рабочем потоке."""
    if not 16 <= divider <= 65535:
        raise ValueError("BRR должен быть в диапазоне 16–65535")
    if frame not in FRAME_CODES:
        raise ValueError("Неподдерживаемый формат UART4")
    frame_code = FRAME_CODES[frame]
    if stop.is_set():
        return
    if device_factory is None:
        from t48_usb import XGecuT48
        device_factory = XGecuT48
    device = device_factory()
    try:
        if not device.open(exclusive=True):
            raise RuntimeError("T48 недоступен или занят другой программой")
        if stop.is_set():
            return
        if transport_signature(_usb_request(device, TRANSPORT_QUERY)) != UART5:
            raise RuntimeError("Для терминала UART4 требуется прошивка T48 Uart5 (ответ URT5)")
        if stop.is_set():
            return
        if frame_code:
            info = _request(device, INFO)
            if info[1:8] != b"\0\x01\0URT5":
                raise RuntimeError("Для выбранного формата требуется Uart5 с настройкой кадра")
        if stop.is_set():
            return

        close_required = True
        try:
            answer = _request(device, OPEN, divider=divider, frame_code=frame_code)
            close_required = answer[1] == 0
            _check(answer)
            if not stop.is_set():
                on_open()
                _exchange(device, outbound, stop, on_receive, on_send)
        except Exception as exc:
            if close_required:
                try:
                    _close_uart(device)
                except (OSError, RuntimeError) as close_error:
                    raise RuntimeError(
                        f"{exc}. Закрытие UART не подтверждено: {close_error}"
                    ) from exc
                # Ответ без номера команды мог остаться от предыдущего запроса.
                if isinstance(exc, UARTExchangeError):
                    raise RuntimeError(f"{exc}. Закрытие UART не подтверждено") from exc
            raise
        else:
            try:
                _close_uart(device)
            except UARTExchangeError as exc:
                raise RuntimeError(f"Закрытие UART не подтверждено: {exc}") from exc
    finally:
        device.close()
