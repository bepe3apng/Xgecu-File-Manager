"""Сервисное восстановление прошивки eMMC через транспорт нативных MMC-команд."""

import time
from typing import Callable, Literal, Optional, Protocol, Union

from .protocol import SECTOR_SIZE


MAX_FW_BLOCKS = 65535
CID_SIZE = 16
OCR_READY = 1 << 31
R1_READY_FOR_DATA = 1 << 8
R1_STATE_MASK = 0xF << 9
R1_STATE_TRAN = 4 << 9
R1_ERRORS = 0xFFFFA080

ResponseType = Literal["none", "R1", "R1b", "R2", "R3"]


class FirmwareTransport(Protocol):
    """Нативные команды MMC с уже настроенными питанием и доступом к чипу.

    command возвращает None, 32-битное слово R1/R1b/R3 или 16 байт R2
    в порядке передачи регистра, включая младший байт CID. Для R1b
    транспорт возвращает ответ команды без ожидания конца занятости DAT0.
    Каждый вызов метода данных выполняет одну MMC-команду и передаёт
    ровно объявленный объём. Транспорт проверяет ответ, сообщает ошибки
    и завершает многоблочный поток средствами хоста. Его тайм-аут
    передачи должен учитывать полный объём при 400 кГц.
    """

    def configure(self, *, bus_width: int, clock_hz: int) -> None:
        ...

    def command(
        self, opcode: int, argument: int, response: ResponseType, *, timeout: float
    ) -> Optional[Union[int, bytes]]:
        ...

    def read_blocks(
        self, opcode: int, argument: int, *, block_size: int, block_count: int
    ) -> bytes:
        ...

    def write_blocks(
        self, opcode: int, argument: int, data: bytes, *, block_size: int
    ) -> None:
        ...


def _word(opcode, response):
    if type(response) is not int or not 0 <= response <= 0xFFFFFFFF:
        raise IOError(f"CMD{opcode}: ожидалось 32-битное слово ответа")
    return response


def _r2(transport, opcode, argument):
    response = transport.command(opcode, argument, "R2", timeout=1.0)
    if not isinstance(response, bytes) or len(response) != CID_SIZE:
        raise IOError(f"CMD{opcode}: ожидалось 16 байт регистра")
    return response


def _r1(transport, opcode, argument, *, busy=False, timeout=1.0):
    kind = "R1b" if busy else "R1"
    status = _word(opcode, transport.command(opcode, argument, kind, timeout=timeout))
    if status & R1_ERRORS:
        raise IOError(f"CMD{opcode}: ошибка eMMC, R1=0x{status:08X}")
    return status


def _poll(check, timeout, phase):
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"{phase}: eMMC не готова за {timeout:g} с")
        if check(min(1.0, remaining)):
            return
        time.sleep(min(0.05, max(0, deadline - time.monotonic())))


def _wait_tran(transport, rca_arg, timeout, phase):
    def ready(reply_timeout):
        status = _r1(transport, 13, rca_arg, timeout=reply_timeout)
        return (status & (R1_STATE_MASK | R1_READY_FOR_DATA)) == (
            R1_STATE_TRAN | R1_READY_FOR_DATA
        )

    _poll(ready, timeout, phase)


def _initialize(transport, ocr_argument, rca_arg):
    transport.configure(bus_width=1, clock_hz=400_000)
    transport.command(0, 0, "none", timeout=1.0)

    def ready(reply_timeout):
        ocr = _word(1, transport.command(1, ocr_argument, "R3", timeout=reply_timeout))
        return bool(ocr & OCR_READY)

    _poll(ready, 10, "CMD1")
    _r2(transport, 2, 0)
    _r1(transport, 3, rca_arg)
    _r2(transport, 9, rca_arg)
    _r1(transport, 7, rca_arg, busy=True)
    ext_csd = transport.read_blocks(8, 0, block_size=SECTOR_SIZE, block_count=1)
    if len(ext_csd) != SECTOR_SIZE:
        raise IOError("CMD8: ожидалось 512 байт EXT_CSD")
    _r1(transport, 16, SECTOR_SIZE)


def restore_firmware(
    transport: FirmwareTransport,
    image: bytes,
    *,
    ocr_argument: int,
    release_testpoint: Callable[[], None],
    rca: int = 1,
    backup_cid: Optional[Callable[[bytes], None]] = None,
) -> bytes:
    """Стереть и восстановить FW на совместимом чипе. Вернуть исходный CID.

    Вызывающий код единолично владеет транспортом. release_testpoint
    возвращается после снятия testpoint. backup_cid, если задан, вызывается
    до входа в vendor mode. Ошибка любого этапа останавливает сценарий.
    """
    if not isinstance(image, bytes):
        raise TypeError("Образ FW должен быть передан как bytes")
    block_count, remainder = divmod(len(image), SECTOR_SIZE)
    if remainder or not 1 <= block_count <= MAX_FW_BLOCKS:
        raise ValueError("Образ FW должен содержать от 1 до 65535 полных блоков по 512 байт")
    if type(ocr_argument) is not int or not 0 <= ocr_argument <= 0xFFFFFFFF:
        raise ValueError("Аргумент CMD1 должен быть 32-битным беззнаковым числом")
    if type(rca) is not int or not 1 <= rca <= 0xFFFF:
        raise ValueError("RCA должен лежать в диапазоне 1–65535")
    if not callable(release_testpoint) or (backup_cid is not None and not callable(backup_cid)):
        raise TypeError("release_testpoint и заданный backup_cid должны быть вызываемыми")

    rca_arg = rca << 16
    _initialize(transport, ocr_argument, rca_arg)
    transport.command(7, 0, "none", timeout=1.0)
    cid = _r2(transport, 10, rca_arg)
    _r1(transport, 7, rca_arg, busy=True)
    if backup_cid is not None:
        backup_cid(cid)

    _r1(transport, 60, 0xEFAC60FC)
    _r1(transport, 60, 0xCBAD1160)
    release_testpoint()
    time.sleep(3)

    _r1(transport, 35, 0)
    _r1(transport, 36, 0)
    _r1(transport, 38, 0, busy=True)
    _wait_tran(transport, rca_arg, 180, "Стирание FW")

    _r1(transport, 16, SECTOR_SIZE)
    transport.write_blocks(25, 0, image, block_size=SECTOR_SIZE)
    _wait_tran(transport, rca_arg, 30, "Запись FW")
    readback = transport.read_blocks(18, 0, block_size=SECTOR_SIZE, block_count=block_count)
    if len(readback) != len(image):
        raise IOError(f"CMD18: получено {len(readback)} байт, ожидалось {len(image)}")
    if readback != image:
        raise IOError("CMD18: содержимое FW отличается от образа")

    _r1(transport, 28, 0xFA, busy=True)
    time.sleep(0.5)

    _initialize(transport, ocr_argument, rca_arg)
    _r1(transport, 62, 0xEFAC62EC)
    _r1(transport, 62, 0x00CCED82)
    _r1(transport, 16, CID_SIZE)
    transport.write_blocks(26, 0, cid, block_size=CID_SIZE)
    _wait_tran(transport, rca_arg, 30, "Запись CID")
    _r1(transport, 62, 0x00DECCEE)
    _r1(transport, 16, SECTOR_SIZE)
    _wait_tran(transport, rca_arg, 30, "Выход из режима восстановления CID")
    return cid
