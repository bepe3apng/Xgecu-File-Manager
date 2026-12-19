# VMX0: загрузка, completion и restart

Проверка программного транспорта 18 ноября 2026 года. USB и запись на оборудование не выполнялись. Изменения относятся к software, EXE не пересобирался.

## Маршрут и границы доказательств

Штатный SWITCH EXT_CSD[133]=1 → CMD13 ready → чтение [133] → CMD23 (280 секторов) → CMD25 0xC7810000 → CMD61 по 16 байт, всего 0x23000 байт → CMD13 ready → EXT_CSD[253]=1. Хвост контейнера не передаётся. Byte 26 записывается для диагностики и не заменяет VMX0 status 253.

В reverse/samsung_fw_research/t48_ffu_command_v3.c строки 33–41 последний CMD61 возвращает успешный ACK только после wait(0x11a), проверки ошибок, нулевого DCOUNT и cleanup. Поэтому последний успешный ACK означает завершение SDIO-потока по логике этого исходника. Это статическая проверка, не измерение физической передачи и не подтверждение совпадения установленного T48 binary с исходником. Штатный SWITCH133 и его взаимодействие с SCV3 на оборудовании ещё не проверены.

## Изменения

- vmx0_service.download отдельно сохраняет transport_completion_verified, install_status_verified, payload SHA256 и число секторов. Потерянный или неверный последний ACK оставляет stream_active=True, completion=False; автоматический повтор загрузки и recovery cycle в run_reset не выполняются.
- После успешного последнего ACK поток завершён даже при последующей ошибке ready или install status; установленный код при этом неизвестен. Неполный EXT_CSD вызывает ошибку.
- Успех [253] отмечается как install_status_success; installed_code_identity_verified остаётся False. Для возврата оригинала stock_restore_sequence_completed означает успешную загрузку stock, три restart и предусмотренные проверки регистров/RPMB. stock_restore_verified остаётся False: контрольного чтения установленного firmware нет. experimental_firmware_may_remain остаётся True после начала экспериментальной записи даже при завершённой последовательности возврата.
- ServiceSession.cycle освобождает USB также при короткой/ошибочной отправке power-off. Ошибка отправки не допускает reopen/reinit. Только OSError 121 при чтении ответа допускает прежний recovery; остальные ошибки прекращают цикл. Физическое снятие питания не измеряется.

## Выполненные проверки

Запущены через F:/XGecu_prog/venv/Scripts/python.exe из software:

- smoke_vmx0_service.py — PASS. Существующие сценарии reset/restore, геометрия, STOP, ошибки потока/установки/counter/identity; дополнительно CMD25 start failure, потеря и неверное значение последнего ACK, ready timeout, короткий EXT_CSD, нормальный power-off, короткая отправка, send OSError 121, receive OSError 121, другая ошибка чтения и пустой ответ. Только mocks, без USB.
- smoke_service.py — PASS. Регрессия native service, CID/RST_n, восстановление, STOP, транспортные ошибки и GUI на mocks; без USB.

## Что остаётся

Не подтверждены физическая загрузка firmware, completion от конкретного чипа, исполнение нового кода после restart и сохранение в NAND после отключения питания. Совпадение CID/CSD/firmware version и RPMB result не подтверждает идентичность установленного BIN или сохранность ключа. run_reset включает отдельную команду очистки key-state; это не тест сохранения прежнего ключа.

Уточнение прежнего backend-отчёта: vmx0_backend_detail.json заканчивается на PC 0x4BC7C по instruction budget; faults=0 и counter 37→0 не доказывают возврат completion waiter. В trace_vmx0_backend_detail.py submit hook не выставляет completion slot. Утверждение о полученном synthetic status=0 для этой конкретной bounded-трассы неверно; отдельная vmx0_save_completion-трасса использует другой hook с подстановкой завершённого слота. Аппаратный completion не доказан ни одной из этих моделей.
