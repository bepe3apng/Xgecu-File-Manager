# VMX0: границы CMD25, CID и RPMB

## Текущий вывод

Для VMX0 по имеющимся офлайн-трассам подтверждены вход в режим, validator, install/status и startup recovery. Полного физического маршрута CMD25/NAND, CID write или RPMB backend нет.

Сохранённые отчёты `legacy_cmd26_evidence.json` и `legacy_cid_real_helpers.json` относятся к шести VNC0/legacy payloads. Их handler `0xbd3a`, helpers `0x1446c/0x14474/0x14558/0x9d12/0x23004`, CRC7 и register writer нельзя считать VMX0-кодом.

## CMD25 и completion

VMX0 install completion исполняется офлайн до эпилога:

- успешный case: 15 storage steps, status 1, save selector 6;
- при сбое на шаге N: status 3, выполняется только N+1 storage calls, затем эпилог;
- storage helpers, allocator, address translation, MMIO и completion заменены синтетическими моделями.

Это показывает порядок обработки ошибок и факт вызова install-цепочки. Он не доказывает, что конкретный storage helper формирует CMD25, что поток данных принят eMMC и что NAND завершил программирование.

## CID

В VMX0-трассах нет подтверждённого CID dispatcher/write path. Наличие отдельного CID-маршрута в EasyJTAG сообщениях или в legacy/VNC helper-отчётах не связывает его с VMX0 payload.

Статус VMX0 CID: blocked; hardware readback/write не выполнялись.

## RPMB/key flag

В `vmx0_key_flag.json` подтверждена только логика состояния:

- command `0x0FAC0051): flag становится 1, counter устанавливается в 0, save selector 2;
- command `0x0FAC0050): flag становится 0, counter остаётся 0, save selector 2;
- чтение возвращает результат 7;
- key material erased: false.

Обе команды останавливаются до save backend. Поэтому результат 7 означает логическое отсутствие ключа в текущем контексте, но не физическое стирание ключа, не сброс RPMB write counter и не запись в NAND.

## Persistence

VMX0 save/recovery офлайн связывает synthetic save buffers, metadata/counter и startup selection. Это полезно для state machine:

`save -> metadata -> restart -> select copy -> reload`.

Но все NAND reads/submits и physical mapping подменены. `persistence_verified=false` сохраняется.

## Практический статус

| Область | Статус |
|---|---|
| CMD6 index 133 / VMX0 mode | offline verified |
| payload checksum/validator | offline verified |
| install call order/status | offline verified |
| CMD8 staged status | offline verified |
| startup recovery logic | offline synthetic |
| physical CMD25/NAND completion | not verified |
| CID write/readback | not recovered for VMX0 |
| RPMB backend | not recovered |
| key/counter physical persistence | not verified |

Аппаратный запуск EasyJTAG, USB/eMMC запись и T48 операции не выполнялись.
