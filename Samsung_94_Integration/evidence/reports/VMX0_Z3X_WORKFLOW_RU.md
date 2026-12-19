# VMX0: трасса workflow EasyJTAG/Z3X

## Результат

По доступным установленным EasyJTAG-файлам и офлайн-исполнению исходных VMX0-инструкций восстановлен следующий маршрут:

`CMD6(index=133)` → переход в VMX0 download mode → приём payload 140 КиБ → checksum/validator → серия storage/install-вызовов → запись статуса → CMD8 status → restart → выбор и загрузка служебной копии.

Это отдельная ветка VMX0. Она не сводится к стандартному FFU5 или старому Z3X Signed Firmware/eMMC 4.x маршруту.

## 1. Вход в режим

Отчёт: `vmx0_cmd6_entry.json`.

- Обработчик CMD6: `0x5bbe4`.
- Dispatcher: `0x41cba`.
- Аргумент VMX0: `0x03850100`.
- Извлечённый index: `133 (0x85)`.
- При успешном case достигается mode handler `0x41ab2`, устанавливается mode byte `1`, download handler становится активным.
- Контрольный аргумент `0x031e0100` не проходит этот dispatcher.
- В исходном SCV3-источнике стандартный index 30 допускается, но index 133 отвергается; это отдельный VMX0 case.

Граница: EXT_CSD, готовность устройства и transfer state в трассе синтетические; до физического R1 completion и USB/T48 обмена исполнение не доводилось.

## 2. Выбор режима и callback-маршрутизация

Отчёт: `vmx0_ffu_entry.json`.

Для supported=1 и перехода mode 0 → 1:

- принимается requested mode 1;
- callback-и чтения/записи устанавливаются на `0x410c3` и `0x410a1`;
- маршруты `0xc7810000` и `0x10000` попадают в validator `0x44a6e`;
- служебный маршрут `0xffff) уходит в `0x40c00);
- задействуются capacity helpers `0x5b1ec) и `0x5adfc).

Переход mode 1 → 0 разрешён через callbacks `0x40e29)/`0x40c01). Повторный запрос уже активного mode 1 не переинициализирует обработчик. Неподдерживаемый режим отклоняется.

Это показывает наличие отдельного mode state machine, а не просто другого имени файла.

## 3. Приём и проверка payload

Отчёт: `vmx0_download_validator.json`.

- Validator: `0x44a6e).
- Checksum loop: `0x44b02..0x44b20).
- Полезная длина: `143360) байт = 140 КиБ.
- Приём разбит на 5 чанков по `28672) байт.
- Сохранение промежуточных чанков вызывается с selector `1) и offsets `0, 4, 8, 12, 16).
- Командная маска: `0xff810000).
- Команда сравнения: `0xc7810000).

Оригинальный payload и gate patch проходят validator. Изменение данных или checksum отклоняется на ошибке 2; неправильная magic также отклоняется. Это подтверждает защиту целостности до install.

Граница: host receive/ready helper подменены, промежуточный storage helper `0x446de) заглушен; финальная установка и физическая запись не выполнялись.

## 4. Install и статус

Отчёт: `vmx0_install.json`.

Точка входа install: `0x44b58). Setter статуса: `0x41aa8).

Успешная синтетическая последовательность содержит 15 storage events:

1. подготовка двух служебных областей через `0x4433c) и `0x4416c);
2. конфигурационный вызов `0x444e8(0, 280, 2, 0));
3. повторяемый цикл `0x4445c(1, 0x20000000, 0x7e754, 4)) и `0x443d0(0, 0x20000000, 4, 0x7e754));
4. финальные вызовы `0x442a0) и `0x441fa) с теми же адресом/длиной.

При первом сбое install выставляется status 3 и прекращает последующие storage calls. Успешный путь выставляет status 1. Таким образом, validation, install и completion являются отдельными этапами.

Граница: адреса, allocator, translation, MMIO и storage completion — синтетические; это не доказательство CMD25/NAND persistence.

## 5. CMD8 как канал статуса

Отчёт: `vmx0_cmd8_status.json`.

- Обработчик CMD8: `0x5bc66).
- Staging buffer: `0x200a0000).
- При разрешённом состоянии копируются 512 байт из `0x70020) в staging buffer.
- Для статусов 0, 1 и 3 передаётся status byte; при blocked-состоянии copy не выполняется, staging status становится 204.
- После подготовки вызывается status setter `0x41aa8).

Следовательно, CMD8 в VMX0 используется как readback состояния install/health, а не как самостоятельное подтверждение физической записи. Трасса остановлена до фактической передачи ответа хосту и его readback.

## 6. Restart и startup recovery

Отчёты: `vmx0_startup_recovery.json`, `vmx0_save_recover.json`.

Startup entry: `0x5d0f0).

- Служебные данные читаются из двух блоков/двух lanes, затем выбирается копия по metadata/counter.
- Выбранная служебная копия загружается в RAM по адресу `0x60000).
- При свежем состоянии выбирается copy 3 и counter 0.
- Более старая copy с counter 37 игнорируется, если доступна более новая copy.
- Для отсутствующих копий fallback всё ещё может вернуть выбранную доступную копию.
- Invalid marker и отсутствие читаемой копии приводят к reject через `0x5d1b7) и `0x5d1ff).

В отдельной save/recover-трассе generation 99 и counter 37 восстанавливаются в свежем контексте как counter 0. Это подтверждает связность модели save → restart → recovery и правило выбора по metadata/counter.

Граница: все reads/NAND submit/address translation заменены синтетическими моделями. Реальная persistence, torn writes и survival ключа не подтверждены.

## 7. Все 13 VMX0-кандидатов

Все перечисленные файлы имеют точное SHA256-соответствие установленным файлам EasyJTAG и общий префикс `0040070081010400). Различаются адресные поля заголовка и размер 143376 или 143392 байт.

| ID | Файл EasyJTAG | Размер |
|---|---|---:|
| 004 | KLM8G1GEAC-B031_M8G1GC_VMX0_BABAK_NURI_230592CD.bin | 143376 |
| 017 | KLMAG2GEAC-B001.bin | 143392 |
| 018 | KLMAG2GEAC-B001_3102A8B2.bin | 143376 |
| 019 | KLMAG2GEAC-B031_MAG2GC_VMX0_BABAK_NURI_F616E9A3.bin | 143376 |
| 026 | KLMAG4FEAB-B002.bin | 143392 |
| 034 | KLMBG4GEAC-B001.bin | 143392 |
| 035 | KLMBG4GEAC-B031_MBG4GC_VMX0_BABAK_NURI_421F4259.bin | 143376 |
| 058 | KMK5W000VM-B312.bin | 143392 |
| 069 | KMN5W000ZM-B207.bin | 143392 |
| 070 | KMN9W000RM-B203.bin | 143392 |
| 079 | KMQNW000SM-B316_QNW00M_VMX0_BABAK_NURI_C30470F3.bin | 143376 |
| 084 | KMRNW0001M-B503_RNW00M_VMX0.bin | 143376 |
| 086 | KMV3W000LM-B310.bin | 143392 |

Размеры согласуются с общей схемой: 16 байт заголовочного/служебного отличия плюс 140 КиБ payload либо близкая VMX0 упаковка. Для 086 полный офлайн маршрут исполнен на исходном SHA256 `76abb4078f23b7675c843942ad321925a668eecb420bbc59b7874932affcbfcc). Для остальных 12 подтверждены принадлежность к установленной базе и общий VMX0 формат, но отдельная исполненная трасса их внутренних адресов не проводилась.

## Итог и границы

Подтверждённый офлайн workflow VMX0:

`CMD6/133` → mode 1 → validator/checksum → 5 chunk saves → install storage sequence → status setter → CMD8 status → restart/recovery.

Не подтверждено:

- физический CMD25 streaming и completion;
- реальная NAND persistence;
- совместимость каждого payload с конкретным eMMC;
- CID write path;
- RPMB key/counter backend и его persistence;
- survival ключа после power cycle.

Аппаратные операции и запуск EasyJTAG не выполнялись.
