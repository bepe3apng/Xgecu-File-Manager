# Z3X: CID unlock, CRC и уточнение Service Mode

Исследование офлайн. Созданы только новые файлы внутри Samsung_94_Integration. Установленный Z3X и архивные секции не изменялись, EXE/DLL не запускались, аппаратных операций не было.

## Новый результат для CID

Из Repair entry 0x885f32 статический CFG достигает строки New CID по 0x88a4a1. Это устраняет прежнюю ошибку декодирования от произвольного offset 0x88a420. Сравниваются четыре слова текущего CID context+0x48..0x54 с желаемым context+0x5b0..0x5bc. Сама строка New CID обслуживает логирование, а не доказывает отправку.

Далее исходный код Repair вызывает 0x7dd790 по 0x88ab5c. Этот helper преобразует четыре слова desired CID в 16-байтовый буфер и вызывает 0x7dd8d4.

Исходные инструкции 0x7dd8d4:
1. CRC helper 0x987d44 обрабатывает первые 15 байт.
2. Последний байт заменяется на (CRC7 << 1) | 1.
3. По 0x7dd924 вызывается command helper 0x7dd080 с CMD62 и аргументом 0xefac62ec.
4. Если вернулся 0, по 0x7dd958 вызывается CMD62 с аргументом 0x00cced82.
5. Если вернулся 0, формируется CMD26, argument=0, data length=16, block count=1, direction=2; transport вызван по 0x7dd9c3 через vtable+0x44.
6. После нулевого результата transport вызывается 0x7db542 с бюджетом 0x258 для CMD13 status polling.

Аргументы CMD62 совпадают с ранее исследованным unlock019. Это независимое статическое подтверждение применяемой host-последовательности. Оно не доказывает прохождение firmware019 от reset, положительный controller completion или поддержку всех 94 образов.

## Динамическая проверка без подстановки успеха

z3x_cid_command_boundary.json: исходный x86-код преобразовал четыре CID, затем остановился перед CRC helper. Диагностический вход, подготовлены объект/context/stack.

z3x_cid_crc_transport_boundary.json: загружены SHA-проверенные оригинальные text.bin и rdata.bin; исполнены настоящий CRC helper и command wrapper. Четыре сценария по 556 code-hook событий дошли до инструкции call edx по 0x7dd0e6 и остановлены ПЕРЕД ней. Transport не исполнялся и не подменялся.

Для CID 000102030405060708090a0b0c0d0e0f:
- после преобразования слов: 03020100070605040b0a09080f0e0d0c;
- после CRC/end bit: 03020100070605040b0a09080f0e0d11;
- descriptor первого transport: command=62, argument=0xefac62ec, data pointer отсутствует.

Независимый побитовый CRC7 с полиномом 0x09 совпал с оригинальной табличной реализацией для всех четырёх входов: CRC/end byte 0x11, 0x79, 0x01, 0xff. Последующие CMD62/CMD26 в этой эмуляции не исполнялись: их наличие и проверки результата подтверждены только статически.

## Что на самом деле означает найденный Service Mode

z3x_samsung_service_cfg.json восстанавливает кандидаты функций 0x8611aa и 0x86521c: 1329 и 1321 инструкции, обе достигают соответствующих строк Service Mode; decode failures, перекрывающихся инструкций и выходящих ветвей в этих двух CFG нет.

Обе функции вызывают 0x7e0b2e:
- flags=5, пароль из четырёх байтов 01 02 03 04;
- затем flags=8 без пароля;
- позже flags=2 с паролем.

0x7e0b2e формирует CMD42 (0x2a), а не vendor CMD62. Перед ним 0x7db61c задаёт длину через CMD16, после — CMD13 polling, затем CMD16 с длиной 512. При flags&8 передаётся один байт; иначе flags, длина пароля и пароль.

Флаги соответствуют стандартным CMD42 SET_PWD|LOCK, ERASE и CLR_PWD. Строка eMMC Format Done также относится к этой ветке. Нельзя принимать эти строки за доказательство Samsung vendor service entry или RPMB key reset. Вариант 0x8611aa допускает код -105 в ряде проверок; вариант 0x86521c проверяет строго ноль. Это поведение host, не свидетельство успешного устройства.

## Восстановленный status helper

0x7db542 формирует CMD13 с argument=context word+0x258 << 16. Ответ проверяется по READY_FOR_DATA (0x100), CURRENT_STATE (mask 0x1e00, исключается 0xe00), error mask 0xfdf94080 и CARD_IS_LOCKED (0x01000000). Есть конечный счётчик повторов и вызов helper с аргументом 10; единицы задержки без анализа callee не установлены.

Восстановлен host-критерий завершения. Это не источник реального положительного статуса в эмуляции firmware.

## Воспроизводимые артефакты и границы

- z3x_samsung_service_cfg.py/json — ветвления до строк и CID Repair.
- z3x_service_command_cfg.py/json — CMD42 helper и CMD13 polling, 195 инструкций.
- z3x_cid_vendor_cfg.py/json — CID serialization, unlock/CMD26 helper, generic command wrapper и CRC helper: 269 инструкций без decode failures, выходящих ветвей или оставшихся узлов.
- z3x_cid_command_boundary.py/json — диагностический тест сериализации.
- z3x_cid_crc_transport_boundary.py/json — оригинальный CRC и подготовка первого transport; проверяются SHA text/rdata, parent script и текущего script.

Источник text.bin SHA256 dc3070591711f4786ff4d17191dea23ed7fed782632bcacec7f02437b128a51b.
Источник rdata.bin SHA256 7f89803e23c283a7da264ab18af3712d2cef73f4aadcbdf4ae6d5059382dada9.

Остаются неизвестны конкретная реализация transport vtable+0x44 и runtime-выбор объекта, полная инициализация чипа, реальный controller/NAND completion и independent cold read. Samsung RPMB reset этим исследованием не установлен. Для всех 94 hardware_enabled=False и persistence_verified=False. Реестр и EXE не пересобирались.
