# VMX0: дальнейший анализ CID и RPMB

## Вывод

Да, VMX0 можно доанализировать дальше. По исходным VMX0 payload уже найден native маршрут для двух связанных операций: CID unlock/state path и RPMB/key-counter reset command path.

Для 086 / KMV3W000LM-B310 офлайн-трасса доходит до внутренних setter/backend entry points. Она не доходит до реальной CMD26, NAND/RPMB completion или persistence.

## CID

В cid_routes.json и cid_unlock_trace.json присутствуют все 13 VMX0-файлов: 004, 017, 018, 019, 026, 034, 035, 058, 069, 070, 079, 084, 086.

У каждого найден отдельный cid_unlock literal и xref. Основные пары:

| ID | CID unlock literal | Xref |
|---|---:|---:|
| 004 | 0x20ea4 | 0x20afc |
| 017 | 0x20a94 | 0x207f6 |
| 018 | 0x20a98 | 0x207fa |
| 019 | 0x20ae0 | 0x20918 |
| 026 | 0x20a94 | 0x207f8 |
| 034 | 0x20ad4 | 0x2090c |
| 035 | 0x20eb0 | 0x20b08 |
| 058 | 0x20ab4 | 0x206ba / 0x209d2 |
| 069 | 0x20ab4 | 0x206ba / 0x209d2 |
| 070 | 0x20b08 | 0x20926 |
| 079 | 0x20a94 | 0x207f6 |
| 084 | 0x20eb0 | 0x20b08 |
| 086 | 0x20ea0 | 0x20af8 |

Смысл native участка одинаков: сравнивается state, для допустимых состояний выполняется переход в setter path, к состоянию добавляется bit 0, затем вызывается внутренний setter.

Для 086 подтверждены переходы 0x0 -> 0x1, 0x2 -> 0x3, 0x180 -> 0x181. При блокирующем bit 3 состояние не меняется.

Это доказывает native подготовку CID-unlock/state flag. Запись нового 128-битного CID пока не доказана: CMD26, передача CID payload, response status и readback находятся дальше.

## VMX0 overlay

Для 086 восстановлена runtime overlay: file start 0x20200, runtime start 0x5b900, размер 0x2700, dispatcher 0x5c190, unlock block 0x5c3dc, getter 0x4afe8, setter 0x4aff0, flags address 0x60068.

Загрузчик overlay и copy helper исполнялись офлайн с синтетическим staging buffer. Полный vendor entry и аппаратный transport не подтверждены.

## RPMB/key-counter reset

Для 086 найден command path: 0x0FAC0051 -> backend entry 0x454D8 -> selector 2.

Офлайн cases: counter 1 -> 0, counter 37 -> 0, counter 0xFFFFFFFF -> 0.

Команда 0x0FAC0050 counter не меняет: 1 -> 1, 37 -> 37, 0xFFFFFFFF -> 0xFFFFFFFF.

Это уточняет прежний вывод: 0x0FAC0051 — native reset path, который подготавливает counter=0 и передаёт управление backend selector 2. Трасса останавливается перед выполнением самого backend.

Key-flag trace показывает selector сохранения 2, изменение логического key state и key_material_erased=false. Поэтому физическое стирание RPMB key или запись нового write counter в NAND пока не утверждаются.

## Уточнённая цепочка RPMB reset

Для VMX0 086 восстановлена более полная native-цепочка:

0x0FAC0051 -> 0x5C428 -> 0x42BF2 -> 0x4AFF6(selector=2) -> 0x454D8.

Wrapper разыменовывает ячейку контекста 0x6A938 и обнуляет слово контекста по смещению +0x24. Это согласуется с полем write counter. Для входных значений 1, 37 и 0xFFFFFFFF достигнут вход backend уже с нулевым counter; соседние байты синтетического контекста сохранены.

Контрольная команда 0x0FAC0050 также доходит до selector=2, но сохраняет исходный counter. Это подтверждает различие между reset-командой и контрольной командой.

Тело backend 0x454D8 частично прослежено в save/completion-трассе. После входа backend уменьшается поле generation перед формированием metadata; для исходного значения 100 наблюдалось generation 99. Далее формируется служебный descriptor с marker 0x4F42 и выполняется операция type=4 с двумя буферами 0x60000 и 0x62000 по 8192 байт. Completion waiter находится по адресу 0x4BC66; в synthetic success он возвращает status=0. Отдельный storage submit 0x4BAC0 подменён завершённым слотом.

Таким образом, RAM-buffer и metadata layout частично восстановлены, а completion path известен до synthetic status=0. Адресная трансляция, реальный NAND submit, ошибки/повторы и постоянная запись пока не подтверждены.

## Детальная bounded-трасса backend

Новая трасса без fault зафиксировала 18 контрольных вызовов и один submit event. Последовательность после входа в 0x454D8:

0x454D8 -> 0x5AD2E -> 0x4BA5E -> 0x4B7D0 -> 0x53464 -> 0x53464 -> 0x4BAC0 -> 0x4BC66.

Наблюдения:

- native context pointer: 0x60F5C;
- counter field: 0x60F80;
- counter в bounded-модели изменился 37 -> 0;
- allocator/helper 0x4BA5E возвращает synthetic buffer 0x72000;
- descriptor operation = 4;
- submit получает два блока: 0x60000 и 0x62000, по 8 единиц каждый;
- достигнут completion waiter 0x4BC66; возврат status=0 не подтверждён;
- faults = 0, но исполнение остановилось по instruction budget на PC 0x4BC7C.

Отчёт трассы: vmx0_backend_detail.json. Submit 0x4BAC0 подменён возвратом без установки завершённого слота; storage completion в этой bounded-проверке не воспроизведён. Результат подтверждает подготовку descriptor и вход в waiter, но не успешное завершение. Отдельная save/completion-трасса выше использует другой hook с синтетическим завершённым слотом. Физическая RPMB/NAND запись не доказана. См. также [проверку транспорта](VMX0_TRANSPORT_REVIEW_RU.md).

## Следующий offline шаг

1. Восстановить вызывающий контекст backend 0x454D8.
2. Распознать wrapper и аргументы selector 2.
3. Найти storage/RPMB RAM buffer, address translation и completion setter.
4. Связать CID setter с CMD26 dispatcher.
5. Прогнать state matrix для всех 13 VMX0 и сравнить backend offsets.

Если установленный runtime содержит только packed вызовы без backend body, дальше потребуется распакованный обработчик EasyJTAG или аппаратное логирование.

## Статус доказательств

| Участок | Статус |
|---|---|
| VMX0 CID-unlock literal для 13 образов | найден |
| CID state setter подготовка | offline verified |
| CMD26 и CID readback | не восстановлены |
| RPMB reset 0x0FAC0051 | offline verified до backend entry |
| Counter preparation -> 0 | offline verified |
| Backend selector 2 body | не исполнен |
| RPMB key physical erase | не доказано |
| NAND/RPMB persistence после restart | не доказана |
| Аппаратная запись | не выполнялась |
