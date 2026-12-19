# EasyJTAG: офлайн-проверка обновления Samsung eMMC

## Происхождение образов

Из 94 оригиналов 88 точно совпадают по SHA-256 с одноимёнными файлами установленного EasyJTAG; 88 найдены по хешу при любом имени. В ffu.txt перечислены 73 имени из наших 94.

| ID | Имя | Точное совпадение | В ffu.txt |
|---|---|---|---|
| 043 | KLMCG8GEND-B031_7697F6B1.bin | да | да |
| 046 | KMF310012M-B305_F312MB_Rev06.bin | да | нет |
| 049 | KMFN10012M-B2148GB@BGA221_0x6.bin | да | нет |
| 050 | KMFN10012M-B214_FN12MB_VNC0_BABAK_NURI_53B9B37C.bin | да | да |
| 078 | KMQN1000SM-B316_QN1SMB_VNC0_BABAK_NURI_AE9C4EB0.bin | да | да |

046/049 присутствуют в папке прошивок, но не перечислены в ffu.txt. Отсутствие в списке само по себе не доказывает запрет загрузки: код использования списка не восстановлен. FW_CFG.bin — 1008 байт с 63 нуль-терминированными названиями моделей; в нём нет прямой таблицы преобразования дампов 046/049.

## Видимые ветки и этапы

Каталог Languages/messages.pot содержит ссылки на EasyJtagMainSDMMC.cpp и src/EMMCWorkThreadMoviFirmware.cpp. Он различает Samsung update, чтение firmware и JEDEC eMMC5.0 FFU. Сообщения Samsung показывают проверку CID, Firmware ID Hash, обычный и альтернативный режим обновления, применение режима и завершение. Есть отдельное сообщение распознавания FFU5 Signed Firmware. Эти строки описывают интерфейс и ошибки, но не доказывают исполнение конкретной последовательности команд.

Важные привязки в EMMCWorkThreadMoviFirmware.cpp:

- 1788–1790: предупреждение о CID вне семейства Samsung.
- 1839: Update Firmware ID Hash; 1841: вход в firmware update mode.
- 1848/1913/1929: ошибки normal update mode; 1864: ошибка setup; 1888: ошибка apply.
- 2109/2439: сообщение завершения обновления.
- 2145: распознавание FFU5 Signed Firmware; 2152–2154: обработка отсутствующей информации о файле.
- 2389–2414: открытие файла, выбранное имя и проверка доступности FFU.

Номера взяты из каталога переводов и могут относиться к другой сборке. Это не исходники и не восстановленный граф вызовов.

## Ограничение разбора реализации

EasyJtag.exe и EasyAPI.dll упакованы: секции .text имеют ненулевой виртуальный размер, но нулевой размер данных в файле; основная сохранённая секция имеет высокую энтропию. Обычный поиск строк и дизассемблирование файла не раскрывают обработчик обновления. Экспорт EasyAPI содержит базовые операции eMMC, но отдельного экспортированного firmware update нет. Нельзя из этого заключить, что обновление реализовано именно в DLL.

Не установлены: точные CMD и аргументы, парсер формата 046/049, преобразование 528→512 при обновлении, восстановление недостающих частей, алгоритм выбора профиля и проверки совместимости. Отсутствие стандартного native-заголовка не доказывает, что EasyJTAG не умеет загружать такие файлы своим vendor-маршрутом. Прежний статус «не готовы для нашего FFU-загрузчика» сохраняется; невозможность обновления через EasyJTAG не утверждается.

Для точного воспроизведения нужен доступный код обработчика либо распакованный код/трасса обработки файла. В рамках этой проверки приложение, DLL и аппаратные операции не запускались.

## Сообщения модуля Samsung по порядку исходных строк

- 80: Card already have requested config !
- 81: Old and new EMMC ROM2/3 (Boot Partitions) Capacity: %d kB
- 82: Old and new EMMC RPMB (Replay Protected Memory Block) Capacity: %d kB
- 86: Old EMMC ROM2/3 (Boot Partitions) Capacity: %d kB
- 87: Old EMMC RPMB (Replay Protected Memory Block) Capacity: %d kB
- 88,2325: Sending Internal Reconfiguration Request...
- 91,2328: Waiting configuration Apply!
- 93,2330: Restoring configuration...
- 94: New EMMC ROM2/3 (Boot Partitions) Capacity: %d kB
- 95: New EMMC RPMB (Replay Protected Memory Block) Capacity: %d kB
- 97,1313,2334: Wiping Card... Please do not touch it!
- 122,137,162,173,182,201,231,241,303,318,344,354,400,417,575,590,616,626,672,698,706,776,783,840,892,993,1054,1069,1094,1116,1129,1137,1152,1167,1192,1214,1227,1235,1249,1264,1289,1299,1318,1332,1347,1369,1381,1400,1416,1435,1453,1466,1485,1503,1522,1540,1553,1573,1752,1780,1850,1866,1878,1890,1903,1915,1931,1948,1966,1979,1997,2034,2046,2082,2094,2117,2178,2193,2214,2223,2233,2243,2248,2265,2280,2305,2315,2338,2350,2357,2380,2391,2415,2427,2447: 
- 123,202,304,576,1055,1153,1250,1333,2179,2266: Loading eMMC Addon Firmware...
- 128,206,309,581,1060,1158,1255,1338,1724,2184,2271,2351: Skip loading eMMC Addon Firmware
- 135,211,316,588,1067,1165,1262,1345,1750,2191,2278,2355: USB Open Failed, Reason: %s 
- 136,161,172,181,230,240,317,343,353,399,416,589,615,625,671,697,775,891,914,926,992,1068,1093,1115,1128,1166,1191,1213,1226,1263,1288,1298,1317,1346,1368,1380,1399,1415,1434,1452,1465,1484,1502,1521,1539,1552,1751,1779,1849,1865,1877,1889,1902,1914,1930,1947,1965,1978,1996,2033,2045,2081,2093,2116,2192,2213,2222,2232,2242,2247,2279,2304,2314,2337,2356,2379,2390,2426,2446: Done.
- 147,219,328,600,1079,1177,1274,1355,1765,2200,2290,2367: CMD Pullup Level:%d mV
- 149,221,330,602,1081,1179,1276,1357,1767,2202,2292,2369: CMD Active Level:%d mV
- 150,222,331,603,1082,1180,1277,1358,1768,2203,2293,2370: Box IO Level:%d mV
- 151,223,332,604,1083,1181,1278,1359,1769,2204,2294,2371: CLK Rate:%d kHz
- 160,256,1092,1114,1190,1212,1287,1367,1778,2032,2080,2212,2303,2378: Can't init device, Reason: %s 
- 171,239,352,624,1297,1378,2221,2313: This eMMC is not Samsung! Hold Shift during operation to skip this check
- 180,1316,1571,2114,2336,2444: Please don't forget to repair extCSD from backup!
- 229,342,397,614,669: Can't init EMMC, Reason: %s 
- 250: Checking eMMC BootROM mode
- 291,563: Warning Dumping firmware in advance mode...
- 366,638: --- EasyJTAG Samsung eMMC Backup Tool ---
- 367,639: EMMC CID : %08X%08X%08X%08X / 
- 368,640: EMMC CSD : %08X%08X%08X%08X / 
- 369,641: EMMC Manufacturer ID: %04X , OEM ID: %04X
- 370,642: EMMC Date: %02d/%04d  Rev.0x%X
- 371,643: EMMC NAME: %s , S/N: %10u
- 372,644: EMMC Part Number: %s
- 379,651: IC Name: %S , %S , %s
- 384,656: Possible eMMC NAME Mismatch
- 389,661: Possible IC Name[%i]: %S , %S ,%s
- 398,670: Check Data Line!
- 404,676: EMMC ROM1 (Main User Data)   Capacity: %lld MB
- 405,677: EMMC ROM2 (Boot Partition 1/2) Capacity: %d kB
- 406,678,2324,2332: EMMC RPMB (Replay Protected Memory Block) Capacity: %d kB
- 408: Setup firmware read mode, wait 2..30 sec... 
- 415,1848,1913,1929: Can't setup firmware normal update mode, Reason: %s 
- 426: Reading eMMC NAND...
- 444: Trying Block %x
- 471: Read Block %x
- 475: Coarse eMMC Firmware end reached, length %x
- 482: Fine eMMC Firmware end reached, length %x
- 484: Done result= %x
- 489: Firmware Dump Success at %x
- 510,965: Firmware Hash:
- 513,968: Firmware already exist in base as:
- 521,972: Saving eMMC CID Data...
- 533: You are lucky and found unique FFU file, please contact support ;-)
- 538: Reading eMMC NAND Done.
- 679: Reading eMMC Boot Identification Data...
- 696,774,833,913: EMMC FW Read Failed, Reason: %s 
- 705,782,839: Done with error(s)
- 735: BootLoader ID Hash:
- 765,825: Reading eMMC Firmware Identification Data...
- 805,860,1825: Firmware EP Offset:%8.8X
- 818,872: Firmware ID Hash:
- 821: Firmware ID is wrong , changing mode...
- 875: Firmware alternate ID is wrong , contact support
- 882: Reading eMMC Firmware Data...
- 925: Success read EMMC FW , Size: %d blocks 
- 985: Firmware processing done... Scanning regions...
- 987: Firmware processing done...
- 1020: Processing firmware data...
- 1100,1198: Warinig eMMC is not Samsung! CID Patch may not work on it!
- 1109,1207,2016: Repairing eMMC CID...
- 1127,1225,2044: Can't write eMMC CID, Reason: %s 
- 1134,1232,1424,1444,1474,1511,1531,1939,1955,1989,2004,2106: Success!
- 1136,1234: Now Reconnect all eMMC Lines [POWER, CMD, CLK, DAT0] to finalize CID Patch !
- 1308: Sending Smart Wipe Request...
- 1379,1398: Warning! eMMC can be totaly damaged after this operation!
- 1393: Repair VTU00M eMMC:
- 1397: This eMMC is not 'VTU00M'/'000000' !
- 1407: Entering repair mode 1...
- 1413: Can't enter repair mode 1, Reason: %s 
- 1414,1433,1451,1464,1483,1501,1520,1538: Please, Reconnect eMMC power lines and press 'VTU00M Repair' again
- 1428,1515: Erasing repair area...
- 1432: Warning Erasing repair area fail, Reason: %s 
- 1446,1533: Writing repair area...
- 1450: Can't write repair area, Reason: %s 
- 1463: Warning Writing repair area fail
- 1475: Exit repair mode 1...
- 1479,1561,1569: Success
- 1481: NOTE: This stage was reapir only eMMC NAME , not wear leveling data!
- 1482: NOTE: Repair Stage 2 must be done to make eMMC repair completely!
- 1494: Entering repair mode 2...
- 1500: Warning Can't enter repair mode 2, Reason: %s 
- 1519: Erasing repair area fail, Reason: %s 
- 1537: Can't write repair area: %s 
- 1550: Writing repair area fail
- 1551: Please, Reconnect EMMC power lines and press 'VTU00M Repair' again
- 1562: Exit repair mode 2...
- 1570: EMMC repair Done , Reconect eMMC and check S.M.A.R.T Report.
- 1572,2115,2445: Please don't forget to configure BOOT sizes!
- 1636: Header 1 found
- 1648: Header 2 found
- 1657: Header 2 found , older file mode
- 1760,2362: Box S/N: %8.8X%8.8X, ,FW Ver.: %2.2d.%2.2d
- 1788,1790: Current eMMC CID is not belong to Samsung Family. /  Continue with FFU Update?
- 1788,2152: Continue
- 1789: &Force Write FFU
- 1789,2153: &Quit
- 1792,2156: Do you really want to quit?
- 1797,2161: OK;
- 1800,2165: Break;
- 1839: Update Firmware ID Hash:
- 1841: Setup firmware update mode, wait 2..30 sec... 
- 1864: Can't setup firmware update mode, Reason: %s 
- 1876,1946: Can't send eMMC firmware, Reason: %s 
- 1888: Can't apply firmware update mode, Reason: %s 
- 1901: Can't reinit device, Reason: %s 
- 1942: Sending eMMC firmware...
- 1960: Verifying eMMC firmware...
- 1964: Can't read firmware buffer: %s 
- 1977: Verifying eMMC firmware fail!
- 1991,2421: Flashing eMMC firmware...
- 1995,2425: Can't flash eMMC firmware, Reason: %s 
- 2009: eMMC CID : %08X%08X%08X%08X / 
- 2013: New CID : %08X%08X%08X%08X / 
- 2021,2069: Now Reconnect all eMMC Lines [POWER, CMD, CLK, DAT0]!
- 2022,2070: Do it until progress bar is moving (20 sec timeout)!
- 2057: eMMC CSD : %08X%08X%08X%08X / 
- 2061: New CSD : %08X%08X%08X%08X / 
- 2064: Repairing eMMC CSD...
- 2092: Can't write eMMC CSD, Reason: %s 
- 2109,2439: eMMC firmware is updated now! 
- 2112,2442: Please reconnect all eMMC lines before next operation!
- 2137: Checking firmware type...
- 2140: Detected emmc 4.x Z3X Signed Firmware...
- 2145: Detected eMMC FFU5 Signed Firmware...
- 2152: Its unable to get firmware file information! /  Chip may die after update. /  Continue with FFU Update?
- 2153: &Write FFU
- 2154: Unable to get info from FFU file! /  Chip may die after update. /  What do you want to do?
- 2231: This eMMC is not Write Protected!
- 2237: Removing write protection...
- 2241: Can't remove write protection, Reason: %s 
- 2323,2331: EMMC ROM2/3 (Boot Partitions) Capacity: %d kB
- 2389: Can't open eMMC firmware file!
- 2401: Using firmware file : %s 
- 2410: Checking eMMC FFU options...
- 2414: FFU Update is not available for this chip.
- 2433: Checking Status...
- 2436: Success! Version %x.%x

Полные хеши, PE-секции, сопоставление всех 94 и сообщения с исходными ссылками: audit_easyjtag_update.json. Изменения сохранены только в Samsung_94_Integration.
