# T48 SD CID — консольный EXE

Windows 10/11 x64. Python не требуется. Для аппаратной диагностики нужен установленный WinUSB-драйвер T48.

Откройте PowerShell в папке EXE:

```powershell
.\T48_SD_CID_Test.exe --help
.\T48_SD_CID_Test.exe plan --cid 1b534d303030303010000000010100 --output cid_plan.json
.\T48_SD_CID_Test.exe analyze-capture capture_pairs.json
```

CID в примере синтетический. Команды plan и analyze-capture работают без программатора. Файл плана не перезаписывается.

Аппаратная проба описана в README_RU.md: один CMD13 на уже штатно инициализированной SD, с фактическим RCA. Она не выполняет SD init. Пример с условным RCA, который необходимо заменить:

```powershell
.\T48_SD_CID_Test.exe probe --prepared-sd --rca 0x1234 --context "T48=...; Xgpro=...; card=...; adapter=..."
```

Журналы по умолчанию сохраняются в results рядом с EXE. Код 2 означает диагностический INCONCLUSIVE, код 1 — ошибку, код 0 — успешную офлайн-обработку.

Это диагностический этап 1. Отправки CMD62/CMD26 и реальной смены CID нет. Аппаратная работоспособность не подтверждена. Подробный порядок проверки и список нужных захватов находятся в README_RU.md.

Пересборка из папки проекта:

```powershell
..\venv\Scripts\python.exe -m PyInstaller --noconfirm T48_SD_CID_Test.spec
```
