## 5. Возврат к предыдущим образам

Сначала завершите аппаратные операции и закройте Xgpro. Команды ниже также **сразу запускают перепрошивку**. Условия те же: проверенный T48 1.39 и Xgpro 13.16.

**Возврат к рабочему inline V3** — штатный анализ работает с выключенным Pin Detect:

```powershell
python -X utf8 .\reverse\install_t48_candidate.py .\emmc_continue\firmware_candidates\UpdateT48_bga153_inline_V3_UNTESTED.dat 6bde6327668d59ea586d3d2d10ee60014df2bc7f82616bc8ebc98205ed776234
```

Несмотря на историческое имя UNTESTED, именно этот контейнер затем был установлен и проверен. Результаты сохранены отдельно.

**Возврат к первому init-gate патчу** — разрешает прямую инициализацию, но не подменяет отказ аутентификации для штатного Xgpro:

```powershell
python -X utf8 .\reverse\install_t48_candidate.py .\emmc_continue\firmware_candidates\emmc_gate_preserved\UpdateT48_emmc_gate_UNTESTED.dat 6851906abda3acc6fffbc16d28652e65452133e0a9a42b855c72f9645afa0041
```

**Возврат к оригинальному контейнеру 1.39** — возвращает исходные проверки адаптера:

```powershell
python -X utf8 .\reverse\install_t48_candidate.py .\OR\UpdateT48.dat 8e18ea5d769bb7375620a84f8c2a8269cd7ef485550cee0325819832e45ff437
```

Эти команды используют ту же процедуру установки. Обратная установка каждого образа после V4 отдельно не испытывалась; сохранность исходных контейнеров подтверждалась хешами.

