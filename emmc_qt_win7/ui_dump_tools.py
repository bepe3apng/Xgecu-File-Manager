"""Qt offline image tools, compatible with Python 3.8 / Qt 5."""
import json
from pathlib import Path
from PyQt5 import QtCore as C, QtGui as G, QtWidgets as W
import dump_tools


class DumpToolsDialog(W.QDialog):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.report = None
        self.pending = False
        self.setWindowTitle("Образы — анализ файлов")
        self.resize(1000, 650)
        layout = W.QVBoxLayout(self)
        layout.addWidget(W.QLabel("Локальные файлы • исходные образы открываются только для чтения"))
        bar = W.QHBoxLayout()
        layout.addLayout(bar)
        self.actions = []
        for title, fn in (("Открыть образ", self.open_image),
                          ("Паспорт дампа", self.passport)):
            button = W.QPushButton(title)
            button.clicked.connect(fn)
            bar.addWidget(button)
            self.actions.append(button)
        self.stop = W.QPushButton("СТОП")
        self.stop.clicked.connect(window.stop_operation)
        bar.addWidget(self.stop)
        self.output = W.QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setFont(G.QFont("Consolas", 10))
        self.output.setPlainText("Выберите действие. Прогресс отображается в основном окне.")
        layout.addWidget(self.output)
        footer = W.QHBoxLayout()
        layout.addLayout(footer)
        self.save_button = W.QPushButton("Сохранить JSON")
        self.save_button.clicked.connect(self.save)
        footer.addWidget(self.save_button)
        close = W.QPushButton("Закрыть")
        close.clicked.connect(self.reject)
        footer.addWidget(close)
        window.bridge.busy.connect(self.set_busy)
        self.set_busy(window.running)

    def set_busy(self, busy):
        for button in self.actions:
            button.setEnabled(not busy and not self.pending)
        self.stop.setEnabled(busy or self.pending)
        self.save_button.setEnabled(self.report is not None and not busy and not self.pending)

    def start(self, fn, *args):
        if self.window.running or self.pending:
            return
        self.pending = True
        self.report = None
        self.set_busy(True)
        self.output.setPlainText("Выполняется…")
        def work():
            try:
                result = fn(*args, cancel=self.window.engine.stop_event.is_set,
                            progress=self.window.bridge.progress.emit)
            except dump_tools.Cancelled:
                self.window.defer(lambda: self.finish(None, "Операция отменена"))
                self.window.bridge.log.emit("[!] Анализ файлов отменён")
            except Exception as exc:
                message = str(exc)
                self.window.defer(lambda msg=message: self.finish(None, "Ошибка: " + msg))
                raise
            else:
                self.window.defer(lambda: self.finish(result))
                self.window.bridge.log.emit("[OK] Анализ файлов завершён")
        if not self.window.engine.run_task(work):
            self.finish(None, "Уже выполняется операция.")

    def finish(self, result, message=""):
        self.pending = False
        self.report = result
        if result is not None and "properties" in result and "partitions" in result:
            properties = result.get("properties", {})
            lines = ["BUILD.PROP", ""]
            lines.extend("%s=%s" % pair for pair in sorted(properties.items()))
            if not properties:
                lines.append("Свойства build.prop не найдены")
            lines.extend(["", "РАЗМЕТКА", "", "Имя | Смещение (байт) | Размер (байт)"])
            for row in result["partitions"]:
                lines.append("%s | 0x%X | %d%s" % (
                    row["name"], row["offset"], row["size"],
                    " — неполный" if row.get("incomplete") else ""))
            if not result["partitions"]:
                lines.append("Разметка не распознана")
            self.output.setPlainText("\n".join(lines))
        else:
            self.output.setPlainText(json.dumps(result, ensure_ascii=False, indent=2)
                                     if result is not None else message)
        self.set_busy(self.window.running)

    def open_image(self):
        path = W.QFileDialog.getOpenFileName(self, "Open image")[0]
        if path:
            self.show_image(path)

    def show_image(self, path):
        from ui_image_partitions import ImagePartitions
        if not hasattr(self, "image_windows"):
            self.image_windows = []
        dialog = ImagePartitions(self.window, path)
        self.image_windows.append(dialog)
        dialog.show()
        dialog.scan()

    def passport(self):
        path = W.QFileDialog.getOpenFileName(self, "Образ для паспорта")[0]
        if path:
            self.start(dump_tools.passport, path)

    def backup(self):
        folder = W.QFileDialog.getExistingDirectory(self, "Комплект USER / BOOT1 / BOOT2 / EXT_CSD")
        if folder:
            self.start(dump_tools.backup_set, folder)

    def compare(self):
        left = W.QFileDialog.getOpenFileName(self, "Первый образ")[0]
        if not left:
            return
        right = W.QFileDialog.getOpenFileName(self, "Второй образ")[0]
        if right:
            self.start(dump_tools.compare_images, left, right)

    def extra_action(self, action):
        combo = self.sender()
        combo.setCurrentIndex(0)
        if not action or self.pending or self.window.running:
            return
        import image_workbench as work
        path = W.QFileDialog.getOpenFileName(self, "Исходный образ / UART / карта JSON")[0]
        if not path:
            return
        if action == 1:
            rows, warnings = dump_tools.partitions(path)
            if not rows:
                W.QMessageBox.warning(self, "Разделы", "\n".join(warnings))
                return
            labels = ["%d: %s — %d байт" % (i, r["name"], r["size"])
                      for i, r in enumerate(rows)]
            selected, ok = W.QInputDialog.getItem(self, "Извлечь раздел", "Раздел",
                                                 labels, 0, False)
            if not ok:
                return
            target = W.QFileDialog.getSaveFileName(self, "Новый файл раздела", "partition.bin")[0]
            if target:
                self.start(work.extract_partition, path, labels.index(selected), target)
        elif action == 2:
            right = W.QFileDialog.getOpenFileName(self, "Второй образ")[0]
            if right:
                self.start(work.compare_partitions, path, right)
        elif action == 3:
            self.start(work.analyze_uart, path)
        elif action == 4:
            target = W.QFileDialog.getSaveFileName(self, "Новый RAW-образ", "assembled.img")[0]
            if target:
                self.start(work.assemble_raw, path, target)

        elif action == 5:
            from ui_image_partitions import ImagePartitions
            if not hasattr(self, "image_windows"):
                self.image_windows = []
            dialog = ImagePartitions(self.window, path)
            self.image_windows.append(dialog)
            dialog.show()
            dialog.scan()

        elif action == 6:
            import realtek_builder
            value, ok = W.QInputDialog.getText(self, "Размер USER",
                "Точная ёмкость USER в байтах (SEC_COUNT × 512):")
            if not ok:
                return
            try:
                size = int(value.strip())
                if size <= 0 or size % 512:
                    raise ValueError()
            except ValueError:
                W.QMessageBox.warning(self, "Размер USER", "Введите положительное число, кратное 512.")
                return
            target = W.QFileDialog.getSaveFileName(self, "Новый образ USER", "realtek-user.img")[0]
            if target:
                self.start(realtek_builder.build, path, size, target)

    def save(self):
        if self.report is None:
            return
        path = W.QFileDialog.getSaveFileName(self, "Сохранить отчёт", "image-report.json",
                                             "JSON (*.json)")[0]
        if not path:
            return
        try:
            sources = []
            def collect(value):
                if isinstance(value, dict):
                    for key, child in value.items():
                        if key in ("path", "output") and isinstance(child, str):
                            sources.append(Path(child).resolve())
                        collect(child)
                elif isinstance(value, list):
                    for child in value:
                        collect(child)
            collect(self.report)
            if Path(path).resolve() in sources:
                raise ValueError("Нельзя заменить исходный образ отчётом")
            Path(path).write_text(json.dumps(self.report, ensure_ascii=False, indent=2),
                                  encoding="utf8")
        except Exception as exc:
            W.QMessageBox.warning(self, "Ошибка сохранения", str(exc))

    def reject(self):
        if self.pending:
            W.QMessageBox.information(self, "Операция выполняется",
                                      "Нажмите СТОП и дождитесь завершения анализа.")
            return
        super().reject()

    def closeEvent(self, event):
        if self.pending:
            event.ignore()
        else:
            event.accept()
