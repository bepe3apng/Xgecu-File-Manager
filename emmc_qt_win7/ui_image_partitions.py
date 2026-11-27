"""Background signature inspection and ext4 explorer entry point."""
from pathlib import Path
from PyQt5 import QtCore as C, QtGui as G, QtWidgets as W
import dump_tools
from modes.emmc.partitions import fs_magic
from ui_ext4_browser import Ext4Browser


class ImagePartitions(W.QDialog):
    def __init__(self, window, image):
        super().__init__(window)
        self.window, self.image = window, image
        self.pending = False
        self.browsers = []
        self.setWindowTitle("Разделы образа — " + image)
        self.resize(900, 550)
        outer = W.QVBoxLayout(self)
        self.stack = W.QStackedWidget()
        outer.addWidget(self.stack)
        self.partition_page = W.QWidget()
        self.stack.addWidget(self.partition_page)
        layout = W.QVBoxLayout(self.partition_page)
        self.location = W.QLabel(image + " /")
        layout.addWidget(self.location)
        self.table = W.QTreeWidget()
        self.table.setHeaderLabels(["Раздел", "Смещение, байт", "Размер, байт", "Сигнатура"])
        self.table.setRootIsDecorated(False)
        self.table.setColumnWidth(0, 250)
        layout.addWidget(self.table)
        self.status = W.QLabel("Дважды щёлкните по разделу с EXT4, FAT32, SquashFS или NTFS, чтобы открыть список файлов. Целостность ФС не проверена.")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.stop = W.QPushButton("СТОП")
        self.stop.clicked.connect(window.stop_operation)
        layout.addWidget(self.stop)
        self.extract = W.QPushButton("Извлечь выбранный раздел")
        self.extract.clicked.connect(self.extract_selected)
        layout.addWidget(self.extract)
        self.table.itemDoubleClicked.connect(self.open_partition)
        window.bridge.busy.connect(self.busy)
        self.busy(window.running)

    def extract_selected(self):
        if self.pending or self.window.running:
            return
        item = self.table.currentItem()
        if item is None:
            return
        target = W.QFileDialog.getSaveFileName(self, "Новый файл раздела", "partition.bin")[0]
        if target:
            self.extract_to(item.data(0, C.Qt.UserRole), target)

    def extract_to(self, row, target):
        if self.pending or self.window.running:
            return
        self.pending = True
        self.busy(True)
        def work():
            created = False
            try:
                from image_workbench import _copy
                with open(self.image, "rb") as source, open(target, "xb") as output:
                    created = True
                    source.seek(row["offset"])
                    _copy(source, output, row["size"], self.window.engine.stop_event.is_set,
                          self.window.bridge.progress.emit)
                message = "Сохранено: " + target
            except Exception as error:
                if created:
                    Path(target).unlink()
                message = str(error)
            self.window.defer(lambda msg=message: self.finish(msg))
        if not self.window.engine.run_task(work):
            self.finish("Уже выполняется операция")

    def busy(self, busy):
        self.extract.setEnabled(not busy and not self.pending)
        self.table.setEnabled(not busy and not self.pending)
        self.stop.setEnabled(self.pending)

    def scan(self):
        if self.pending or self.window.running:
            return
        self.pending = True
        self.busy(True)
        def work():
            try:
                rows, warnings = dump_tools.partitions(self.image)
                if not rows:
                    rows = [dict(name="Весь файл", offset=0, size=Path(self.image).stat().st_size)]
                self.window.defer(lambda: self.populate(rows))
                with open(self.image, "rb") as stream:
                    for i, row in enumerate(rows):
                        dump_tools.checkpoint(self.window.engine.stop_event.is_set)
                        try:
                            stream.seek(row["offset"])
                            length = min(2048, row["size"])
                            data = stream.read(length)
                            if len(data) != length:
                                raise OSError("Короткое чтение")
                            signature = fs_magic(data)
                            if row.get("incomplete"):
                                signature = "Ошибка: неполный раздел; сигнатура " + signature
                        except OSError as error:
                            signature = "Ошибка: " + str(error)
                        self.window.defer(lambda n=i, s=signature: self.mark(n, s))
                        self.window.bridge.progress.emit(100*(i+1)/len(rows), 0)
                message = "Проверены сигнатуры. " + " ".join(warnings)
            except Exception as error:
                message = str(error)
            self.window.defer(lambda msg=message: self.finish(msg))
        if not self.window.engine.run_task(work):
            self.finish("Уже выполняется операция")

    def populate(self, rows):
        self.table.clear()
        for row in rows:
            item = W.QTreeWidgetItem([row["name"], str(row["offset"]), str(row["size"]), "Ожидание"])
            item.setData(0, C.Qt.UserRole, row)
            self.table.addTopLevelItem(item)

    def mark(self, index, signature):
        item = self.table.topLevelItem(index)
        item.setText(3, signature)
        color = "#238636" if signature == "EXT4" else ("#c43c39" if signature.startswith("Ошибка") else "#aa7815")
        item.setForeground(3, G.QBrush(G.QColor(color)))
        item.setToolTip(3, "Определено по сигнатуре; целостность не проверена")

    def finish(self, message):
        self.pending = False
        self.status.setText(message + " Дважды щёлкните по разделу с EXT4, FAT32, SquashFS или NTFS, чтобы открыть список файлов. Целостность ФС не проверена.")
        self.busy(self.window.running)

    def open_partition(self, item, column=0):
        if self.pending or self.window.running:
            return
        if item.text(3) not in ("EXT4", "FAT32", "NTFS", "SquashFS"):
            self.status.setText("Просмотр этого формата пока не поддерживается: " + item.text(3))
            return
        row = item.data(0, C.Qt.UserRole)
        browser = next((b for b in self.browsers if b.offset == row["offset"]), None)
        if browser is None:
            browser = Ext4Browser(self.window, self.image, row["offset"], row["size"])
            browser.setWindowFlags(C.Qt.Widget)
            self.stack.addWidget(browser)
            self.browsers.append(browser)
            browser.up.clicked.disconnect()
            browser.up.clicked.connect(lambda: self.go_up(browser))
            label = W.QLabel(self.image + " / " + row["name"])
            label.setTextInteractionFlags(C.Qt.TextSelectableByMouse)
            browser.layout().insertWidget(0, label)
        self.stack.setCurrentWidget(browser)
        browser.load("/")

    def go_up(self, browser):
        if browser.pending or self.window.running:
            return
        if browser.current == "/":
            self.stack.setCurrentWidget(self.partition_page)
        else:
            from pathlib import PurePosixPath
            browser.load(str(PurePosixPath(browser.current).parent))

    def operation_pending(self):
        return self.pending or any(b.pending for b in self.browsers)

    def reject(self):
        if not self.operation_pending():
            super().reject()

    def closeEvent(self, event):
        if self.operation_pending():
            event.ignore()
        else:
            event.accept()
