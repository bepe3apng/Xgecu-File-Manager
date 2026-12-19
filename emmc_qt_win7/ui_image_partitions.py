"""Inspect image partitions and extract Android Boot components."""
from pathlib import Path
from PyQt5 import QtCore as C, QtGui as G, QtWidgets as W
import android_boot
import android_super
import dump_tools
from modes.emmc.partitions import fat_type, fs_magic
from ui_ext4_browser import Ext4Browser


OPEN_HINT = ("Дважды щёлкните по поддерживаемому разделу, чтобы открыть его содержимое.")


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
        self.status = W.QLabel(OPEN_HINT)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.stop = W.QPushButton("СТОП")
        self.stop.clicked.connect(window.stop_operation)
        layout.addWidget(self.stop)
        self.extract = W.QPushButton("Извлечь выбранное")
        self.extract.clicked.connect(lambda: self.extract_selected(self.table))
        layout.addWidget(self.extract)
        self.table.itemActivated.connect(self.open_partition)

        self.contents_page = W.QWidget()
        self.stack.addWidget(self.contents_page)
        contents_layout = W.QVBoxLayout(self.contents_page)
        bar = W.QHBoxLayout()
        contents_layout.addLayout(bar)
        self.up = W.QPushButton("Вверх")
        self.up.clicked.connect(lambda: self.stack.setCurrentWidget(self.partition_page))
        self.contents_path = W.QLineEdit()
        self.contents_path.setReadOnly(True)
        self.contents_extract = W.QPushButton("Извлечь выбранное")
        self.contents_extract.clicked.connect(lambda: self.extract_selected(self.contents_table))
        self.contents_stop = W.QPushButton("СТОП")
        self.contents_stop.clicked.connect(window.stop_operation)
        for widget in (self.up, self.contents_path, self.contents_extract, self.contents_stop):
            bar.addWidget(widget)
        self.contents_table = W.QTreeWidget()
        self.contents_table.setHeaderLabels(["Имя", "Смещение, байт", "Размер, байт", "Сигнатура"])
        self.contents_table.setRootIsDecorated(False)
        self.contents_table.setColumnWidth(0, 250)
        self.contents_table.itemActivated.connect(self.open_partition)
        contents_layout.addWidget(self.contents_table)
        self.contents_status = W.QLabel()
        self.contents_status.setWordWrap(True)
        contents_layout.addWidget(self.contents_status)
        self.contents_table.currentItemChanged.connect(lambda *_: self.busy(self.window.running))
        window.bridge.busy.connect(self.busy)
        self.busy(window.running)

    def extract_selected(self, table):
        if self.pending or self.window.running:
            return
        item = table.currentItem()
        if item is None:
            return
        row = item.data(0, C.Qt.UserRole)
        filename = "partition.bin"
        if table is self.contents_table:
            filename = row["name"] + (".img" if "extents" in row else "")
        target = W.QFileDialog.getSaveFileName(self, "Сохранить в новый файл", filename)[0]
        if target:
            self.extract_to(row, target)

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
                    if "extents" in row:
                        reader = android_super.ExtentReader(source, row["extents"])
                    else:
                        source.seek(row["offset"])
                        reader = source
                    _copy(reader, output, row["size"], self.window.engine.stop_event.is_set,
                          self.window.bridge.progress.emit)
                message = "Сохранено: " + target
            except Exception as error:
                message = str(error)
                if created:
                    try:
                        Path(target).unlink()
                    except OSError as cleanup_error:
                        message += f"\nНе удалось удалить неполный файл {target}: {cleanup_error}"
            self.window.defer(lambda msg=message: self.finish(msg))
        if not self.window.engine.run_task(work):
            self.finish("Уже выполняется операция")

    def busy(self, busy):
        self.extract.setEnabled(not busy and not self.pending)
        self.table.setEnabled(not busy and not self.pending)
        self.stop.setEnabled(self.pending)
        enabled = not busy and not self.pending
        self.up.setEnabled(enabled)
        self.contents_table.setEnabled(enabled)
        self.contents_extract.setEnabled(enabled and self.contents_table.currentItem() is not None)
        self.contents_stop.setEnabled(self.pending)

    def scan(self):
        if self.pending or self.window.running:
            return
        self.pending = True
        self.busy(True)
        def work():
            try:
                with open(self.image, "rb") as stream:
                    size = Path(self.image).stat().st_size
                    head = stream.read(512)
                    standalone = (android_boot.image_type(head) or fat_type(head)
                                  or android_super.detected(stream, 0, size))
                    rows, warnings = ([], []) if standalone else dump_tools.partitions(self.image)
                    if not rows:
                        rows = [dict(name=Path(self.image).name, offset=0, size=size)]
                    self.window.defer(lambda: self.populate(rows))
                    for i, row in enumerate(rows):
                        dump_tools.checkpoint(self.window.engine.stop_event.is_set)
                        signature, components = self.inspect_row(stream, row)
                        self.window.defer(
                            lambda n=i, s=signature, parts=components: self.mark(n, s, parts)
                        )
                        self.window.bridge.progress.emit(100*(i+1)/len(rows), 0)
                message = "Проверены сигнатуры. " + " ".join(warnings)
            except Exception as error:
                message = str(error)
            self.window.defer(lambda msg=message: self.finish(msg))
        if not self.window.engine.run_task(work):
            self.finish("Уже выполняется операция")

    @staticmethod
    def inspect_row(stream, row):
        try:
            stream.seek(row["offset"])
            length = min(android_boot.MAX_HEADER_SIZE, row["size"])
            data = stream.read(length)
            if len(data) != length:
                raise OSError("Короткое чтение")
            signature = fs_magic(data[:2048])
            if row.get("incomplete"):
                return "Ошибка: неполный раздел, сигнатура " + signature, []
            if android_boot.image_type(data):
                version, parts = android_boot.components(data, row["size"])
                for part in parts:
                    part["offset"] += row["offset"]
                return f"{signature} v{version}", parts
            if android_super.detected(stream, row["offset"], row["size"]):
                parts, backup = android_super.partitions(stream, row["offset"], row["size"])
                for part in parts:
                    reader = android_super.ExtentReader(stream, part["extents"])
                    part["signature"] = fs_magic(reader.read(min(2048, part["size"])))
                title = "Android Super (резервная копия метаданных)" if backup else "Android Super"
                return title, parts
            return signature, []
        except (OSError, ValueError) as error:
            return "Ошибка: " + str(error), []

    def populate(self, rows):
        self.table.clear()
        for row in rows:
            item = W.QTreeWidgetItem([row["name"], str(row["offset"]), str(row["size"]), "Ожидание"])
            item.setData(0, C.Qt.UserRole, row)
            self.table.addTopLevelItem(item)

    def mark(self, index, signature, components):
        item = self.table.topLevelItem(index)
        item.setText(3, signature)
        color = "#238636" if signature == "EXT4" else ("#c43c39" if signature.startswith("Ошибка") else "#aa7815")
        item.setForeground(3, G.QBrush(G.QColor(color)))
        item.setToolTip(3, signature if signature.startswith("Ошибка") else "Целостность не проверена")
        if components:
            item.setData(0, C.Qt.UserRole + 1, components)

    def finish(self, message):
        self.pending = False
        if self.stack.currentWidget() is self.contents_page:
            self.contents_status.setText(message)
        else:
            self.status.setText(message + " " + OPEN_HINT)
        self.busy(self.window.running)

    def open_partition(self, item, column=0):
        if self.pending or self.window.running:
            return
        row = item.data(0, C.Qt.UserRole)
        components = item.data(0, C.Qt.UserRole + 1)
        if components:
            self.contents_path.setText(self.image + " / " + row["name"])
            self.contents_status.setText(item.text(3))
            self.contents_table.clear()
            for part in components:
                offset = str(part["offset"]) if part["offset"] is not None else "—"
                entry = W.QTreeWidgetItem([part["name"], offset, str(part["size"]),
                                           part.get("signature", "")])
                entry.setData(0, C.Qt.UserRole, part)
                self.contents_table.addTopLevelItem(entry)
            self.contents_table.setCurrentItem(self.contents_table.topLevelItem(0))
            self.stack.setCurrentWidget(self.contents_page)
            self.contents_table.setFocus()
            return
        if item.text(3) not in ("EXT4", "FAT12", "FAT16", "FAT32", "NTFS", "SquashFS") or row["offset"] is None:
            if item.treeWidget() is self.table:
                self.status.setText(item.text(3) if item.text(3).startswith("Ошибка") else OPEN_HINT)
            return
        self.browser_parent_page = self.stack.currentWidget()
        browser = next((b for b in self.browsers
                        if (b.offset, b.size) == (row["offset"], row["size"])), None)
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
            self.stack.setCurrentWidget(self.browser_parent_page)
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
