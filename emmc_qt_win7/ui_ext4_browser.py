"""Read-only ext4 file explorer using the shared worker orchestrator."""
from pathlib import PurePosixPath
from PyQt5 import QtCore as C, QtWidgets as W
import filesystem_reader as ext4_reader
import dump_tools


class Ext4Browser(W.QDialog):
    def __init__(self, window, image, offset, size):
        super().__init__(window)
        self.window, self.image, self.offset, self.size = window, image, offset, size
        self.pending = False
        self.current = "/"
        self.setWindowTitle("Файлы образа — " + image)
        self.resize(950, 650)
        layout = W.QVBoxLayout(self)
        bar = W.QHBoxLayout()
        layout.addLayout(bar)
        self.up = W.QPushButton("Вверх")
        self.address = W.QLineEdit("/")
        self.go = W.QPushButton("Перейти")
        self.extract = W.QPushButton("Извлечь файл")
        self.stop = W.QPushButton("СТОП")
        for widget in (self.up, self.address, self.go, self.extract, self.stop):
            bar.addWidget(widget)
        self.table = W.QTreeWidget()
        self.table.setHeaderLabels(["Имя", "Тип", "Размер, байт"])
        self.table.setRootIsDecorated(False)
        self.table.setColumnWidth(0, 350)
        layout.addWidget(self.table, 2)
        self.preview = W.QPlainTextEdit()
        self.preview.setReadOnly(True)
        layout.addWidget(self.preview, 1)
        self.status = W.QLabel("Только чтение • размер файла — до 32 МиБ, объём предпросмотра — до 64 КиБ")
        layout.addWidget(self.status)
        self.up.clicked.connect(lambda: self.load(str(PurePosixPath(self.current).parent)))
        self.go.clicked.connect(lambda: self.load(self.address.text()))
        self.address.returnPressed.connect(lambda: self.load(self.address.text()))
        self.table.itemDoubleClicked.connect(self.open_item)
        self.table.itemSelectionChanged.connect(self.selection)
        self.extract.clicked.connect(self.save_file)
        self.stop.clicked.connect(window.stop_operation)
        window.bridge.busy.connect(self.busy)
        self.busy(window.running)

    def busy(self, busy):
        enabled = not busy and not self.pending
        for widget in (self.up, self.address, self.go, self.table):
            widget.setEnabled(enabled)
        self.extract.setEnabled(enabled and self.file_selected())
        self.stop.setEnabled(self.pending)

    def file_selected(self):
        item = self.table.currentItem()
        return bool(item and item.data(0, C.Qt.UserRole)["kind"] == "file")

    def selection(self):
        self.busy(self.window.running)

    def open_item(self, item, column=0):
        row = item.data(0, C.Qt.UserRole)
        self.load(self.current.rstrip("/") + "/" + row["name"])

    def save_file(self):
        if not self.file_selected():
            return
        row = self.table.currentItem().data(0, C.Qt.UserRole)
        target = W.QFileDialog.getSaveFileName(self, "Новый файл", row["name"])[0]
        if target:
            self.load(self.current.rstrip("/") + "/" + row["name"], target)

    def load(self, internal="/", destination=None):
        if self.pending or self.window.running:
            return
        internal = "/" + internal.lstrip("/")
        self.pending = True
        self.busy(True)
        self.status.setText("Чтение…")
        def work():
            try:
                result = ext4_reader.inspect(self.image, self.offset, self.size,
                    internal, destination, cancel=self.window.engine.stop_event.is_set,
                    progress=self.window.bridge.progress.emit, include_directory_sizes=True)
            except Exception as error:
                message = "Операция отменена" if isinstance(error, dump_tools.Cancelled) else str(error)
                self.window.defer(lambda msg=message: self.finish(None, msg))
            else:
                self.window.defer(lambda: self.finish(result))
        if not self.window.engine.run_task(work):
            self.finish(None, "Уже выполняется операция")

    def finish(self, result, error=""):
        self.pending = False
        if result is None:
            self.status.setText(error)
            self.address.setText(self.current)
        elif "entries" in result:
            self.current = result["internal"]
            self.address.setText(self.current)
            self.table.clear()
            self.preview.clear()
            types = {
                "directory": ("Папка", W.QStyle.SP_DirIcon),
                "file": ("Файл", W.QStyle.SP_FileIcon),
                "symlink": ("Символическая ссылка", W.QStyle.SP_FileLinkIcon),
                "other": ("Специальный файл", W.QStyle.SP_FileIcon),
            }
            for row in sorted(result["entries"], key=lambda r: (r["kind"] != "directory", r["name"])):
                label, icon = types[row["kind"]]
                size = row["size"] if row["kind"] == "file" else row.get("directory_size")
                item = W.QTreeWidgetItem([row["name"], label, str(size) if size is not None else "—"])
                if "directory_size_error" in row:
                    item.setToolTip(2, row["directory_size_error"])
                item.setData(0, C.Qt.UserRole, row)
                item.setIcon(0, self.style().standardIcon(icon))
                self.table.addTopLevelItem(item)
            self.status.setText("%d элементов • только чтение" % self.table.topLevelItemCount())
        elif "output" in result:
            self.status.setText("Сохранено: " + result["output"])
        else:
            self.preview.setPlainText(result.get("preview", ""))
            self.status.setText(result["internal"] + (" • предпросмотр обрезан до 64 КиБ" if result.get("preview_truncated") else ""))
            self.address.setText(self.current)
        self.busy(self.window.running)

    def reject(self):
        if not self.pending:
            super().reject()

    def closeEvent(self, event):
        if self.pending:
            event.ignore()
        else:
            event.accept()
