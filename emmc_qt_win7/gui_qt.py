"""Qt Widgets frontend; all device work stays in the existing orchestrator."""
import sys

if __name__ == "__main__":
    from multiprocessing import freeze_support

    freeze_support()

from pathlib import Path
from datetime import datetime
from PyQt5 import QtCore as C, QtGui as G, QtWidgets as W
from orchestrator import AppOrchestrator
from modes.emmc import protocol as P
from modes.emmc import extcsd as E
from modes.emmc.write_files import find_write_files

ROOT = Path(__file__).resolve().parent


class Bridge(C.QObject):
    log = C.pyqtSignal(str)
    table = C.pyqtSignal(object)
    busy = C.pyqtSignal(bool)
    progress = C.pyqtSignal(float, float)
    phase = C.pyqtSignal(str)
    call = C.pyqtSignal(object)


class SpeedGraph(W.QWidget):
    def __init__(self):
        super().__init__()
        self.samples = G.QPolygonF()
        self.peak_speed = 0.0
        self.setMinimumHeight(170)

    def reset(self):
        self.samples.clear()
        self.peak_speed = 0.0
        self.update()

    def add_sample(self, elapsed, speed):
        if len(self.samples) >= 2000:
            self.samples = G.QPolygonF([
                self.samples[index] for index in range(0, len(self.samples), 2)
            ])
        self.samples.append(C.QPointF(elapsed, speed))
        self.peak_speed = max(self.peak_speed, speed)
        self.update()

    def paintEvent(self, event):
        from math import ceil, floor, log10

        painter = G.QPainter(self)
        palette = self.palette()
        background = palette.base().color()
        foreground = palette.text().color()
        curve_color = G.QColor("#91C968" if background.lightness() < 128 else "#3E751D")
        painter.fillRect(self.rect(), background)

        # Round the speed divisions to readable values and keep the peak on the scale.
        target_step = max(self.peak_speed * 1.05, 1) / 5
        magnitude = 10 ** floor(log10(target_step))
        step = next(value * magnitude for value in (1, 2, 2.5, 5, 10)
                    if value * magnitude >= target_step)
        divisions = ceil(max(self.peak_speed * 1.05, 1) / step)
        speed_ticks = [format(step * index, ".4g") for index in range(divisions + 1)]
        metrics = painter.fontMetrics()
        left = max(metrics.horizontalAdvance(label) for label in speed_ticks + ["МиБ/с"]) + 16
        top = 2 * metrics.height() + 6
        plot = self.rect().adjusted(left, top, -16, -metrics.height() - 12)
        if plot.isEmpty():
            return

        painter.setPen(foreground)
        painter.drawText(8, metrics.ascent() + 4, "МиБ/с")
        grid_color = G.QColor(foreground)
        grid_color.setAlpha(55)
        for index, label in enumerate(speed_ticks):
            y = plot.bottom() - round(index / divisions * (plot.height() - 1))
            painter.setPen(grid_color)
            painter.drawLine(plot.left(), y, plot.right(), y)
            painter.setPen(foreground)
            painter.drawText(plot.left() - 8 - metrics.horizontalAdvance(label),
                             y + (metrics.ascent() - metrics.descent()) // 2, label)
        painter.setPen(grid_color)
        painter.drawRect(plot)

        latest = self.samples[-1] if self.samples else None
        time_limit = max(latest.x(), 1) if latest is not None else 1
        axis_y = plot.bottom() + metrics.ascent() + 6
        time_label = f"{time_limit:.1f} с"
        painter.setPen(foreground)
        painter.drawText(plot.left(), axis_y, "0")
        painter.drawText(plot.right() - metrics.horizontalAdvance(time_label), axis_y, time_label)

        legend_y = metrics.height() + 3
        painter.setPen(G.QPen(curve_color, 2))
        painter.drawLine(plot.left(), legend_y - 5, plot.left() + 16, legend_y - 5)
        legend = ("Текущая: —   Максимальная: —" if latest is None else
                  f"Текущая: {latest.y():.2f} МиБ/с   Максимальная: {self.peak_speed:.2f} МиБ/с")
        painter.setPen(foreground)
        painter.drawText(plot.left() + 24, legend_y, legend)

        if self.samples:
            painter.setClipRect(plot.adjusted(-1, -1, 1, 1))
            speed_limit = step * divisions
            # Scale the stored points in Qt instead of rebuilding them on every paint.
            painter.translate(plot.left(), plot.bottom())
            painter.scale((plot.width() - 1) / time_limit,
                          -(plot.height() - 1) / speed_limit)
            pen = G.QPen(curve_color, 2)
            pen.setCosmetic(True)
            painter.setPen(pen)
            if len(self.samples) == 1:
                painter.drawPoint(self.samples[0])
            else:
                painter.drawPolyline(self.samples)


class MainWindow(W.QMainWindow):
    def __init__(self, engine_factory=AppOrchestrator):
        super().__init__()
        self.setWindowTitle("Xgecu Prog")
        self.setWindowIcon(G.QIcon(str(ROOT/"assets/xgecu_prog.ico")))
        self.resize(1180, 820)
        self.running = False
        self.boot_bytes = self.user_sectors = 0
        self.parts = []
        self.folder = ""
        self.selected = {}
        self.ext_data = self.ext_cid = self.ext_settings = None
        self.ext_tail = b""
        self.service_snapshot = None
        self.controls = []
        self.raw_log = []
        self.bridge = Bridge(self)
        self.bridge.log.connect(self.append_log)
        self.bridge.table.connect(lambda args: self.update_table(*args))
        self.bridge.busy.connect(self.set_busy)
        self.bridge.progress.connect(self.show_progress)
        self.bridge.phase.connect(self.set_phase)
        self.bridge.call.connect(lambda fn: fn())
        self.engine = engine_factory(
            log_cb=lambda s: self.bridge.log.emit(str(s)),
            table_cb=lambda *a, **kw: self.bridge.table.emit(
                (a[0], a[1] if len(a)>1 else 0, a[2] if len(a)>2 else 0, kw.get("user_sectors"))),
            task_cb=self.bridge.busy.emit, progress_cb=self.bridge.progress.emit,
            phase_cb=self.bridge.phase.emit)
        central = W.QWidget()
        self.setCentralWidget(central)
        layout = W.QVBoxLayout(central)
        top = W.QGridLayout()
        top.setHorizontalSpacing(12)
        top.setVerticalSpacing(4)
        layout.addLayout(top)
        self.voltage = W.QComboBox(); self.voltage.addItems(["1.8 V", "3.3 V"])
        self.bus = W.QComboBox(); self.bus.addItems(["4-bit", "1-bit"])
        self.preset = W.QComboBox(); self.preset.addItems(["Авто"]+list(P.PRESET_SETUP))
        self.clock = W.QComboBox()
        selectors = (("VCCQ", self.voltage), ("Шина", self.bus),
                     ("Пресет", self.preset), ("Частота", self.clock))
        for column, (label, widget) in enumerate(selectors):
            caption = W.QLabel(label)
            caption.setBuddy(widget)
            top.addWidget(caption, 0, column)
            top.addWidget(widget, 1, column)
            top.setColumnStretch(column, 1)
            self.controls.append(widget)
        self.preset.currentTextChanged.connect(self.change_preset)
        self.clock.currentTextChanged.connect(self.change_clock)
        self.uart_terminal = None
        actions = (("Инит eMMC", self.analyze), ("UART", self.open_uart_terminal))
        for column, (label, action) in enumerate(actions, start=len(selectors)):
            button = self.button(label, action)
            button.setSizePolicy(W.QSizePolicy.Expanding, W.QSizePolicy.Fixed)
            top.addWidget(button, 1, column)
            top.setColumnStretch(column, 1)
        self.notify_on_completion = W.QCheckBox("Звук по завершении")
        self.notify_on_completion.setToolTip("Воспроизвести звук после завершения фоновой операции")
        self.dark = W.QCheckBox("Тёмная тема")
        self.completion_player = None
        self.tabs = W.QTabWidget(); layout.addWidget(self.tabs, 3)
        read = self.page("Чтение")
        row = W.QHBoxLayout(); read.addLayout(row)
        # Инструменты образов находятся в отдельном разделе навигации.
        self.verify_read = W.QCheckBox("Повторная проверка чтения")
        row.addWidget(self.verify_read)
        for name in ("BOOT1","BOOT2","USER","ALL"):
            row.addWidget(self.button({"USER":"User Area","ALL":"Полное чтение"}.get(name,name),
                                     lambda _, n=name: self.dump(n)))
        self.table = W.QTableWidget(0,5)
        self.table.setHorizontalHeaderLabels(["Раздел","ФС","Первый LBA","Последний LBA","МиБ"])
        self.table.setEditTriggers(W.QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(W.QAbstractItemView.SelectRows)
        self.table.setSelectionMode(W.QAbstractItemView.SingleSelection)
        self.table.horizontalHeader().setSectionResizeMode(W.QHeaderView.Stretch)
        read.addWidget(self.table)
        row = W.QHBoxLayout(); read.addLayout(row)
        for action,label in (("read","Прочитать раздел"),("write","Записать раздел"),("erase","Стереть раздел")):
            row.addWidget(self.button(label,lambda _, a=action:self.partition_action(a)))
        write = self.page("Запись")
        write.addWidget(self.button("Выбрать папку образов",self.choose_folder))
        self.file_labels = {}
        self.cleared_file_areas = set()
        files_grid=W.QGridLayout(); write.addLayout(files_grid)
        files_grid.setHorizontalSpacing(12); files_grid.setVerticalSpacing(6)
        files_grid.setColumnStretch(1,1)
        for index,area in enumerate(("BOOT1","BOOT2","USER","EXTCSD")):
            files_grid.addWidget(W.QLabel(area),index,0,C.Qt.AlignVCenter)
            text=W.QLineEdit(); text.setReadOnly(True)
            text.setObjectName("imagePath")
            text.setPlaceholderText("Выберите папку или файл")
            text.setAlignment(C.Qt.AlignLeft | C.Qt.AlignVCenter)
            text.setMinimumWidth(0)
            text.setSizePolicy(W.QSizePolicy.Expanding,W.QSizePolicy.Fixed)
            self.file_labels[area]=text
            files_grid.addWidget(text,index,1)
            clear=W.QAction(self.style().standardIcon(W.QStyle.SP_DialogCloseButton),
                            "Очистить путь",text)
            clear.setToolTip("Очистить путь")
            clear.triggered.connect(lambda _,a=area:self.clear_image(a))
            text.addAction(clear,W.QLineEdit.TrailingPosition)
            self.controls.append(clear)
            files_grid.addWidget(self.button("Файл…",lambda _,a=area:self.choose_image(a)),index,2)
            files_grid.addWidget(self.button("Записать",lambda _,a=area:self.write_area(a)),index,3)
        row=W.QHBoxLayout(); write.addLayout(row)
        row.setSpacing(18)
        self.verify_write=W.QCheckBox("Верификация записи"); self.verify_write.setChecked(True)
        self.erase_before=W.QCheckBox("Стирание перед записью"); self.erase_before.setChecked(True)
        row.addWidget(self.verify_write); row.addWidget(self.erase_before)
        row.addStretch()
        row.addWidget(self.button("Полная запись",self.write_all))
        write.addStretch()
        erase=self.page("Стирание")
        self.erase_target=W.QComboBox(); self.erase_target.addItems(["USER","BOOT1","BOOT2","Пользовательский LBA"])
        self.erase_first=W.QLineEdit("0"); self.erase_last=W.QLineEdit("0")
        form=W.QFormLayout(); erase.addLayout(form)
        form.addRow("Область",self.erase_target); form.addRow("Первый LBA",self.erase_first); form.addRow("Последний LBA",self.erase_last)
        self.erase_target.currentTextChanged.connect(self.erase_limits)
        self.controls += [self.erase_target,self.erase_first,self.erase_last]
        erase.addWidget(self.button("Стереть",self.erase))
        erase.addStretch()
        from ui_dump_tools import DumpToolsDialog
        self.dump_tools_dialog = DumpToolsDialog(self)
        self.dump_tools_dialog.setWindowFlags(C.Qt.Widget)
        for button in self.dump_tools_dialog.findChildren(W.QPushButton):
            if button.text() == "Закрыть":
                button.hide()
        self.tabs.addTab(self.dump_tools_dialog, "Работа с образами")
        ext=self.page("EXT_CSD")
        row=W.QHBoxLayout(); ext.addLayout(row)
        for label,fn in (("Прочитать с чипа",self.read_ext),("Открыть файл",self.open_ext),
                         ("Сравнить",self.compare_ext),("Сохранить",self.save_ext)):
            row.addWidget(self.button(label,fn))
        self.ext_text=W.QPlainTextEdit(); self.ext_text.setReadOnly(True); ext.addWidget(self.ext_text)
        row=W.QHBoxLayout(); ext.addLayout(row)
        self.ext_field=W.QComboBox()
        self.ext_field.addItems([str(i)+" "+E.WRITE_FIELDS[i] for i in (177,179,162,178)]+["160 PARTITIONING_SUPPORT (только чтение)"])
        self.ext_value=W.QLineEdit(); self.ext_value.setMaximumWidth(80)
        self.controls += [self.ext_field,self.ext_value]
        self.ext_field.currentTextChanged.connect(self.field_value)
        row.addWidget(self.ext_field); row.addWidget(self.ext_value)
        row.addWidget(self.button("Записать поле",self.write_ext))
        tests=self.page("Тесты")
        row=W.QHBoxLayout(); tests.addLayout(row)
        self.test_kind=W.QComboBox(); self.test_kind.addItems(["Чтение","Запись"])
        self.controls.append(self.test_kind)
        row.addWidget(self.test_kind); row.addWidget(self.button("Тест всей User Area",self.benchmark))
        self.live_test_graph = W.QCheckBox("График во время теста")
        self.live_test_graph.setChecked(True)
        self.live_test_graph.setToolTip("Снимите флажок, чтобы отрисовать график после завершения теста.")
        self.controls.append(self.live_test_graph)
        tests.addWidget(self.live_test_graph)
        self.graph = SpeedGraph()
        tests.addWidget(self.graph)
        self.test_summary = W.QLabel()
        tests.addWidget(self.test_summary)
        self.build_service()
        footer=W.QHBoxLayout(); layout.addLayout(footer)
        self.status=W.QLabel("Готово"); footer.addWidget(self.status)
        self.progress=W.QProgressBar(); self.progress.setRange(0,1000); footer.addWidget(self.progress,1)
        self.stop=W.QPushButton("СТОП"); self.stop.clicked.connect(self.stop_operation); self.stop.setEnabled(False); footer.addWidget(self.stop)
        tools=W.QHBoxLayout(); layout.addLayout(tools)
        self.filter=W.QLineEdit(); self.filter.setPlaceholderText("Фильтр журнала")
        self.filter.textChanged.connect(self.render_log); tools.addWidget(self.filter)
        copy=W.QPushButton("Копировать весь журнал"); copy.clicked.connect(lambda:W.QApplication.clipboard().setText("\n".join(self.raw_log))); tools.addWidget(copy)
        self.log_view=W.QPlainTextEdit(); self.log_view.setReadOnly(True); layout.addWidget(self.log_view,2)
        from qt_design import apply
        apply(self)
        self.preferences = C.QSettings("Xgecu Prog", "Xgecu Prog Qt")
        self.dark.setChecked(self.preferences.value("appearance/dark", True, type=bool))
        self.theme(self.dark.isChecked())
        self.dark.toggled.connect(self.theme)
        self.notify_on_completion.setChecked(
            self.preferences.value("notifications/completionSound", False, type=bool)
        )
        self.notify_on_completion.toggled.connect(
            lambda enabled: self.preferences.setValue("notifications/completionSound", enabled)
        )
        self.change_preset("Авто")
        self.refresh_files()

    def open_uart_terminal(self, _=False):
        if self.uart_terminal is None:
            from ui_uart_terminal import UartTerminalDialog
            self.uart_terminal = UartTerminalDialog(self)
        self.uart_terminal.show()
        self.uart_terminal.raise_()
        self.uart_terminal.activateWindow()

    def open_dump_tools(self, _=False):
        if self.running:
            return
        self.tabs.setCurrentWidget(self.dump_tools_dialog)

    def page(self,title):
        widget=W.QWidget(); lay=W.QVBoxLayout(widget); self.tabs.addTab(widget,title); return lay

    def button(self,label,fn):
        b=W.QPushButton(label)
        def invoke():
            try: fn(False)
            except TypeError as exc:
                # Do not retry calls that raised TypeError inside an operation.
                self.append_log("[-] "+str(exc))
            except Exception as exc: self.append_log("[-] "+str(exc))
        b.clicked.connect(invoke)
        self.controls.append(b)
        return b

    def defer(self,fn):
        self.bridge.call.emit(fn)

    def settings(self):
        return (self.voltage.currentIndex()==0,self.bus.currentText(),
                self.preset.currentText(),self.clock.currentText())

    def confirm(self,text):
        return W.QMessageBox.question(self,"Xgecu Prog",text,
            W.QMessageBox.Yes|W.QMessageBox.No,W.QMessageBox.No)==W.QMessageBox.Yes

    def theme(self,dark):
        from qt_design import theme
        theme(self, dark)
        self.preferences.setValue("appearance/dark", dark)

    def change_preset(self,label):
        P.DEFAULT_PRESET=label
        self.clock.blockSignals(True); self.clock.clear()
        self.clock.addItems(["Авто"] if label=="Авто" else ["8 МГц","16 МГц","20 МГц","30 МГц"]+
                            (["30 МГц (эксп.)"] if label=="THGA" else []))
        if label!="Авто": self.clock.setCurrentText("30 МГц (эксп.)" if label=="THGA" else "30 МГц")
        self.clock.blockSignals(False); self.change_clock(self.clock.currentText())
        self.clock.setEnabled(label!="Авто" and not self.running)

    def change_clock(self,label):
        if label and label!="Авто":
            P.DEFAULT_CLOCK_MHZ=int(label.split()[0]); P.DEFAULT_LEGACY_30="эксп." in label

    def set_busy(self,busy):
        was_busy = self.running
        self.running=busy
        for w in self.controls: w.setEnabled(not busy)
        self.clock.setEnabled(not busy and self.preset.currentText()!="Авто")
        self.stop.setEnabled(busy)
        if busy:
            self.status.setText("Выполняется"); self.progress.setValue(0)
        else:
            self.status.setText("Операция закончена — см. журнал")
            uart_active = self.uart_terminal is not None and self.uart_terminal.outbound is not None
            if (was_busy and self.notify_on_completion.isChecked()
                    and not self.engine.stop_event.is_set() and not uart_active):
                self.play_completion_sound()

    def play_completion_sound(self):
        from PyQt5.QtMultimedia import QMediaContent, QMediaPlayer

        if self.completion_player is None:
            self.completion_player = QMediaPlayer(self)
            self.completion_player.error.connect(self.log_completion_sound_error)
        player = self.completion_player
        if not player.isAvailable():
            self.append_log("[!] Звук завершения недоступен: Qt не нашёл службу воспроизведения.")
            return
        player.stop()
        player.setMedia(QMediaContent(C.QUrl.fromLocalFile(str(ROOT / "129391588.mp3"))))
        player.play()

    def log_completion_sound_error(self, error):
        if error:
            self.append_log(f"[!] Звук завершения: {self.completion_player.errorString()}")

    def set_phase(self,phase):
        self.status.setText("Выполняется: "+phase); self.progress.setValue(0)

    def show_progress(self,percent,speed):
        self.progress.setValue(round(max(0,min(100,percent))*10))
        self.progress.setFormat("%.1f%% | %.2f МиБ/с" % (percent,speed))

    def append_log(self,message):
        stamp=datetime.now().strftime("[%H:%M:%S] ")
        self.raw_log.extend(stamp+s for s in str(message).splitlines())
        self.render_log()

    def render_log(self):
        query=self.filter.text().casefold()
        self.log_view.setPlainText("\n".join(s for s in self.raw_log if query in s.casefold()))
        self.log_view.verticalScrollBar().setValue(self.log_view.verticalScrollBar().maximum())

    def invalidate(self):
        self.ext_data=self.ext_cid=self.ext_settings=None
        self.service_snapshot=None
        self.chip_status.clear()
        self.boot_bytes=self.user_sectors=0
        self.parts=[]; self.table.setRowCount(0)
        self.refresh_files()

    def analyze(self,_=False):
        if self.running: return
        from modes.emmc.autoconfig import forget
        forget(); self.invalidate()
        settings=self.settings()
        self.engine.run_read_info(*settings[:2],
            result_cb=lambda info:self.defer(lambda:self.info_result(info,settings)))

    def info_result(self,info,settings):
        self.show_ext(info["extcsd"],info["cid"],settings)
        if settings == self.settings():
            self.chip_status.show_snapshot(info)
        from modes.emmc.service import _snapshot
        self.service_result(_snapshot(info["cid"],info["csd_response"],info["extcsd"]))

    def update_table(self,parts,boot=0,user_mb=0,user_sectors=None):
        self.parts=list(parts); self.boot_bytes=boot
        self.user_sectors=int(user_sectors if user_sectors is not None else user_mb*1024*1024//512)
        self.table.setRowCount(len(parts))
        for row,part in enumerate(parts):
            for col,value in enumerate((part.get("name",""),part.get("fs","?"),part.get("first",0),
                                        part.get("last",0),"%.2f"%part.get("size",0))):
                self.table.setItem(row,col,W.QTableWidgetItem(str(value)))
        self.refresh_files(); self.erase_limits()

    def dump(self,area):
        if area=="ALL":
            folder=W.QFileDialog.getExistingDirectory(self,"Папка для полного чтения")
            if folder:self.engine.run_dump_all(*self.settings()[:2],folder,verify=self.verify_read.isChecked())
        else:
            path=W.QFileDialog.getSaveFileName(self,"Сохранить "+area,
                    "userdata.img" if area=="USER" else area+".bin")[0]
            if not path:return
            if area=="USER":self.engine.run_dump_userdata(*self.settings()[:2],path,verify=self.verify_read.isChecked())
            else:self.engine.run_dump_boot(*self.settings()[:2],area,None,path,verify=self.verify_read.isChecked())

    def partition_action(self,action):
        row=self.table.currentRow()
        if row<0:raise ValueError("Выберите раздел")
        part=self.parts[row]; name=part.get("name","partition")
        args=(*self.settings()[:2],name,part["first"],part["last"])
        if action=="read":
            import re
            from pathlib import PureWindowsPath

            stem = re.sub(r'[<>:"/\\|?*\x00-\x1f\x7f-\x9f]', "_", name).strip(" .") or "partition"
            if PureWindowsPath(stem.split(".", 1)[0].rstrip()).is_reserved():
                stem = "_" + stem
            path = W.QFileDialog.getSaveFileName(self, "Сохранить раздел", f"{stem}.img")[0]
            if path:self.engine.run_dump_part(*args,path,verify=self.verify_read.isChecked())
        elif action=="write":
            path=W.QFileDialog.getOpenFileName(self,"Образ раздела")[0]
            if path and self.confirm("Записать "+path+" в "+name+"?"):
                self.engine.run_write_part(*args,path,verify=self.verify_write.isChecked(),erase_before=self.erase_before.isChecked())
        elif self.confirm("Стереть раздел "+name+"? Данные будут удалены."):
            self.engine.run_erase_task(*self.settings()[:2],"USER",part["first"],part["last"])

    def choose_folder(self,_=False):
        folder=W.QFileDialog.getExistingDirectory(self,"Папка образов",self.folder)
        if folder:
            self.folder=folder; self.selected.clear(); self.cleared_file_areas.clear()
            self.refresh_files()

    def choose_image(self,area):
        path=W.QFileDialog.getOpenFileName(self,"Образ "+area,self.folder)[0]
        if path:
            self.selected[area]=path; self.cleared_file_areas.discard(area)
            self.refresh_files()

    def clear_image(self,area):
        if self.running:return
        self.selected.pop(area,None)
        self.cleared_file_areas.add(area)
        self.refresh_files()

    def refresh_files(self):
        self.files=find_write_files(self.folder,{"BOOT1":self.boot_bytes,"BOOT2":self.boot_bytes,
                                                "USER":self.user_sectors*512},self.selected)
        for area in self.cleared_file_areas:
            self.files[area]={"path":"","status":"Файл не выбран","ready":False}
        for area,label in self.file_labels.items():
            f=self.files[area]
            label.setText(f["path"])
            label.setCursorPosition(0)
            label.setToolTip((f["status"]+"\n"+f["path"]).strip())
            label.setToolTipDuration(15000)
            issue = ("error" if f["status"].startswith("Ошибка") else
                     "warning" if f["path"] and (not f["ready"] or
                                                f["status"].startswith("Предупреждение:")) else "")
            label.setProperty("imageState",issue)
            color = {"error":"#C43C39","warning":"#AA7815"}.get(issue)
            label.setStyleSheet("QLineEdit { border: 2px solid %s; }" % color if color else "")

    def ext_payload(self):
        self.refresh_files(); row=self.files["EXTCSD"]
        if not row["ready"]:raise ValueError("EXT_CSD: "+row["status"])
        if self.ext_cid is None or self.settings()!=self.ext_settings:
            raise ValueError("Прочитайте EXT_CSD с чипа, используя текущие настройки подключения")
        target,_=E.load_file(row["path"]); plan=E.write_plan(self.ext_data,target)
        prompt="CID: "+self.ext_cid.hex()+"\n"
        prompt+="\n".join("[%d] %02X → %02X"%(i,old,new) for i,old,new in plan)
        if any(i==162 or (i==178 and v&0x10) for i,o,v in plan):
            prompt+="\nВНИМАНИЕ: изменение RST_n и включение постоянной защиты могут быть НЕОБРАТИМЫМИ."
        prompt+="\nПоле 160 не записывается; PARTITION_ACCESS сохраняется. Применить?"
        if plan and not self.confirm(prompt):return None
        return bytes(self.ext_data),bytes(self.ext_cid),target

    def ext_callback(self,settings):
        return lambda data,cid:self.defer(lambda:self.show_ext(data,cid,settings))

    def write_area(self,area):
        self.refresh_files(); row=self.files[area]
        if not row["ready"]:raise ValueError(row["status"])
        settings=self.settings()
        if area=="EXTCSD":
            payload=self.ext_payload()
            if payload:
                self.ext_cid=None
                self.engine.run_write_extcsd_file(*settings[:2],payload,result_cb=self.ext_callback(settings))
        elif self.confirm("Записать "+row["path"]+" в "+area+"?"):
            self.engine.run_write_task(*settings[:2],area,row["path"],
                verify=self.verify_write.isChecked(),erase_before=self.erase_before.isChecked())

    def write_all(self,_=False):
        self.refresh_files()
        for area in ("BOOT1","BOOT2","USER"):
            if not self.files[area]["ready"]:raise ValueError(area+": "+self.files[area]["status"])
        files={a:self.files[a]["path"] for a in ("BOOT1","BOOT2","USER")}
        payload=None; ext=self.files["EXTCSD"]
        if ext["path"]:
            payload=self.ext_payload()
            if payload is None:return
            files["EXTCSD"]=ext["path"]
        elif ext["status"].startswith(("Найдено файлов:","Не удалось")):raise ValueError(ext["status"])
        if not self.confirm("Записать BOOT1 → BOOT2 → User Area"+(" → EXT_CSD" if payload else "")+"?"):return
        settings=self.settings()
        if payload:self.ext_cid=None
        self.engine.run_write_all(*settings[:2],files,verify=self.verify_write.isChecked(),
            erase_before=self.erase_before.isChecked(),extcsd=payload,result_cb=self.ext_callback(settings))

    def erase_limits(self,_=None):
        area=self.erase_target.currentText()
        if area=="Пользовательский LBA":return
        sectors=self.boot_bytes//512 if area.startswith("BOOT") else self.user_sectors
        self.erase_first.setText("0"); self.erase_last.setText(str(max(0,sectors-1)))

    def erase(self,_=False):
        first=int(self.erase_first.text()); last=int(self.erase_last.text())
        if first<0 or last<first:raise ValueError("Некорректный диапазон LBA")
        area=self.erase_target.currentText()
        if area=="Пользовательский LBA":area="USER"
        capacity=self.boot_bytes//512 if area.startswith("BOOT") else self.user_sectors
        if not capacity or last>=capacity:raise ValueError("Выполните «Инит eMMC»; диапазон должен находиться в пределах выбранной области")
        if self.confirm("Стереть %s, LBA %d..%d? Данные будут удалены."%(area,first,last)):
            self.engine.run_erase_task(*self.settings()[:2],area,first,last)

    def show_ext(self,data,cid=None,settings=None,tail=b""):
        self.ext_data=E.validate(data); self.ext_cid=cid
        self.ext_settings=settings; self.ext_tail=tail
        self.ext_text.setPlainText(("CID: "+cid.hex()+"\n" if cid else "Файл (запись требует свежего снимка чипа)\n")+E.describe(data))
        self.field_value()

    def field_value(self,_=None):
        if self.ext_data is not None:
            self.ext_value.setText("%02X"%self.ext_data[int(self.ext_field.currentText().split()[0])])

    def read_ext(self,_=False):
        settings=self.settings(); self.ext_cid=None
        self.engine.run_read_extcsd(*settings[:2],self.ext_callback(settings))

    def open_ext(self,_=False):
        path=W.QFileDialog.getOpenFileName(self,"EXT_CSD 512/544 байта")[0]
        if not path:return
        data,tail=E.load_file(path); self.selected["EXTCSD"]=path; self.refresh_files()
        if self.ext_cid is None:self.show_ext(data,tail=tail)
        else:self.ext_text.appendPlainText("\n"+E.compare(self.ext_data,data))

    def compare_ext(self,_=False):
        if self.ext_data is None:raise ValueError("Сначала прочитайте или откройте EXT_CSD")
        path=W.QFileDialog.getOpenFileName(self,"Сравнение EXT_CSD")[0]
        if path:self.ext_text.appendPlainText("\n"+E.compare(self.ext_data,E.load_file(path)[0]))

    def save_ext(self,_=False):
        if self.ext_data is None:raise ValueError("Нет снимка EXT_CSD")
        path=W.QFileDialog.getSaveFileName(self,"Сохранить EXT_CSD","extcsd.bin")[0]
        if path:Path(path).write_bytes(self.ext_data+self.ext_tail)

    def write_ext(self,_=False):
        if self.ext_cid is None or self.ext_settings!=self.settings():
            raise ValueError("Прочитайте EXT_CSD с чипа, используя текущие настройки подключения")
        i=int(self.ext_field.currentText().split()[0]); value=int(self.ext_value.text(),16)
        old=E.validate_write(self.ext_data,i,value,allow_otp=True)
        if old==value:return
        prompt="CID: %s\nEXT_CSD [%d]: %02X → %02X"%(self.ext_cid.hex(),i,old,value)
        if i==162 or (i==178 and value&0x10):
            prompt+="\nНЕОБРАТИМАЯ настройка. RST_n / постоянная защита."
        if not self.confirm(prompt+"\nЗаписать и проверить чтением?"):return
        data,cid,settings=self.ext_data,self.ext_cid,self.settings(); self.ext_cid=None
        self.engine.run_write_extcsd(*settings[:2],i,value,data,cid,self.ext_callback(settings),allow_otp=i in (162,178))

    def benchmark(self,_=False):
        from modes.emmc.benchmark import run_benchmark
        from modes.emmc.benchmark_process import run_read_benchmark

        kind="write" if self.test_kind.currentIndex()==1 else "read"
        prompt=("Тест записи УДАЛИТ ВСЕ ДАННЫЕ в User Area, включая разметку. Нужна резервная копия."
                if kind=="write" else "Прочитать всю область User Area для проверки скорости?")
        if not self.confirm(prompt+"\nПродолжить?"):return
        voltage, bus = self.settings()[:2]
        read_settings = (P.DEFAULT_PRESET, P.DEFAULT_CLOCK_MHZ, P.DEFAULT_LEGACY_30)
        live_graph = self.live_test_graph.isChecked()
        self.graph.reset()
        self.test_summary.setText("Ожидание измерений…")
        if not live_graph:
            self.graph.repaint()
            self.graph.setUpdatesEnabled(False)

        def sample(elapsed, speed, percent):
            self.defer(lambda: self.graph_sample(elapsed, speed, percent))

        def work():
            try:
                operation = "чтения" if kind == "read" else "записи"
                graph_mode = "график в реальном времени" if live_graph else "график после теста"
                self.engine.log(f"[*] Тест {operation} User Area — {graph_mode}.")
                if kind == "read":
                    run_read_benchmark(self.engine.log, voltage, bus, read_settings, sample,
                                       self.engine.stop_event)
                else:
                    run_benchmark(self.engine.log, voltage, bus, kind, sample,
                                  self.engine.stop_event.is_set)
            finally:
                if not live_graph:
                    self.defer(lambda: self.graph.setUpdatesEnabled(True))

        if not self.engine.run_task(work) and not live_graph:
            self.graph.setUpdatesEnabled(True)

    def graph_sample(self,t,speed,pct):
        self.graph.add_sample(t, speed)
        self.test_summary.setText("%.1f%% | %.1f с | %.2f МиБ/с"%(pct,t,speed))
        self.show_progress(pct,speed)

    def stop_operation(self):
        self.status.setText("Остановка…"); self.engine.stop_operation()

    def closeEvent(self,event):
        if self.running:
            W.QMessageBox.information(self,"Операция выполняется","Нажмите СТОП и дождитесь завершения операции.")
            event.ignore()
        else:event.accept()

    def build_service(self):
        page=self.page("Сервис")
        page.addWidget(W.QLabel("Для смены CID, сброса RST_n и сброса RPMB выберите прошивку, соответствующую маркировке на корпусе eMMC."))
        self.service_text=W.QPlainTextEdit(); self.service_text.setReadOnly(True); page.addWidget(self.service_text)
        row=W.QHBoxLayout(); page.addLayout(row)
        row.addWidget(self.button("Прочитать чип",self.analyze))
        self.firmware=W.QComboBox()
        import json
        catalog=ROOT/"assets/firmware/catalog.json"
        self.catalog={e["label"]:e for e in json.loads(catalog.read_text(encoding="utf-8"))} if catalog.is_file() else {}
        self.firmware.addItems(sorted(self.catalog)); row.addWidget(self.firmware); self.controls.append(self.firmware)
        self.cid_edit=W.QLineEdit(); self.cid_edit.setPlaceholderText("CID: 32 шестнадцатеричных символа"); page.addWidget(self.cid_edit)
        self.controls.append(self.cid_edit)
        row=W.QHBoxLayout(); page.addLayout(row)
        row.addWidget(self.button("Открыть RAW CID",self.load_cid))
        for action,label in (("cid","Сменить CID"),("rstn","Сбросить RST_n"),("rpmb","Сбросить RPMB")):
            row.addWidget(self.button(label,lambda _,a=action:self.service_action(a)))

    def load_cid(self,_=False):
        path=W.QFileDialog.getOpenFileName(self,"RAW CID: ровно 16 байт")[0]
        if path:
            raw=Path(path).read_bytes()
            if len(raw)!=16:raise ValueError("RAW CID должен содержать ровно 16 байт")
            self.cid_edit.setText(raw.hex())

    def service_result(self,result):
        self.service_snapshot=result; self.cid_edit.setText(result["cid"])
        import json
        self.service_text.setPlainText(json.dumps(result,ensure_ascii=False,indent=2,default=str))

    def service_action(self,action):
        import hashlib
        from modes.emmc.service import prepare_firmware,parse_cid
        from modes.emmc.rpmb import prepare_reset_images
        expected=dict(self.service_snapshot) if self.service_snapshot else None
        if expected is None:raise ValueError("Сначала считайте сведения о чипе")
        entry=self.catalog[self.firmware.currentText()]
        path=ROOT/"assets/firmware"/entry["file"]
        if hashlib.sha256(path.read_bytes()).hexdigest()!=entry["sha256"]:
            raise ValueError("Контрольная сумма firmware не совпала")
        cid_text=self.cid_edit.text()
        if action=="rpmb":prepare_reset_images(str(path),expected)
        else:
            prepare_firmware(str(path),snapshot=expected,vendor_patch=action=="cid",rstn_patch=action=="rstn")
            prepare_firmware(str(path),snapshot=expected,vendor_patch=False)
        prompt="CID: "+expected["cid"]+"\nBIN: "+str(path)
        if action=="cid":
            cid_text=parse_cid(cid_text,bytes.fromhex(expected["cid"])).hex()
            prompt+="\nНовый CID: "+cid_text+"\nVendor-патч → запись CID → возврат исходного gate. Каждый этап проверяется."
        elif action=="rstn":
            value=bytes.fromhex(expected["ext_csd"])[162]
            if value not in (1,2):raise ValueError("Значение RST_N_FUNCTION уже равно 0 или неизвестно")
            prompt+="\nRST_N_FUNCTION %d → 0. Патч → запись → возврат firmware. Сброс 2→0 не проверен."%value
        else:
            prompt+="\nСброс счётчика и состояния ключа RPMB. Нужна прошивка T48 RPM4 или Uart5. Затирание байтов ключа и физическое снятие питания не подтверждены."
        prompt+="\nБудет изменена прошивка eMMC. Текущая прошивка не считывается. Нужна резервная копия.\nСовместимость BIN с чипом проверяется отдельно. После нажатия СТОП операция будет остановлена по завершении текущей последовательности действий. Продолжить?"
        if not self.confirm(prompt):return
        self.invalidate()
        folder=W.QStandardPaths.writableLocation(W.QStandardPaths.AppLocalDataLocation) if hasattr(W,"QStandardPaths") else C.QStandardPaths.writableLocation(C.QStandardPaths.AppLocalDataLocation)
        self.engine.run_emmc_service(action,str(Path(folder)/"service_logs"),
            lambda result:self.defer(lambda:self.service_result(result)),expected=expected,
            firmware_path=str(path),cid_text=cid_text,
            error_cb=lambda error:self.defer(lambda:self.service_text.setPlainText("Ошибка: "+error+"\nПовторно считайте сведения о чипе.")))


def main():
    app=W.QApplication(sys.argv)
    app.setApplicationName("Xgecu Prog Qt")
    app.setStyle("Fusion")
    window = MainWindow()
    window.showMaximized()
    if sys.platform == "win32":
        # Sublime builds may pass STARTF_USESHOWWINDOW/SW_HIDE to Python.
        # Explicitly show the application's window in its maximized state.
        import ctypes
        sw_showmaximized = 3
        ctypes.windll.user32.ShowWindow(ctypes.c_void_p(int(window.winId())), sw_showmaximized)
    return app.exec_()


if __name__=="__main__":
    sys.exit(main())
