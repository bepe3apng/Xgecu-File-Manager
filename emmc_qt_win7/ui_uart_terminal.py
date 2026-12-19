"""Окно UART4 для фоновой сессии T48."""
import codecs
from queue import Full, Queue
from threading import Lock

from PyQt5 import QtCore as C, QtGui as G, QtWidgets as W

from modes.uart_terminal import BAUD_RATES, FRAME_CODES, baud_divider, run_terminal
from t48_usb import usb_operation


class UartTerminalDialog(W.QDialog):
    PENDING_RX_LIMIT = 16384
    ENDINGS = {"Без окончания": b"", "LF": b"\n", "CR": b"\r", "CRLF": b"\r\n"}
    RX_WARNINGS = (
        "чётность", "кадр", "шум", "переполнение UART", "заполнен буфер T48",
        "сокращён вывод на ПК",
    )

    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.engine = window.engine
        self.outbound = None
        self.connected = False
        self.close_pending = False
        self.result = None
        self.lock = Lock()
        self.pending_rx = bytearray()
        self.rx_count = self.tx_count = self.flags = 0
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.setObjectName("uartTerminal")
        self.setWindowTitle("UART · T48")
        self.resize(760, 470)

        layout = W.QVBoxLayout(self)
        toolbar = W.QHBoxLayout()
        self.baud = W.QComboBox()
        for baud in BAUD_RATES:
            self.baud.addItem(f"{baud:,}".replace(",", " "), baud)
        self.baud.setCurrentIndex(self.baud.findData(115200))
        self.baud.setToolTip("Расчёт по номинальной частоте APB1 120 МГц")
        self.frame = W.QComboBox()
        self.frame.addItems(list(FRAME_CODES))
        self.frame.setToolTip("Биты данных, чётность (N — без, E — чётная, O — нечётная), стоп-биты")
        self.connect_button = W.QPushButton("Подключить")
        self.connect_button.clicked.connect(self._toggle_connection)
        self.mode = W.QComboBox()
        self.mode.addItems(["Текст UTF-8", "HEX"])
        self.mode.currentIndexChanged.connect(self._change_mode)
        clear = W.QPushButton("Очистить RX")
        clear.clicked.connect(self._clear_rx)
        for selector in (self.baud, self.frame, self.mode):
            selector.setProperty("uartToolbarControl", True)
        toolbar.addWidget(W.QLabel("Бод"), alignment=C.Qt.AlignVCenter)
        toolbar.addWidget(self.baud, alignment=C.Qt.AlignVCenter)
        toolbar.addStretch()
        toolbar.addWidget(W.QLabel("Кадр"), alignment=C.Qt.AlignVCenter)
        toolbar.addWidget(self.frame, alignment=C.Qt.AlignVCenter)
        toolbar.addStretch()
        toolbar.addWidget(self.connect_button, alignment=C.Qt.AlignVCenter)
        toolbar.addStretch()
        toolbar.addWidget(self.mode, alignment=C.Qt.AlignVCenter)
        toolbar.addStretch()
        toolbar.addWidget(clear, alignment=C.Qt.AlignVCenter)
        layout.addLayout(toolbar)

        self.output = W.QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setFont(G.QFont("Consolas", 10))
        self.output.setPlaceholderText("Принятые данные RX")
        layout.addWidget(self.output, 1)

        row = W.QHBoxLayout()
        self.input = W.QLineEdit()
        self.input.setPlaceholderText("Данные TX")
        self.input.setFont(G.QFont("Consolas", 10))
        self.input.returnPressed.connect(self._send)
        self.input.textEdited.connect(lambda: self._show_tx_feedback(""))
        self.ending = W.QComboBox()
        self.ending.addItems(self.ENDINGS.keys())
        self.send_button = W.QPushButton("Отправить")
        self.send_button.clicked.connect(self._send)
        help_button = W.QPushButton("Помощь")
        help_button.clicked.connect(self._show_pinout)
        close = W.QPushButton("Закрыть")
        close.clicked.connect(self.reject)
        for button in (self.connect_button, clear, self.send_button, help_button, close):
            button.setAutoDefault(False)
        row.addWidget(self.input, 1)
        row.addWidget(self.ending)
        row.addWidget(self.send_button)
        row.addWidget(help_button)
        row.addWidget(close)
        layout.addLayout(row)
        self.status = W.QLabel("Отключено")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.tx_feedback = W.QLabel()
        self.tx_feedback.setWordWrap(True)
        self.tx_feedback.hide()
        layout.addWidget(self.tx_feedback)

        self.timer = C.QTimer(self)
        self.timer.setInterval(50)
        self.timer.timeout.connect(self._refresh_rx)
        window.bridge.busy.connect(self._busy_changed)
        self._update_controls()

    def _show_pinout(self):
        dialog = W.QDialog(self)
        dialog.setWindowTitle("UART · Распиновка ISP T48")
        layout = W.QVBoxLayout(dialog)
        pinout = W.QLabel(
            "Pinout:\n"
            "7   TX (PC10)   RX внешнего устройства\n"
            "5   RX (PC11)   TX внешнего устройства\n"
            "16  GND         GND внешнего устройства\n"
            "\n"
            "              ISP T48\n"
            "        +---------------+\n"
            " GND <--| 16 o     o 15 |\n"
            "        | 14 o     o 13 |\n"
            "        | 12 o     o 11 |\n"
            "        | 10 o     o  9 |\n"
            "        |  8 o     o  7 |---- TX T48 ----> RX устройства\n"
            "        |  6 o     o  5 |<--- RX T48 ----- TX устройства\n"
            "        |  4 o     o  3 |\n"
            "        |  2 o     o  1 |\n"
            "        +---------------+"
        )
        pinout.setTextFormat(C.Qt.PlainText)
        pinout.setFont(G.QFont("Consolas", 10))
        pinout.setTextInteractionFlags(C.Qt.TextSelectableByMouse | C.Qt.TextSelectableByKeyboard)
        layout.addWidget(pinout)
        buttons = W.QDialogButtonBox(W.QDialogButtonBox.Close)
        buttons.button(W.QDialogButtonBox.Close).setText("Закрыть")
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec_()
        dialog.deleteLater()

    def _update_controls(self):
        active = self.outbound is not None
        stopping = active and self.engine.stop_event.is_set()
        self.connect_button.setEnabled(
            (self.connected and not stopping) or (not active and not self.window.running)
        )
        self.baud.setEnabled(not active)
        self.frame.setEnabled(not active)
        self.connect_button.setText("Отключить" if active else "Подключить")
        self.input.setEnabled(self.connected and not stopping)
        self.send_button.setEnabled(self.input.isEnabled())
        self.ending.setEnabled(self.input.isEnabled() and not self.mode.currentIndex())

    def _toggle_connection(self):
        if self.outbound is not None:
            self._stop()
            return
        divider = baud_divider(self.baud.currentData())
        frame = self.frame.currentText()
        outbound = Queue(maxsize=16)
        self.outbound = outbound
        self.decoder.reset()
        self.rx_count = self.tx_count = self.flags = 0
        self.status.setText("Подключение…")
        self._update_controls()

        def worker():
            message = "Отключено"
            try:
                # STOP проверяется между запросами, чтобы сохранить пару команда–ответ.
                with usb_operation(None):
                    run_terminal(
                        divider, outbound, self.engine.stop_event,
                        lambda: self.window.defer(self._opened), self._receive, self._sent,
                        frame=frame,
                    )
            except Exception as exc:
                message = str(exc)
                self.engine.log(f"[!] UART4: {message}")
            finally:
                self.window.defer(lambda: self._finished(message))

        if self.engine.run_task(worker):
            self.timer.start()
        else:
            self.outbound = None
            self.status.setText("T48 занят другой операцией")
            self._update_controls()

    def _opened(self):
        if self.engine.stop_event.is_set():
            return
        self.connected = True
        self._update_controls()
        self._refresh_rx()
        self.input.setFocus()

    def _finished(self, message):
        self.result = message
        self._finish_when_idle()

    def _busy_changed(self, busy):
        if not busy:
            self._finish_when_idle()
        self._update_controls()

    def _finish_when_idle(self):
        if self.result is None or self.window.running:
            return
        self.connected = False
        self._refresh_rx()
        self.timer.stop()
        self.outbound = None
        self.status.setText(self.result)
        self.result = None
        self._update_controls()
        if self.close_pending:
            self.close_pending = False
            super().reject()

    def _stop(self):
        if not self.engine.stop_event.is_set():
            self.engine.stop_operation()
        self._update_controls()
        self.status.setText("Отключение…")

    def reject(self):
        if self.outbound is None:
            super().reject()
        else:
            self.close_pending = True
            self._stop()

    def closeEvent(self, event):
        if self.outbound is None:
            super().closeEvent(event)
        else:
            self.reject()
            event.ignore()

    def _receive(self, data, flags):
        with self.lock:
            self.rx_count += len(data)
            self.pending_rx.extend(data)
            if len(self.pending_rx) > self.PENDING_RX_LIMIT:
                del self.pending_rx[:-self.PENDING_RX_LIMIT]
                flags |= 32
            self.flags |= flags

    def _sent(self, data):
        with self.lock:
            self.tx_count += len(data)

    def _refresh_rx(self):
        with self.lock:
            data = bytes(self.pending_rx)
            self.pending_rx.clear()
            rx, tx, flags = self.rx_count, self.tx_count, self.flags
            self.flags &= ~32
        if flags & 32:
            self.decoder.reset()
        if data:
            addition = data.hex(" ").upper() + " " if self.mode.currentIndex() else self.decoder.decode(data)
            cursor = self.output.textCursor()
            cursor.movePosition(G.QTextCursor.End)
            cursor.insertText(addition)
            self.output.setTextCursor(cursor)
        if self.connected and self.engine.stop_event.is_set():
            self._update_controls()
            self.status.setText("Отключение…")
        elif self.connected:
            warnings = [label for bit, label in enumerate(self.RX_WARNINGS) if flags & (1 << bit)]
            status = f"Uart5 · Подключено · RX {rx} · TX {tx}"
            if warnings:
                status += " · " + ", ".join(warnings)
            self.status.setText(status)

    def _clear_rx(self):
        with self.lock:
            self.pending_rx.clear()
        self.decoder.reset()
        self.output.clear()

    def _change_mode(self):
        self._clear_rx()
        self._update_controls()

    def _show_tx_feedback(self, message):
        self.tx_feedback.setText(message)
        self.tx_feedback.setVisible(bool(message))

    def _send(self):
        if not self.connected or self.engine.stop_event.is_set():
            return
        self._show_tx_feedback("")
        try:
            if self.mode.currentIndex():
                data = bytes.fromhex(self.input.text())
            else:
                data = self.input.text().encode("utf-8") + self.ENDINGS[self.ending.currentText()]
        except ValueError:
            self._show_tx_feedback("Введите пары шестнадцатеричных цифр")
            return
        if not data:
            return
        if self.frame.currentText().startswith("7") and any(value > 127 for value in data):
            self._show_tx_feedback("Для 7-битного кадра используйте ASCII или HEX от 00 до 7F")
            return
        if len(data) > 4096:
            self._show_tx_feedback("За одну отправку допускается до 4096 байт")
            return
        try:
            self.outbound.put_nowait(data)
        except Full:
            self._show_tx_feedback("Очередь TX заполнена")
            return
        self.input.clear()
