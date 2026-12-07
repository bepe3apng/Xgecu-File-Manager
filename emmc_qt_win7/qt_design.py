"""Graphite / Light Lab styling using raster Qt Widgets only."""
from PyQt5 import QtCore as C, QtGui as G, QtWidgets as W


class ChipStatus(W.QWidget):
    EXT_FIELDS = {
        177: "BOOT_BUS_WIDTH",
        178: "BOOT_CONFIG_PROT",
        179: "PARTITION_CONFIG",
        162: "RST_N_FUNCTION",
    }

    def __init__(self):
        super().__init__()
        row = W.QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(5)
        self.values = {}
        fields = [(index, f"{index} {name}", f"EXT_CSD [{index}] {name}")
                  for index, name in self.EXT_FIELDS.items()]
        fields.extend([
            ("rpmb", "RPMB", "Состояние ключа аутентификации RPMB."),
            ("scheme", "Разметка", "Тип таблицы разделов в User Area."),
            ("life", "Ресурс A/B", "Оценка израсходованного ресурса по EXT_CSD [268] и [269]."),
        ])
        for key, title, description in fields:
            cell = W.QFrame()
            cell.setObjectName("chipStatusCell")
            tip = description + "\nДанные последнего «Инит eMMC»."
            cell.setToolTip(tip)
            content = W.QVBoxLayout(cell)
            content.setContentsMargins(6, 4, 6, 4)
            content.setSpacing(0)
            label = W.QLabel(title)
            label.setObjectName("chipStatusCaption")
            value = W.QLabel()
            value.setObjectName("chipStatusValue")
            value.setSizePolicy(W.QSizePolicy.Minimum, W.QSizePolicy.Preferred)
            value.setTextInteractionFlags(C.Qt.TextSelectableByMouse)
            value.setAccessibleName(title)
            value.setToolTip(tip)
            content.addWidget(label)
            content.addWidget(value)
            row.addWidget(cell, 2 if key == "life" else 1)
            self.values[key] = value
        self.clear()

    def clear(self):
        for value in self.values.values():
            value.setText("—")

    def show_snapshot(self, info):
        data = info["extcsd"]
        for index in self.EXT_FIELDS:
            self.values[index].setText(f"0x{data[index]:02X}")

        code = info.get("rpmb_code")
        if info.get("rpmb_kb") == 0:
            rpmb_status = "Недоступна"
        elif code is None:
            rpmb_status = "Неизвестно"
        else:
            rpmb_status = {0: "Ключ задан", 7: "Без ключа"}.get(code, f"Код 0x{code:04X}")
        self.values["rpmb"].setText(rpmb_status)
        self.values["scheme"].setText(info.get("partition_scheme") or "Не распознана")
        self.values["life"].setText(f"A {self._life_usage(data[268])} · B {self._life_usage(data[269])}")

    @staticmethod
    def _life_usage(code):
        if 1 <= code <= 10:
            return f"{(code - 1) * 10}–{code * 10}%"
        if code == 11:
            return ">100%"
        return "—"


def apply(window):
    layout = window.centralWidget().layout()
    top, tabs_item, footer, tools, log_item = [layout.takeAt(0) for _ in range(5)]
    layout.setContentsMargins(16, 12, 16, 12)
    layout.setSpacing(12)
    header = W.QHBoxLayout()
    title = W.QLabel("Xgecu Prog")
    title.setObjectName("brand")
    header.addWidget(title)
    W.QApplication.instance().setApplicationVersion("2.1.53")
    subtitle = W.QLabel("eMMC • T48 • v" + W.QApplication.applicationVersion())
    subtitle.setObjectName("muted")
    header.addWidget(subtitle)
    header.addStretch()
    header.addWidget(window.notify_on_completion)
    header.addWidget(window.dark)
    layout.addLayout(header)
    connection = W.QFrame()
    connection.setObjectName("panel")
    connection_layout = W.QVBoxLayout(connection)
    connection_layout.setContentsMargins(12, 10, 12, 10)
    connection_layout.setSpacing(8)
    connection_layout.addLayout(top.layout())
    window.chip_status = ChipStatus()
    connection_layout.addWidget(window.chip_status)
    for selector in (window.voltage, window.bus, window.preset, window.clock):
        selector.currentIndexChanged.connect(window.chip_status.clear)
    layout.addWidget(connection)

    window.navigation = W.QListWidget()
    window.navigation.setObjectName("navigation")
    window.navigation.setFixedWidth(190)
    window.navigation.setHorizontalScrollBarPolicy(C.Qt.ScrollBarAlwaysOff)
    window.navigation.setSpacing(3)
    for i in range(window.tabs.count()):
        window.navigation.addItem(window.tabs.tabText(i))
    window.tabs.tabBar().hide()
    window.navigation.currentRowChanged.connect(window.tabs.setCurrentIndex)
    window.tabs.currentChanged.connect(window.navigation.setCurrentRow)
    window.navigation.setCurrentRow(0)

    workspace = W.QWidget()
    workspace_layout = W.QHBoxLayout(workspace)
    workspace_layout.setContentsMargins(0, 0, 0, 0)
    workspace_layout.setSpacing(12)
    sidebar = W.QWidget()
    sidebar.setFixedWidth(190)
    sidebar_layout = W.QVBoxLayout(sidebar)
    sidebar_layout.setContentsMargins(0, 0, 0, 10)
    sidebar_layout.setSpacing(8)
    sidebar_layout.addWidget(window.navigation, 1)
    window.support_button = W.QPushButton("Поддержать проект")
    window.support_button.setToolTip("Поддержать разработку Xgecu Prog")
    window.support_button.clicked.connect(lambda: show_support(window))
    sidebar_layout.addWidget(window.support_button)
    workspace_layout.addWidget(sidebar)
    workspace_layout.addWidget(window.tabs, 1)
    journal = W.QWidget()
    journal_layout = W.QVBoxLayout(journal)
    journal_layout.setContentsMargins(0, 0, 0, 0)
    journal_layout.setSpacing(8)
    tools.layout().insertWidget(0, W.QLabel("Журнал"))
    journal_layout.addLayout(tools.layout())
    journal_layout.addWidget(window.log_view)

    window.workspace_splitter = W.QSplitter(C.Qt.Vertical)
    window.workspace_splitter.addWidget(workspace)
    window.workspace_splitter.addWidget(journal)
    window.workspace_splitter.setChildrenCollapsible(False)
    window.workspace_splitter.setStretchFactor(0, 4)
    window.workspace_splitter.setStretchFactor(1, 1)
    window.workspace_splitter.setSizes([470, 150])
    journal.setMinimumHeight(90)
    layout.addWidget(window.workspace_splitter, 1)
    layout.addLayout(footer.layout())

    window.stop.setObjectName("stop")
    window.stop.setMinimumWidth(100)
    window.table.setAlternatingRowColors(True)
    window.table.setShowGrid(False)
    window.table.verticalHeader().hide()
    window.table.verticalHeader().setDefaultSectionSize(32)
    window.table.setFont(G.QFont("Consolas", 10))
    window.log_view.setFont(G.QFont("Consolas", 10))
    window.ext_text.setFont(G.QFont("Consolas", 10))
    window.service_text.setFont(G.QFont("Consolas", 10))
    for button in window.findChildren(W.QPushButton):
        if button.text() == "Инит eMMC":
            button.setObjectName("initialize")
    window.setMinimumSize(1000, 700)
    window.resize(1240, 860)


SUPPORT_URL = "https://tips.tips/000491446"


def show_support(window):
    dialog = W.QDialog(window)
    dialog.setWindowTitle("Поддержать проект")
    dialog.setMinimumWidth(420)
    layout = W.QVBoxLayout(dialog)
    layout.addWidget(W.QLabel("Поддержать разработку Xgecu Prog"))
    description = W.QLabel(
        "Xgecu Prog — некоммерческий проект, который я разрабатываю один. "
        "Если программа вам понравилась и оказалась полезной, "
        "пожалуйста, поддержите мою работу. Буду вам очень благодарен!")
    description.setWordWrap(True)
    layout.addWidget(description)
    link = W.QLineEdit(SUPPORT_URL)
    link.setReadOnly(True)
    layout.addWidget(link)
    buttons = W.QHBoxLayout()
    layout.addLayout(buttons)
    open_button = W.QPushButton("Открыть страницу")
    def open_page():
        if not G.QDesktopServices.openUrl(C.QUrl(SUPPORT_URL)):
            W.QMessageBox.warning(dialog, "Не удалось открыть страницу",
                                 "Скопируйте ссылку и откройте её в браузере.")
    open_button.clicked.connect(open_page)
    buttons.addWidget(open_button)
    copy_button = W.QPushButton("Скопировать ссылку")
    copy_button.clicked.connect(lambda: W.QApplication.clipboard().setText(SUPPORT_URL))
    buttons.addWidget(copy_button)
    close_button = W.QPushButton("Закрыть")
    close_button.clicked.connect(dialog.accept)
    layout.addWidget(close_button)
    dialog.exec_()


def theme(window, dark):
    app = W.QApplication.instance()
    app.setStyle("Fusion")
    app.setFont(G.QFont("Segoe UI", 10))
    if dark:
        bg, panel, field = "#191D23", "#232932", "#1C222A"
        text, muted, border, hover = "#EDF1F5", "#B0BAC6", "#414B58", "#303A46"
        selected, init, init_text = "#354B30", "#548C2F", "#FFFFFF"
    else:
        bg, panel, field = "#EEF1F5", "#FFFFFF", "#F7F9FB"
        text, muted, border, hover = "#202A35", "#536171", "#C5CDD7", "#E8EDF3"
        selected, init, init_text = "#DDECCF", "#AFFC41", "#1C2B0E"
    palette = G.QPalette()
    for role, color in (
        (G.QPalette.Window, bg), (G.QPalette.WindowText, text),
        (G.QPalette.Base, field), (G.QPalette.AlternateBase, panel),
        (G.QPalette.Text, text), (G.QPalette.Button, panel),
        (G.QPalette.ButtonText, text), (G.QPalette.Highlight, selected),
        (G.QPalette.HighlightedText, text), (G.QPalette.ToolTipBase, panel),
        (G.QPalette.ToolTipText, text)):
        palette.setColor(role, G.QColor(color))
    for role in (G.QPalette.Text, G.QPalette.ButtonText, G.QPalette.WindowText):
        palette.setColor(G.QPalette.Disabled, role, G.QColor(muted))
    app.setPalette(palette)
    window.setStyleSheet(f"""
        QMainWindow {{ background: {bg}; }}
        QWidget {{ color: {text}; }}
        QLabel#brand {{ font-size: 22px; font-weight: 600; }}
        QLabel#muted, QLabel#chipStatusCaption {{ color: {muted}; }}
        QLabel#chipStatusCaption {{ font-size: 11px; }}
        QLabel#chipStatusValue {{ font-weight: 600; }}
        QFrame#chipStatusCell {{
            background: {field}; border: 1px solid {border}; border-radius: 4px;
        }}
        QFrame#panel, QTabWidget::pane {{
            background: {panel}; border: 1px solid {border}; border-radius: 6px;
        }}
        QPushButton {{
            background: {panel}; border: 1px solid {border}; border-radius: 5px;
            padding: 7px 12px; min-height: 18px;
        }}
        QPushButton:hover {{ background: {hover}; }}
        QPushButton:pressed {{ background: {selected}; }}
        QPushButton:focus, QComboBox:focus, QLineEdit:focus, QListWidget:focus {{
            border: 1px solid #79AB50;
        }}
        QPushButton:disabled {{ color: {muted}; background: {field}; }}
        QPushButton#initialize {{ background: {init}; color: {init_text}; font-weight: 600; }}
        QPushButton#initialize:hover {{ border: 1px solid {text}; }}
        QPushButton#initialize:disabled {{ background: {init}; color: {init_text}; border: 1px dashed {muted}; }}
        QPushButton#stop:enabled {{ background: #AC303A; color: #FFFFFF; border: 1px solid #C84A54; font-weight: 600; }}
        QComboBox, QLineEdit {{
            background: {field}; border: 1px solid {border}; border-radius: 4px;
            padding: 6px; min-height: 18px;
        }}
        QDialog#uartTerminal QComboBox[uartToolbarControl="true"] {{
            padding-top: 7px;
            padding-bottom: 7px;
        }}
        QLineEdit#imagePath {{
            background: {field if dark else "#FFFFFF"};
            border: {"1px solid #7C8999" if dark else "2px solid #475569"};
            border-radius: 4px; padding: {6 if dark else 5}px; min-height: 18px;
        }}
        QLineEdit#imagePath:focus {{
            border: {"1px solid #79AB50" if dark else "2px solid #3F6212"};
        }}
        QLineEdit#imagePath QToolButton {{
            background: transparent; border: none; padding: 0px;
        }}
        QComboBox QAbstractItemView {{ background: {panel}; color: {text}; selection-background-color: {selected}; }}
        QPlainTextEdit, QTableWidget {{
            background: {field}; border: 1px solid {border}; border-radius: 4px;
            selection-background-color: {selected}; selection-color: {text};
        }}
        QHeaderView::section {{
            background: {panel}; color: {muted}; border: none;
            border-bottom: 1px solid {border}; padding: 9px; font-weight: 600;
        }}
        QListWidget#navigation {{
            background: {panel}; border: 1px solid {border}; border-radius: 6px; padding: 5px;
        }}
        QListWidget#navigation::item {{ padding: 11px 8px; border-radius: 4px; }}
        QListWidget#navigation::item:hover {{ background: {hover}; }}
        QListWidget#navigation::item:selected {{ background: {selected}; color: {text}; font-weight: 600; }}
        QProgressBar {{
            background: {field}; border: 1px solid {border}; border-radius: 4px;
            text-align: center; min-height: 26px; color: {text};
        }}
        QProgressBar::chunk {{ background: {selected}; }}
        QSplitter::handle {{ background: {border}; height: 4px; }}
        QToolTip {{ background: {panel}; color: {text}; border: 1px solid {border}; }}
    """)
    # Draw the clear icon explicitly: native icons can disappear on dark fields.
    pixmap = G.QPixmap(20, 20)
    pixmap.fill(C.Qt.transparent)
    painter = G.QPainter(pixmap)
    painter.setRenderHint(G.QPainter.Antialiasing)
    painter.setPen(G.QPen(G.QColor(text), 2))
    painter.drawLine(6, 6, 14, 14)
    painter.drawLine(14, 6, 6, 14)
    painter.end()
    icon = G.QIcon(pixmap)
    for path_field in window.file_labels.values():
        for action in path_field.actions():
            action.setIcon(icon)
