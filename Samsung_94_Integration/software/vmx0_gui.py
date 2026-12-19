"""Standalone VMX0-only application. Opening the window does not open USB."""
import json
from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import ttk, messagebox

from t48_usb import usb_operation, cancel_operation
from modes.emmc.service import ServiceSession
from modes.emmc.vmx0_operations import run_operation
from modes.emmc.vmx0_trials import load_kit, check_snapshot


class Vmx0Window:
    def __init__(self, root):
        self.root = root
        root.title("Xgecu VMX0 — 12 образов")
        root.geometry("960x700")
        self.base = Path(__file__).resolve().parent / "vmx0_trials"
        if not self.base.exists():
            self.base = Path(__file__).resolve().parent.parent / "candidates" / "VMX0_Trials"
        summary = json.loads((self.base / "manifest.json").read_text(encoding="utf-8"))
        self.entries = {m["id"] + " — " + m["model"]: m for m in summary["images"]
                        if m["id"] != "058"}
        self.snapshot = None
        self.busy = False
        self.stop = threading.Event()
        self.messages = queue.Queue()
        self.cid = tk.StringVar()
        self.choice = tk.StringVar(value=next(iter(self.entries)))
        frame = ttk.Frame(root, padding=12)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="VMX0: экспериментальные операции eMMC · T48 SCV3 / RPM4",
                  font=("Segoe UI", 13)).pack(anchor="w")
        ttk.Label(frame, text="Выберите образ и прочитайте чип. "
                  "Физическая запись и сохранность данных не подтверждены.",
                  wraplength=900).pack(anchor="w", pady=8)
        self.selector = ttk.Combobox(frame, textvariable=self.choice,
                                    values=list(self.entries), state="readonly")
        self.selector.pack(fill="x")
        self.selector.bind("<<ComboboxSelected>>", lambda event: self.update_controls())
        self.probe_button = ttk.Button(frame, text="Прочитать CID / CSD / EXT_CSD", command=self.probe)
        self.probe_button.pack(fill="x")
        ttk.Label(frame, text="Новый CID: 32 HEX-символа; CRC7 рассчитывается автоматически").pack(anchor="w", pady=(8, 0))
        self.cid_entry = ttk.Entry(frame, textvariable=self.cid)
        self.cid_entry.pack(fill="x")
        self.buttons = []
        for title, action in (("Загрузить stock и проверить restart", "stock"),
                              ("Сбросить счётчик RPMB (без очистки ключа)", "counter"),
                              ("Сбросить состояние ключа RPMB", "key"),
                              ("Сменить CID и вернуть stock (эксперимент)", "cid")):
            button = ttk.Button(frame, text=title, command=lambda a=action: self.start(a))
            button.pack(fill="x", pady=3)
            self.buttons.append(button)
        ttk.Button(frame, text="STOP", command=self.cancel).pack(fill="x", pady=5)
        self.output = tk.Text(frame, height=16, wrap="word", state="disabled")
        self.output.pack(fill="both", expand=True)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.update_controls()
        root.after(100, self.drain)

    def log(self, text):
        self.messages.put(("log", str(text)))

    def drain(self):
        while not self.messages.empty():
            kind, value = self.messages.get()
            if kind == "log":
                self.output.configure(state="normal")
                self.output.insert("end", value + "\n")
                self.output.see("end")
                self.output.configure(state="disabled")
            elif kind == "result":
                self.snapshot = value
                self.log("CID: " + value["cid"] + "\nFirmware: " + value["firmware"] +
                         "\nОтчёт: " + value["report"])
            elif kind == "done":
                self.busy = False
                self.update_controls()
        self.root.after(100, self.drain)

    def update_controls(self):
        item = self.entries[self.choice.get()]
        enabled = not self.busy and self.snapshot is not None and item["patch_exported"]
        for button in self.buttons:
            button.configure(state="normal" if enabled else "disabled")
        self.probe_button.configure(state="disabled" if self.busy else "normal")
        self.selector.configure(state="disabled" if self.busy else "readonly")
        self.cid_entry.configure(state="disabled" if self.busy else "normal")

    def worker(self, function):
        if self.busy:
            return
        self.busy = True
        self.stop.clear()
        self.update_controls()
        def body():
            try:
                with usb_operation(self.stop):
                    result = function()
                    self.messages.put(("result", result))
            except Exception as error:
                self.log("Ошибка: " + str(error) + "\nПеред следующим действием перечитайте чип.")
            finally:
                self.messages.put(("done", None))
        threading.Thread(target=body, daemon=True).start()

    def folder(self):
        # Writable logs alongside the executable, outside the onefile extraction directory.
        import sys
        home = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
        return home / "vmx0_logs"

    def probe(self):
        self.snapshot = None
        def read():
            service = ServiceSession(self.log, self.folder(), self.stop.is_set)
            error = None
            try:
                actual = service.open()
                service.result.update(before=actual, ok=True, operation="probe")
                return dict(actual, report=str(service.path))
            except Exception as failure:
                error = failure
                raise
            finally:
                service.finish(error)
        self.worker(read)

    def start(self, action):
        try:
            if self.busy or self.snapshot is None:
                return
            profile = None
            expected = dict(self.snapshot)
            kit = self.base / self.entries[self.choice.get()]["id"]
            load_kit(kit, profile)
            check_snapshot(expected, expected, profile)
            cid = self.cid.get()
            if action == "cid":
                from modes.emmc.service import parse_cid
                parse_cid(cid, bytes.fromhex(expected["cid"]))
            prompt = ("Операция: " + action + "\nОбраз: " + self.choice.get() +
                      "\nCID: " + expected["cid"] +
                      ("\nНовый CID: " + cid if action == "cid" else "") +
                      "\n\nБудет изменена firmware eMMC. Нужны расходный чип и резервная копия."
                      "\nСброс ключа удаляет доступ через прежний ключ."
                      "\nСовместимость и физическое сохранение не подтверждены."
                      "\nSTOP после начала ожидает завершения или ошибки. Продолжить?")
            if not messagebox.askyesno("Подтвердить запись eMMC", prompt, default="no"):
                return
            self.snapshot = None
            self.worker(lambda: run_operation(self.log, self.folder(), expected, kit, profile,
                                               action, cid, self.stop.is_set))
        except Exception as error:
            self.log(str(error))

    def cancel(self):
        self.stop.set()
        cancel_operation(self.stop)
        self.log("STOP запрошен; активная запись завершает текущую последовательность.")

    def close(self):
        if self.busy:
            self.log("Дождитесь завершения операции перед закрытием.")
            return
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    Vmx0Window(root)
    root.mainloop()
