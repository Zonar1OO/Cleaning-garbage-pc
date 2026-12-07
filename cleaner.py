"""A small, opt-in Windows startup process cleaner. No administrator rights required."""
import argparse
import csv
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

APP_NAME = "QuietStart"
PROTECTED = {"system", "system idle process", "registry", "smss.exe", "csrss.exe",
             "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe",
             "explorer.exe", "dwm.exe", "taskhostw.exe", "sihost.exe", "ctfmon.exe",
             "conhost.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "python.exe",
             "pythonw.exe", "quietstart.exe", "taskmgr.exe", "securityhealthservice.exe", "msmpeng.exe"}
DEFAULTS = {"processes": [], "interval": 60, "enabled": False}


def config_path():
    return Path(os.environ.get("APPDATA", str(Path.home()))) / APP_NAME / "config.json"


def valid_name(name):
    return bool(re.fullmatch(r"[^\\/:*?\"<>|\s]+\.exe", name, re.IGNORECASE)) and name.lower() not in PROTECTED and not (getattr(sys, "frozen", False) and name.lower() == Path(sys.executable).name.lower())


def parse_names(text):
    names = []
    for line in text.splitlines():
        name = line.strip()
        if not name:
            continue
        if not valid_name(name):
            raise ValueError(f"Недопустимое или защищённое имя: {name}")
        if name.lower() not in {n.lower() for n in names}:
            names.append(name)
    return names


def load_config():
    try:
        data = json.loads(config_path().read_text(encoding="utf-8"))
        names = data.get("processes", [])
        if not isinstance(names, list) or not all(isinstance(n, str) and valid_name(n) for n in names):
            raise ValueError("Invalid process list")
        interval = int(data.get("interval", 60))
        if not 10 <= interval <= 3600 or not isinstance(data.get("enabled", False), bool):
            raise ValueError("Invalid settings")
        return {"processes": names, "interval": interval, "enabled": data.get("enabled", False)}
    except (OSError, ValueError, TypeError, AttributeError):
        return dict(DEFAULTS)


def save_config(data):
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp, path)


def run_hidden(args):
    return subprocess.run(args, capture_output=True, text=True, errors="replace",
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=20)


def running_processes():
    result = run_hidden(["tasklist", "/FO", "CSV", "/NH"])
    if result.returncode:
        raise RuntimeError(result.stderr or result.stdout)
    return sorted({row[0] for row in csv.reader(io.StringIO(result.stdout))
                   if row and valid_name(row[0])}, key=str.lower)


def clean(names):
    running = {n.lower() for n in running_processes()}
    results = []
    for name in names:
        if valid_name(name) and name.lower() in running:
            result = run_hidden(["taskkill", "/IM", name])
            results.append((name, result.returncode == 0, (result.stdout or result.stderr).strip()))
    return results


def worker_args():
    """Use the executable itself when bundled, otherwise run the Python script."""
    exe = Path(sys.executable)
    if getattr(sys, "frozen", False):
        return [str(exe), "--background"]
    if exe.name.lower() == "python.exe" and exe.with_name("pythonw.exe").exists():
        exe = exe.with_name("pythonw.exe")
    return [str(exe), str(Path(__file__).resolve()), "--background"]


def startup_command():
    return subprocess.list2cmdline(worker_args())


def set_startup(enabled):
    import winreg
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
        if enabled:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, startup_command())
        else:
            try:
                winreg.DeleteValue(key, APP_NAME)
            except FileNotFoundError:
                pass


def startup_enabled():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
            value, _ = winreg.QueryValueEx(key, APP_NAME)
            return value == startup_command()
    except OSError:
        return False


def background():
    # A named mutex prevents multiple copies of the background worker.
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.windll.kernel32
    kernel.CreateMutexW.argtypes = (ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR)
    kernel.CreateMutexW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = kernel.CreateMutexW(None, False, "Local\\QuietStartWorker")
    if not handle or kernel.GetLastError() == 183:
        return
    try:
        while True:
            config = load_config()
            if not config["enabled"]:
                break
            try:
                clean(config["processes"])
            except (OSError, subprocess.SubprocessError, RuntimeError):
                pass
            # Re-read settings every few seconds so disabling takes effect promptly.
            for _ in range(config["interval"]):
                time.sleep(1)
                if not load_config()["enabled"]:
                    return
    finally:
        kernel.CloseHandle(handle)


def launch_worker():
    env = os.environ.copy()
    # A one-file PyInstaller worker must outlive the GUI and unpack independently.
    if getattr(sys, "frozen", False):
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    subprocess.Popen(worker_args(), env=env,
                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), close_fds=True)


def gui():
    import tkinter as tk
    from tkinter import ttk, messagebox
    root = tk.Tk()
    root.title("QuietStart — чистый запуск")
    root.geometry("680x620")
    root.minsize(570, 520)
    root.configure(bg="#f4f6fa")
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("TFrame", background="#f4f6fa")
    style.configure("TLabel", background="#f4f6fa", foreground="#202b3c", font=("Segoe UI", 10))
    style.configure("Title.TLabel", font=("Segoe UI", 22, "bold"))
    style.configure("TButton", font=("Segoe UI", 10), padding=7)
    style.configure("TCheckbutton", background="#f4f6fa", font=("Segoe UI", 10))
    frame = ttk.Frame(root, padding=22)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text="QuietStart", style="Title.TLabel").pack(anchor="w")
    ttk.Label(frame, text="Меньше лишних окон после запуска Windows.").pack(anchor="w", pady=(2, 15))
    ttk.Label(frame, text="Закрывать только эти процессы (по одному имени .exe в строке):").pack(anchor="w")
    text = tk.Text(frame, height=7, font=("Consolas", 11), relief="solid", borderwidth=1)
    text.pack(fill="both", expand=True, pady=(6, 8))
    cfg = load_config()
    text.insert("1.0", "\n".join(cfg["processes"]))
    ttk.Label(frame, text="Например: annoying-app.exe. Системные процессы защищены.").pack(anchor="w")
    row = ttk.Frame(frame)
    row.pack(fill="x", pady=10)
    ttk.Label(row, text="Проверять каждые (сек):").pack(side="left")
    interval = tk.StringVar(value=str(cfg["interval"]))
    ttk.Entry(row, textvariable=interval, width=7).pack(side="left", padx=8)
    enabled = tk.BooleanVar(value=cfg["enabled"])
    startup = tk.BooleanVar(value=startup_enabled())
    ttk.Checkbutton(frame, text="Автоматически закрывать выбранные процессы", variable=enabled).pack(anchor="w")
    ttk.Checkbutton(frame, text="Запускать в фоне при входе в Windows", variable=startup).pack(anchor="w", pady=(4, 10))
    status = tk.StringVar(value="Ничего не закрывается, пока вы не выберете процессы.")
    ttk.Label(frame, textvariable=status, wraplength=620).pack(anchor="w", pady=(5, 10))

    def settings():
        names = parse_names(text.get("1.0", "end"))
        try:
            seconds = int(interval.get())
        except ValueError:
            raise ValueError("Интервал должен быть числом от 10 до 3600 секунд.")
        if not 10 <= seconds <= 3600:
            raise ValueError("Интервал должен быть от 10 до 3600 секунд.")
        return {"processes": names, "interval": seconds, "enabled": enabled.get()}

    def save():
        try:
            data = settings()
            set_startup(startup.get())
            save_config(data)
            if data["enabled"]:
                launch_worker()
            status.set("Настройки сохранены. " + ("Фоновая проверка включена." if data["enabled"] else "Фоновая проверка выключена."))
        except (ValueError, OSError) as e:
            messagebox.showerror("Не удалось сохранить", str(e))

    def choose():
        try:
            names = running_processes()
        except (OSError, subprocess.SubprocessError, RuntimeError) as e:
            messagebox.showerror("Ошибка списка процессов", str(e))
            return
        window = tk.Toplevel(root)
        window.title("Работающие процессы")
        window.geometry("420x480")
        ttk.Label(window, text="Выберите процессы для добавления:").pack(pady=8)
        box = tk.Listbox(window, selectmode="extended", font=("Consolas", 10))
        box.pack(fill="both", expand=True, padx=12)
        for name in names:
            box.insert("end", name)
        def add():
            existing = text.get("1.0", "end").strip()
            selected = [box.get(i) for i in box.curselection()]
            if selected:
                text.insert("end", ("\n" if existing else "") + "\n".join(selected))
            window.destroy()
        ttk.Button(window, text="Добавить выбранные", command=add).pack(pady=10)

    def clean_now():
        try:
            names = settings()["processes"]
            if not names:
                messagebox.showinfo("Список пуст", "Сначала добавьте имена процессов.")
                return
            if not messagebox.askyesno("Подтверждение", "Закрыть все запущенные экземпляры выбранных процессов? Несохранённые данные могут быть потеряны."):
                return
            results = clean(names)
            if not results:
                status.set("Выбранные процессы сейчас не запущены.")
            else:
                status.set("Результат: " + "; ".join(f"{n}: {'закрыт' if ok else 'не удалось закрыть'}" for n, ok, _ in results))
        except (ValueError, OSError, subprocess.SubprocessError, RuntimeError) as e:
            messagebox.showerror("Ошибка", str(e))

    buttons = ttk.Frame(frame)
    buttons.pack(fill="x")
    ttk.Button(buttons, text="Выбрать из запущенных", command=choose).pack(side="left")
    ttk.Button(buttons, text="Закрыть сейчас", command=clean_now).pack(side="left", padx=8)
    ttk.Button(buttons, text="Сохранить", command=save).pack(side="right")
    ttk.Label(frame, text="Закрытие может привести к потере несохранённых данных.\nПриложение не удаляет файлы и не отключает автозагрузку других программ.", wraplength=620).pack(anchor="w", pady=(15, 0))
    root.mainloop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--background", action="store_true")
    args = parser.parse_args()
    if sys.platform != "win32":
        print("QuietStart работает только в Windows.")
        return
    if args.background:
        background()
    else:
        gui()


if __name__ == "__main__":
    main()
