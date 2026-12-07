"""A small, opt-in Windows startup process cleaner. No administrator rights required."""
import argparse
import csv
import io
import json
import logging
from logging.handlers import RotatingFileHandler
import ntpath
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
# Only well-known optional apps are suggested; registry entries alone are not proof of "junk".
STARTUP_CANDIDATES = {"steam.exe", "discord.exe", "spotify.exe", "epicgameslauncher.exe",
                      "battle.net.exe", "telegram.exe", "skype.exe", "onedrive.exe"}
DEFAULTS = {"processes": [], "interval": 60, "enabled": False,
            "startup_cleanup": False, "startup_processes": []}
LAST_MEMORY_CHANGE = None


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
        startup_names = data.get("startup_processes", [])
        auto = data.get("startup_cleanup", False)
        if (not isinstance(auto, bool) or not isinstance(startup_names, list) or
                not all(isinstance(n, str) and n.lower() in STARTUP_CANDIDATES and valid_name(n)
                        for n in startup_names)):
            raise ValueError("Invalid startup settings")
        return {"processes": names, "interval": interval, "enabled": data.get("enabled", False),
                "startup_cleanup": auto, "startup_processes": startup_names}
    except (OSError, ValueError, TypeError, AttributeError):
        return dict(DEFAULTS)


def save_config(data):
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp, path)


def log_path():
    return config_path().parent / "quietstart.log"


def log_event(message):
    # Logging failures must never cause a termination to be retried or crash the worker.
    try:
        logger = logging.getLogger("QuietStart")
        if not logger.handlers:
            log_path().parent.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(log_path(), maxBytes=1024 * 1024, backupCount=2, encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
            logger.addHandler(handler)
            logger.setLevel(logging.INFO)
        logger.info(message)
    except OSError:
        pass


def available_memory():
    """Available physical memory in bytes, or None if unavailable."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes
    class MemoryStatus(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("load", wintypes.DWORD),
                    ("total_phys", ctypes.c_ulonglong), ("avail_phys", ctypes.c_ulonglong),
                    ("total_page", ctypes.c_ulonglong), ("avail_page", ctypes.c_ulonglong),
                    ("total_virtual", ctypes.c_ulonglong), ("avail_virtual", ctypes.c_ulonglong),
                    ("avail_extended", ctypes.c_ulonglong)]
    status = MemoryStatus()
    status.length = ctypes.sizeof(status)
    if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return status.avail_phys
    return None


def memory_text(change):
    if change is None:
        return "Изменение доступной ОЗУ недоступно"
    return f"Изменение доступной ОЗУ: {change / 1048576:+.1f} МБ (примерно, влияет и другая активность)"


def startup_candidates_from_commands(commands):
    """Identify only known executables, never execute a registry command."""
    found = set()
    for command in commands:
        if not isinstance(command, str):
            continue
        command = os.path.expandvars(command.strip())
        # Only the executable at the beginning, not an executable in an argument.
        match = re.match(r'^"([^"\r\n]+\.exe)"|^([^"\r\n]+?\.exe)(?:\s|$)', command, re.I)
        if match:
            name = ntpath.basename(match.group(1) or match.group(2)).lower()
            if name in STARTUP_CANDIDATES and valid_name(name):
                found.add(name)
    return sorted(found)


def scan_startup_candidates():
    import winreg
    commands = []
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    # Run keys are only one of Windows' many startup mechanisms.
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ | view) as key:
                    for index in range(winreg.QueryInfoKey(key)[1]):
                        _, value, kind = winreg.EnumValue(key, index)
                        if kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
                            commands.append(value)
            except OSError as exc:
                log_event(f"Не удалось прочитать раздел автозагрузки: {exc}")
    return startup_candidates_from_commands(commands)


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
    global LAST_MEMORY_CHANGE
    LAST_MEMORY_CHANGE = None
    running = {n.lower() for n in running_processes()}
    targets = [name for name in names if valid_name(name) and name.lower() in running]
    before = available_memory() if targets else None
    results = []
    for name in targets:
        result = run_hidden(["taskkill", "/IM", name])
        results.append((name, result.returncode == 0, (result.stdout or result.stderr).strip()))
        log_event(f"{name}: {'команда выполнена' if result.returncode == 0 else 'ошибка закрытия'}; код {result.returncode}")
    if targets:
        after = available_memory()
        if before is not None and after is not None:
            LAST_MEMORY_CHANGE = after - before
        log_event(memory_text(LAST_MEMORY_CHANGE))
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
    return subprocess.list2cmdline(worker_args() + ["--startup"])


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
            return value in (startup_command(), subprocess.list2cmdline(worker_args()))
    except OSError:
        return False


def background(at_startup=False):
    # A named mutex prevents multiple copies of the background worker.
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.windll.kernel32
    kernel.CreateMutexW.argtypes = (ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR)
    kernel.CreateMutexW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = kernel.CreateMutexW(None, False, "Local\\QuietStartWorker")
    if not handle:
        return
    if kernel.GetLastError() == 183:
        kernel.CloseHandle(handle)
        return
    try:
        config = load_config()
        if at_startup and config["startup_cleanup"]:
            try:
                # One pass only: never monitor or block subsequent manual launches.
                log_event("Однократная проверка выбранных программ при входе в Windows")
                found = set(scan_startup_candidates())
                clean([name for name in config["startup_processes"] if name.lower() in found])
            except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                log_event(f"Ошибка проверки при входе: {exc}")
        while True:
            config = load_config()
            if not config["enabled"]:
                break
            try:
                clean(config["processes"])
            except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                log_event(f"Ошибка фоновой проверки: {exc}")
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
    root.geometry("740x750")
    root.minsize(660, 650)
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
    startup_cleanup = tk.BooleanVar(value=cfg["startup_cleanup"])
    startup_names = list(cfg["startup_processes"])
    startup_summary = tk.StringVar()
    def update_startup_summary():
        startup_summary.set("При входе закрывать: " + (", ".join(startup_names) if startup_names else "ничего не выбрано"))
    update_startup_summary()
    ttk.Checkbutton(frame, text="Автоматически закрывать выбранные процессы", variable=enabled).pack(anchor="w")
    ttk.Checkbutton(frame, text="Запускать в фоне при входе в Windows", variable=startup).pack(anchor="w", pady=(4, 10))
    ttk.Checkbutton(frame, text="Один раз при входе закрывать выбранные найденные приложения (не файлы)", variable=startup_cleanup).pack(anchor="w")
    ttk.Label(frame, textvariable=startup_summary, wraplength=660).pack(anchor="w", pady=(4, 4))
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
        if startup_cleanup.get() and not startup.get():
            raise ValueError("Для проверки при входе включите запуск в фоне при входе в Windows.")
        if startup_cleanup.get() and not startup_names:
            raise ValueError("Сначала найдите и выберите приложения для закрытия при входе.")
        return {"processes": names, "interval": seconds, "enabled": enabled.get(),
                "startup_cleanup": startup_cleanup.get(), "startup_processes": list(startup_names)}

    def save():
        try:
            data = settings()
            set_startup(startup.get())
            save_config(data)
            log_event("Настройки сохранены")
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

    def choose_startup():
        try:
            candidates = scan_startup_candidates()
        except OSError as e:
            messagebox.showerror("Ошибка поиска", str(e))
            return
        window = tk.Toplevel(root)
        window.title("Кандидаты из автозагрузки")
        window.geometry("560x400")
        ttk.Label(window, text="Найдены известные приложения в разделах Run реестра.\nВыберите, что закрывать один раз при входе. Список не полный; приложения не обязательно лишние.", wraplength=530).pack(pady=8)
        box = tk.Listbox(window, selectmode="multiple", exportselection=False, font=("Consolas", 10))
        box.pack(fill="both", expand=True, padx=12)
        # Preserve previous choices even if an entry is temporarily absent.
        choices = sorted(set(candidates) | set(startup_names))
        for index, name in enumerate(choices):
            box.insert("end", name)
            if name in startup_names:
                box.selection_set(index)
        if not choices:
            ttk.Label(window, text="Подходящих приложений не найдено.").pack()
        def apply():
            startup_names[:] = [box.get(i) for i in box.curselection()]
            update_startup_summary()
            window.destroy()
        ttk.Button(window, text="Применить выбор", command=apply).pack(pady=10)

    def open_log():
        try:
            log_path().parent.mkdir(parents=True, exist_ok=True)
            log_path().touch(exist_ok=True)
            os.startfile(str(log_path()))
        except OSError as e:
            messagebox.showerror("Ошибка журнала", str(e))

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
                status.set("Результат: " + "; ".join(f"{n}: {'команда выполнена' if ok else 'не удалось закрыть'}" for n, ok, _ in results) + "\n" + memory_text(LAST_MEMORY_CHANGE))
        except (ValueError, OSError, subprocess.SubprocessError, RuntimeError) as e:
            messagebox.showerror("Ошибка", str(e))

    buttons = ttk.Frame(frame)
    buttons.pack(fill="x")
    ttk.Button(buttons, text="Выбрать из запущенных", command=choose).pack(side="left")
    ttk.Button(buttons, text="Закрыть сейчас", command=clean_now).pack(side="left", padx=8)
    ttk.Button(buttons, text="Сохранить", command=save).pack(side="right")
    extra = ttk.Frame(frame)
    extra.pack(fill="x", pady=(8, 0))
    ttk.Button(extra, text="Найти приложения в автозагрузке", command=choose_startup).pack(side="left")
    ttk.Button(extra, text="Открыть журнал", command=open_log).pack(side="left", padx=8)
    ttk.Label(frame, text="Закрытие может привести к потере несохранённых данных. Выбранные в верхнем списке процессы закрываются регулярно, даже при ручном запуске.\nПриложение не удаляет файлы и не отключает автозагрузку других программ.", wraplength=620).pack(anchor="w", pady=(15, 0))
    root.mainloop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--background", action="store_true")
    parser.add_argument("--startup", action="store_true")
    args = parser.parse_args()
    if sys.platform != "win32":
        print("QuietStart работает только в Windows.")
        return
    if args.background:
        background(at_startup=args.startup)
    else:
        gui()


if __name__ == "__main__":
    main()
