"""Interfaz de ventana (Tkinter) para redosint."""

import logging
import os
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

from . import commands, logsetup
from .config import BASE, Cfg

PYTHON = commands.python_executable()
log = logging.getLogger("redosint.gui")


class App:
    def __init__(self, root):
        self.root = root
        self.proc = None
        self.reader = None
        self.buttons = {}
        self._cfg = Cfg()
        log.info("GUI iniciada pid=%s python=%s", os.getpid(), PYTHON)
        self._build()

    # ---------------------------------------------------------------- UI
    def _build(self):
        self.root.title("redosint — GHOST")
        self.root.geometry("1040x900")
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(3, weight=1)

        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        # variables
        self.profile = tk.StringVar(value=self._cfg.profile)
        self.vantage = tk.StringVar(value=self._cfg.vantage_type)
        self.iface = tk.StringVar(value=self._cfg.iface)
        self.mon = tk.StringVar(value=self._cfg.mon)
        self.db = tk.StringVar(value=self._cfg.db)
        self.out = tk.StringVar(value=self._cfg.out)
        self.channels = tk.StringVar(value="1-13")
        self.seconds = tk.StringVar(value="0")
        self.name = tk.StringVar()
        self.domain = tk.StringVar()
        self.lat = tk.StringVar()
        self.lon = tk.StringVar()
        self.radius = tk.StringVar(value="15")
        self.show_secrets = tk.BooleanVar(value=False)
        self.wifi_iface = tk.StringVar(value="wlan0")
        self.sweep_vantage = tk.StringVar(value="auto")
        self.matches = tk.StringVar()
        self.providers = tk.StringVar()
        self.as_json = tk.BooleanVar(value=False)
        self.run_id = tk.StringVar()
        self.hashcat_path = tk.StringVar()
        self.potfile = tk.StringVar()
        self.pcap = tk.StringVar()
        self.ssid = tk.StringVar()

        cfg = ttk.LabelFrame(self.root, text="Configuración")
        cfg.grid(row=0, column=0, sticky="we", padx=10, pady=(10, 4))
        for i in range(4):
            cfg.columnconfigure(i, weight=1 if i % 2 else 0)

        ttk.Label(cfg, text="Perfil").grid(row=0, column=0, sticky="w", padx=6, pady=3)
        prof = ttk.Combobox(cfg, textvariable=self.profile, state="readonly",
                            values=("ghost", "shadow", "operator"), width=14)
        prof.grid(row=0, column=1, sticky="we", padx=6, pady=3)
        prof.bind("<<ComboboxSelected>>", self._update_poison)

        ttk.Label(cfg, text="Vantage").grid(row=0, column=2, sticky="w", padx=6, pady=3)
        ttk.Combobox(cfg, textvariable=self.vantage, state="readonly",
                     values=("air", "wire"), width=14).grid(
                         row=0, column=3, sticky="we", padx=6, pady=3)

        ttk.Label(cfg, text="Interfaz").grid(row=1, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.iface, width=16).grid(
            row=1, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(cfg, text="Monitor").grid(row=1, column=2, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.mon, width=16).grid(
            row=1, column=3, sticky="we", padx=6, pady=3)

        ttk.Label(cfg, text="DB").grid(row=2, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.db).grid(
            row=2, column=1, columnspan=3, sticky="we", padx=6, pady=3)

        ttk.Label(cfg, text="Informes").grid(row=3, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.out).grid(
            row=3, column=1, columnspan=3, sticky="we", padx=6, pady=3)

        ttk.Label(cfg, text="Canales").grid(row=4, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.channels, width=16).grid(
            row=4, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(cfg, text="Segundos (0 = hasta Detener)").grid(
            row=4, column=2, sticky="w", padx=6, pady=3)
        ttk.Spinbox(cfg, from_=0, to=86400, textvariable=self.seconds,
                    width=14).grid(row=4, column=3, sticky="we", padx=6, pady=3)

        ttk.Label(cfg, text="WiFi iface").grid(row=5, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.wifi_iface, width=16).grid(
            row=5, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(cfg, text="Vantage barrido").grid(row=5, column=2, sticky="w", padx=6, pady=3)
        ttk.Combobox(cfg, textvariable=self.sweep_vantage, state="readonly",
                     values=("auto", "air", "wire", "both"), width=14).grid(
                         row=5, column=3, sticky="we", padx=6, pady=3)

        ttk.Label(cfg, text="Run").grid(row=6, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.run_id, width=16).grid(
            row=6, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(cfg, text="Hashcat").grid(row=6, column=2, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.hashcat_path, width=16).grid(
            row=6, column=3, sticky="we", padx=6, pady=3)
        ttk.Label(cfg, text="Potfile").grid(row=7, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.potfile).grid(
            row=7, column=1, columnspan=3, sticky="we", padx=6, pady=3)
        ttk.Label(cfg, text="Pcap").grid(row=8, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.pcap).grid(
            row=8, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(cfg, text="SSID replay").grid(row=8, column=2, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.ssid).grid(
            row=8, column=3, sticky="we", padx=6, pady=3)

        # acciones
        acts = ttk.LabelFrame(self.root, text="Qué hacer")
        acts.grid(row=1, column=0, sticky="we", padx=10, pady=4)
        for i in range(5):
            acts.columnconfigure(i, weight=1)

        items = [
            ("init", "Inicializar DB", False),
            ("status", "Estado", False),
            ("monitor-add", "Crear monitor", True),
            ("monitor-up", "Modo monitor", True),
            ("selftest", "Selftest", True),
            ("sweep", "Barrido", True),
            ("sniff-wifi", "Sniff WiFi", True),
            ("sniff-lan", "Sniff LAN", True),
            ("creds", "Credenciales", True),
            ("poison", "Poison", True),
            ("sniff-all", "Sniff todo", True),
            ("sector", "Sector OSINT", False),
            ("recover", "Recover OSINT", False),
            ("replay", "Replay pcap", False),
            ("export", "Exportar hashcat", False),
            ("crack", "Crackear hashcat", False),
            ("report", "Informe", False),
        ]
        for idx, (action, label, root_only) in enumerate(items):
            btn = ttk.Button(acts, text=label,
                             command=lambda a=action: self.run_action(a))
            btn.grid(row=idx // 5, column=idx % 5, sticky="we", padx=4, pady=4)
            self.buttons[action] = (btn, root_only)
        self.buttons["poison"][0].configure(state="disabled")

        # OSINT
        osint = ttk.LabelFrame(self.root, text="Sector / informe")
        osint.grid(row=2, column=0, sticky="we", padx=10, pady=4)
        for i in range(4):
            osint.columnconfigure(i, weight=1 if i % 2 else 0)
        ttk.Label(osint, text="Nombre").grid(row=0, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(osint, textvariable=self.name).grid(row=0, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(osint, text="Dominio").grid(row=0, column=2, sticky="w", padx=6, pady=3)
        ttk.Entry(osint, textvariable=self.domain).grid(row=0, column=3, sticky="we", padx=6, pady=3)
        ttk.Label(osint, text="Lat").grid(row=1, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(osint, textvariable=self.lat).grid(row=1, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(osint, text="Lon").grid(row=1, column=2, sticky="w", padx=6, pady=3)
        ttk.Entry(osint, textvariable=self.lon).grid(row=1, column=3, sticky="we", padx=6, pady=3)
        ttk.Label(osint, text="Radio km").grid(row=2, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(osint, textvariable=self.radius, width=10).grid(row=2, column=1, sticky="w", padx=6, pady=3)
        ttk.Checkbutton(osint, text="Mostrar secretos en el informe",
                        variable=self.show_secrets).grid(row=2, column=2, columnspan=2,
                                                         sticky="w", padx=6, pady=3)
        ttk.Label(osint, text="Match (regex, coma)").grid(row=3, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(osint, textvariable=self.matches).grid(
            row=3, column=1, columnspan=3, sticky="we", padx=6, pady=3)
        ttk.Label(osint, text="Provider (regex)").grid(row=4, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(osint, textvariable=self.providers).grid(
            row=4, column=1, columnspan=2, sticky="we", padx=6, pady=3)
        ttk.Checkbutton(osint, text="JSON", variable=self.as_json).grid(
            row=4, column=3, sticky="w", padx=6, pady=3)

        # log
        logf = ttk.LabelFrame(self.root, text="Salida")
        logf.grid(row=3, column=0, sticky="nsew", padx=10, pady=4)
        logf.columnconfigure(0, weight=1)
        logf.rowconfigure(0, weight=1)
        self.log = scrolledtext.ScrolledText(logf, height=20, wrap="word",
                                             state="disabled", font=("monospace", 9))
        self.log.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)

        bottom = ttk.Frame(self.root)
        bottom.grid(row=4, column=0, sticky="we", padx=10, pady=(0, 10))
        bottom.columnconfigure(0, weight=1)
        self.status = ttk.Label(bottom, text="listo")
        self.status.grid(row=0, column=0, sticky="w")
        self.stop_btn = ttk.Button(bottom, text="Detener", command=self.stop, state="disabled")
        self.stop_btn.grid(row=0, column=1, padx=4)
        ttk.Button(bottom, text="Ver log", command=self.open_log).grid(row=0, column=2, padx=4)
        ttk.Button(bottom, text="Limpiar", command=self.clear).grid(row=0, column=3, padx=4)
        ttk.Button(bottom, text="Salir", command=self.close).grid(row=0, column=4, padx=4)

        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.report_callback_exception = self._tk_exception

    # ---------------------------------------------------------------- estado
    def _state(self):
        try:
            seconds = int(self.seconds.get())
        except ValueError:
            seconds = 0
        return commands.GuiState(
            profile=self.profile.get(), vantage=self.vantage.get(),
            iface=self.iface.get().strip(), mon=self.mon.get().strip(),
            db=self.db.get().strip(), out=self.out.get().strip(),
            channels=self.channels.get().strip(), seconds=seconds,
            name=self.name.get().strip(), domain=self.domain.get().strip(),
            lat=self.lat.get().strip(), lon=self.lon.get().strip(),
            radius=self.radius.get().strip() or "15",
            show_secrets=bool(self.show_secrets.get()),
            wifi_iface=self.wifi_iface.get().strip() or "wlan0",
            sweep_vantage=self.sweep_vantage.get(),
            matches=self.matches.get(), providers=self.providers.get(),
            as_json=bool(self.as_json.get()), run_id=self.run_id.get().strip(),
            hashcat_path=self.hashcat_path.get().strip(),
            potfile=self.potfile.get().strip(),
            pcap=self.pcap.get().strip(), ssid=self.ssid.get().strip())

    # ---------------------------------------------------------------- acciones
    def _update_poison(self, *_):
        btn = self.buttons["poison"][0]
        btn.configure(state="normal" if self.profile.get() != "ghost" else "disabled")

    def run_action(self, action):
        if self.proc is not None and self.proc.poll() is None:
            messagebox.showwarning("redosint", "Hay una acción en curso. Usá Detener.")
            return
        try:
            cmd = commands.build_command(action, self._state(), python=PYTHON)
        except ValueError as exc:
            log.warning("acción %s rechazada: %s", action, exc)
            messagebox.showerror("redosint", str(exc))
            return

        if commands.needs_root(action) and os.geteuid() != 0:
            if shutil.which("pkexec"):
                cmd = ["pkexec"] + cmd
            else:
                messagebox.showerror("redosint",
                                     "Esta acción necesita root y no hay pkexec.\n"
                                     "Abrí una terminal y corré:\n\n" + " ".join(cmd))
                return

        log.info("acción=%s cmd=%s", action, " ".join(cmd))
        self._append("$ " + " ".join(cmd))
        self._set_running(True)
        try:
            self.proc = subprocess.Popen(
                cmd, cwd=BASE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1)
        except OSError as exc:
            log.exception("no se pudo lanzar %s", action)
            self._append(f"[error] {exc}")
            self._set_running(False)
            return
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        proc = self.proc
        try:
            for line in proc.stdout:
                self.root.after(0, self._append, line.rstrip())
            code = proc.wait()
        except Exception:
            code = -1
            log.exception("error leyendo la salida del subproceso")
            self.root.after(0, self._append, "[error] fallo leyendo la salida; ver log")
        self.root.after(0, self._done, code)

    def _done(self, code):
        log.info("acción finalizada código=%s", code)
        self._append(f"[fin] código {code}")
        self._set_running(False)
        self.proc = None

    def _set_running(self, running):
        for btn, _root in self.buttons.values():
            btn.configure(state="disabled" if running else "normal")
        self.stop_btn.configure(state="normal" if running else "disabled")
        if not running:
            self._update_poison()
        self.status.configure(text="ejecutando…" if running else "listo")

    def stop(self):
        if self.proc is None or self.proc.poll() is not None:
            return
        self._append("[stop] terminando…")
        try:
            self.proc.terminate()
        except OSError:
            pass
        self.root.after(2000, self._kill)

    def _kill(self):
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.kill()
            except OSError:
                pass

    def _tk_exception(self, exc_type, exc, tb):
        log.critical("excepción Tk no controlada", exc_info=(exc_type, exc, tb))
        try:
            messagebox.showerror("redosint",
                                 f"Error interno: {exc}\n\nDetalle en:\n"
                                 f"{logsetup.log_file()}")
        except Exception:
            pass

    def open_log(self):
        path = logsetup.log_file()
        win = tk.Toplevel(self.root)
        win.title(f"Log — {path}")
        win.geometry("1000x600")
        win.columnconfigure(0, weight=1)
        win.rowconfigure(0, weight=1)
        text = scrolledtext.ScrolledText(win, wrap="none", font=("monospace", 9))
        text.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                data = fh.read()
            text.insert(tk.END, data[-300000:])
        except OSError as exc:
            text.insert(tk.END, f"[log] no se pudo leer {path}: {exc}")
        text.configure(state="disabled")
        ttk.Button(win, text="Cerrar", command=win.destroy).grid(
            row=1, column=0, sticky="e", padx=4, pady=4)
        self._append(f"[log] {path}")

    def clear(self):
        self.log.configure(state="normal")
        self.log.delete("1.0", tk.END)
        self.log.configure(state="disabled")

    def _append(self, text):
        self.log.configure(state="normal")
        self.log.insert(tk.END, text + "\n")
        self.log.see(tk.END)
        self.log.configure(state="disabled")

    def close(self):
        if self.proc is not None and self.proc.poll() is None:
            if not messagebox.askyesno("redosint", "Hay una acción en curso. ¿Cerrar igual?"):
                return
            self.stop()
        self.root.destroy()


def main():
    logsetup.setup()
    log.info("GUI main")
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        log.error("sin pantalla para la GUI: %s", exc)
        print(f"[error] sin pantalla para la GUI: {exc}", file=sys.stderr)
        return 1
    except Exception:
        log.exception("fallo creando la ventana")
        return 1
    try:
        App(root)
        root.mainloop()
    except Exception:
        log.exception("fallo en el bucle de la GUI")
        return 1
    return 0
