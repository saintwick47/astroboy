# Archivo: gui.py
# Ruta: redosint/gui.py
"""Interfaz de ventana (Tkinter) para redosint."""

import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

from . import commands, logsetup, ownership
from .config import BASE, Cfg
from .util import iface_exists

PYTHON = commands.python_executable()
log = logging.getLogger("redosint.gui")

CRED_LINE = re.compile(r"^\s*(\d+)\s+(\S+)\s+(\S+)\s+(.*)$")
VIRTUAL_PREFIXES = ("lo", "docker", "veth", "br-", "virbr", "tun", "tap", "wg")
AUTH_FAILED = (126, 127)


def _has_default(iface):
    """True si la interfaz tiene la ruta por defecto."""
    try:
        with open("/proc/net/route") as fh:
            for line in fh.readlines()[1:]:
                parts = line.split()
                if len(parts) > 2 and parts[0] == iface and parts[1] == "00000000":
                    return True
    except OSError:
        pass
    return False


class App:
    def __init__(self, root):
        self.root = root
        self.proc = None
        self.reader = None
        self.buttons = {}
        self._last_action = None
        self._last_cmd = None
        self._cfg = Cfg()
        log.info("GUI iniciada pid=%s python=%s", os.getpid(), PYTHON)
        self._build()

    # ---------------------------------------------------------------- UI
    def _build(self):
        self.root.title("redosint — GHOST")
        self.root.geometry("1180x940")
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(1, weight=3)
        self.root.rowconfigure(2, weight=2)

        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        self.profile = tk.StringVar(value=self._cfg.profile)
        self.vantage = tk.StringVar(value=self._cfg.vantage_type)
        self.iface = tk.StringVar(value=self._cfg.iface)
        self.mon = tk.StringVar(value=self._cfg.mon)
        self.db = tk.StringVar(value=self._cfg.db)
        self.out = tk.StringVar(value=self._cfg.out)
        self.channels = tk.StringVar(value="1-13")
        self.seconds = tk.StringVar(value="120")
        self.name = tk.StringVar()
        self.domain = tk.StringVar()
        self.lat = tk.StringVar()
        self.lon = tk.StringVar()
        self.radius = tk.StringVar(value="15")
        self.show_secrets = tk.BooleanVar(value=False)
        self.wifi_iface = tk.StringVar(value="wlan0")
        self.sweep_vantage = tk.StringVar(value="wire")
        self.sweep_interval = tk.StringVar(value="10")
        self.active = tk.BooleanVar(value=False)
        self.arp_rate = tk.StringVar(value="5")
        self.include_gateway = tk.BooleanVar(value=False)
        self.mac_random = tk.BooleanVar(value=False)
        self.matches = tk.StringVar()
        self.providers = tk.StringVar()
        self.roles = tk.StringVar()
        self.creds_host = tk.StringVar()
        self.as_json = tk.BooleanVar(value=False)
        self.run_id = tk.StringVar()
        self.hashcat_path = tk.StringVar()
        self.potfile = tk.StringVar()
        self.wordlist = tk.StringVar()
        self.pcap = tk.StringVar()
        self.ssid = tk.StringVar()
        self.passphrase = tk.StringVar()
        self.evidence_kind = tk.StringVar(value="creds")
        self.evidence_id = tk.StringVar(value="1")
        self.preview = tk.StringVar(value="")
        self.sign = tk.BooleanVar(value=False)

        self.settings_nb = ttk.Notebook(self.root)
        self.settings_nb.grid(row=0, column=0, sticky="we", padx=10, pady=(10, 4))
        cfg = ttk.Frame(self.settings_nb)
        acts = ttk.Frame(self.settings_nb)
        filt = ttk.Frame(self.settings_nb)
        self.settings_nb.add(cfg, text="Configuración")
        self.settings_nb.add(acts, text="Qué hacer")
        self.settings_nb.add(filt, text="Filtros de barrido y sector")
        for i in range(4):
            cfg.columnconfigure(i, weight=1 if i % 2 else 0)

        ttk.Label(cfg, text="Perfil").grid(row=0, column=0, sticky="w", padx=6, pady=3)
        prof = ttk.Combobox(cfg, textvariable=self.profile, state="readonly",
                            values=("ghost", "ghost-arp", "shadow", "operator"), width=14)
        prof.grid(row=0, column=1, sticky="we", padx=6, pady=3)
        prof.bind("<<ComboboxSelected>>", self._update_poison)

        ttk.Label(cfg, text="Vantage").grid(row=0, column=2, sticky="w", padx=6, pady=3)
        ttk.Combobox(cfg, textvariable=self.vantage, state="readonly",
                     values=("air", "wire"), width=14).grid(
                         row=0, column=3, sticky="we", padx=6, pady=3)

        ttk.Label(cfg, text="Interfaz").grid(row=1, column=0, sticky="w", padx=6, pady=3)
        self.iface_box = ttk.Combobox(cfg, textvariable=self.iface, width=16)
        self.iface_box.grid(row=1, column=1, sticky="we", padx=6, pady=3)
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
        box = ttk.Combobox(cfg, textvariable=self.sweep_vantage, state="readonly",
                           values=("auto", "air", "wire", "both"), width=14)
        box.grid(row=5, column=3, sticky="we", padx=6, pady=3)
        box.bind("<<ComboboxSelected>>", self._refresh_preview)

        ttk.Label(cfg, text="Volcado cada (s)").grid(row=6, column=0, sticky="w", padx=6, pady=3)
        ttk.Spinbox(cfg, from_=2, to=120, textvariable=self.sweep_interval,
                    width=14).grid(row=6, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(cfg, text="Run").grid(row=6, column=2, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.run_id, width=16).grid(
            row=6, column=3, sticky="we", padx=6, pady=3)

        ttk.Label(cfg, text="Hashcat").grid(row=7, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.hashcat_path, width=16).grid(
            row=7, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(cfg, text="Potfile").grid(row=7, column=2, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.potfile, width=16).grid(
            row=7, column=3, sticky="we", padx=6, pady=3)

        ttk.Label(cfg, text="Pcap").grid(row=8, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.pcap).grid(
            row=8, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(cfg, text="SSID replay").grid(row=8, column=2, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.ssid).grid(
            row=8, column=3, sticky="we", padx=6, pady=3)

        ttk.Label(cfg, text="Diccionario").grid(row=9, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.wordlist).grid(
            row=9, column=1, columnspan=3, sticky="we", padx=6, pady=3)

        ttk.Checkbutton(cfg, text="ARP scan activo (--active)",
                        variable=self.active, command=self._on_active).grid(
                            row=10, column=0, columnspan=2, sticky="w", padx=6, pady=3)
        ttk.Label(cfg, text="ARP rate (pps)").grid(row=10, column=2, sticky="w", padx=6, pady=3)
        ttk.Entry(cfg, textvariable=self.arp_rate, width=8).grid(
            row=10, column=3, sticky="we", padx=6, pady=3)
        ttk.Checkbutton(cfg, text="Incluir gateway",
                        variable=self.include_gateway).grid(
                            row=11, column=0, columnspan=2, sticky="w", padx=6, pady=3)
        ttk.Checkbutton(cfg, text="MAC aleatoria",
                        variable=self.mac_random).grid(
                            row=11, column=2, columnspan=2, sticky="w", padx=6, pady=3)
        ttk.Label(cfg, textvariable=self.preview, foreground="#8ad6ff").grid(
            row=12, column=0, columnspan=4, sticky="w", padx=6, pady=(2, 6))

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
            ("creds", "Capturar creds", True),
            ("poison", "Poison", True),
            ("sniff-all", "Sniff todo", True),
            ("hosts", "Ver nodos", False),
            ("creds-list", "Ver credenciales", False),
            ("cpe", "Auditar CPE", True),
            ("auditar", "Auditar lista", True),
            ("sector", "Sector OSINT", False),
            ("recover", "Recover OSINT", False),
            ("rdap", "Titular RDAP", False),
            ("replay", "Replay pcap", False),
            ("export", "Exportar hashcat", False),
            ("crack", "Crackear hashcat", False),
            ("report", "Informe", False),
            ("export-evidence", "Exportar evidencia", False),
            ("db-vacuum", "Vaciar DB", False),
            ("db-passwd", "Passphrase", False),
        ]
        for idx, (action, label, root_only) in enumerate(items):
            btn = ttk.Button(acts, text=label,
                             command=lambda a=action: self.run_action(a))
            btn.grid(row=idx // 5, column=idx % 5, sticky="we", padx=4, pady=4)
            self.buttons[action] = (btn, root_only)
        self.buttons["poison"][0].configure(state="disabled")

        for i in range(4):
            filt.columnconfigure(i, weight=1 if i % 2 else 0)
        ttk.Label(filt, text="Rol").grid(row=0, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(filt, textvariable=self.roles).grid(
            row=0, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(filt, text="Host creds").grid(row=0, column=2, sticky="w", padx=6, pady=3)
        ttk.Entry(filt, textvariable=self.creds_host).grid(
            row=0, column=3, sticky="we", padx=6, pady=3)
        ttk.Label(filt, text="Match (regex)").grid(row=1, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(filt, textvariable=self.matches).grid(
            row=1, column=1, columnspan=3, sticky="we", padx=6, pady=3)
        ttk.Label(filt, text="Provider (regex)").grid(row=2, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(filt, textvariable=self.providers).grid(
            row=2, column=1, columnspan=2, sticky="we", padx=6, pady=3)
        ttk.Checkbutton(filt, text="JSON", variable=self.as_json).grid(
            row=2, column=3, sticky="w", padx=6, pady=3)

        ttk.Label(filt, text="Nombre").grid(row=3, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(filt, textvariable=self.name).grid(row=3, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(filt, text="Dominio").grid(row=3, column=2, sticky="w", padx=6, pady=3)
        ttk.Entry(filt, textvariable=self.domain).grid(row=3, column=3, sticky="we", padx=6, pady=3)
        ttk.Label(filt, text="Lat").grid(row=4, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(filt, textvariable=self.lat).grid(row=4, column=1, sticky="we", padx=6, pady=3)
        ttk.Label(filt, text="Lon").grid(row=4, column=2, sticky="w", padx=6, pady=3)
        ttk.Entry(filt, textvariable=self.lon).grid(row=4, column=3, sticky="we", padx=6, pady=3)
        ttk.Label(filt, text="Radio km").grid(row=5, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(filt, textvariable=self.radius, width=10).grid(
            row=5, column=1, sticky="w", padx=6, pady=3)
        ttk.Checkbutton(filt, text="Mostrar secretos",
                        variable=self.show_secrets).grid(
                            row=5, column=2, columnspan=2, sticky="w", padx=6, pady=3)
        ttk.Label(filt, text="Passphrase").grid(row=6, column=0, sticky="w", padx=6, pady=3)
        ttk.Entry(filt, textvariable=self.passphrase, show="*").grid(
            row=6, column=1, sticky="we", padx=6, pady=3)
        ttk.Checkbutton(filt, text="Firmar informe (SHA256)",
                        variable=self.sign).grid(
                            row=6, column=2, columnspan=2, sticky="w", padx=6, pady=3)

        self.nb = ttk.Notebook(self.root)
        self.nb.grid(row=1, column=0, sticky="nsew", padx=10, pady=4)

        self.tree = ttk.Treeview(self.nb, columns=("role", "kind", "id", "label",
                                                   "provider", "creds", "score"),
                                 show="headings", height=12)
        for col, title, width in (("role", "Rol", 90), ("kind", "Tipo", 70),
                                  ("id", "IP / MAC", 150), ("label", "Nombre", 200),
                                  ("provider", "Vendor", 160), ("creds", "Creds", 60),
                                  ("score", "Score", 60)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w")
        self.tree.tag_configure("cand", background="#1d3348")
        self.tree.tag_configure("gw", background="#3a2a12")
        self.tree.bind("<Double-1>", lambda _e: self.run_evidence())
        sb = ttk.Scrollbar(self.nb, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        frame1 = ttk.Frame(self.nb)
        frame1.columnconfigure(0, weight=1)
        frame1.rowconfigure(0, weight=1)
        self.tree.grid(in_=frame1, row=0, column=0, sticky="nsew")
        sb.grid(in_=frame1, row=0, column=1, sticky="ns")
        self.nb.add(frame1, text="Nodos")

        self.ctree = ttk.Treeview(self.nb, columns=("id", "proto", "host", "user",
                                                    "secret", "hits", "last"),
                                  show="headings", height=12)
        for col, title, width in (("id", "ID", 50), ("proto", "Proto", 100),
                                  ("host", "Host", 150), ("user", "Usuario", 170),
                                  ("secret", "Clave / hash", 220), ("hits", "Hits", 60),
                                  ("last", "Última", 150)):
            self.ctree.heading(col, text=title)
            self.ctree.column(col, width=width, anchor="w")
        self.ctree.bind("<Double-1>", lambda _e: self.run_evidence())
        sb2 = ttk.Scrollbar(self.nb, orient="vertical", command=self.ctree.yview)
        self.ctree.configure(yscrollcommand=sb2.set)
        frame2 = ttk.Frame(self.nb)
        frame2.columnconfigure(0, weight=1)
        frame2.rowconfigure(0, weight=1)
        self.ctree.grid(in_=frame2, row=0, column=0, sticky="nsew")
        sb2.grid(in_=frame2, row=0, column=1, sticky="ns")
        self.nb.add(frame2, text="Credenciales")

        logf = ttk.LabelFrame(self.root, text="Salida")
        logf.grid(row=2, column=0, sticky="nsew", padx=10, pady=4)
        logf.columnconfigure(0, weight=1)
        logf.rowconfigure(0, weight=1)
        self.log = scrolledtext.ScrolledText(logf, height=12, wrap="word",
                                             state="disabled", font=("monospace", 9))
        self.log.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)

        bottom = ttk.Frame(self.root)
        bottom.grid(row=3, column=0, sticky="we", padx=10, pady=(0, 10))
        bottom.columnconfigure(0, weight=1)
        self.status = ttk.Label(bottom, text="listo")
        self.status.grid(row=0, column=0, sticky="w")
        self.repair_btn = ttk.Button(bottom, text="Reparar permisos",
                                     command=self.repair_permissions, state="disabled")
        self.repair_btn.grid(row=0, column=1, padx=4)
        self.evidence_btn = ttk.Button(bottom, text="Ver frame",
                                       command=self.run_evidence)
        self.evidence_btn.grid(row=0, column=2, padx=4)
        self.stop_btn = ttk.Button(bottom, text="Detener", command=self.stop, state="disabled")
        self.stop_btn.grid(row=0, column=3, padx=4)
        ttk.Button(bottom, text="Refrescar", command=self.refresh).grid(row=0, column=4, padx=4)
        ttk.Button(bottom, text="Ver log", command=self.open_log).grid(row=0, column=5, padx=4)
        ttk.Button(bottom, text="Limpiar", command=self.clear).grid(row=0, column=6, padx=4)
        ttk.Button(bottom, text="Salir", command=self.close).grid(row=0, column=7, padx=4)

        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.report_callback_exception = self._tk_exception
        self._fill_ifaces()
        self._refresh_preview()
        self.root.after(400, self.check_ownership)

    def _real_ifaces(self):
        try:
            names = sorted(os.listdir("/sys/class/net"))
        except OSError:
            return []
        return [n for n in names if not n.startswith(VIRTUAL_PREFIXES)]

    def _fill_ifaces(self):
        names = self._real_ifaces()
        self.iface_box.configure(values=names)
        if not names or self.iface.get() in names:
            return
        self.iface.set(next((n for n in names if _has_default(n)), names[0]))

    def _refresh_preview(self, *_):
        mon_ok = iface_exists(self.mon.get().strip())
        wifi_ok = iface_exists(self.wifi_iface.get().strip())
        mode = self.sweep_vantage.get()
        if mode == "auto":
            if mon_ok and wifi_ok:
                text = "auto resolverá: both (monitor + cableada)"
            elif mon_ok:
                text = "auto resolverá: air (solo monitor)"
            else:
                text = f"auto resolverá: wire sobre {self.iface.get()} (sin monitor)"
        else:
            text = f"vantage fijo: {mode}"
        if self.iface.get().startswith(VIRTUAL_PREFIXES):
            text += f" — ojo: {self.iface.get()} es virtual"
        self.preview.set(text)

    # ---------------------------------------------------------------- estado
    def _state(self):
        try:
            seconds = int(self.seconds.get())
        except ValueError:
            seconds = 0
        try:
            interval = int(self.sweep_interval.get())
        except ValueError:
            interval = 10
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
            sweep_interval=interval,
            active=bool(self.active.get()),
            arp_rate=self.arp_rate.get().strip() or "5",
            include_gateway=bool(self.include_gateway.get()),
            mac_random=bool(self.mac_random.get()),
            matches=self.matches.get(), providers=self.providers.get(),
            roles=self.roles.get(), creds_host=self.creds_host.get().strip(),
            as_json=bool(self.as_json.get()), run_id=self.run_id.get().strip(),
            hashcat_path=self.hashcat_path.get().strip(),
            potfile=self.potfile.get().strip(),
            wordlist=self.wordlist.get().strip(),
            pcap=self.pcap.get().strip(), ssid=self.ssid.get().strip(),
            passphrase=self.passphrase.get(), pass_fd=True,
            evidence_kind=self.evidence_kind.get(),
            evidence_id=self.evidence_id.get().strip(),
            sign=bool(self.sign.get()))

    # ---------------------------------------------------------------- permisos
    def check_ownership(self):
        """Avisa si root dejó archivos que el usuario no puede tocar."""
        bad = ownership.audit()
        if not bad:
            self.repair_btn.configure(state="disabled")
            return
        self.repair_btn.configure(state="normal")
        shown = ", ".join(os.path.relpath(p, BASE) for p in bad[:5])
        extra = f" (+{len(bad) - 5} más)" if len(bad) > 5 else ""
        self._append(f"[permisos] {len(bad)} rutas quedaron de root: {shown}{extra}")
        self._append(f"[permisos] repará con: {ownership.repair_display()}")

    def _root_prefix(self, cmd):
        """argv con prefijo root, o (None, mensaje) si no hay forma."""
        if os.geteuid() == 0:
            return list(cmd), None
        if shutil.which("pkexec"):
            return ["pkexec"] + list(cmd), None
        return None, ("Esta acción necesita root y no hay pkexec.\n\n"
                      "Abrí una terminal y corré:\n\nsudo " + " ".join(cmd))

    def _launch(self, cmd, action):
        self._last_action = action
        self._last_cmd = list(cmd)
        log.info("acción=%s cmd=%s", action, " ".join(cmd))
        self._append("$ " + " ".join(cmd))
        self._set_running(True)
        kwargs = ({"stdin": subprocess.DEVNULL} if action == "db-passwd"
                  else {"stdin": subprocess.PIPE})
        try:
            self.proc = subprocess.Popen(
                cmd, cwd=BASE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1, **kwargs)
        except OSError as exc:
            log.exception("no se pudo lanzar %s", action)
            self._append(f"[error] {exc}")
            self._set_running(False)
            return False
        if self.proc.stdin is not None:
            try:
                self.proc.stdin.write(self.passphrase.get() + "\n")
                self.proc.stdin.close()
            except (OSError, ValueError):
                pass
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        return True

    def repair_permissions(self):
        if self.proc is not None and self.proc.poll() is None:
            messagebox.showwarning("redosint", "Hay una acción en curso. Usá Detener.")
            return
        argv = ownership.repair_argv()
        if not argv:
            self._append("[permisos] nada que reparar")
            self.repair_btn.configure(state="disabled")
            return
        cmd, err = self._root_prefix(argv)
        if err:
            messagebox.showerror("redosint", err)
            return
        self._launch(cmd, "repair")

    def run_evidence(self):
        """Abre el frame de la fila seleccionada: credencial o nodo host."""
        if self.nb.index(self.nb.select()) == 1:
            sel = self.ctree.selection()
            if not sel:
                messagebox.showwarning("redosint",
                                       "Elegí una credencial en la pestaña Credenciales.")
                return
            values = self.ctree.item(sel[0], "values")
            if not values or not str(values[0]).isdigit():
                return
            self.evidence_kind.set("creds")
            self.evidence_id.set(str(values[0]))
        else:
            sel = self.tree.selection()
            if not sel:
                messagebox.showwarning("redosint", "Elegí un nodo en la pestaña Nodos.")
                return
            values = self.tree.item(sel[0], "values")
            if not values or str(values[1]) != "host":
                messagebox.showwarning(
                    "redosint", "Solo los nodos de tipo host tienen frame asociado.")
                return
            self.evidence_kind.set("host")
            self.evidence_id.set(str(values[2]))
        self.run_action("evidence")

    # ---------------------------------------------------------------- acciones
    def _on_active(self):
        if self.active.get() and self.profile.get() == "ghost":
            self.profile.set("ghost-arp")
            self._update_poison()
        elif not self.active.get() and self.profile.get() == "ghost-arp":
            self.profile.set("ghost")
            self._update_poison()

    def _update_poison(self, *_):
        btn = self.buttons["poison"][0]
        btn.configure(state="normal" if self.profile.get() != "ghost" else "disabled")

    def _missing(self, action):
        need = {"crack": "hashcat", "export": "hcxhashtool"}
        binary = need.get(action)
        if binary and shutil.which(binary) is None:
            messagebox.showwarning(
                "redosint", f"Falta el binario '{binary}'.\n\n"
                            f"Instalalo con: sudo pacman -S hashcat hcxtools")
            return True
        return False

    def _ensure_tx(self, action):
        """Las acciones que emiten no corren en GHOST: ofrece pasar a shadow."""
        if not commands.needs_tx(action) or self.profile.get() != "ghost":
            return True
        if messagebox.askyesno("redosint",
                               "Esta acción emite tráfico y sale de GHOST.\n\n"
                               "¿Cambiar el perfil a shadow?"):
            self.profile.set("shadow")
            self._update_poison()
            return True
        return False

    def run_action(self, action):
        if self.proc is not None and self.proc.poll() is None:
            messagebox.showwarning("redosint", "Hay una acción en curso. Usá Detener.")
            return
        if self._missing(action):
            return
        if not self._ensure_tx(action):
            return
        try:
            cmd = commands.build_command(action, self._state(), python=PYTHON)
        except ValueError as exc:
            log.warning("acción %s rechazada: %s", action, exc)
            messagebox.showerror("redosint", str(exc))
            return

        if commands.needs_root(action):
            cmd, err = self._root_prefix(cmd)
            if err:
                messagebox.showerror("redosint", err)
                return
        self._launch(cmd, action)

    def _read(self):
        proc = self.proc
        try:
            for line in proc.stdout:
                self.root.after(0, self._line, line.rstrip())
            code = proc.wait()
        except Exception:
            code = -1
            log.exception("error leyendo la salida del subproceso")
            self.root.after(0, self._append, "[error] fallo leyendo la salida; ver log")
        self.root.after(0, self._done, code)

    def _line(self, text):
        self._append(text)
        if self._last_action == "creds-list":
            self._cred_row(text)
        elif self._last_action == "hosts":
            self._node_row(text)

    def _node_row(self, text):
        parts = re.split(r"\s{2,}", text.strip())
        if len(parts) >= 8 and parts[0] in (
                "gateway", "cpe", "ap", "nas", "printer", "iot", "host", "unknown"):
            tag = "gw" if parts[0] == "gateway" else ("cand" if parts[-1] == "*" else "")
            self.tree.insert("", "end", values=(
                parts[0], parts[1], parts[2], parts[3], parts[4],
                parts[5], parts[6]), tags=(tag,) if tag else ())

    def _cred_row(self, text):
        m = CRED_LINE.match(text)
        if not m:
            return
        rest = re.split(r"\s{2,}", text.strip())
        user = rest[0] if rest else ""
        secret = rest[1] if len(rest) > 1 else ""
        hits = rest[2] if len(rest) > 2 else ""
        last = rest[3] if len(rest) > 3 else ""
        self.ctree.insert("", "end", values=(
            m.group(1), m.group(2), m.group(3), user, secret, hits, last))

    def _done(self, code):
        action = self._last_action
        log.info("acción finalizada acción=%s código=%s", action, code)
        if code == 1 and action == "crack":
            self._append("[fin] hashcat agotó el diccionario sin resultado (rc=1)")
        if code in AUTH_FAILED and action and action != "repair":
            self._append(f"[pkexec] sin autorización o sin agente polkit (rc={code})")
            if self._last_cmd:
                self._append("[pkexec] alternativa: sudo " + " ".join(self._last_cmd))
            self._append("[pkexec] instalá un agente polkit o corré la ventana con sudo")
        elif code in AUTH_FAILED and action == "repair":
            self._append(f"[permisos] chown falló (rc={code}); probá a mano: "
                         f"{ownership.repair_display()}")
        self._append(f"[fin] código {code}")
        self._set_running(False)
        self.proc = None
        self.root.after(250, self.check_ownership)

    def _set_running(self, running):
        for btn, _root in self.buttons.values():
            btn.configure(state="disabled" if running else "normal")
        self.stop_btn.configure(state="normal" if running else "disabled")
        self.evidence_btn.configure(state="disabled" if running else "normal")
        if running:
            self.repair_btn.configure(state="disabled")
        else:
            self._update_poison()
        self.status.configure(text="ejecutando…" if running else "listo")

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        self.ctree.delete(*self.ctree.get_children())
        if self.proc is not None and self.proc.poll() is None:
            return
        self.run_action("hosts")
        self.root.after(1500, lambda: self.run_action("creds-list"))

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
