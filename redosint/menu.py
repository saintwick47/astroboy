# Archivo: menu.py
# Ruta: redosint/menu.py
"""Menu de texto para elegir acciones sin recordar flags."""

import os
import subprocess
import sys

from . import commands
from .config import BASE, Cfg


def _ask(prompt, default=""):
    suffix = f" [{default}]" if default else ""
    try:
        value = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        return default
    return value or default


def _print_state(st):
    print()
    print(f"  perfil={st.profile}  vantage={st.vantage}  "
          f"iface={st.iface}  mon={st.mon}")
    print(f"  db={st.db}  roles={st.roles or '(todos)'}")
    print()


def _run(st, action):
    try:
        cmd = commands.build_command(action, st)
    except ValueError as exc:
        print(f"[error] {exc}")
        return
    root = commands.needs_root(action) and os.geteuid() != 0
    if root:
        cmd = ["sudo"] + cmd
        print("[sudo] se te puede pedir la contraseña")
    print("$ " + " ".join(cmd))
    try:
        subprocess.run(cmd, cwd=BASE, check=False)
    except KeyboardInterrupt:
        print("\n[stop] interrumpido")
    except OSError as exc:
        print(f"[error] {exc}")


def main():
    cfg = Cfg()
    st = commands.GuiState(profile=cfg.profile, vantage=cfg.vantage_type,
                           iface=cfg.iface, mon=cfg.mon, db=cfg.db, out=cfg.out)
    menu = [
        ("1", "init", "Inicializar DB"),
        ("2", "status", "Estado"),
        ("3", "monitor-add", "Crear interfaz monitor"),
        ("4", "monitor-up", "Poner interfaz en modo monitor"),
        ("5", "selftest", "Selftest (monitor/radiotap/emisión)"),
        ("6", "sniff-wifi", "Sniff WiFi"),
        ("7", "sniff-lan", "Sniff LAN"),
        ("8", "creds", "Capturar credenciales"),
        ("9", "poison", "Poison (solo shadow/operator)"),
        ("10", "sniff-all", "Sniff todo"),
        ("11", "sector", "Sector OSINT"),
        ("12", "recover", "Recover OSINT"),
        ("13", "report", "Informe"),
        ("17", "sweep", "Barrido pasivo (15 min)"),
        ("18", "export", "Exportar hashcat 22000/5500"),
        ("19", "crack", "Crackear con hashcat"),
        ("20", "replay", "Replay de un pcap"),
        ("21", "hosts", "Ver nodos identificados"),
        ("22", "creds-list", "Ver credenciales capturadas"),
        ("23", "cpe", "Auditar módem/CPE (activo)"),
    ]

    while True:
        _print_state(st)
        for key, _action, label in menu:
            print(f"  {key:>2}) {label}")
        print("  14) Cambiar perfil")
        print("  15) Cambiar vantage")
        print("  16) Editar interfaz / monitor / DB")
        print("   0) Salir")
        choice = _ask("Elegí", "0")

        if choice in ("0", "q", "salir"):
            return 0
        if choice == "14":
            st.profile = _ask("Perfil (ghost|shadow|operator)", st.profile)
            continue
        if choice == "15":
            st.vantage = _ask("Vantage (air|wire)", st.vantage)
            continue
        if choice == "16":
            st.iface = _ask("Interfaz", st.iface)
            st.mon = _ask("Monitor", st.mon)
            st.db = _ask("DB", st.db)
            continue

        action = next((a for k, a, _ in menu if k == choice), None)
        if action is None:
            print("opción inválida")
            continue

        if action in ("sniff-wifi", "sniff-lan", "creds", "sniff-all"):
            st.channels = _ask("Canales", st.channels)
            raw = _ask("Segundos (0 = hasta Ctrl-C)", str(st.seconds))
            try:
                st.seconds = int(raw)
            except ValueError:
                st.seconds = 0
        elif action == "selftest":
            raw = _ask("Segundos de escucha", str(st.seconds or 10))
            try:
                st.seconds = int(raw)
            except ValueError:
                st.seconds = 10
        elif action == "sweep":
            st.sweep_vantage = _ask("Vantage barrido (auto|air|wire|both)", st.sweep_vantage)
            st.wifi_iface = _ask("WiFi iface", st.wifi_iface)
            st.roles = _ask("Filtrar rol (vacío = todos)", st.roles)
            st.matches = _ask("Match regex (coma)", st.matches)
            st.providers = _ask("Provider regex (coma)", st.providers)
            raw = _ask("Segundos (900 = 15 min)", str(st.seconds or 900))
            try:
                st.seconds = int(raw)
            except ValueError:
                st.seconds = 900
        elif action == "hosts":
            st.roles = _ask("Filtrar rol (vacío = todos)", st.roles)
        elif action == "creds-list":
            st.creds_host = _ask("Host (vacío = todos)", st.creds_host)
            st.show_secrets = _ask("¿Mostrar claves? (s/N)", "n").lower().startswith("s")
        elif action == "cpe":
            st.creds_host = _ask("Host (vacío = gateway y CPE detectados)", st.creds_host)
        elif action == "replay":
            st.pcap = _ask("Pcap", st.pcap)
            st.ssid = _ask("SSID (vacío = no sembrar)", st.ssid)
        elif action == "export":
            st.run_id = _ask("Run (vacío = todas)", st.run_id)
        elif action == "crack":
            st.run_id = _ask("Run (vacío = todas)", st.run_id)
            st.hashcat_path = _ask("Hashcat (vacío = PATH)", st.hashcat_path)
            st.potfile = _ask("Potfile (vacío = data/hashcat.potfile)", st.potfile)
        elif action == "sector":
            st.name = _ask("Nombre", st.name)
            st.domain = _ask("Dominio", st.domain)
            st.lat = _ask("Latitud", st.lat)
            st.lon = _ask("Longitud", st.lon)
            st.radius = _ask("Radio km", st.radius)
        elif action == "report":
            st.show_secrets = _ask("¿Mostrar secretos? (s/N)", "n").lower().startswith("s")

        _run(st, action)


if __name__ == "__main__":
    sys.exit(main())
