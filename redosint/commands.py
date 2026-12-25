# Archivo: commands.py
# Ruta: redosint/commands.py
"""Construccion de comandos compartida por GUI, menu y tests."""

import os
import re
import sys
from dataclasses import dataclass

from .config import BASE
from .profile import Layer, Profile, validate

EVIDENCE_FLAGS = {"creds": "--creds", "host": "--host"}


def python_executable():
    venv = os.path.join(BASE, ".venv", "bin", "python")
    return venv if os.path.exists(venv) else sys.executable


# Acciones que necesitan root de verdad: socket raw, iw, modo monitor.
# hosts, creds-list, evidence, export-evidence, db-vacuum y db-passwd no lo necesitan:
# leen/escriben archivos que ya devolvimos al usuario. Sin pkexec.
ROOT_ACTIONS = {"monitor-add", "monitor-up", "selftest", "sweep",
                "sniff-wifi", "sniff-lan", "creds", "poison", "sniff-all",
                "cpe", "auditar"}

ACTIONS = ("init", "status", "monitor-add", "monitor-up", "selftest",
           "sweep", "sniff-wifi", "sniff-lan", "creds", "poison", "sniff-all",
           "hosts", "creds-list", "evidence", "cpe", "auditar", "sector", "recover",
           "replay", "export", "db-passwd", "export-evidence", "db-vacuum",
           "rdap", "crack", "report")

# Acciones que emiten y por lo tanto no admiten GHOST.
TX_ACTIONS = {"poison", "cpe", "rdap", "auditar"}


@dataclass
class GuiState:
    profile: str = "ghost"
    vantage: str = "air"
    iface: str = "wlan0"
    mon: str = "mon0"
    db: str = ""
    out: str = ""
    channels: str = "1-13"
    seconds: int = 0
    name: str = ""
    domain: str = ""
    lat: str = ""
    lon: str = ""
    radius: str = "15"
    show_secrets: bool = False
    max_items: int = 0
    wifi_iface: str = "wlan0"
    sweep_vantage: str = "auto"
    sweep_interval: int = 10
    active: bool = False
    arp_rate: str = "5"
    include_gateway: bool = False
    mac_random: bool = False
    matches: str = ""
    providers: str = ""
    roles: str = ""
    no_third_party: bool = False
    as_json: bool = False
    run_id: str = ""
    hashcat_path: str = ""
    potfile: str = ""
    wordlist: str = ""
    pcap: str = ""
    ssid: str = ""
    creds_host: str = ""
    evidence_kind: str = "creds"
    evidence_id: str = "1"
    sign: bool = False
    passphrase: str = ""
    pass_fd: bool = False


def _split(value):
    return [part.strip() for part in re.split(r"[,\n]", value or "") if part.strip()]


def needs_root(action):
    return action in ROOT_ACTIONS


def needs_tx(action):
    return action in TX_ACTIONS


def _path(value):
    """pkexec arranca en /root: las rutas salen absolutas desde la GUI."""
    return os.path.abspath(os.path.expanduser(value))


def _db(st):
    return ["--db", _path(st.db)] if st.db else []


def _common(st):
    args = ["--iface", st.iface, "--mon", st.mon, "--channels", st.channels,
            "--profile", st.profile, "--vantage-type", st.vantage]
    if st.seconds:
        args += ["--seconds", str(st.seconds)]
    return args


def build_command(action, st, python=None):
    """Igual que _build, pero inyecta la passphrase por el descriptor 0."""
    args = _build(action, st, python)
    if st.pass_fd and action != "db-passwd":
        args[3:3] = ["--passphrase-fd", "0"]
    return args


def _build(action, st, python=None):
    """Devuelve argv para lanzar el CLI. Lanza ValueError si falta un dato."""
    validate(st.profile, st.vantage)
    python = python or python_executable()

    if action in ("sniff-wifi", "sniff-lan", "creds", "sniff-all"):
        return [python, "-m", "redosint", action] + _common(st) + _db(st)

    if action == "poison":
        if not Profile.parse(st.profile).allows(Layer.UDP):
            raise ValueError("poison emite; cambiá el perfil a shadow u operator")
        return [python, "-m", "redosint", "poison", "--iface", st.iface,
                "--profile", st.profile, "--vantage-type", st.vantage] + _db(st)

    if action == "monitor-add":
        return [python, "-m", "redosint", "monitor-add",
                st.wifi_iface or st.iface, "--mon", st.mon]
    if action == "monitor-up":
        return [python, "-m", "redosint", "monitor-up",
                st.wifi_iface or st.iface]

    if action == "selftest":
        return [python, "-m", "redosint", "selftest",
                "--iface", st.mon or st.iface, "--seconds", str(st.seconds or 10)]

    if action == "sweep":
        args = [python, "-m", "redosint", "sweep",
                "--iface", st.iface, "--mon", st.mon,
                "--wifi-iface", st.wifi_iface or "wlan0",
                "--vantage-type", st.sweep_vantage,
                "--profile", st.profile,
                "--interval", str(max(2, st.sweep_interval or 10)),
                "--seconds", str(st.seconds or 900)]
        if st.active:
            args.append("--active")
            if str(st.arp_rate).strip():
                args += ["--arp-rate", str(st.arp_rate).strip()]
            if st.include_gateway:
                args.append("--include-gateway")
            if st.mac_random:
                args.append("--mac-random")
        for match in _split(st.matches):
            args += ["--match", match]
        for provider in _split(st.providers):
            args += ["--provider", provider]
        for role in _split(st.roles):
            args += ["--role", role]
        if st.no_third_party:
            args.append("--no-third-party")
        if st.as_json:
            args.append("--json")
        return args + _db(st)

    if action == "hosts":
        args = [python, "-m", "redosint", "hosts"]
        for role in _split(st.roles):
            args += ["--role", role]
        if st.as_json:
            args.append("--json")
        return args + _db(st)

    if action == "creds-list":
        args = [python, "-m", "redosint", "creds-list"]
        if st.creds_host.strip():
            args += ["--host", st.creds_host.strip()]
        if st.show_secrets:
            args.append("--show-secrets")
        return args + _db(st)

    if action == "evidence":
        kind = (st.evidence_kind or "creds").strip()
        flag = EVIDENCE_FLAGS.get(kind)
        if flag is None:
            raise ValueError(f"evidence: tipo desconocido '{kind}'")
        ident = str(st.evidence_id).strip()
        if not ident:
            raise ValueError("evidence requiere un id de credencial o una IP")
        if kind == "creds" and not ident.isdigit():
            raise ValueError("evidence requiere el id de una credencial")
        return [python, "-m", "redosint", "evidence", flag, ident] + _db(st)

    if action == "auditar":
        if not Profile.parse(st.profile).allows(Layer.TCP):
            raise ValueError("auditar emite HTTP; cambiá el perfil a shadow u operator")
        args = [python, "-m", "redosint", "auditar", "--profile", st.profile]
        if st.max_items:
            args += ["--max", str(st.max_items)]
        return args + _db(st)

    if action == "rdap":
        if not Profile.parse(st.profile).allows(Layer.TCP):
            raise ValueError("rdap consulta HTTP; cambiá el perfil a shadow u operator")
        args = [python, "-m", "redosint", "rdap", "--profile", st.profile]
        if st.max_items:
            args += ["--max", str(st.max_items)]
        if st.no_third_party:
            args.append("--no-third-party")
        return args + _db(st)

    if action == "cpe":
        if not Profile.parse(st.profile).allows(Layer.TCP):
            raise ValueError("la auditoría CPE emite HTTP; cambiá el perfil a shadow u operator")
        args = [python, "-m", "redosint", "cpe", "--profile", st.profile]
        if st.creds_host.strip():
            args += ["--host", st.creds_host.strip()]
        return args + _db(st)

    if action == "replay":
        if not st.pcap.strip():
            raise ValueError("replay requiere un archivo pcap")
        args = [python, "-m", "redosint", "replay",
                "--pcap", _path(st.pcap.strip()), "--profile", st.profile]
        if st.ssid.strip():
            args += ["--ssid", st.ssid.strip()]
        return args + _db(st)

    if action in ("export", "crack"):
        args = [python, "-m", "redosint", action]
        if st.run_id.strip():
            args += ["--run", st.run_id.strip()]
        if action == "crack":
            if st.hashcat_path.strip():
                args += ["--hashcat", _path(st.hashcat_path.strip())]
            if st.potfile.strip():
                args += ["--potfile", _path(st.potfile.strip())]
            if st.wordlist.strip():
                args += ["--wordlist", _path(st.wordlist.strip())]
        return args + _db(st)

    if action == "sector":
        if not st.name or not st.lat or not st.lon:
            raise ValueError("sector requiere nombre, latitud y longitud")
        args = [python, "-m", "redosint", "sector", "--name", st.name,
                "--lat", st.lat, "--lon", st.lon, "--radius", st.radius]
        if st.domain:
            args += ["--domain", st.domain]
        return args + _db(st)

    if action == "recover":
        args = [python, "-m", "redosint", "recover"]
        if st.max_items:
            args += ["--max", str(st.max_items)]
        return args + _db(st)

    if action == "report":
        args = [python, "-m", "redosint", "report"]
        if st.out:
            args += ["--out", _path(st.out)]
        if st.show_secrets:
            args.append("--show-secrets")
        if st.sign:
            args.append("--sign")
        return args + _db(st)

    if action == "export-evidence":
        args = [python, "-m", "redosint", "export-evidence"]
        if st.run_id.strip():
            args += ["--run", st.run_id.strip()]
        if st.out:
            args += ["--out", _path(st.out)]
        return args + _db(st)

    if action == "db-vacuum":
        return [python, "-m", "redosint", "db-vacuum"] + _db(st)

    if action == "db-passwd":
        return [python, "-m", "redosint", "db-passwd"] + _db(st)

    if action in ("init", "status"):
        return [python, "-m", "redosint", action] + _db(st)

    raise ValueError(f"accion desconocida: {action}")
