# Archivo: evidence.py
# Ruta: redosint/evidence.py
"""Abre un frame de evidencia en Wireshark, o lo imprime con tshark."""

import os
import shutil
import subprocess

from . import db
from .config import DATA

PCAP_ROOT = os.path.join(DATA, "pcap")

TABLES = {"creds": "creds", "wifi": "wifi_cred"}


def _inside(path, root):
    real = os.path.realpath(path)
    base = os.path.realpath(root)
    return real == base or real.startswith(base + os.sep)


def _lookup(cfg, kind, ident):
    table = TABLES.get(kind)
    if table is None:
        raise SystemExit(f"[error] tipo desconocido: {kind} (creds|wifi)")
    try:
        ident = int(ident)
    except (TypeError, ValueError):
        raise SystemExit(f"[error] id debe ser entero, recibido: {ident!r}")
    c = db.conn(cfg.db)
    row = c.execute(f"SELECT pcap_file, frame_no FROM {table} WHERE id=?",
                    (ident,)).fetchone()
    db.close(cfg.db)
    if row is None:
        raise SystemExit(f"[error] no existe {kind} id={ident}")
    return row["pcap_file"], row["frame_no"]


def _resolve(cfg, kind, ident, root):
    path, frame = _lookup(cfg, kind, ident)
    if not path:
        raise SystemExit(f"[error] {kind} id={ident} no tiene pcap asociado "
                         f"(¿corriste con --no-pcap o la fila es previa a Fase 2?)")
    if not frame or int(frame) < 1:
        raise SystemExit(f"[error] {kind} id={ident} no tiene frame_no válido")
    if not _inside(path, root):
        raise SystemExit(f"[error] {path} quedó fuera de {root}")
    if not os.path.exists(path):
        raise SystemExit(f"[error] falta el archivo {path}")
    return os.path.realpath(path), int(frame)


def run(cfg, creds_id=None, wifi_id=None, show=False, root=PCAP_ROOT, tool=None):
    """Abre el frame. show=True usa tshark -V en vez de la GUI."""
    if (creds_id is None) == (wifi_id is None):
        raise SystemExit("[error] indicá --creds <id> o --wifi <id>, uno solo")
    kind, ident = ("creds", creds_id) if creds_id is not None else ("wifi", wifi_id)
    path, frame = _resolve(cfg, kind, ident, root)

    if show:
        binary = tool or shutil.which("tshark")
        if not binary:
            raise SystemExit("[error] falta tshark")
        argv = [binary, "-r", path, "-Y", f"frame.number=={frame}", "-V"]
        print("$ " + " ".join(argv))
        return subprocess.call(argv)

    binary = tool or shutil.which("wireshark")
    if not binary:
        alt = shutil.which("tshark")
        print(f"[evidence] {path} frame {frame}")
        if alt:
            print(f"[evidence] sin Wireshark; para verlo: "
                  f"{alt} -r {path} -Y 'frame.number=={frame}' -V")
        return 1
    argv = [binary, "-r", path, "-g", str(frame)]
    print(f"[evidence] {path} frame {frame}")
    print("$ " + " ".join(argv))
    try:
        subprocess.Popen(argv, start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as exc:
        raise SystemExit(f"[error] no se pudo lanzar {binary}: {exc}")
    return 0
