# Archivo: retention.py
# Ruta: redosint/retention.py
"""Poda de pcap por antiguedad, respetando lo referenciado.

Se ejecuta una vez por corrida, antes de crear los sinks: no hay archivos
activos de esta corrida. Un archivo referenciado por cualquier tabla de
evidencia no se borra aunque el tope no se alcance.
"""

import logging
import os

from . import db
from .evidence import PCAP_ROOT

log = logging.getLogger("redosint.retention")

# Tablas que pueden apuntar a un pcap. Se saltean las que no tengan la columna.
TABLAS = ("creds", "hosts", "bssid", "wifi_cred", "eap")


def _referenced(c):
    refs = set()
    for tabla in TABLAS:
        cols = {fila[1] for fila in c.execute(f"PRAGMA table_info({tabla})")}
        if "pcap_file" not in cols:
            continue
        for (path,) in c.execute(
                f"SELECT DISTINCT pcap_file FROM {tabla} "
                f"WHERE pcap_file IS NOT NULL"):
            if path:
                refs.add(os.path.realpath(path))
    return refs


def _inventario(root):
    archivos = []
    total = 0
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            if not name.endswith(".pcap"):
                continue
            path = os.path.join(dirpath, name)
            try:
                info = os.stat(path)
            except OSError:
                continue
            total += info.st_size
            archivos.append((info.st_mtime, info.st_size, os.path.realpath(path)))
    archivos.sort()
    return archivos, total


def prune(cfg, max_bytes, root=PCAP_ROOT, keep=(), conexion=None):
    """Borra los pcap no referenciados mas viejos hasta bajar de max_bytes.

    Devuelve {"deleted", "freed", "total"}. Nunca fuerza: si todo lo que
    queda esta referenciado, deja el total por encima del tope y lo informa.
    `conexion` permite reutilizar la conexion abierta de la corrida; si no se
    pasa, se abre y cierra una propia. `keep` queda reservado para un futuro
    lock de corridas concurrentes: hoy la poda corre antes de crear los sinks
    y no hay archivos activos que proteger.
    """
    resultado = {"deleted": 0, "freed": 0, "total": 0}
    if not max_bytes or max_bytes <= 0:
        return resultado
    archivos, total = _inventario(root)
    resultado["total"] = total
    if total <= max_bytes:
        return resultado
    if conexion is None:
        c = db.conn(cfg.db)
        try:
            refs = _referenced(c)
        finally:
            db.close(cfg.db)
    else:
        refs = _referenced(conexion)
    protegidos = refs | {os.path.realpath(p) for p in keep}
    for _mtime, tamano, path in archivos:
        if total <= max_bytes:
            break
        if path in protegidos:
            continue
        try:
            os.unlink(path)
        except OSError as exc:
            log.warning("no se pudo podar %s: %s", path, exc)
            continue
        total -= tamano
        resultado["deleted"] += 1
        resultado["freed"] += tamano
    resultado["total"] = total
    return resultado


def aplicar(cfg, max_mb, conexion=None):
    """Poda e informa. Devuelve el resultado o None si la poda esta apagada."""
    if not max_mb or max_mb <= 0:
        return None
    tope = max_mb * 1024 * 1024
    res = prune(cfg, tope, conexion=conexion)
    if res["deleted"]:
        print(f"[pcap] podados {res['deleted']} archivos "
              f"({res['freed'] / 1048576:.1f} MiB)")
    if res["total"] > tope:
        print(f"[pcap] aviso: quedan {res['total'] / 1048576:.1f} MiB en "
              f"{PCAP_ROOT} y todo esta referenciado")
    return res
