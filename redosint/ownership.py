# Archivo: ownership.py
# Ruta: redosint/ownership.py
"""Devuelve la propiedad de los archivos al usuario real tras correr con root.

Bajo pkexec o sudo el proceso es root, pero los archivos deben quedar del
usuario que abrió la sesión. Sin esto, la DB, los pcap y el potfile quedan
inaccesibles para él.

pkexec solo exporta PKEXEC_UID, no PKEXEC_GID: el grupo sale de la cuenta del
usuario real. Si no hay variable (ventana abierta con sudo desde un shell root,
o con su) se usa el dueño del proyecto, que es el usuario de la sesión.
"""

import logging
import os
import pwd

from .config import BASE, DATA, OUT

log = logging.getLogger("redosint.ownership")

LOG_DIR = os.environ.get("REDOSINT_LOG_DIR") or os.path.join(BASE, "logs")


def is_root():
    return os.geteuid() == 0


def _env_id(*names):
    for name in names:
        value = os.environ.get(name)
        if value and value.isdigit():
            return int(value)
    return None


def _account(uid):
    try:
        return pwd.getpwuid(uid)
    except KeyError:
        return None


def expected_uid():
    """uid al que deben pertenecer los archivos: el de la sesión, nunca root."""
    uid = _env_id("PKEXEC_UID", "SUDO_UID")
    if uid is not None:
        return uid
    if os.getuid() != 0:
        return os.getuid()
    try:
        return os.stat(BASE).st_uid
    except OSError:
        return 0


def session_ids():
    """(uid, gid) de la sesión. gid -1 si la cuenta no tiene grupo primario."""
    uid = expected_uid()
    gid = _env_id("PKEXEC_GID", "SUDO_GID")
    if gid is None:
        account = _account(uid)
        gid = account.pw_gid if account else -1
    return uid, gid


def real_ids():
    """(uid, gid) del usuario real, o (None, None) si no somos root."""
    if not is_root():
        return None, None
    uid, gid = session_ids()
    if _account(uid) is None and uid != 0:
        log.debug("uid %s sin cuenta en /etc/passwd; no se devuelve propiedad", uid)
        return None, None
    return uid, gid


def give_back(path):
    """chown al usuario real. No hace nada si no somos root o no hay usuario."""
    if not is_root() or not path:
        return
    uid, gid = real_ids()
    if uid is None:
        return
    try:
        os.chown(path, uid, gid if gid is not None else -1)
    except OSError:
        log.debug("no se pudo devolver %s", path, exc_info=True)


def give_back_db(path):
    """Incluye los sidecars de WAL."""
    for suffix in ("", "-wal", "-shm"):
        give_back(str(path) + suffix)


def give_back_tree(root):
    """Devuelve la propiedad del árbol entero (data/pcap, informes, logs)."""
    give_back(root)
    if not os.path.isdir(root):
        return
    for base, dirs, files in os.walk(root):
        for name in dirs + files:
            give_back(os.path.join(base, name))


def managed_paths():
    """Rutas cuyo contenido es de redosint y debe quedar del usuario."""
    return [DATA, OUT, LOG_DIR]


def audit(paths=None):
    """Rutas existentes cuyo dueño no es el de la sesión."""
    uid = expected_uid()
    bad = []
    for root in (paths or managed_paths()):
        if not os.path.exists(root):
            continue
        candidates = [root]
        if os.path.isdir(root):
            for base, dirs, files in os.walk(root):
                candidates.extend(os.path.join(base, name) for name in dirs + files)
        for path in candidates:
            try:
                if os.stat(path).st_uid != uid:
                    bad.append(path)
            except OSError:
                continue
    return sorted(set(bad))


def repair_argv(paths=None):
    """argv de chown -R al usuario de la sesión, o None si no hay nada."""
    targets = [p for p in (paths or managed_paths()) if os.path.exists(p)]
    if not targets:
        return None
    uid, gid = session_ids()
    return ["chown", "-R", f"{uid}:{gid}"] + targets


def repair_display():
    """Línea para mostrar al usuario, con rutas relativas al proyecto."""
    argv = repair_argv()
    if not argv:
        return ""
    parts = [argv[0], argv[1], argv[2]]
    for target in argv[3:]:
        parts.append(os.path.relpath(target, BASE))
    return " ".join(parts)
