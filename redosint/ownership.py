"""Devuelve la propiedad de los archivos al usuario real tras correr con root.

Bajo pkexec o sudo el proceso es root, pero los archivos deben quedar del
usuario que abrió la sesión. Sin esto, la DB, los pcap y el potfile quedan
inaccesibles para él.
"""

import logging
import os
import pwd

log = logging.getLogger("redosint.ownership")


def real_ids():
    """(uid, gid) del usuario real, o (None, None) si no aplica."""
    uid = os.environ.get("PKEXEC_UID") or os.environ.get("SUDO_UID")
    gid = os.environ.get("PKEXEC_GID") or os.environ.get("SUDO_GID")
    if not uid or not uid.isdigit():
        return None, None
    uid = int(uid)
    if gid and gid.isdigit():
        return uid, int(gid)
    try:
        return uid, pwd.getpwuid(uid).pw_gid
    except KeyError:
        return uid, None


def give_back(path):
    """chown al usuario real. No hace nada si no somos root o no hay usuario."""
    if os.geteuid() != 0 or not path:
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
    give_back(root)
    if not os.path.isdir(root):
        return
    for base, dirs, files in os.walk(root):
        for name in dirs + files:
            give_back(os.path.join(base, name))
