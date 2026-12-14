# Archivo: crypto.py
# Ruta: redosint/crypto.py
import hashlib
import hmac
import os

from cryptography.fernet import Fernet, InvalidToken

from . import ownership
from .config import DATA, KEYFILE
from .util import harden_dir

_f = None
_raw = None
BAD_KEY = "<clave distinta>"


def _load():
    global _f, _raw
    if _f:
        return _f
    harden_dir(DATA)
    if not os.path.exists(KEYFILE):
        try:
            fd = os.open(KEYFILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as fh:
                fh.write(Fernet.generate_key())
            ownership.give_back(KEYFILE)
    ownership.give_back(KEYFILE)
    ownership.give_back(DATA)
    with open(KEYFILE, "rb") as fh:
        _raw = fh.read()
    _f = Fernet(_raw)
    return _f


def init():
    """Crea (si falta) la clave y la deja cargada."""
    return _load()


def fp(*parts):
    """Huella deterministica (HMAC-SHA256 con la clave) para deduplicar sin
    guardar el secreto en claro ni comparar ciphertext aleatorio."""
    _load()
    msg = "\x1f".join("" if p is None else str(p) for p in parts).encode("utf-8", "replace")
    return hmac.new(_raw, msg, hashlib.sha256).hexdigest()


def key_exists():
    return os.path.exists(KEYFILE)


def enc(v):
    if v is None:
        return None
    return _load().encrypt(str(v).encode()).decode()


def dec(v):
    if not v:
        return None
    try:
        return _load().decrypt(v.encode()).decode()
    except (InvalidToken, ValueError):
        return BAD_KEY


def dec_or_none(v):
    """Como dec(), pero None si la fila no se puede descifrar con la clave actual."""
    if not v:
        return None
    try:
        return _load().decrypt(v.encode()).decode()
    except (InvalidToken, ValueError):
        return None


def key_id():
    """Identificador estable de la clave actual (para detectar rotaciones)."""
    _load()
    return hashlib.sha256(_raw).hexdigest()[:16]


def is_encrypted(v):
    return bool(v) and str(v).startswith("gAAAAA")
