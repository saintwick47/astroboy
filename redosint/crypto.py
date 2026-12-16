# Archivo: crypto.py
# Ruta: redosint/crypto.py
"""Cifrado de secretos en reposo.

La clave de datos (DEK) no toca el disco en claro: se envuelve con una clave
derivada de la passphrase (KEK, scrypt). Sin passphrase el archivo queda en
formato v1 (DEK crudo, 0600) como antes; con passphrase pasa a v2.

El DEK no cambia al migrar, asi que las huellas (fp), el key_id y todo el
ciphertext existente siguen valiendo.
"""

import base64
import getpass
import hashlib
import hmac
import os
import sys
import threading

from cryptography.fernet import Fernet, InvalidToken

from . import ownership
from .config import KEYFILE
from .util import harden_dir

MAGIC = b"REDOSINT"
VERSION = 2
KDF_SCRYPT = 1
LOG2N = 15
R = 8
P = 1
SALT = 16
MAXMEM = 64 * 1024 * 1024
HEADER = len(MAGIC) + 3 + 8 + SALT
MINIMO_V2 = HEADER + 60

BAD_KEY = "<clave distinta>"
ENV = "REDOSINT_PASSPHRASE"

_f = None
_raw = None
_path = None
_lock = threading.RLock()


def set_db(db_path):
    """Fija el archivo de clave junto a la base que cifra."""
    global _path
    path = (os.path.join(os.path.dirname(os.path.abspath(db_path)), "key.bin")
            if db_path else None)
    if path != _path:
        _path = path
        reset()


def keyfile():
    return _path or KEYFILE


def key_exists():
    return os.path.exists(keyfile())


def has_passphrase():
    try:
        with open(keyfile(), "rb") as fh:
            return fh.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def reset():
    """Olvida la clave cargada (tests y cambios de passphrase)."""
    global _f, _raw
    with _lock:
        _f = None
        _raw = None


# ------------------------------------------------------------------ passphrase
def _passphrase(explicit=None):
    if explicit is not None:
        return explicit or None
    if ENV in os.environ and os.environ[ENV]:
        return os.environ[ENV]
    if sys.stdin is not None and sys.stdin.isatty():
        try:
            return getpass.getpass("passphrase redosint: ") or None
        except (EOFError, KeyboardInterrupt):
            return None
    return None


def _need(explicit=None):
    phrase = _passphrase(explicit)
    if phrase is None:
        raise SystemExit(
            "[error] la clave esta protegida con passphrase. Usa "
            f"--passphrase-fd 0, exporta {ENV} o corre en una terminal")
    return phrase


# ----------------------------------------------------------------------- kdf
def _derive(passphrase, salt, log2n, r, p):
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt,
                          n=2 ** log2n, r=r, p=p, dklen=32, maxmem=MAXMEM)


def _fernet(kek):
    return Fernet(base64.urlsafe_b64encode(kek))


def _wrap(passphrase, dek):
    salt = os.urandom(SALT)
    kek = _derive(passphrase, salt, LOG2N, R, P)
    wrapped = _fernet(kek).encrypt(dek)
    return (MAGIC + bytes((VERSION, KDF_SCRYPT, LOG2N))
            + R.to_bytes(4, "big") + P.to_bytes(4, "big") + salt + wrapped)


def _unwrap(blob, passphrase):
    pos = len(MAGIC)
    version, kdf, log2n = blob[pos], blob[pos + 1], blob[pos + 2]
    r = int.from_bytes(blob[pos + 3:pos + 7], "big")
    p = int.from_bytes(blob[pos + 7:pos + 11], "big")
    salt = blob[pos + 11:pos + 11 + SALT]
    wrapped = blob[pos + 11 + SALT:]
    if version != VERSION or kdf != KDF_SCRYPT:
        raise SystemExit(f"[error] formato desconocido en {keyfile()}")
    try:
        dek = _fernet(_derive(passphrase, salt, log2n, r, p)).decrypt(wrapped)
    except InvalidToken:
        raise SystemExit("[error] passphrase incorrecta")
    if len(dek) != 44:
        raise SystemExit(f"[error] clave invalida en {keyfile()}")
    return dek


# -------------------------------------------------------------------- disco
def _write(payload):
    path = keyfile()
    parent = os.path.dirname(path) or "."
    harden_dir(parent)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    ownership.give_back(path)
    ownership.give_back(parent)


def _v1(blob):
    try:
        if len(base64.urlsafe_b64decode(blob)) != 32:
            raise ValueError
    except (ValueError, TypeError):
        raise SystemExit(f"[error] {keyfile()} no es una clave valida")
    return blob


def _load(passphrase=None):
    global _f, _raw
    with _lock:
        if _f:
            return _f
        path = keyfile()
        harden_dir(os.path.dirname(path) or ".")
        if not os.path.exists(path):
            _write(Fernet.generate_key())
        with open(path, "rb") as fh:
            blob = fh.read()
        if blob.startswith(MAGIC):
            if len(blob) < MINIMO_V2:
                raise SystemExit(f"[error] {path} esta truncada")
            _raw = _unwrap(blob, _need(passphrase))
        elif len(blob) == 44:
            _raw = _v1(blob)
        else:
            raise SystemExit(f"[error] {path} no es una clave valida "
                             f"({len(blob)} bytes)")
        _f = Fernet(_raw)
        ownership.give_back(path)
        return _f


def init(passphrase=None):
    """Crea (si falta) la clave y la deja cargada."""
    return _load(passphrase)


def set_passphrase(passphrase):
    """Envuelve el DEK actual con una passphrase. No recifra la base."""
    if not passphrase:
        raise SystemExit("[error] passphrase vacia")
    _load()
    _write(_wrap(passphrase, _raw))
    reset()


def clear_passphrase():
    """Vuelve a v1: el DEK queda en claro con 0600."""
    _load()
    _write(_raw)
    reset()


def fp(*parts):
    """Huella deterministica (HMAC-SHA256 con el DEK) para deduplicar sin
    guardar el secreto en claro ni comparar ciphertext aleatorio."""
    _load()
    msg = "\x1f".join("" if p is None else str(p) for p in parts).encode("utf-8", "replace")
    return hmac.new(_raw, msg, hashlib.sha256).hexdigest()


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
