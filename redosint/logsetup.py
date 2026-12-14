# Archivo: logsetup.py
# Ruta: redosint/logsetup.py
"""Configuracion central de logging: archivo rotativo + consola + crash hooks."""

import atexit
import faulthandler
import logging
import os
import sys
import threading
import warnings
from logging.handlers import RotatingFileHandler

from . import ownership
from .config import BASE

LOG_DIR = os.environ.get("REDOSINT_LOG_DIR") or os.path.join(BASE, "logs")
LOG_FILE = os.environ.get("REDOSINT_LOG_FILE") or os.path.join(LOG_DIR, "redosint.log")

_configured = False
_fault_file = None
_log_file = LOG_FILE


def log_file():
    return _log_file


def _fmt():
    return logging.Formatter(
        "%(asctime)s.%(msecs)03d %(levelname)-8s %(name)s "
        "[pid:%(process)d %(threadName)s] %(filename)s:%(lineno)d "
        "%(funcName)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def _level(name, default):
    try:
        return getattr(logging, str(name).upper())
    except (AttributeError, TypeError):
        return default


def _silence_scapy_dns():
    """scapy 2.8 avisa en cada acceso a los campos DNS ya convertidos a lista."""
    warnings.filterwarnings(
        "ignore",
        message=r"The DNS fields .* are now PacketListField",
        category=DeprecationWarning,
    )


def setup(force=False):
    """Configura el root logger una sola vez. Devuelve la ruta del archivo."""
    global _configured, _fault_file, _log_file

    _silence_scapy_dns()

    path = os.environ.get("REDOSINT_LOG_FILE") or os.path.join(
        os.environ.get("REDOSINT_LOG_DIR") or LOG_DIR, "redosint.log")
    if _configured and not force:
        return _log_file

    if force:
        try:
            faulthandler.disable()
        except Exception:
            pass
        if _fault_file is not None:
            try:
                _fault_file.close()
            except Exception:
                pass
            _fault_file = None
        root = logging.getLogger()
        for handler in list(root.handlers):
            try:
                handler.close()
            except Exception:
                pass
            root.removeHandler(handler)

    log_dir = os.path.dirname(path) or "."
    try:
        os.makedirs(log_dir, mode=0o700, exist_ok=True)
        os.chmod(log_dir, 0o700)
    except OSError:
        pass

    root = logging.getLogger()
    root.setLevel(logging.DEBUG)

    try:
        fh = RotatingFileHandler(path, maxBytes=5 * 1024 * 1024,
                                 backupCount=5, encoding="utf-8")
    except OSError as exc:
        print(f"[log] no se pudo abrir {path}: {exc}", file=sys.stderr)
        fh = None
    if fh is not None:
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(_fmt())
        root.addHandler(fh)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    ch = logging.StreamHandler(sys.stderr)
    ch.setLevel(_level(os.environ.get("REDOSINT_CONSOLE_LEVEL", "WARNING"),
                       logging.WARNING))
    ch.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    root.addHandler(ch)

    logging.captureWarnings(True)
    logging.getLogger("scapy").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)

    try:
        _fault_file = open(path, "a", buffering=1, encoding="utf-8")
        os.chmod(path, 0o600)
        faulthandler.enable(file=_fault_file, all_threads=True)
    except OSError:
        _fault_file = None

    ownership.give_back(path)
    ownership.give_back(log_dir)

    def _excepthook(exc_type, exc, tb):
        logging.getLogger("redosint.crash").critical(
            "excepción no capturada", exc_info=(exc_type, exc, tb))
        sys.__excepthook__(exc_type, exc, tb)

    def _thread_hook(args):
        name = args.thread.name if args.thread is not None else "?"
        logging.getLogger("redosint.crash").critical(
            "excepción en hilo %s", name,
            exc_info=(args.exc_type, args.exc_value, args.exc_traceback))

    sys.excepthook = _excepthook
    threading.excepthook = _thread_hook

    _log_file = path
    _configured = True
    logging.getLogger("redosint").info(
        "log iniciado archivo=%s nivel_archivo=DEBUG consola=%s",
        path, os.environ.get("REDOSINT_CONSOLE_LEVEL", "WARNING"))

    if not getattr(setup, "_atexit", False):
        atexit.register(lambda: logging.getLogger("redosint").info(
            "proceso finalizado pid=%s", os.getpid()))
        setup._atexit = True

    return path
