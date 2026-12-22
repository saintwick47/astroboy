# Archivo: capture.py
# Ruta: redosint/capture.py
"""Escritura de evidencia en pcap, con rotacion y numeracion de frame.

Un sink por sniffer. El frame se escribe antes de parsear y devuelve el par
(archivo, frame_no) que va a la DB: sin archivo el numero no significa nada.

scapy 2.8: PcapWriter ya escribe el header en el constructor cuando recibe
linktype; write_header(pkt) es el hook por paquete, no un inicializador.

Cada sniffer tiene su propio sink y su propio hilo de callback; el writer no se
comparte entre hilos. El tag separa los archivos por modulo.
"""

import logging
import os
import re
import time

from scapy.layers.dot11 import RadioTap
from scapy.utils import PcapWriter

from . import ownership
from .config import DATA
from .util import harden_dir

log = logging.getLogger("redosint.capture")

PCAP_DIR = os.path.join(DATA, "pcap")
DEFAULT_MAX_BYTES = 32 * 1024 * 1024
DEFAULT_ROTATE_SECONDS = 600

LINK_ETHERNET = 1
LINK_RADIOTAP = 127

_SAFE = re.compile(r"[^A-Za-z0-9_.-]")


def _safe(text):
    return _SAFE.sub("_", str(text or "x"))[:40]


def make_sink(cfg, run_id, iface, linktype, tag):
    """Crea el sink de un modulo si la evidencia pcap esta habilitada."""
    if not getattr(cfg, "pcap", True):
        return None
    try:
        return Sink(
            run_id, iface, linktype=linktype, tag=tag,
            max_bytes=getattr(cfg, "pcap_max_bytes", DEFAULT_MAX_BYTES),
            rotate_seconds=getattr(cfg, "pcap_rotate_seconds", DEFAULT_ROTATE_SECONDS),
            enabled=True,
        )
    except Exception:
        log.exception("no se pudo crear sink pcap tag=%s", tag)
        return None


class Sink:
    """Un pcap por tramo. frame_no arranca en 1 y es propio de cada archivo."""

    def __init__(self, run_id, iface, linktype=LINK_ETHERNET, root=PCAP_DIR,
                 max_bytes=DEFAULT_MAX_BYTES,
                 rotate_seconds=DEFAULT_ROTATE_SECONDS, enabled=True, tag=""):
        self.run_id = run_id
        self.iface = iface
        self.tag = tag
        self.linktype = linktype
        self.root = root
        self.max_bytes = max(4096, int(max_bytes))
        self.rotate_seconds = max(5, int(rotate_seconds))
        self.enabled = enabled
        self.seq = 0
        self.frame_no = 0
        self.path = None
        self.frames = 0
        self.files = 0
        self.errors = 0
        self.descartes_linktype = 0
        self._writer = None
        self._opened_at = 0.0
        if self.enabled:
            harden_dir(self.root)
            ownership.give_back(self.root)

    # ---------------------------------------------------------------- interno
    def _name(self, seq):
        parts = [f"{int(self.run_id or 0):06d}", f"{seq:04d}"]
        if self.tag:
            parts.append(_safe(self.tag))
        parts.append(_safe(self.iface))
        return os.path.join(self.root, "-".join(parts) + ".pcap")

    def _open(self):
        self.seq += 1
        path = self._name(self.seq)
        writer = PcapWriter(path, linktype=self.linktype, sync=True)
        os.chmod(path, 0o600)
        ownership.give_back(path)
        self._writer = writer
        self.path = path
        self.frame_no = 0
        self._opened_at = time.monotonic()
        self.files += 1
        log.info("pcap abierto archivo=%s linktype=%s", path, self.linktype)
        return path

    def _needs_rotate(self):
        if self._writer is None:
            return True
        if self.frame_no == 0:
            return False
        if time.monotonic() - self._opened_at >= self.rotate_seconds:
            return True
        try:
            return os.path.getsize(self.path) >= self.max_bytes
        except OSError:
            return True

    # ---------------------------------------------------------------- api
    def write(self, pkt):
        """Escribe el frame y devuelve (archivo, frame_no). (None, None) si no hay."""
        if not self.enabled:
            return None, None
        if self.linktype == LINK_RADIOTAP and not pkt.haslayer(RadioTap):
            self.descartes_linktype += 1
            if (self.descartes_linktype == 1
                    or self.descartes_linktype % 1000 == 0):
                log.warning(
                    "linktype 127: frame sin radiotap descartado "
                    "(%d descartados)", self.descartes_linktype,
                )
            return None, None
        try:
            if self._needs_rotate():
                if self._writer is not None:
                    self._writer.close()
                    ownership.give_back(self.path)
                self._open()
            self._writer.write(pkt)
        except Exception:
            self.errors += 1
            if self.errors == 1:
                log.warning("no se pudo escribir el pcap; la evidencia va a faltar",
                            exc_info=True)
            else:
                log.debug("frame no escrito", exc_info=True)
            return None, None
        self.frame_no += 1
        self.frames += 1
        return self.path, self.frame_no

    def close(self):
        if self._writer is not None:
            try:
                self._writer.close()
            except Exception:
                log.debug("cierre de pcap fallido", exc_info=True)
            ownership.give_back(self.path)
            self._writer = None
        if self.enabled and self.root:
            ownership.give_back(self.root)
        log.info("pcap cerrado archivo=%s archivos=%s frames=%s errores=%s",
                 self.path, self.files, self.frames, self.errors)
        if self.errors:
            print(f"[pcap] {self.errors} frame(s) sin escribir; ver log")

    def summary(self):
        return (f"{self.frames} frames en {self.files} archivo(s), "
                f"{self.errors} error(es)")
