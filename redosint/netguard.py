# Archivo: netguard.py
# Ruta: redosint/netguard.py
"""Puerta unica de emision y sesion GHOST.

Ningun modulo emite con send/sendp directo: todo pasa por netguard.tx().
GHOST (default) no permite emitir. SHADOW y OPERATOR lo habilitan con flag.
"""

import atexit
import contextlib
import logging
import os
import random
import re
import signal
import subprocess
import threading
import time

from . import util
from .profile import Layer, Profile, validate

log = logging.getLogger("redosint.netguard")

class Guardian:
    """Estado de sesiones GHOST con lock y profundidad para anidamiento."""

    def __init__(self):
        self.lock = threading.RLock()
        self.stack = []
        self.handlers = {}
        self.atexit_registered = False
        self.depth = 0


_guardian = Guardian()


class GhostViolation(RuntimeError):
    """Se intento emitir bajo un perfil que no lo permite."""


class GhostDegraded(RuntimeError):
    """No se pudo garantizar cero emision (wpa_supplicant, root, MAC, txpower)."""


def _packet_layers(pkt):
    """Capas de emision derivadas del paquete, nunca de un parametro del llamador."""
    from scapy.layers.inet import ICMP, TCP, UDP
    from scapy.layers.l2 import ARP
    try:
        layers = set()
        if pkt.haslayer(ARP):
            layers.add(Layer.ARP)
        for layer in pkt.layers():
            name = getattr(layer, "__name__", type(layer).__name__)
            if name.startswith("ICMPv6ND_"):
                layers.add(Layer.ND)
        if pkt.haslayer(ICMP):
            layers.add(Layer.ICMP)
        if pkt.haslayer(TCP):
            layers.add(Layer.TCP)
        if pkt.haslayer(UDP):
            layers.add(Layer.UDP)
        if not layers and list(pkt.layers()):
            layers.add(Layer.OTHER)
        return layers
    except Exception:
        return set()


def _check_layers(profile, pkt):
    if not profile.can_tx:
        raise GhostViolation(f"perfil {profile.value}: emision prohibida")
    packets = pkt if isinstance(pkt, (list, tuple)) else [pkt]
    for packet in packets:
        layers = _packet_layers(packet)
        if not layers or not all(profile.allows(layer) for layer in layers):
            raise GhostViolation(f"perfil {profile.value}: emision prohibida")


def tx(pkt, iface=None, profile="ghost", l2=True, verbose=0):
    """Unica salida al aire. Lanza GhostViolation si el perfil no permite TX."""
    p = Profile.parse(profile)
    _check_layers(p, pkt)
    if l2:
        from scapy.all import sendp
        return sendp(pkt, iface=iface, verbose=verbose)
    from scapy.all import send
    return send(pkt, iface=iface, verbose=verbose)


def srp(pkt, iface=None, profile="ghost", timeout=2, verbose=0,
        rate=None, jitter=0.0):
    """Emision L2 controlada para ARP scan. Respeta el gate de perfil."""
    p = Profile.parse(profile)
    _check_layers(p, pkt)
    from scapy.all import srp as _srp
    if rate is None:
        return _srp(pkt, iface=iface, timeout=timeout, verbose=verbose)
    rate = float(rate)
    if rate <= 0:
        raise ValueError("rate debe ser > 0")
    packets = list(pkt) if isinstance(pkt, (list, tuple)) else [pkt]
    interval = 1.0 / rate
    jitter = max(0.0, float(jitter))

    def paced():
        for packet in packets:
            delay = interval
            if jitter:
                delay *= random.uniform(1.0 - jitter, 1.0 + jitter)
            time.sleep(delay)
            yield packet

    return _srp(paced(), iface=iface, timeout=timeout, verbose=verbose)


def _run(cmd, check=True):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except FileNotFoundError as exc:
        if check:
            raise GhostDegraded(f"falta {cmd[0]}") from exc
        return 127, "", str(exc)
    if check and p.returncode != 0:
        raise GhostDegraded(f"{' '.join(cmd)}: {p.stderr.strip() or p.returncode}")
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def _iface_mac(iface):
    return util.iface_mac(iface)


def _read_txpower(iface):
    rc, out, _ = _run(["iw", "dev", iface, "info"], check=False)
    if rc != 0:
        return None
    m = re.search(r"txpower\s+([\d.]+)\s+dBm", out)
    return m.group(1) if m else None


def _wpa_units(iface):
    units = []
    for unit in ("wpa_supplicant", f"wpa_supplicant@{iface}"):
        rc, _, _ = _run(["systemctl", "is-active", unit], check=False)
        if rc == 0:
            units.append(unit)
    if not units:
        # Si hay un wpa_supplicant suelto no podemos garantizar cero emision.
        rc, _, _ = _run(["pgrep", "-x", "wpa_supplicant"], check=False)
        if rc == 0:
            raise GhostDegraded("wpa_supplicant activo sin unidad systemd identificable")
    return units


def _capture_wire_state(iface):
    mac = _iface_mac(iface)
    if not mac:
        raise GhostDegraded(f"no se pudo leer la MAC de {iface}")
    return {"iface": iface, "mac": mac, "txpower": None, "wpa": [],
            "applied": False, "wire": True}


def _apply_wire_state(state):
    iface = state["iface"]
    new_mac = "02:00:00:%02x:%02x:%02x" % tuple(random.randrange(256) for _ in range(3))
    state["applied"] = True
    _run(["ip", "link", "set", "dev", iface, "down"])
    _run(["ip", "link", "set", "dev", iface, "address", new_mac])
    _run(["ip", "link", "set", "dev", iface, "up"])


def _capture_state(iface):
    mac = _iface_mac(iface)
    if not mac:
        raise GhostDegraded(f"no se pudo leer la MAC de {iface}")
    return {"iface": iface, "mac": mac, "txpower": _read_txpower(iface),
            "wpa": _wpa_units(iface)}


def _apply_state(state):
    iface = state["iface"]
    new_mac = "02:00:00:%02x:%02x:%02x" % tuple(random.randrange(256) for _ in range(3))
    state["applied"] = True
    _run(["ip", "link", "set", "dev", iface, "down"])
    _run(["ip", "link", "set", "dev", iface, "address", new_mac])
    _run(["ip", "link", "set", "dev", iface, "up"])
    rc, _, err = _run(["iw", "dev", iface, "set", "txpower", "fixed", "100"],
                      check=False)
    if rc != 0:
        log.warning("txpower fijo no soportado en %s (%s); sigo sin limitar",
                    iface, (err or "").strip() or "sin detalle")
    for unit in state["wpa"]:
        _run(["systemctl", "stop", unit])


def _restore_cmd(cmd):
    try:
        rc, _out, err = _run(cmd, check=False)
    except Exception:
        log.warning("restauracion GHOST fallo: %s", " ".join(cmd), exc_info=True)
        return
    if rc != 0:
        log.warning("restauracion GHOST fallo: %s (%s)",
                    " ".join(cmd), (err or "").strip() or rc)


def _restore_state(state):
    if not state.get("applied"):
        return
    iface = state["iface"]
    if state.get("wire"):
        _restore_cmd(["ip", "link", "set", "dev", iface, "down"])
        _restore_cmd(["ip", "link", "set", "dev", iface, "address", state["mac"]])
        _restore_cmd(["ip", "link", "set", "dev", iface, "up"])
        state["applied"] = False
        return
    _restore_cmd(["ip", "link", "set", "dev", iface, "down"])
    _restore_cmd(["ip", "link", "set", "dev", iface, "address", state["mac"]])
    _restore_cmd(["ip", "link", "set", "dev", iface, "up"])
    original_tp = state.get("txpower")
    if original_tp:
        _restore_cmd(["iw", "dev", iface, "set", "txpower", "fixed",
                      str(int(float(original_tp) * 100))])
    else:
        _restore_cmd(["iw", "dev", iface, "set", "txpower", "auto"])
    for unit in state["wpa"]:
        _restore_cmd(["systemctl", "start", unit])
    state["applied"] = False


def _restore_all():
    with _guardian.lock:
        states = list(_guardian.stack)
    for state in states:
        try:
            _restore_monitor_state(state["iface"], None)
        except Exception:
            log.warning("restauracion de modo monitor fallo", exc_info=True)
        _restore_state(state)


def _install_handlers():
    with _guardian.lock:
        def handler(signum, frame):
            _restore_all()
            old = _guardian.handlers.get(signum)
            if callable(old) and old not in (signal.SIG_DFL, signal.SIG_IGN):
                old(signum, frame)
            else:
                raise SystemExit(128 + signum)
        for sig in (signal.SIGINT, signal.SIGTERM):
            _guardian.handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, handler)
        return dict(_guardian.handlers)


def _restore_handlers(saved):
    for sig, old in saved.items():
        try:
            signal.signal(sig, old)
        except (ValueError, OSError):
            pass
    with _guardian.lock:
        _guardian.handlers.clear()


def _restore_monitor_state(iface, mon):
    """Devuelve la interfaz a su tipo previo segun monitor.json. True si limpio."""
    try:
        data = util.monitor_state()
    except Exception as exc:
        log.warning("no se pudo leer el estado de monitor: %s", exc)
        return False
    if data is None:
        return False
    modo = data.get("modo")
    if modo == "convertida":
        if data.get("iface") != iface:
            log.info("estado de monitor es de %s, sesion sobre %s: no se restaura",
                     data.get("iface"), iface)
            return False
        original = data.get("tipo_original")
        if not original:
            return False
        if util.monitor_tipo(iface) == original:
            util.clear_monitor_state()
            return True
        _run(["ip", "link", "set", "dev", iface, "down"], check=False)
        _run(["iw", "dev", iface, "set", "type", original], check=False)
        _run(["ip", "link", "set", "dev", iface, "up"], check=False)
        if util.monitor_tipo(iface) == original:
            util.clear_monitor_state()
            return True
        log.warning("no se pudo devolver %s a %s; queda monitor.json",
                    iface, original)
        return False
    if modo == "creada":
        objetivo = data.get("mon") or mon
        if objetivo and util.iface_exists(objetivo):
            _run(["iw", "dev", objetivo, "del"], check=False)
        if objetivo and util.iface_exists(objetivo):
            log.warning("no se pudo borrar %s; queda monitor.json", objetivo)
            return False
        util.clear_monitor_state()
        return True
    log.warning("modo de monitor desconocido: %r", modo)
    return False


@contextlib.contextmanager
def session(profile, vantage, iface, mon=None, mac_random=False):
    """Sesion GHOST: MAC aleatoria, txpower bajo y wpa_supplicant abajo en air.

    GHOST air protege MAC/wpa/txpower; SHADOW wire con mac_random solo cambia
    la MAC. Se restaura en salida normal, excepcion, atexit y SIGINT/SIGTERM.
    Si falla MAC, wpa_supplicant o el cambio de tipo, se lanza GhostDegraded y
    el llamador debe marcar la corrida como ghost-degraded (no como GHOST). El
    txpower fijo es best-effort: si el driver no lo soporta, solo se avisa.
    """
    p, v = validate(profile, vantage)
    wire_mac = v == "wire" and p.can_tx and bool(mac_random)
    if not ((p == Profile.GHOST and v == "air") or wire_mac):
        yield None
        return
    if os.geteuid() != 0:
        raise GhostDegraded("GHOST air requiere root")

    with _guardian.lock:
        nested = _guardian.depth > 0
        _guardian.depth += 1
    if nested:
        try:
            yield None
        finally:
            with _guardian.lock:
                _guardian.depth -= 1
        return

    state = None
    saved_handlers = None
    try:
        state = _capture_wire_state(iface) if v == "wire" else _capture_state(iface)
        with _guardian.lock:
            _guardian.stack.append(state)
            if not _guardian.atexit_registered:
                atexit.register(_restore_all)
                _guardian.atexit_registered = True
        saved_handlers = _install_handlers()
        if v == "wire":
            _apply_wire_state(state)
        else:
            _apply_state(state)
        yield state
    finally:
        try:
            _restore_monitor_state(iface, mon)
        except Exception:
            log.warning("restauracion de modo monitor fallo", exc_info=True)
        if state is not None:
            _restore_state(state)
            with _guardian.lock:
                try:
                    _guardian.stack.remove(state)
                except ValueError:
                    pass
        if saved_handlers is not None:
            _restore_handlers(saved_handlers)
        with _guardian.lock:
            _guardian.depth = max(0, _guardian.depth - 1)
