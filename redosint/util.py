# Archivo: util.py
# Ruta: redosint/util.py
import contextlib
import ipaddress
import json
import logging
import math
import os
import random
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from .config import BASE

log = logging.getLogger("redosint.util")

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")

_vendor_cache: dict[str, str] = {}

# Roles de host, de menor a mayor peso. El indice da la precedencia.
ROLE_ORDER = ("unknown", "host", "iot", "printer", "nas", "cpe", "gateway")
ROLE_PREC = {role: i for i, role in enumerate(ROLE_ORDER)}

CPE_HINT = re.compile(
    r"tp-?link|huawei|zte|mikrotik|ubiquiti|draytek|arris|technicolor|sagemcom|"
    r"fiberhome|nokia|calix|zhone|vantiva|broadcom|router|gateway|modem|"
    r"internetgatewaydevice|wanconnectiondevice|dsl|ont|gpon|ont-", re.I)

SHARED_PREFIXES = ("/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp",
                   "/usr", "/etc", "/var", "/boot", "/opt", "/srv",
                   "/mnt", "/media")


def harden_dir(path, mode=0o700):
    """Crea el directorio si falta y lo endurece.

    No toca el modo de un padre compartido (/tmp, /run, ...) salvo que el
    directorio lo hayamos creado nosotros: crear y endurecer son cosas
    distintas, y saltear la creacion rompia cualquier ruta fuera del proyecto.
    """
    if not path:
        return
    real = os.path.realpath(path)
    created = False
    if not os.path.isdir(real):
        try:
            os.makedirs(real, mode=mode)
        except OSError:
            return
        created = True

    home = os.path.realpath(os.path.expanduser("~"))
    project = os.path.realpath(BASE)
    if real in ("/", home, project) or real in ("/home", "/root"):
        return
    if os.path.dirname(real) in ("/home", "/root"):
        return
    if not created and any(real == p or real.startswith(p + "/")
                           for p in SHARED_PREFIXES):
        return
    try:
        os.chmod(real, mode)
    except OSError:
        pass


def ts():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def norm_mac(m):
    if not m:
        return None
    if isinstance(m, bytes):
        m = m.decode("ascii", "ignore")
    m = str(m).lower().replace("-", ":")
    return m if MAC_RE.match(m) else None


def ip_is_noise(ip):
    """Direcciones que no son un nodo: multicast, broadcast, loopback, link-local."""
    if not ip:
        return True
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return True
    if a.is_multicast or a.is_unspecified or a.is_loopback or a.is_link_local:
        return True
    return a == ipaddress.ip_address("255.255.255.255")


def cpe_hint(*values):
    for value in values:
        if value and CPE_HINT.search(str(value)):
            return True
    return False


def gateway_of(iface):
    """Gateway IPv4 de la interfaz, leido de la tabla de rutas (sin emitir)."""
    if not iface:
        return None
    try:
        rc, out, _ = run(["ip", "-4", "route", "show", "default", "dev", iface])
    except RuntimeError:
        return None
    if rc != 0:
        return None
    m = re.search(r"via (\d+\.\d+\.\d+\.\d+)", out)
    return m.group(1) if m else None


def jitter(lo, hi):
    time.sleep(random.uniform(lo, hi))


def vendor(mac):
    if not mac:
        return "desconocido"
    if mac in _vendor_cache:
        return _vendor_cache[mac]
    try:
        from scapy.all import conf
        name = conf.manufdb._get_manuf(mac) or "desconocido"
    except Exception:
        name = "desconocido"
    _vendor_cache[mac] = name
    return name


def haversine(lat1, lon1, lat2, lon2):
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def bbox(lat, lon, km):
    dlat = km / 111.0
    dlon = km / (111.0 * max(0.01, math.cos(math.radians(lat))))
    return lat - dlat, lat + dlat, lon - dlon, lon + dlon


def freq_to_channel(freq):
    """Convierte frecuencia (MHz) a numero de canal. RadioTap.Channel trae MHz."""
    try:
        f = int(freq)
    except (TypeError, ValueError):
        return None
    if f == 2484:
        return 14
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if 5000 <= f <= 5900:
        return (f - 5000) // 5
    if 5955 <= f <= 7115:
        return (f - 5950) // 5
    return None


def run(cmd, check=False, timeout=30.0):
    """Ejecuta una lista de argumentos (sin shell) y devuelve (rc, stdout, stderr)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"timeout {timeout}s en {' '.join(cmd)}") from exc
    except FileNotFoundError:
        raise RuntimeError(f"comando no encontrado: {cmd[0]}")
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {p.stderr.strip() or p.returncode}")
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def _need(cmd):
    if shutil.which(cmd) is None:
        raise RuntimeError(f"falta el binario '{cmd}' (instalalo con el gestor de paquetes)")


def iface_exists(iface):
    return os.path.exists(os.path.join("/sys/class/net", iface))


def iface_mac(iface):
    try:
        with open(os.path.join("/sys/class/net", iface, "address")) as fh:
            return norm_mac(fh.read().strip())
    except OSError:
        return None


def iface_ipv4(iface):
    rc, out, _ = run(["ip", "-4", "-o", "addr", "show", "dev", iface])
    if rc != 0:
        return None
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", out)
    return m.group(1) if m else None


def _read_sys(iface, name, default=None):
    try:
        with open(os.path.join("/sys/class/net", iface, name),
                  encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return default


def network_context(iface):
    """Contexto local de una interfaz; solo lectura, sin emitir."""
    if not iface:
        return None
    mac = iface_mac(iface)
    state = _read_sys(iface, "operstate")
    if state is None and not mac:
        return None
    wireless = os.path.isdir(os.path.join("/sys/class/net", iface, "wireless"))
    if iface == "lo":
        kind = "loopback"
    elif wireless:
        kind = "wifi"
    else:
        kind = "cableada"

    def addrs(flag):
        rc, out, _ = run(["ip", flag, "-o", "addr", "show", "dev", iface])
        if rc != 0:
            return []
        key = "inet " if flag == "-4" else "inet6 "
        return re.findall(rf"{re.escape(key)}([^\s]+)", out)

    v4 = addrs("-4")
    v6 = addrs("-6")
    gateway = gateway_of(iface)
    scope = "desconocido"
    network = None
    if v4:
        try:
            ipi = ipaddress.ip_interface(v4[0])
            network = str(ipi.network)
            if ipi.ip.is_private:
                scope = "privada (RFC1918)"
            elif ipi.ip.is_global:
                scope = "pública"
            else:
                scope = "especial"
        except ValueError:
            pass
    if kind == "cableada":
        security = "cableado: sin cifrado L2; 802.1X/port-security no inferible sin tráfico"
    elif kind == "wifi":
        security = "WiFi: WEP/WPA/WPA2-3/abierta se clasifica con beacons (ver bssid)"
    else:
        security = "loopback: sin red externa"
    return {
        "iface": iface, "kind": kind, "mac": mac, "state": state,
        "mtu": _read_sys(iface, "mtu"), "ipv4": v4, "ipv6": v6,
        "network": network, "gateway": gateway, "scope": scope,
        "wireless": wireless, "security": security,
    }


def format_network_context(ctx):
    if not ctx:
        return "[red] sin contexto de red disponible"
    lines = [f"[red] interfaz={ctx['iface']} tipo={ctx['kind']} "
             f"estado={ctx['state'] or '?'} mac={ctx['mac'] or '?'}",
             f"[red] ipv4={', '.join(ctx['ipv4']) or '-'} "
             f"ipv6={', '.join(ctx['ipv6']) or '-'} "
             f"red={ctx['network'] or '-'} gateway={ctx['gateway'] or '-'} "
             f"alcance={ctx['scope']}",
             f"[red] mtu={ctx['mtu'] or '?'} seguridad={ctx['security']}"]
    return "\n".join(lines)


def _run_dir():
    """Directorio de estado de runtime, 0700. REDOSINT_RUN_DIR lo overridea."""
    override = os.environ.get("REDOSINT_RUN_DIR")
    candidatos = [Path(override)] if override else []
    candidatos.append(Path("/run/redosint"))
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg:
        candidatos.append(Path(xdg) / "redosint")
    candidatos.append(Path(tempfile.gettempdir()) / f"redosint-{os.getuid()}")
    ultimo = None
    for base in candidatos:
        try:
            base.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as exc:
            ultimo = exc
            continue
        if base.is_dir():
            return base
    raise RuntimeError(f"sin directorio de estado de runtime: {ultimo}")


def monitor_tipo(iface):
    """Tipo actual de la interfaz ('managed', 'monitor', ...) o None si no se lee."""
    rc, out, _err = run(["iw", "dev", iface, "info"])
    if rc != 0:
        return None
    m = re.search(r"^\s*type\s+(\S+)", out, re.MULTILINE)
    return m.group(1) if m else None


def _monitor_state_path():
    return _run_dir() / "monitor.json"


def _write_monitor_state(data):
    path = _monitor_state_path()
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return path


def monitor_state():
    path = _monitor_state_path()
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as exc:
        log.warning("no se pudo leer %s: %s", path, exc)
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        log.warning("estado de monitor corrupto en %s: %s", path, exc)
        return None
    if not isinstance(data, dict):
        log.warning("estado de monitor con forma invalida en %s", path)
        return None
    return data


def clear_monitor_state():
    try:
        _monitor_state_path().unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        log.warning("no se pudo borrar el estado de monitor: %s", exc)


def monitor_up(iface):
    _need("iw")
    if not iface_exists(iface):
        raise RuntimeError(f"no existe la interfaz {iface}")
    original = monitor_tipo(iface)
    if original == "monitor":
        log.info("%s ya esta en modo monitor", iface)
        return iface
    if original is None:
        raise RuntimeError(f"no se pudo leer el tipo de {iface}")
    _write_monitor_state({"modo": "convertida", "iface": iface, "mon": None,
                          "tipo_original": original})
    try:
        run(["ip", "link", "set", iface, "down"], check=True)
        run(["iw", "dev", iface, "set", "type", "monitor"], check=True)
        run(["ip", "link", "set", iface, "up"], check=True)
    except Exception:
        run(["ip", "link", "set", iface, "down"])
        run(["iw", "dev", iface, "set", "type", original])
        run(["ip", "link", "set", iface, "up"])
        if monitor_tipo(iface) == original:
            clear_monitor_state()
        else:
            log.warning("rollback de %s incompleto; queda %s",
                        iface, _monitor_state_path())
        raise
    return iface


def monitor_add(phy_iface, mon="mon0"):
    _need("iw")
    if not iface_exists(phy_iface):
        raise RuntimeError(f"no existe la interfaz {phy_iface}")
    rc, out, err = run(["iw", "dev", phy_iface, "info"])
    m = re.search(r"wiphy\s+(\d+)", out)
    if not m:
        raise RuntimeError(f"no se pudo obtener el phy de {phy_iface}: {err or out}")
    phy = m.group(1)
    if iface_exists(mon):
        raise RuntimeError(f"la interfaz {mon} ya existe; elegi otro nombre con --mon")
    _write_monitor_state({"modo": "creada", "iface": phy_iface, "mon": mon,
                          "tipo_original": None})
    try:
        run(["iw", "phy", f"phy{phy}", "interface", "add", mon, "type", "monitor"],
            check=True)
        mac = "02:00:00:%02x:%02x:%02x" % (random.randrange(256), random.randrange(256), random.randrange(256))
        run(["ip", "link", "set", mon, "address", mac], check=True)
        run(["ip", "link", "set", mon, "up"], check=True)
    except Exception:
        if iface_exists(mon):
            run(["iw", "dev", mon, "del"])
        if iface_exists(mon):
            log.warning("no se pudo borrar %s; queda %s", mon, _monitor_state_path())
        else:
            clear_monitor_state()
        raise
    return mon


def set_channel(mon, ch):
    run(["iw", "dev", mon, "set", "channel", str(ch)], check=True)


def parse_channels(spec):
    """'1-14,36,40-48' -> [1..14, 36, 40..48] (sin duplicados, en orden)."""
    out = []
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            out.extend(range(int(lo), int(hi) + 1))
        else:
            out.append(int(part))
    seen = set()
    return [c for c in out if not (c in seen or seen.add(c))]


def ascii_safe(b):
    try:
        return b.decode("utf-8", "replace")
    except Exception:
        return repr(b)


def load_json(p, default=None):
    try:
        with open(p) as f:
            return json.load(f)
    except Exception:
        return default


def save_json(p, obj):
    """Escritura atomica: tmp + fsync + os.replace, nunca deja el archivo a medio escribir.

    Si falla antes del replace, borra el .tmp huerfano en vez de dejarlo tirado.
    """
    os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    tmp = f"{p}.tmp"
    try:
        with open(tmp, "w") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise
