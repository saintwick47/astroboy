# Archivo: cpe.py
# Ruta: redosint/modules/cpe.py
"""Auditoria activa de CPE/modem: huella y credenciales por defecto.

Emite GET/POST contra el panel del equipo. NO es GHOST.
"""

import ipaddress
import logging
import re
import warnings

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

from .. import db
from ..profile import Profile
from .creds import _save

# filterwarnings y no simplefilter: simplefilter borra los filtros ya puestos.
warnings.filterwarnings("ignore", category=InsecureRequestWarning)
log = logging.getLogger("redosint.cpe")

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
PATHS = ("/", "/login.html", "/login.asp", "/cgi-bin/luci", "/admin.html",
         "/index.asp", "/cgi-bin/webproc")
TITLE_RE = re.compile(r"<title[^>]*>(.{0,120}?)</title>", re.I | re.S)
ERROR_RE = re.compile(r"invalid|incorrect|wrong|error|fall[oó]|denied|"
                      r"usuario o contrase|password incorrect", re.I)
SUCCESS_RE = re.compile(r"logout|cerrar sesi|log\s?out|dashboard|main\.html", re.I)
LOGIN_HINT_RE = re.compile(r"login|usuario|password|contrase|router|modem|admin", re.I)

DEFAULTS = (
    ("admin", "admin"), ("admin", "password"), ("admin", "1234"),
    ("admin", "admin123"), ("admin", ""), ("root", "root"),
    ("root", "admin"), ("user", "user"), ("admin", "12345"),
    ("support", "support"), ("admin", "Admin123"),
)


def _session():
    s = requests.Session()
    s.headers["User-Agent"] = UA
    s.max_redirects = 4
    return s


def _get(s, url):
    try:
        return s.get(url, timeout=5, verify=False, allow_redirects=True)
    except requests.RequestException as exc:
        log.debug("GET %s fallo: %s", url, exc)
        return None


def _post(s, url, user, pw):
    payloads = (
        {"username": user, "password": pw},
        {"user": user, "pass": pw},
        {"Username": user, "Password": pw},
        {"name": user, "pwd": pw},
    )
    for data in payloads:
        try:
            return s.post(url, data=data, timeout=5, verify=False,
                          allow_redirects=False)
        except requests.RequestException as exc:
            log.debug("POST %s fallo: %s", url, exc)
    return None


def _fingerprint(s, base):
    """Devuelve (modelo, login_url, ok) probando rutas conocidas."""
    for path in PATHS:
        r = _get(s, base + path)
        if r is None:
            continue
        title = ""
        m = TITLE_RE.search(r.text or "")
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:80]
        server = r.headers.get("Server", "")
        model = " / ".join(x for x in (server, title) if x)[:80]
        if r.status_code == 200 and (LOGIN_HINT_RE.search(title)
                                     or "text/html" in r.headers.get("Content-Type", "")):
            return model, base + path, True
    return "", base + "/", False


def _try_login(s, url, user, pw):
    """Heuristica conservadora de exito: redireccion o marca de sesion."""
    r = _post(s, url, user, pw)
    if r is None:
        return False
    if r.status_code in (301, 302, 303) and r.headers.get("Location"):
        return True
    if r.status_code == 200:
        body = r.text or ""
        if SUCCESS_RE.search(body) and not ERROR_RE.search(body):
            return True
        if r.headers.get("Set-Cookie") and not ERROR_RE.search(body):
            return True
    return False


def _local_ip(value):
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def run(cfg, host=None, try_defaults=True):
    profile = Profile.parse(cfg.profile)
    if not profile.can_tx:
        raise SystemExit("[error] cpe emite HTTP; usa --profile shadow u operator")
    if host and not _local_ip(host):
        raise SystemExit("[error] cpe solo acepta IP privadas/locales autorizadas")
    c = db.conn(cfg.db)
    if host:
        targets = [host]
    else:
        rows = c.execute("""SELECT ip, role FROM hosts
                            WHERE role IN ('gateway','cpe')
                            ORDER BY CASE role WHEN 'gateway' THEN 0 ELSE 1 END""").fetchall()
        targets = [r["ip"] for r in rows]
    if not targets:
        print("[cpe] sin gateway ni CPE en la base; corré un barrido primero")
        db.close(cfg.db)
        return 1

    print(f"[cpe] activo: {len(targets)} objetivo(s). Emite GET/POST.")
    found = 0
    for ip in targets:
        if not _local_ip(ip):
            print(f"  {ip}: fuera de LAN/local; omitido")
            continue
        s = _session()
        model = login_url = ""
        ok = False
        for scheme in ("http", "https"):
            model, login_url, ok = _fingerprint(s, f"{scheme}://{ip}")
            if ok:
                break
        if not model and not ok:
            print(f"  {ip}: sin panel web")
            continue
        c.execute("UPDATE hosts SET model=COALESCE(model,?), role='cpe' WHERE ip=?",
                  (model or None, ip))
        c.commit()
        print(f"  {ip}: {model or 'panel web'} -> {login_url}")

        if not try_defaults:
            continue
        for user, pw in DEFAULTS:
            s2 = _session()
            if _try_login(s2, login_url, user, pw):
                _save(c, "http-cpe", ip, user, pw, 85)
                db.finding_once(c, "high", "Credencial por defecto válida",
                                f"{ip} {user}:{pw or '(vacía)'} en {login_url}")
                print(f"    VÁLIDA {user}:{pw or '(vacía)'}")
                found += 1
                break
        else:
            print("    sin coincidencia en la matriz de defecto")
    print(f"[cpe] {found} credencial(es) válida(s)")
    db.close(cfg.db)
    return 0
