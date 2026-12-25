# Archivo: rdap.py
# Ruta: redosint/modules/rdap.py
"""Titular por RDAP (LACNIC), con cache por CIDR y presupuesto por corrida.

Consulta HTTP: no corre en GHOST. Una consulta por bloque, no por IP.
"""

import ipaddress
import logging
import time

from .. import db
from ..profile import Layer, Profile
from . import osint

log = logging.getLogger("redosint.modules.rdap")

BASE = "https://rdap.lacnic.net/rdap/ip/"
DEFAULT_MAX = 20
DEFAULT_MUESTRA = 3
PESO_ROL = {"gateway": 40, "cpe": 25, "nas": 20, "printer": 15, "iot": 10,
            "host": 0}
PESO_DESCONOCIDO = 5


def puntaje(rol, creds):
    """Peso del objetivo. Techo de 5 credenciales para que una no aplaste todo."""
    return PESO_ROL.get(rol or "host", PESO_DESCONOCIDO) + min(creds, 5) * 8


def gate(cfg):
    profile = Profile.parse(cfg.profile)
    if not profile.allows(Layer.TCP):
        raise SystemExit("[error] RDAP consulta HTTP; usa --profile shadow u operator")
    return profile


def cidr_of(ip):
    addr = ipaddress.ip_address(ip)
    prefijo = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{addr}/{prefijo}", strict=False))


def cached(c, cidr):
    fila = c.execute("SELECT handle, org FROM rdap WHERE cidr=?", (cidr,)).fetchone()
    if fila is None:
        return None
    return {"handle": fila["handle"], "org": fila["org"]}


def _org(dato):
    for ent in dato.get("entities", []) or []:
        vcard = ent.get("vcardArray")
        if not vcard or len(vcard) < 2:
            continue
        for campo in vcard[1]:
            if campo and campo[0] == "fn" and len(campo) > 3:
                return str(campo[3])
    return dato.get("name")


def fetch(s, cidr, allow_http=True):
    if not allow_http:
        return None
    try:
        r = s.get(BASE + cidr, timeout=8,
                  headers={"Accept": "application/rdap+json"})
        if getattr(r, "status_code", 200) != 200:
            log.debug("rdap %s status=%s", cidr, r.status_code)
            return None
        dato = r.json()
    except Exception as exc:
        log.debug("rdap %s fallo: %s", cidr, exc)
        return None
    return {"handle": dato.get("handle"), "org": _org(dato)}


def store(c, cidr, info):
    c.execute("""INSERT INTO rdap(cidr,handle,org,ts) VALUES(?,?,?,datetime('now'))
                 ON CONFLICT(cidr) DO UPDATE SET
                   handle=excluded.handle, org=excluded.org, ts=excluded.ts""",
              (cidr, info.get("handle"), info.get("org")))
    c.commit()


def objetivos(c, tope, muestra=DEFAULT_MUESTRA):
    """Muestra de objetivos: el mejor de cada bloque y hasta muestra-1 mas.

    Un bloque aporta a lo sumo `muestra` hosts, ordenados por score. La lista
    sirve para una fase activa; las consultas HTTP siguen siendo una por bloque.
    """
    filas = c.execute("""
        SELECT h.ip, h.role, h.last_seen,
               (SELECT COUNT(*) FROM creds cr WHERE cr.host = h.ip) AS creds
        FROM hosts h WHERE h.ip IS NOT NULL""")
    candidatos = []
    for fila in filas:
        try:
            cidr = cidr_of(fila["ip"])
        except ValueError:
            continue
        candidatos.append((puntaje(fila["role"], fila["creds"] or 0),
                           fila["last_seen"] or "", cidr, fila["ip"]))
    candidatos.sort(key=lambda x: x[1], reverse=True)
    candidatos.sort(key=lambda x: x[0], reverse=True)
    por_bloque = {}
    for pts, _visto, cidr, ip in candidatos:
        grupo = por_bloque.setdefault(cidr, [])
        if len(grupo) >= max(1, muestra):
            continue
        grupo.append((ip, pts))
    salida = []
    for grupo in por_bloque.values():
        salida.extend(grupo)
        if len(salida) >= tope:
            break
    return salida[:tope]


def run(cfg, max_objetivos=DEFAULT_MAX, muestra=DEFAULT_MUESTRA):
    gate(cfg)
    tope = max(1, int(max_objetivos))
    c = db.conn(cfg.db)
    nuevos = 0
    try:
        lista = objetivos(c, tope, muestra)
        from .. import objetivos as cola
        for ip, pts in lista:
            cola.encolar(c, ip, pts)
        c.commit()
        s = osint.session()
        consultados = set()
        for ip, pts in lista:
            cidr = cidr_of(ip)
            if cidr in consultados:
                continue
            consultados.add(cidr)
            if cached(c, cidr) is not None:
                continue
            info = fetch(s, cidr, allow_http=not cfg.no_third_party)
            if info is None:
                continue
            store(c, cidr, info)
            nuevos += 1
            print(f"[rdap] {cidr} score={pts} {info.get('handle') or '?'} "
                  f"{info.get('org') or ''}")
            time.sleep(1 / max(getattr(cfg, "rate_rps", 1) or 1, 1))
    finally:
        db.close(cfg.db)
    print(f"[rdap] {len(lista)} objetivo{'s' if len(lista) != 1 else ''}, "
          f"{len(consultados)} bloque{'s' if len(consultados) != 1 else ''}, "
          f"{nuevos} consultas nuevas, tope {tope}")
