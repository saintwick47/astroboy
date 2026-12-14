# Archivo: recover.py
# Ruta: redosint/modules/recover.py
import ipaddress
import json
import logging
import time

import dns.resolver

from .. import db
from ..util import jitter
from . import osint

log = logging.getLogger("redosint.recover")


def _sample_prefix(pfx, n):
    """Muestrea hasta n IPs de un prefijo sin materializar la red (seguro para /8)."""
    try:
        net = ipaddress.ip_network(str(pfx), strict=False)
    except ValueError:
        return []
    first = int(net.network_address)
    last = int(net.broadcast_address)
    if net.version == 4 and net.prefixlen < 31:
        first += 1
        last -= 1
    span = last - first + 1
    if span <= 0:
        return []
    k = min(max(1, int(n)), span)
    if k == span:
        return [str(ipaddress.ip_address(i)) for i in range(first, last + 1)]
    step = max(1, span // k)
    ips = sorted({first + i * step for i in range(k)} | {last})
    return [str(ipaddress.ip_address(i)) for i in ips[:max(1, int(n))]]


def _email_domain(email):
    return email.rsplit("@", 1)[-1].lower() if "@" in email else None


def run(cfg, max_items=0):
    c = db.conn(cfg.db)
    s = osint.session()
    done = 0
    while True:
        row = c.execute("SELECT * FROM osint WHERE status='pending' AND next_try<=? ORDER BY id LIMIT 1",
                        (time.time(),)).fetchone()
        if not row:
            break
        if max_items and done >= max_items:
            break
        done += 1
        kind, val = row["kind"], row["value"]
        try:
            if kind == "domain":
                dns_data = osint.dns_enum(s, val)
                if cfg.no_third_party:
                    certs, w = [], {}
                    c.execute("UPDATE osint SET result=? WHERE id=?",
                              (json.dumps({"certs": [], "dns": dns_data, "whois": {},
                                           "skip": "sin APIs de terceros"}), row["id"]))
                else:
                    certs = osint.crt_sh(s, val, rps=cfg.rate_rps)
                    if certs is None:
                        raise RuntimeError("crt.sh no respondio")
                    w = osint.whois_lite(s, val, rps=cfg.rate_rps)
                    c.execute("UPDATE osint SET result=? WHERE id=?",
                              (json.dumps({"certs": certs, "dns": dns_data, "whois": w}), row["id"]))
                for n in certs[:200]:
                    db.queue(c, "subdomain", n)
                for e in w.get("emails", [])[:100]:
                    db.queue(c, "email", e)
                if not osint.has_spf(dns_data):
                    db.finding_once(c, "medium", "Sin SPF", val)
                if not osint.has_dmarc(dns_data):
                    db.finding_once(c, "medium", "Sin DMARC", val)
            elif kind == "subdomain":
                ips = osint.resolve_ips(val)
                c.execute("UPDATE osint SET result=? WHERE id=?",
                          (json.dumps({"ips": sorted(ips)}), row["id"]))
                for ip in ips:
                    db.queue(c, "ip", ip)
            elif kind == "prefix":
                for ip in _sample_prefix(val, cfg.max_hosts_prefix):
                    db.queue(c, "ip", ip)
                c.execute("UPDATE osint SET result='{}' WHERE id=?", (row["id"],))
            elif kind == "ip":
                addr = ipaddress.ip_address(val) if _valid_ip(val) else None
                if addr is not None and addr.version != 4:
                    c.execute("UPDATE osint SET result=? WHERE id=?",
                              (json.dumps({"skip": "IPv6 no soportado por internetdb"}), row["id"]))
                elif cfg.no_third_party:
                    c.execute("UPDATE osint SET result=? WHERE id=?",
                              (json.dumps({"skip": "internetdb omitido por --no-third-party"}), row["id"]))
                else:
                    d = osint.internetdb(s, val, rps=cfg.rate_rps)
                    c.execute("UPDATE osint SET result=? WHERE id=?", (json.dumps(d), row["id"]))
                    if d.get("ports"):
                        db.finding_once(c, "info", "Servicios expuestos", f"{val} puertos {d['ports']}")
                    for v in (d.get("vulns") or [])[:20]:
                        db.finding_once(c, "high", "CVE conocida", f"{val} {v}")
                    for h in d.get("hostnames") or []:
                        db.queue(c, "domain", h)
            elif kind == "email":
                dom = _email_domain(val)
                mx = []
                if dom:
                    try:
                        mx = [str(r.exchange) for r in dns.resolver.resolve(dom, "MX", lifetime=6)]
                    except Exception:
                        mx = []
                c.execute("UPDATE osint SET result=? WHERE id=?",
                          (json.dumps({"email": val, "domain": dom, "mx": mx}), row["id"]))
                db.finding_once(c, "info", "Email de contacto", val)
            elif kind == "bssid":
                if cfg.no_third_party:
                    c.execute("UPDATE osint SET result=? WHERE id=?",
                              (json.dumps({"skip": "geolocalizacion omitida por --no-third-party"}), row["id"]))
                else:
                    loc = osint.geolocate_bssid(s, val, rps=cfg.rate_rps)
                    c.execute("UPDATE osint SET result=? WHERE id=?", (json.dumps({"loc": loc}), row["id"]))
            c.execute("UPDATE osint SET status='done' WHERE id=?", (row["id"],))
            c.commit()
            print(f"[recover] {kind} {val} ok")
        except Exception as exc:
            att = row["attempts"] + 1
            back = min(86400, 60 * (2 ** att))
            c.execute("UPDATE osint SET attempts=?, next_try=? WHERE id=?",
                      (att, time.time() + back, row["id"]))
            c.commit()
            log.warning("recover %s %s fallo (%s); reintento en %ss", kind, val, exc, back)
            print(f"[recover] {kind} {val} fallo ({exc}); reintento en {back}s")
        jitter(0.3, 0.9)
    try:
        from . import eapol
        eapol.rebuild_lines(c)
    except Exception:
        log.debug("rebuild wifi_cred fallo", exc_info=True)
    print(f"[recover] procesados {done} objetivos")
    db.close(cfg.db)


def _valid_ip(v):
    try:
        ipaddress.ip_address(str(v))
        return True
    except ValueError:
        return False
