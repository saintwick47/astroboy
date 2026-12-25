# Archivo: osint.py
# Ruta: redosint/modules/osint.py
import ipaddress
import logging
import random
import time

import dns.resolver
import requests

from ..config import UA_POOL

log = logging.getLogger("redosint.osint")

_last = [0.0]
_prefix_cache: dict[object, tuple[list, float]] = {}
_PREFIX_TTL = 3600


def session():
    s = requests.Session()
    s.headers["User-Agent"] = random.choice(UA_POOL)
    s.headers["Accept"] = "application/json"
    return s


def _throttle(rps):
    wait = max(0.0, (1.0 / max(0.05, rps)) - (time.time() - _last[0]))
    if wait:
        time.sleep(wait)
    _last[0] = time.time()


def _get(s, url, rps=0.7, **kw):
    _throttle(rps)
    s.headers["User-Agent"] = random.choice(UA_POOL)
    try:
        return s.get(url, timeout=20, **kw)
    except requests.RequestException as exc:
        log.debug("GET %s fallo: %s", url, exc)
        return None


def _ip(ip):
    try:
        return ipaddress.ip_address(str(ip))
    except ValueError:
        return None


def resolve_ips(domain, types=("A", "AAAA")):
    out = set()
    for t in types:
        try:
            for a in dns.resolver.resolve(domain, t, lifetime=6):
                out.add(str(a))
        except Exception as exc:
            log.debug("DNS %s %s: %s", domain, t, exc)
    return out


# ---------------------------------------------------------------- ASN / prefijos

def _cymru_dns(ip):
    """Team Cymru por DNS: ASN + prefijo origen (solo IPv4). Devuelve dict o None."""
    addr = _ip(ip)
    if not addr or addr.version != 4:
        return None
    rev = ".".join(reversed(str(addr).split(".")))
    try:
        ans = dns.resolver.resolve(f"{rev}.origin.asn.cymru.com", "TXT", lifetime=6)
        txt = b"".join(ans[0].strings).decode("utf-8", "replace")
        parts = [p.strip() for p in txt.split("|")]
        if not parts or not parts[0].isdigit():
            return None
        return {"asn": int(parts[0]), "prefix": parts[1] if len(parts) > 1 else None}
    except Exception as exc:
        log.debug("cymru origin %s: %s", ip, exc)
        return None


def _cymru_desc(asn):
    try:
        ans = dns.resolver.resolve(f"AS{asn}.asn.cymru.com", "TXT", lifetime=6)
        txt = b"".join(ans[0].strings).decode("utf-8", "replace")
        parts = [p.strip() for p in txt.split("|")]
        return parts[4] if len(parts) > 4 else (parts[1] if len(parts) > 1 else "")
    except Exception:
        return ""


def _ripe_overview(s, ip, rps):
    r = _get(s, f"https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}", rps=rps)
    if not r or r.status_code != 200:
        return None
    try:
        asns = r.json().get("data", {}).get("asns") or []
        if not asns:
            return None
        return {"asn": int(asns[0]["asn"]), "holder": asns[0].get("holder", "")}
    except Exception:
        return None


def _ripe_prefixes(s, asn, rps):
    key = int(asn)
    hit = _prefix_cache.get(key)
    if hit and time.time() - hit[1] < _PREFIX_TTL:
        return list(hit[0])
    r = _get(s, f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}", rps=rps)
    if not r or r.status_code != 200:
        return []
    try:
        prefixes = [p["prefix"] for p in r.json().get("data", {}).get("prefixes", [])]
    except Exception:
        prefixes = []
    _prefix_cache[key] = (prefixes, time.time())
    return list(prefixes)


def asn_of(s, ip, rps=0.5, allow_http=True):
    """ASN + descripcion + prefijos anunciados.

    Con allow_http=False solo usa DNS (Team Cymru): no toca RIPE Stat ni BGPView.
    """
    ip = str(ip)
    asn = desc = None
    prefix = None

    cymru = _cymru_dns(ip)
    if cymru:
        asn = cymru["asn"]
        prefix = cymru.get("prefix")
        desc = _cymru_desc(asn)
    elif allow_http:
        ov = _ripe_overview(s, ip, rps)
        if ov:
            asn = ov["asn"]
            desc = ov.get("holder", "")

    if asn is None and allow_http:
        # ultimo recurso: BGPView (puede estar caido)
        r = _get(s, f"https://api.bgpview.io/ip/{ip}", rps=rps)
        if r and r.status_code == 200:
            try:
                d = r.json().get("data", {})
                a = d.get("asn") or {}
                asn = a.get("asn")
                desc = a.get("description")
                prefixes = [p["prefix"] for p in d.get("prefixes", [])]
                if asn is not None:
                    return {"asn": asn, "description": desc, "prefixes": prefixes, "source": "bgpview"}
            except Exception:
                pass
    if asn is None:
        return None

    prefixes = _ripe_prefixes(s, asn, rps) if allow_http else []
    if not prefixes and prefix:
        prefixes = [prefix]
    return {"asn": asn, "description": desc or "", "prefixes": prefixes, "source": "cymru+ripe"}


# ---------------------------------------------------------------- fuentes pasivas

def _matches_domain(name, domain):
    name = (name or "").strip().lower().lstrip("*.").rstrip(".")
    domain = domain.strip().lower().rstrip(".")
    return name == domain or name.endswith("." + domain)


def crt_sh(s, domain, rps=0.4):
    """Devuelve lista de nombres, [] si no hay certs, None si la consulta fallo."""
    r = _get(s, f"https://crt.sh/?q=%25.{domain}&output=json", rps=rps)
    if r is None or r.status_code != 200:
        return None
    names = set()
    try:
        for row in r.json():
            for n in (row.get("name_value") or "").split("\n"):
                n = n.strip().lower().lstrip("*.")
                if "@" not in n and _matches_domain(n, domain):
                    names.add(n)
    except Exception as exc:
        log.debug("crt.sh parse: %s", exc)
        return None
    return sorted(names)


def dns_enum(s, domain):
    out = {}
    for t in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"):
        try:
            out[t] = sorted(str(a) for a in dns.resolver.resolve(domain, t, lifetime=6))
        except Exception:
            pass
    try:
        out["DMARC"] = sorted(str(a) for a in dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=6))
    except Exception:
        pass
    return out


def has_spf(dns_data):
    for txt in dns_data.get("TXT", []):
        if "v=spf1" in txt.lower():
            return True
    return False


def has_dmarc(dns_data):
    for txt in dns_data.get("DMARC", []):
        if "v=dmarc1" in txt.lower():
            return True
    return False


def _vcard_emails(entity, out):
    vc = entity.get("vcardArray")
    if isinstance(vc, list) and len(vc) > 1 and isinstance(vc[1], list):
        for item in vc[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "email":
                val = item[3]
                if isinstance(val, list):
                    val = val[0] if val else None
                if val and "@" in str(val):
                    out.append(str(val).lower())
    for sub in entity.get("entities") or []:
        _vcard_emails(sub, out)


def whois_lite(s, domain, rps=0.4):
    r = _get(s, f"https://rdap.org/domain/{domain}", rps=rps)
    if not r or r.status_code != 200:
        return {}
    try:
        d = r.json()
        emails = []
        for e in d.get("entities") or []:
            _vcard_emails(e, emails)
        return {"handle": d.get("handle"), "events": d.get("events", []),
                "entities": [e.get("handle") for e in d.get("entities", [])],
                "emails": sorted(set(emails))}
    except Exception:
        return {}


def internetdb(s, ip, rps=0.7):
    if _ip(ip) is None or _ip(ip).version != 4:
        return {}
    r = _get(s, f"https://internetdb.shodan.io/{ip}", rps=rps)
    if not r or r.status_code != 200:
        return {}
    try:
        return r.json()
    except Exception:
        return {}


def geolocate_bssid(s, bssid, rps=0.5):
    r = _get(s, f"https://api.mylnikov.org/geolocation/wifi?v=1.1&data=open&bssid={bssid}", rps=rps)
    if not r or r.status_code != 200:
        return None
    try:
        d = r.json()
        if d.get("result") != 200:
            return None
        return float(d["data"]["lat"]), float(d["data"]["lon"])
    except Exception:
        return None
