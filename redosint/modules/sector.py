# Archivo: sector.py
# Ruta: redosint/modules/sector.py
import logging

from .. import db
from ..util import bbox, haversine
from . import osint as osint_mod

log = logging.getLogger("redosint.sector")

MAX_PREFIXES = 200


def run(cfg, max_prefixes=MAX_PREFIXES):
    if cfg.lat is None or cfg.lon is None:
        raise SystemExit("[error] faltan --lat/--lon del centro de la cooperativa")
    c = db.conn(cfg.db)
    la1, la2, lo1, lo2 = bbox(cfg.lat, cfg.lon, cfg.radius_km)
    print(f"[sector] {cfg.name} radio {cfg.radius_km} km "
          f"bbox {la1:.4f},{lo1:.4f} .. {la2:.4f},{lo2:.4f}")

    s = osint_mod.session()
    if cfg.no_third_party:
        print("[sector] sin terceros HTTP: ASN por DNS (Team Cymru), sin geolocalizacion")
    ips = set()
    if cfg.domain:
        db.queue(c, "domain", cfg.domain)
        ips |= osint_mod.resolve_ips(cfg.domain)
        if ips:
            print(f"[sector] {cfg.domain} -> {len(ips)} IP(s)")
        else:
            print(f"[sector] {cfg.domain} no resolvio A/AAAA")
    c.commit()

    asns = {}
    for ip in sorted(ips)[:10]:
        info = osint_mod.asn_of(s, ip, rps=cfg.rate_rps, allow_http=not cfg.no_third_party)
        if not info:
            print(f"[sector] sin ASN para {ip} (fuentes no respondieron)")
            continue
        asns[info["asn"]] = info

    for asn, info in asns.items():
        print(f"[sector] ASN {asn} {info.get('description', '')} "
              f"({len(info.get('prefixes', []))} prefijos, fuente {info.get('source', '?')})")
        for pfx in info.get("prefixes", [])[:max_prefixes]:
            db.queue(c, "prefix", pfx)
    c.commit()

    if not asns:
        print("[sector] no se pudo resolver ningun ASN; revisa la conectividad/DNS")
    else:
        print(f"[sector] {db.counts(c)['osint']} objetivos en cola; ejecuta recover")

    # BSSID ya capturados: geolocalizar y filtrar por radio
    rows = c.execute("SELECT bssid FROM bssid WHERE lat IS NULL").fetchall()
    if rows and cfg.no_third_party:
        print(f"[sector] {len(rows)} BSSID sin geolocalizar (omitido por --no-third-party)")
        rows = []
    for row in rows:
        loc = osint_mod.geolocate_bssid(s, row["bssid"], rps=cfg.rate_rps)
        if not loc:
            continue
        d = haversine(cfg.lat, cfg.lon, loc[0], loc[1])
        c.execute("UPDATE bssid SET lat=?,lon=?,dist_km=? WHERE bssid=?",
                  (loc[0], loc[1], d, row["bssid"]))
        if d <= cfg.radius_km:
            db.finding_once(c, "info", "AP dentro del sector", f"{row['bssid']} a {d:.2f} km")
    c.commit()
    db.close(cfg.db)
