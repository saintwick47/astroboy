"""Barrido pasivo de nodos (GHOST): inventario y candidatos, sin emitir."""

import contextlib
import json
import logging
import os
import re
import time

from . import db, netguard
from .modules import lan_passive, wifi_passive
from .util import iface_exists, vendor

log = logging.getLogger("redosint.sweep")

DEFAULT_SECONDS = 900


def _first_iface():
    """Primera interfaz no loopback, prefiriendo una que esté up."""
    try:
        names = os.listdir("/sys/class/net")
    except OSError:
        return None
    skip = ("lo", "docker", "veth", "br-", "virbr", "tun", "tap", "wg")
    found = []
    for name in names:
        if name.startswith(skip):
            continue
        try:
            with open(f"/sys/class/net/{name}/operstate") as fh:
                state = fh.read().strip()
        except OSError:
            state = "unknown"
        found.append((0 if state == "up" else 1, name))
    return sorted(found)[0][1] if found else None


def resolve_vantage(cfg, wifi_iface="wlan0"):
    """Resuelve auto: both si hay radio+wire, air si solo radio, wire si no."""
    if cfg.vantage_type != "auto":
        return cfg.vantage_type, cfg.iface
    wifi_iface = wifi_iface or "wlan0"
    wifi_ok = iface_exists(cfg.mon) and iface_exists(wifi_iface)
    wire = cfg.iface if iface_exists(cfg.iface) and cfg.iface != "lo" else None
    if wire == wifi_iface:
        wire = None
    if not wire:
        wire = _first_iface()
    if wifi_ok and wire:
        vantage = "both"
    elif wifi_ok:
        vantage = "air"
    elif wire:
        vantage = "wire"
    else:
        raise SystemExit("[error] auto no encontró interfaz wire ni monitor")
    if wire:
        cfg.iface = wire
    cfg.vantage_type = vantage
    log.info("auto vantage=%s iface=%s mon=%s wifi_iface=%s",
             vantage, cfg.iface, cfg.mon, wifi_iface)
    return vantage, cfg.iface


def _provider_from_result(raw):
    if not raw:
        return ""
    try:
        data = json.loads(raw)
    except Exception:
        return ""
    found = []

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if str(key).lower() in ("description", "holder", "org",
                                        "organization", "provider", "asn"):
                    if isinstance(item, (str, int)):
                        found.append(str(item))
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(data)
    return " | ".join(dict.fromkeys(found))


def collect(c, patterns=(), providers=(), enrich=None):
    """Devuelve nodos de las tablas pasivas, rankeados y marcados."""
    nodes = []

    def add(kind, ident, label, fields, provider, score, first, last, evidence=1, extra=None):
        nodes.append({
            "kind": kind, "id": str(ident), "label": str(label),
            "provider": provider or "", "score": score,
            "evidence": evidence, "first_seen": first, "last_seen": last,
            "fields": [str(f) for f in fields if f],
            "extra": extra or {}, "matches": [], "candidate": False,
        })

    for r in c.execute("SELECT * FROM hosts"):
        v = vendor(r["mac"])
        add("host", r["ip"], r["hostname"] or r["ip"],
            [r["ip"], r["mac"], r["hostname"], r["os"], v], v,
            1 + (2 if r["hostname"] else 0) + (1 if r["mac"] else 0),
            r["first_seen"], r["last_seen"])

    for r in c.execute("SELECT * FROM bssid"):
        add("ap", r["bssid"], r["ssid"] or r["bssid"],
            [r["bssid"], r["ssid"], r["channel"], r["crypto"], r["vendor"]],
            r["vendor"], 2 + (2 if r["ssid"] else 0),
            r["first_seen"], r["last_seen"])

    for r in c.execute("SELECT * FROM clients"):
        probes = c.execute("SELECT COUNT(*) FROM probes WHERE mac=?", (r["mac"],)).fetchone()[0]
        add("client", r["mac"], r["mac"],
            [r["mac"], r["vendor"]], r["vendor"],
            1 + min(int(probes), 5), r["first_seen"], r["last_seen"],
            evidence=1 + int(probes))

    for r in c.execute("SELECT * FROM eap"):
        add("eap", r["identity"], r["identity"],
            [r["identity"], r["mac"]], "", 3, r["ts"], r["ts"])

    for r in c.execute("SELECT * FROM osint WHERE status='done'"):
        prov = _provider_from_result(r["result"])
        add("osint", r["value"], r["value"],
            [r["kind"], r["value"], prov], prov, 1, r["ts"], r["ts"],
            extra={"kind": r["kind"]})

    if enrich:
        enrich(nodes)

    for node in nodes:
        hay = json.dumps(node, ensure_ascii=False)
        node["matches"] = [p.pattern for p in patterns if p.search(hay)]
        node["candidate"] = bool(node["matches"]) or any(
            p.search(node["provider"]) for p in providers)
    nodes.sort(key=lambda n: (not n["candidate"], -n["score"], n["last_seen"] or ""))
    return nodes


def _enricher(cfg, providers):
    if not providers:
        return None

    def enrich(nodes):
        from . import osint
        s = osint.session()
        count = 0
        for node in nodes:
            if node["kind"] != "osint" or node["extra"].get("kind") != "ip":
                continue
            if count >= 25:
                break
            info = osint.asn_of(s, node["id"], rps=1.0,
                                allow_http=not cfg.no_third_party)
            count += 1
            if info:
                node["provider"] = info.get("description") or f"AS{info['asn']}"

    return enrich


def _print_table(nodes):
    print(f"{'kind':8} {'id':18} {'label':22} {'provider':22} "
          f"{'ev':>4} {'score':>5}  cand")
    print("-" * 96)
    for n in nodes:
        label = (n["label"] or "")[:22]
        provider = (n["provider"] or "")[:22]
        print(f"{n['kind']:8} {n['id'][:18]:18} {label:22} {provider:22} "
              f"{n['evidence']:>4} {n['score']:>5}  "
              f"{'*' if n['candidate'] else ''}")


def run(cfg, seconds=DEFAULT_SECONDS, matches=(), providers=(),
        as_json=False, wifi_iface="wlan0"):
    from .profile import Profile, validate

    vantage, _ = resolve_vantage(cfg, wifi_iface)
    if vantage not in ("air", "wire", "both"):
        raise SystemExit("[error] vantage-type debe ser auto|air|wire|both")
    if vantage == "both":
        validate(cfg.profile, "air")   # valida el perfil
        p = Profile.parse(cfg.profile)
    else:
        p, _ = validate(cfg.profile, vantage)

    patterns = [re.compile(m, re.I) for m in matches]
    provider_rx = [re.compile(p, re.I) for p in providers]
    enrich = _enricher(cfg, provider_rx)

    c = db.conn(cfg.db)
    meta = {"channels": cfg.channels, "mon": cfg.mon,
            "profile": p.value, "vantage": vantage,
            "seconds": int(seconds), "match": list(matches),
            "provider": list(providers)}
    run_id = db.start_run(c, "sweep", cfg.iface, json.dumps(meta),
                          p.value, vantage)
    stop = {"v": False}

    def _sig(*_):
        stop["v"] = True

    import signal
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _sig)
        except (ValueError, OSError):
            pass

    log.info("sweep perfil=%s vantage=%s iface=%s mon=%s wifi_iface=%s segundos=%s db=%s",
             p.value, vantage, cfg.iface, cfg.mon, wifi_iface, int(seconds), cfg.db)
    print(f"[sweep] perfil={p.value} vantage={vantage} "
          f"{int(seconds)}s")
    if p.value == "ghost" and vantage in ("air", "both"):
        ctx = netguard.session(p.value, "air", wifi_iface, cfg.mon)
    else:
        ctx = contextlib.nullcontext()

    sniffers = []
    degraded = None
    try:
        with ctx:
            if vantage in ("air", "both"):
                sniffers.append(wifi_passive.start(cfg, stop))
            if vantage in ("wire", "both"):
                sniffers.append(lan_passive.start(cfg, stop))
            t0 = time.time()
            while not stop["v"] and time.time() - t0 < int(seconds):
                time.sleep(0.5)
    except netguard.GhostDegraded as exc:
        degraded = str(exc)
    except KeyboardInterrupt:
        pass
    finally:
        stop["v"] = True
        for sniffer in sniffers:
            try:
                sniffer.stop()
            except Exception:
                pass
        time.sleep(0.7)
        if degraded:
            log.error("sweep GHOST degradado: %s", degraded)
            meta["status"] = "ghost-degraded"
            meta["error"] = degraded
            c.execute("UPDATE runs SET meta=? WHERE id=?", (json.dumps(meta), run_id))
            c.commit()
        db.end_run(c, run_id)

    if degraded:
        log.error("sweep abortado por GHOST degradado")
        db.close(cfg.db)
        raise SystemExit(f"[ghost-degraded] {degraded}")

    nodes = collect(c, patterns, provider_rx, enrich)
    candidates = [n for n in nodes if n["candidate"]]
    log.info("sweep fin nodos=%d candidatos=%d", len(nodes), len(candidates))
    if as_json:
        print(json.dumps(nodes, ensure_ascii=False, indent=2, default=str))
    else:
        print(f"[sweep] {len(nodes)} nodos, {len(candidates)} candidatos")
        _print_table(nodes)
        if candidates:
            print("\n[candidatos]")
            for n in candidates:
                print(f"  {n['kind']} {n['id']} {n['label']} "
                      f"provider={n['provider']!r} matches={n['matches']}")
        else:
            print("\n[sweep] sin candidatos con los patrones dados")
        if not nodes and vantage == "wire":
            print("[sweep] LAN pasiva sin nodos: solo se ve broadcast/multicast; "
                  "para nodos silenciosos hace falta SPAN o un escaneo activo autorizado.")
    db.close(cfg.db)
    return 0
