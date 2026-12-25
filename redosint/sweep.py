# Archivo: sweep.py
# Ruta: redosint/sweep.py
"""Barrido de nodos: pasivo por defecto; ARP scan activo con --active."""

import contextlib
import ipaddress
import json
import logging
import os
import random
import re
import threading
import time

from . import capture, db, netguard, retention
from .modules import creds, eapol, lan_passive, mschapv2, wifi_passive
from .util import cpe_hint, format_network_context, gateway_of, iface_exists, network_context, norm_mac, vendor
from .util import run as util_run

log = logging.getLogger("redosint.sweep")

DEFAULT_SECONDS = 120
DEFAULT_INTERVAL = 10
DEFAULT_ARP_TIMEOUT = 2.0
DEFAULT_MAX_HOSTS = 1024
DEFAULT_ARP_RATE = 5.0
LIVE_ROWS = 8

ROLE_SCORE = {"gateway": 20, "cpe": 15, "ap": 12, "nas": 6, "printer": 3,
              "iot": 2, "host": 1, "unknown": 1}
FORCE_CANDIDATE = ("gateway", "cpe", "ap")


def _has_default(iface):
    try:
        with open("/proc/net/route") as fh:
            for line in fh.readlines()[1:]:
                parts = line.split()
                if len(parts) > 2 and parts[0] == iface and parts[1] == "00000000":
                    return True
    except OSError:
        pass
    return False


def _first_iface():
    """Primera interfaz no virtual; prefiere up y con ruta por defecto."""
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
        found.append((0 if state == "up" else 1,
                      0 if _has_default(name) else 1, name))
    return sorted(found)[0][2] if found else None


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


def _iface_net(iface):
    """Prefijo IPv4 local, capado a /24 para no salir del segmento local."""
    rc, out, err = util_run(["ip", "-4", "-o", "addr", "show", "dev", iface])
    if rc != 0:
        raise RuntimeError(f"no se pudo leer IPv4 de {iface}: {err or out}")
    m = re.search(r"\binet (\d+\.\d+\.\d+\.\d+)/(\d+)", out)
    if not m:
        raise RuntimeError(f"{iface} no tiene IPv4 utilizable")
    ip = ipaddress.ip_interface(f"{m.group(1)}/{m.group(2)}")
    net = ip.network
    if net.prefixlen < 24:
        net = ipaddress.ip_interface(f"{ip.ip}/24").network
    return net, str(ip.ip)


def _scan_targets(net, own_ip, max_hosts, skip=()):
    if int(max_hosts) < 1:
        raise ValueError("max-hosts debe ser >= 1")
    skip = {str(x) for x in skip if x}
    targets = [str(h) for h in net.hosts()
               if str(h) != str(own_ip) and str(h) != "0.0.0.0"
               and str(h) not in skip]
    return targets[:int(max_hosts)]


def _arp_scan(cfg, c, profile, timeout, max_hosts, arp_rate=DEFAULT_ARP_RATE,
              skip_gateway=True):
    from scapy.layers.l2 import ARP, Ether
    net, own = _iface_net(cfg.iface)
    gw = gateway_of(cfg.iface)
    targets = _scan_targets(net, own, max_hosts,
                            skip=[gw] if skip_gateway and gw else ())
    if not targets:
        raise RuntimeError("no hay hosts para escanear en el prefijo")
    if gw:
        lan_passive._host(c, gw)
        lan_passive._role(c, gw, "gateway", "route")
    pkts = [Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip) for ip in targets]
    rate = float(arp_rate)
    emission = "burst" if rate == 0 else "arp"
    answered = []
    if rate == 0:
        ans, _unanswered = netguard.srp(
            pkts, iface=cfg.iface, profile=profile, timeout=float(timeout),
            verbose=0)
        answered.extend(ans)
    else:
        batch_size = max(1, int(rate))
        delay = batch_size / rate
        base_timeout = max(0.5, min(float(timeout), delay))
        for i in range(0, len(pkts), batch_size):
            batch = pkts[i:i + batch_size]
            batch_timeout = base_timeout * random.uniform(0.75, 1.25)
            ans, _unanswered = netguard.srp(
                batch, iface=cfg.iface, profile=profile,
                timeout=batch_timeout, verbose=0)
            answered.extend(ans)
    seen = set()
    registered = 0
    for _sent, recv in answered:
        a = recv.getlayer(ARP) if hasattr(recv, "getlayer") else None
        if a is None:
            continue
        ip = str(a.psrc)
        mac = norm_mac(a.hwsrc)
        if not ip or ip in seen:
            continue
        seen.add(ip)
        v = vendor(mac)
        lan_passive._host(c, ip, mac)
        lan_passive._vendor(c, ip, v)
        if gw and ip == gw:
            role = "gateway"
        elif cpe_hint(v):
            role = "cpe"
        else:
            role = "host"
        lan_passive._role(c, ip, role, "arp-scan")
        registered += 1
    c.commit()
    return {"prefix": str(net), "emitted": len(pkts),
            "answered": len(answered), "registered": registered,
            "emission": emission}


def _run_active(cfg, p, patterns, provider_rx, roles, enrich, timeout, max_hosts,
                matches, providers, as_json=False, arp_rate=DEFAULT_ARP_RATE,
                skip_gateway=True, mac_random=False):
    c = db.conn(cfg.db)
    meta = {"channels": cfg.channels, "mon": cfg.mon, "profile": p.value,
            "vantage": "wire", "active": True, "timeout": float(timeout),
            "max_hosts": int(max_hosts), "arp_rate": float(arp_rate),
            "skip_gateway": bool(skip_gateway), "mac_random": bool(mac_random),
            "match": list(matches), "provider": list(providers),
            "roles": list(roles), "pcap": False}
    run_id = db.start_run(c, "sweep", cfg.iface, json.dumps(meta),
                          p.value, "wire")
    try:
        ctx = (netguard.session(p.value, "wire", cfg.iface, mac_random=True)
               if mac_random and p.can_tx else contextlib.nullcontext())
        with ctx:
            result = _arp_scan(cfg, c, p.value, timeout, max_hosts,
                               arp_rate=arp_rate, skip_gateway=skip_gateway)
        meta.update(result)
        c.execute("UPDATE runs SET meta=? WHERE id=?", (json.dumps(meta), run_id))
        c.commit()
        print(f"[sweep] perfil={p.value} vantage=wire iface={cfg.iface} active")
        print(f"[sweep-active] perfil={p.value} prefijo={result['prefix']} "
              f"emitidos={result['emitted']} respondieron={result['answered']} "
              f"registrados={result['registered']}")
        print(f"emision: {result['emission']}")
        nodes = collect(c, patterns, provider_rx, roles, enrich)
        candidates = [n for n in nodes if n["candidate"]]
        print(f"\n[sweep] {len(nodes)} nodos, {len(candidates)} candidatos")
        render_nodes(nodes, as_json)
        return 0
    finally:
        db.end_run(c, run_id)
        db.close(cfg.db)


def collect(c, patterns=(), providers=(), roles=(), enrich=None):
    """Devuelve nodos de las tablas pasivas, rankeados por rol y marcados."""
    nodes = []

    def add(kind, ident, label, fields, provider, role, base,
            first, last, evidence=1, extra=None):
        role = role or "unknown"
        score = base + ROLE_SCORE.get(role, 1)
        nodes.append({
            "kind": kind, "id": str(ident), "label": str(label),
            "provider": provider or "", "role": role, "score": score,
            "evidence": evidence, "first_seen": first, "last_seen": last,
            "fields": [str(f) for f in fields if f],
            "extra": extra or {}, "matches": [], "candidate": False,
        })

    for r in c.execute("SELECT * FROM hosts"):
        creds = c.execute("SELECT COUNT(*) FROM creds WHERE host=?", (r["ip"],)).fetchone()[0]
        v = r["vendor"] or vendor(r["mac"])
        add("host", r["ip"], r["hostname"] or r["model"] or r["ip"],
            [r["ip"], r["mac"], r["hostname"], r["model"], v, r["os"]],
            v, r["role"],
            1 + (2 if r["hostname"] else 0) + (1 if r["mac"] else 0) + min(int(creds), 5) * 2,
            r["first_seen"], r["last_seen"],
            evidence=1 + int(creds), extra={"creds": int(creds)})

    for r in c.execute("SELECT * FROM bssid"):
        add("ap", r["bssid"], r["ssid"] or r["bssid"],
            [r["bssid"], r["ssid"], r["channel"], r["crypto"], r["vendor"]],
            r["vendor"], "ap", 2 + (2 if r["ssid"] else 0),
            r["first_seen"], r["last_seen"])

    for r in c.execute("SELECT * FROM clients"):
        probes = c.execute("SELECT COALESCE(SUM(hits),0) FROM probes WHERE mac=?",
                           (r["mac"],)).fetchone()[0]
        add("client", r["mac"], r["mac"], [r["mac"], r["vendor"]],
            r["vendor"], "iot", 1 + min(int(probes), 5),
            r["first_seen"], r["last_seen"], evidence=1 + int(probes))

    for r in c.execute("SELECT * FROM eap"):
        add("eap", r["identity"], r["identity"], [r["identity"], r["mac"]],
            "", "host", 3, r["ts"], r["ts"])

    for r in c.execute("SELECT * FROM osint WHERE status='done'"):
        prov = _provider_from_result(r["result"])
        add("osint", r["value"], r["value"], [r["kind"], r["value"], prov],
            prov, "unknown", 1, r["ts"], r["ts"],
            evidence=1 + int(r["attempts"] or 0),
            extra={"kind": r["kind"]})

    if roles:
        wanted = {x.lower() for x in roles}
        nodes = [n for n in nodes if n["role"] in wanted]

    if enrich:
        enrich(nodes)

    for node in nodes:
        hay = json.dumps(node, ensure_ascii=False)
        node["matches"] = [p.pattern for p in patterns if p.search(hay)]
        node["candidate"] = (bool(node["matches"])
                             or any(p.search(node["provider"]) for p in providers)
                             or node["role"] in FORCE_CANDIDATE)
    nodes.sort(key=lambda n: (not n["candidate"], -n["score"], n["last_seen"] or ""))
    return nodes


def _enricher(cfg, providers):
    if not providers:
        return None

    def enrich(nodes):
        from .modules import osint
        s = osint.session()
        count = 0
        for node in nodes:
            if node["kind"] != "osint" or node["extra"].get("kind") != "ip":
                continue
            if count >= 25:
                break
            info = osint.asn_of(s, node["id"], rps=cfg.rate_rps,
                                allow_http=not cfg.no_third_party)
            count += 1
            if info:
                node["provider"] = info.get("description") or f"AS{info['asn']}"

    return enrich


def _print_table(nodes):
    print(f"{'role':8} {'kind':7} {'id':17} {'label':20} {'provider':18} "
          f"{'cr':>3} {'ev':>4} {'score':>5}  cand")
    print("-" * 104)
    for n in nodes:
        print(f"{n['role'][:8]:8} {n['kind']:7} {n['id'][:17]:17} "
              f"{(n['label'] or '')[:20]:20} {(n['provider'] or '')[:18]:18} "
              f"{n['extra'].get('creds', 0):>3} {n['evidence']:>4} {n['score']:>5}  "
              f"{'*' if n['candidate'] else ''}")


def render_nodes(nodes, as_json=False):
    if as_json:
        print(json.dumps(nodes, ensure_ascii=False, indent=2, default=str))
        return
    _print_table(nodes)
    candidates = [n for n in nodes if n["candidate"]]
    if candidates:
        print("\n[candidatos]")
        for n in candidates:
            print(f"  {n['role']} {n['kind']} {n['id']} {n['label']} "
                  f"provider={n['provider']!r} matches={n['matches']}")
    else:
        print("\n[sin candidatos] no se detectó gateway/CPE/AP ni hubo coincidencias")


def _live(c, cfg, patterns, providers, roles, enrich, stop, interval):
    """Volcado parcial para que la ventana muestre nodos mientras corre."""
    while not stop["v"]:
        for _ in range(int(interval * 2)):
            if stop["v"]:
                return
            time.sleep(0.5)
        try:
            nodes = collect(c, patterns, providers, roles, enrich)
        except Exception:
            log.debug("volcado parcial falló", exc_info=True)
            continue
        print(f"\n[parcial {time.strftime('%H:%M:%S')}] {len(nodes)} nodos")
        _print_table(nodes[:LIVE_ROWS])


def run(cfg, seconds=DEFAULT_SECONDS, matches=(), providers=(),
        as_json=False, wifi_iface="wlan0", roles=(), interval=DEFAULT_INTERVAL,
        active=False, timeout=DEFAULT_ARP_TIMEOUT, max_hosts=DEFAULT_MAX_HOSTS,
        arp_rate=DEFAULT_ARP_RATE, skip_gateway=True, mac_random=False):
    from .profile import validate

    vantage, _ = resolve_vantage(cfg, wifi_iface)
    if vantage not in ("air", "wire", "both"):
        raise SystemExit("[error] vantage-type debe ser auto|air|wire|both")
    if vantage == "both":
        p, _ = validate(cfg.profile, "air")
    else:
        p, _ = validate(cfg.profile, vantage)

    if vantage in ("wire", "both"):
        try:
            print(format_network_context(network_context(cfg.iface)))
        except Exception as exc:
            print(f"[red] no se pudo obtener contexto de {cfg.iface}: {exc}")
    if active:
        if vantage != "wire":
            raise SystemExit("[error] sweep --active requiere --vantage-type wire "
                             "y una --iface cableada")
        if not p.can_tx:
            raise SystemExit("[error] sweep --active emite ARP; usa --profile ghost-arp")
        if int(max_hosts) < 1:
            raise SystemExit("[error] --max-hosts debe ser >= 1")
        if float(arp_rate) < 0:
            raise SystemExit("[error] --arp-rate no puede ser negativo")

    patterns = [re.compile(m, re.I) for m in matches]
    provider_rx = [re.compile(p, re.I) for p in providers]
    enrich = _enricher(cfg, provider_rx)
    if active:
        return _run_active(cfg, p, patterns, provider_rx, roles, enrich,
                           timeout, max_hosts, matches, providers, as_json,
                           arp_rate=arp_rate, skip_gateway=skip_gateway,
                           mac_random=mac_random)

    c = db.conn(cfg.db)
    meta = {"channels": cfg.channels, "mon": cfg.mon,
            "profile": p.value, "vantage": vantage,
            "seconds": int(seconds), "match": list(matches),
            "provider": list(providers), "roles": list(roles)}
    run_id = db.start_run(c, "sweep", cfg.iface, json.dumps(meta),
                          p.value, vantage)
    if cfg.pcap:
        retention.aplicar(cfg, getattr(cfg, "pcap_max_total_mb", 2048),
                          conexion=c)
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
    print(f"[sweep] perfil={p.value} vantage={vantage} iface={cfg.iface} "
          f"{int(seconds)}s")
    if p.value == "ghost" and vantage in ("air", "both"):
        ctx = netguard.session(p.value, "air", wifi_iface, cfg.mon)
    else:
        ctx = contextlib.nullcontext()

    sniffers = []
    sinks = []

    def _sink(tag, linktype, iface):
        sink = capture.make_sink(cfg, run_id, iface, linktype, tag)
        if sink is not None:
            sinks.append(sink)
        return sink

    live = None
    degraded = None
    try:
        with ctx:
            if vantage in ("air", "both"):
                sniffers.append(wifi_passive.start(
                    cfg, stop, _sink("wifi", capture.LINK_RADIOTAP, cfg.mon)))
                sniffers.append(eapol.start(
                    cfg, stop, _sink("eapol", capture.LINK_RADIOTAP, cfg.mon)))
                sniffers.append(mschapv2.start(
                    cfg, stop, _sink("mschap", capture.LINK_RADIOTAP, cfg.mon)))
            if vantage in ("wire", "both"):
                sniffers.append(lan_passive.start(
                    cfg, stop, _sink("lan", capture.LINK_ETHERNET, cfg.iface)))
                sniffers.append(creds.start(
                    cfg, stop, _sink("creds", capture.LINK_ETHERNET, cfg.iface)))
            live = threading.Thread(
                target=_live, daemon=True,
                args=(c, cfg, patterns, provider_rx, roles, enrich, stop, interval))
            live.start()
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
        for sink in sinks:
            try:
                sink.close()
            except Exception:
                log.exception("fallo cerrando sink pcap")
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

    nodes = collect(c, patterns, provider_rx, roles, enrich)
    candidates = [n for n in nodes if n["candidate"]]
    log.info("sweep fin nodos=%d candidatos=%d", len(nodes), len(candidates))
    print(f"\n[sweep] {len(nodes)} nodos, {len(candidates)} candidatos")
    render_nodes(nodes, as_json)
    if not nodes and vantage == "wire":
        print("[sweep] LAN pasiva sin nodos: solo se ve broadcast/multicast; "
              "para nodos silenciosos hace falta SPAN o un escaneo activo autorizado.")
    db.close(cfg.db)
    return 0


def hosts_view(cfg, roles=(), as_json=False):
    """Vista de nodos ya recolectados, sin capturar."""
    c = db.conn(cfg.db)
    nodes = collect(c, [], [], roles)
    render_nodes(nodes, as_json)
    db.close(cfg.db)
    return 0


def creds_view(cfg, show_secrets=False, host=None, as_json=False):
    """Vista de credenciales capturadas."""
    from . import crypto

    c = db.conn(cfg.db)
    sql = """SELECT c.id, c.proto, c.host, c.username, c.password, c.hash_type,
                    c.hashval, c.confidence, c.hits, c.last_ts, c.pcap_file,
                    c.frame_no
             FROM creds c"""
    args = ()
    if host:
        sql += " WHERE c.host = ?"
        args = (host,)
    sql += " ORDER BY c.host, c.proto, c.id"
    rows = c.execute(sql, args).fetchall()
    if as_json:
        out = []
        for r in rows:
            if r["hash_type"]:
                secret = crypto.dec_or_none(r["hashval"]) or r["hashval"] or ""
            else:
                raw = crypto.dec(r["password"])
                secret = raw if show_secrets else ("******" if raw else "")
            user = crypto.dec(r["username"]) or ""
            item = {
                "id": r["id"], "proto": r["proto"], "host": r["host"],
                "username": user, "secret": secret,
                "hash_type": r["hash_type"], "confidence": r["confidence"],
                "hits": r["hits"], "last_ts": r["last_ts"],
                "pcap_file": r["pcap_file"], "frame_no": r["frame_no"],
            }
            if r["pcap_file"] and r["frame_no"]:
                item["evidence"] = f"redosint evidence --creds {r['id']}"
            out.append(item)
        print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
        db.close(cfg.db)
        return 0
    if not rows:
        print("[creds] sin credenciales en la base")
        db.close(cfg.db)
        return 0
    print(f"{'id':>4} {'proto':10} {'host':17} {'usuario':18} {'clave/hash':22} "
          f"{'hits':>4}  ultima")
    print("-" * 96)
    for r in rows:
        if r["hash_type"]:
            secret = crypto.dec_or_none(r["hashval"]) or r["hashval"] or ""
            secret = secret[:22]
        else:
            raw = crypto.dec(r["password"])
            secret = raw if show_secrets else ("******" if raw else "")
        user = crypto.dec(r["username"]) or ""
        print(f"{r['id']:>4} {r['proto']:10} {r['host'][:17]:17} {user[:18]:18} "
              f"{secret[:22]:22} {r['hits']:>4}  {r['last_ts'] or ''}")
    if not show_secrets:
        print("\n[creds] claves enmascaradas; usa --show-secrets")
    db.close(cfg.db)
    return 0
