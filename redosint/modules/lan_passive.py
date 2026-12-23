# Archivo: lan_passive.py
# Ruta: redosint/modules/lan_passive.py
"""Escucha pasiva de LAN: inventario de nodos, rol y huella de CPE. No emite."""

import logging
import re

from scapy.all import AsyncSniffer, Raw
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.layers.netbios import NBNSQueryRequest

from .. import db
from ..util import (ROLE_PREC, cpe_hint, gateway_of, iface_ipv4, ip_is_noise,
                    norm_mac, run as util_run, ts, vendor)

log = logging.getLogger("redosint.lan")

FILTER = ("arp or udp port 5353 or udp port 5355 or udp port 137 or udp port 67 or udp port 68 "
          "or udp port 1900 or ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc")

MDNS_PRINTER = ("_ipp", "_printer", "_pdl-datastream", "_scanner")
MDNS_NAS = ("_smb", "_afpovertcp", "_nfs", "_webdav")
MDNS_IOT = ("_airplay", "_raop", "_googlecast", "_spotify-connect", "_hap")
CPE_SSDP = ("internetgatewaydevice", "wandevice", "wanconnectiondevice",
            "wanipconnection", "internetgateway")


def _txt(v):
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    return str(v)


def _ev(ev):
    return ev if ev else (None, None)


def _read_proc_arp(iface):
    try:
        with open("/proc/net/arp", encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return ""


def _parse_proc_arp(text, iface):
    entries = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6 or parts[5] != iface:
            continue
        ip, flags, mac = parts[0], parts[2], norm_mac(parts[3])
        try:
            complete = bool(int(flags, 16) & 0x2)
        except ValueError:
            continue
        if not complete or mac == "00:00:00:00:00:00":
            continue
        entries.append((ip, mac))
    return entries


def _parse_ip_neigh(text):
    entries = []
    for line in text.splitlines():
        parts = line.split()
        if "lladdr" not in parts:
            continue
        i = parts.index("lladdr")
        if i == 0 or i + 1 >= len(parts):
            continue
        ip = parts[0]
        mac = norm_mac(parts[i + 1])
        if mac == "00:00:00:00:00:00":
            continue
        entries.append((ip, mac))
    return entries


def _seed_neighbors(c, iface, gw=None):
    """Carga la cache de vecinos (sin emitir). IPv6 solo enriquece por MAC."""
    own = iface_ipv4(iface)
    v4 = []
    v6 = []
    v4.extend(_parse_proc_arp(_read_proc_arp(iface), iface))
    for cmd in (["ip", "-4", "neigh", "show", "dev", iface],
                ["ip", "-6", "neigh", "show", "dev", iface]):
        try:
            rc, out, _ = util_run(cmd)
        except Exception:
            rc, out = 1, ""
        if rc != 0:
            continue
        parsed = _parse_ip_neigh(out)
        (v4 if cmd[1] == "-4" else v6).extend(parsed)
    created = 0
    seen = set()
    for ip, mac in v4:
        if ip in seen or ip == own or ip == "0.0.0.0":
            continue
        seen.add(ip)
        _host(c, ip, mac)
        v = vendor(mac)
        _vendor(c, ip, v)
        if gw and ip == gw:
            role = "gateway"
        elif cpe_hint(v):
            role = "cpe"
        else:
            role = "host"
        _role(c, ip, role, "neigh")
        created += 1
    enriched = 0
    for _ip, mac in v6:
        rows = c.execute("SELECT ip FROM hosts WHERE lower(mac)=?", (mac.lower(),)).fetchall()
        for row in rows:
            _vendor(c, row["ip"], vendor(mac))
        enriched += len(rows)
    c.commit()
    return created, enriched


def _host(c, ip, mac=None, name=None, os_hint=None, create=True, ev=None):
    """Alta/actualizacion de un nodo. La evidencia del frame es first-wins."""
    if ip_is_noise(ip):
        return
    ip = str(ip).strip()
    if not create:
        if c.execute("SELECT 1 FROM hosts WHERE ip=?", (ip,)).fetchone() is None:
            return
    pcap_file, frame_no = _ev(ev)
    c.execute("""INSERT INTO hosts(ip,mac,hostname,os,first_seen,last_seen,
                                   pcap_file,frame_no)
                 VALUES(?,?,?,?,?,?,?,?)
                 ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen,
                 hostname=COALESCE(excluded.hostname,hosts.hostname),
                 mac=COALESCE(excluded.mac,hosts.mac),
                 os=COALESCE(excluded.os,hosts.os),
                 pcap_file=COALESCE(hosts.pcap_file,excluded.pcap_file),
                 frame_no=COALESCE(hosts.frame_no,excluded.frame_no)""",
              (ip, mac, name, os_hint, ts(), ts(), pcap_file, frame_no))


def _role(c, ip, role, src):
    """Sube el rol solo si tiene mas precedencia que el actual."""
    if ip_is_noise(ip):
        return
    row = c.execute("SELECT role FROM hosts WHERE ip=?", (str(ip),)).fetchone()
    if row is None:
        return
    current = row["role"] or "unknown"
    if ROLE_PREC.get(role, 0) > ROLE_PREC.get(current, 0):
        c.execute("UPDATE hosts SET role=?, role_src=? WHERE ip=?", (role, src, str(ip)))


def _vendor(c, ip, value):
    if not value or ip_is_noise(ip):
        return
    c.execute("UPDATE hosts SET vendor=COALESCE(vendor,?) WHERE ip=?",
              (str(value)[:80], str(ip)))


def _model(c, ip, value):
    if not value or ip_is_noise(ip):
        return
    c.execute("UPDATE hosts SET model=COALESCE(model,?) WHERE ip=?",
              (str(value)[:80], str(ip)))


def _arp(c, pkt, gw, ev=None):
    a = pkt[ARP]
    if a.op not in (1, 2):
        return
    src = str(a.psrc)
    mac = norm_mac(a.hwsrc)
    if src != "0.0.0.0":
        _host(c, src, mac, ev=ev)
        _vendor(c, src, vendor(mac))
        if gw and src == gw:
            _role(c, src, "gateway", "arp")
        elif cpe_hint(vendor(mac)):
            _role(c, src, "cpe", "oui")
    _host(c, a.pdst, create=False, ev=ev)


def _dhcp(c, pkt, gw, ev=None):
    d = pkt[DHCP]
    opts = {o[0]: o[1] for o in d.options if isinstance(o, tuple)}
    ip = pkt[BOOTP].yiaddr if pkt.haslayer(BOOTP) else None
    if ip in (None, "0.0.0.0"):
        ip = opts.get("requested_addr")
    host = _txt(opts["hostname"]) if "hostname" in opts else None
    vc = _txt(opts["vendor_class_id"]) if "vendor_class_id" in opts else None
    mac = norm_mac(pkt[Ether].src) if pkt.haslayer(Ether) else None
    _host(c, ip, mac, host, vc, ev=ev)
    if host:
        db.finding_once(c, "info", "Hostname por DHCP", f"{ip} -> {host} ({vc})")
    router = opts.get("router")
    if router:
        router = str(router)
        _host(c, router, create=False, ev=ev)
        _role(c, router, "gateway", "dhcp")
        if gw and router == gw:
            db.finding_once(c, "info", "Gateway confirmado", f"{router} por DHCP")
    domain = opts.get("domain")
    if domain:
        _host(c, ip, None, f"{host or ''}.{_txt(domain)}".strip("."), None, ev=ev)
    if vc and cpe_hint(vc):
        _role(c, ip, "cpe", "dhcp-vendor")


def _nbns(c, pkt, ev=None):
    n = _txt(pkt[NBNSQueryRequest].QUESTION_NAME).strip()
    if not n or n.upper() == "WORKGROUP":
        return
    src = pkt[IP].src if pkt.haslayer(IP) else None
    mac = norm_mac(pkt[Ether].src) if pkt.haslayer(Ether) else None
    _host(c, src, mac, n, "netbios", ev=ev)


def _mdns(c, pkt, ev=None):
    d = pkt[DNS]
    if d.qr != 1 or not pkt.haslayer(IP):
        return
    src = pkt[IP].src
    for rr in (d.getfieldval("an") or []):
        if not isinstance(rr, DNSRR):
            continue
        val = _txt(rr.rdata)
        name = _txt(rr.rrname).rstrip(".")
        low = name.lower()
        if rr.type in (1, 28):
            _host(c, val, None, name, None, ev=ev)
            if cpe_hint(name):
                _role(c, val, "cpe", "mdns")
        elif rr.type == 12:
            svc = val.rstrip(".").lower()
            _host(c, src, None, svc, None, ev=ev)
            if any(s in svc for s in MDNS_PRINTER):
                _role(c, src, "printer", "mdns")
            elif any(s in svc for s in MDNS_NAS):
                _role(c, src, "nas", "mdns")
            elif any(s in svc for s in MDNS_IOT):
                _role(c, src, "iot", "mdns")
        elif rr.type == 33:
            m = re.search(r"(\d+)\s+(\S+)", val)
            if m:
                _host(c, src, None, m.group(2).rstrip("."), None, ev=ev)
                if cpe_hint(m.group(2)):
                    _role(c, src, "cpe", "mdns-srv")


def _ssdp(c, pkt, ev=None):
    raw = _txt(bytes(pkt[Raw]))
    src = pkt[IP].src
    mac = norm_mac(pkt[Ether].src) if pkt.haslayer(Ether) else None
    srv = re.search(r"SERVER:\s*(.+)", raw, re.I)
    usn = re.search(r"USN:\s*(.+)", raw, re.I)
    loc = re.search(r"LOCATION:\s*(\S+)", raw, re.I)
    _host(c, src, mac, usn.group(1).strip() if usn else None,
          srv.group(1).strip() if srv else "upnp", ev=ev)
    if srv:
        _vendor(c, src, srv.group(1).strip())
        _model(c, src, srv.group(1).strip())
    low = raw.lower()
    if loc or any(k in low for k in CPE_SSDP):
        _role(c, src, "cpe", "ssdp")
        db.finding_once(c, "info", "CPE por SSDP",
                        f"{src} {(srv.group(1).strip() if srv else 'sin banner')}")
    if loc:
        m = re.search(r"https?://(\d+\.\d+\.\d+\.\d+)", loc.group(1))
        if m:
            _host(c, m.group(1), create=False, ev=ev)
            _role(c, m.group(1), "cpe", "ssdp-location")


def _cdp_lldp(c, pkt, ev=None):
    raw = _txt(bytes(pkt[Raw]))
    m = re.search(r"(?:Device ID|System Name|Port ID)\D+(\S+)", raw)
    if not m:
        return
    src = pkt[IP].src if pkt.haslayer(IP) else None
    mac = norm_mac(pkt[Ether].src) if pkt.haslayer(Ether) else None
    _host(c, src, mac, m.group(1), "switch-cdp/lldp", ev=ev)
    _role(c, src, "cpe", "cdp")


def handle(c, pkt, gw=None, sink=None):
    """Escribe el frame primero: el pcap es la traza aunque el parser lo ignore."""
    ev = sink.write(pkt) if sink is not None else None
    try:
        if pkt.haslayer(ARP):
            _arp(c, pkt, gw, ev)
            c.commit()
            return
        if pkt.haslayer(DHCP):
            _dhcp(c, pkt, gw, ev)
            c.commit()
            return
        if pkt.haslayer(NBNSQueryRequest):
            _nbns(c, pkt, ev)
            c.commit()
            return
        if pkt.haslayer(DNS) and pkt.haslayer(UDP):
            _mdns(c, pkt, ev)
            c.commit()
            return
        if pkt.haslayer(UDP) and pkt.haslayer(Raw) and pkt.haslayer(IP):
            if int(pkt[UDP].dport) == 1900:
                _ssdp(c, pkt, ev)
                c.commit()
                return
            if pkt.haslayer(Ether) and str(pkt[Ether].dst).lower() in (
                    "01:00:0c:cc:cc:cc", "01:80:c2:00:00:0e"):
                _cdp_lldp(c, pkt, ev)
                c.commit()
    except Exception:
        log.debug("frame LAN descartado", exc_info=True)


def start(cfg, stop, sink=None):
    c = db.conn(cfg.db, "lan")
    gw = gateway_of(cfg.iface)
    if gw:
        _host(c, gw)
        _role(c, gw, "gateway", "route")
        db.finding_once(c, "info", "Gateway de la interfaz", f"{gw} en {cfg.iface}")
        c.commit()
        print(f"[lan] gateway {gw}, escucha pasiva en {cfg.iface}")
    else:
        print(f"[lan] escucha pasiva en {cfg.iface} (sin gateway en la tabla de rutas)")
    creados, enriquecidos = _seed_neighbors(c, cfg.iface, gw)
    if creados or enriquecidos:
        print(f"[lan] cache ARP/ND: {creados} nodos, {enriquecidos} MAC enriquecidas")
    sniffer = AsyncSniffer(iface=cfg.iface,
                           prn=lambda pkt: handle(c, pkt, gw, sink),
                           store=0, filter=FILTER)
    sniffer.start()
    return sniffer
