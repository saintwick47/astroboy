import logging
import re

from scapy.all import AsyncSniffer, Raw
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.layers.netbios import NBNSQueryRequest

from .. import db
from ..util import norm_mac, ts

log = logging.getLogger("redosint.lan")

FILTER = ("arp or udp port 5353 or udp port 5355 or udp port 137 or udp port 67 or udp port 68 "
          "or udp port 1900 or ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc")


def _txt(v):
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    return str(v)


def _host(c, ip, mac=None, name=None, os_hint=None):
    if not ip:
        return
    c.execute("""INSERT INTO hosts(ip,mac,hostname,os,first_seen,last_seen) VALUES(?,?,?,?,?,?)
                 ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen,
                 hostname=COALESCE(excluded.hostname,hosts.hostname),
                 mac=COALESCE(excluded.mac,hosts.mac),
                 os=COALESCE(excluded.os,hosts.os)""",
              (str(ip), mac, name, os_hint, ts(), ts()))


def handle(c, pkt):
    try:
        if pkt.haslayer(ARP):
            a = pkt[ARP]
            if a.op in (1, 2) and a.psrc != "0.0.0.0":
                _host(c, a.psrc, norm_mac(a.hwsrc))
                _host(c, a.pdst)
            c.commit()
            return

        if pkt.haslayer(DHCP):
            d = pkt[DHCP]
            opts = {o[0]: o[1] for o in d.options if isinstance(o, tuple)}
            ip = pkt[BOOTP].yiaddr if pkt.haslayer(BOOTP) else None
            host = _txt(opts["hostname"]) if "hostname" in opts else None
            vc = _txt(opts["vendor_class_id"]) if "vendor_class_id" in opts else None
            if ip in (None, "0.0.0.0"):
                ip = opts.get("requested_addr")
            mac = norm_mac(pkt[Ether].src) if pkt.haslayer(Ether) else None
            _host(c, ip, mac, host, vc)
            if host:
                db.finding_once(c, "info", "Hostname por DHCP", f"{ip} -> {host} ({vc})")
            c.commit()
            return

        if pkt.haslayer(NBNSQueryRequest):
            n = pkt[NBNSQueryRequest].QUESTION_NAME
            src = pkt[IP].src if pkt.haslayer(IP) else None
            mac = norm_mac(pkt[Ether].src) if pkt.haslayer(Ether) else None
            _host(c, src, mac, _txt(n), "netbios")
            c.commit()
            return

        if pkt.haslayer(DNS) and pkt.haslayer(UDP):
            d = pkt[DNS]
            if d.qr != 1 or not pkt.haslayer(IP):
                return
            src = pkt[IP].src
            an = d.an or []
            count = int(d.ancount) if d.ancount is not None else len(an)
            for i in range(count):
                try:
                    rr = an[i]
                except Exception:
                    break
                if not isinstance(rr, DNSRR):
                    continue
                val = _txt(rr.rdata)
                name = _txt(rr.rrname).rstrip(".")
                if rr.type in (1, 28):
                    _host(c, val, name=name)
                elif rr.type == 12:
                    _host(c, src, name=val.rstrip("."))
                elif rr.type == 33:
                    m = re.search(r"(\d+)\s+(\S+)", val)
                    if m:
                        _host(c, src, name=m.group(2).rstrip("."))
            c.commit()
            return

        if pkt.haslayer(UDP) and pkt.haslayer(Raw) and pkt.haslayer(IP):
            if int(pkt[UDP].dport) == 1900:
                raw = _txt(bytes(pkt[Raw]))
                srv = re.search(r"SERVER:\s*(.+)", raw, re.I)
                usn = re.search(r"USN:\s*(.+)", raw, re.I)
                mac = norm_mac(pkt[Ether].src) if pkt.haslayer(Ether) else None
                _host(c, pkt[IP].src, mac, usn.group(1).strip() if usn else None,
                      srv.group(1).strip() if srv else "upnp")
                c.commit()
                return
            if pkt.haslayer(Ether) and str(pkt[Ether].dst).lower() in ("01:00:0c:cc:cc:cc",
                                                                      "01:80:c2:00:00:0e"):
                raw = _txt(bytes(pkt[Raw]))
                m = re.search(r"(?:Device ID|System Name|Port ID)\D+(\S+)", raw)
                if m:
                    _host(c, pkt[IP].src, norm_mac(pkt[Ether].src), m.group(1), "switch-cdp/lldp")
                    c.commit()
    except Exception:
        log.debug("frame LAN descartado", exc_info=True)


def start(cfg, stop):
    c = db.conn(cfg.db, "lan")
    sniffer = AsyncSniffer(iface=cfg.iface, prn=lambda pkt: handle(c, pkt), store=0, filter=FILTER)
    sniffer.start()
    print(f"[lan] escucha pasiva en {cfg.iface}")
    return sniffer
