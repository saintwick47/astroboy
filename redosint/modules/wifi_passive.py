# Archivo: wifi_passive.py
# Ruta: redosint/modules/wifi_passive.py
import logging
import sys
import threading

from scapy.all import AsyncSniffer
from scapy.layers.dot11 import (
    Dot11,
    Dot11AssoReq,
    Dot11Beacon,
    Dot11Elt,
    Dot11ProbeReq,
    Dot11ProbeResp,
    RadioTap,
)
from scapy.layers.eap import EAP, EAPOL

from .. import db
from ..util import freq_to_channel, jitter, norm_mac, set_channel, ts, vendor

log = logging.getLogger("redosint.wifi")


def _elements(pkt):
    """Itera la cadena de Information Elements de un frame."""
    e = pkt.getlayer(Dot11Elt)
    n = 0
    while isinstance(e, Dot11Elt) and n < 64:
        yield e
        n += 1
        e = e.payload if isinstance(e.payload, Dot11Elt) else None


def _ssid(pkt):
    for e in _elements(pkt):
        if e.ID == 0:
            try:
                return bytes(e.info).decode("utf-8", "replace")
            except Exception:
                return ""
    return None


def _crypto(pkt):
    ids = {e.ID: e for e in _elements(pkt)}
    if 48 in ids:                       # RSN / WPA2-WPA3
        return "WPA2/3"
    if 221 in ids:
        info = bytes(ids[221].info)
        if info[:3] == b"\x00\x50\xf2" and len(info) > 3 and info[3] == 1:
            return "WPA"               # OUI Microsoft, tipo 1 = WPA1
    cap = 0
    if pkt.haslayer(Dot11Beacon):
        try:
            cap = int(pkt[Dot11Beacon].cap)
        except Exception:
            cap = 0
    if cap & 0x10:                     # privacy bit
        return "WEP"
    return "abierta"


def _hop(cfg, stop):
    while not stop["v"]:
        for ch in cfg.channels:
            if stop["v"]:
                break
            try:
                set_channel(cfg.mon, ch)
            except Exception as exc:
                log.debug("set_channel(%s) fallo: %s", ch, exc)
            jitter(cfg.dwell_min, cfg.dwell_max)


def _upsert_client(c, mac, now):
    c.execute("""INSERT INTO clients(mac,vendor,first_seen,last_seen) VALUES(?,?,?,?)
                 ON CONFLICT(mac) DO UPDATE SET last_seen=excluded.last_seen""",
              (mac, vendor(mac), now, now))


def handle(c, pkt, sink=None):
    pcap_file = frame_no = None
    if sink is not None:
        pcap_file, frame_no = sink.write(pkt)
    try:
        d = pkt.getlayer(Dot11)
        if d is None:
            return
        now = ts()

        if pkt.haslayer(Dot11Beacon):
            b = norm_mac(d.addr2)
            if not b:
                return
            ss = _ssid(pkt)
            ssid = ss if ss is not None else ""
            hidden = 1 if ssid == "" else 0
            ch = None
            if pkt.haslayer(RadioTap):
                rt = pkt[RadioTap]
                freq = None
                for attr in ("ChannelFrequency", "Channel"):
                    try:
                        freq = int(getattr(rt, attr))
                        break
                    except (AttributeError, TypeError, ValueError):
                        continue
                ch = freq_to_channel(freq)
            crypto_kind = _crypto(pkt)
            c.execute("""INSERT INTO bssid(bssid,ssid,hidden,channel,crypto,vendor,
                                               first_seen,last_seen,pcap_file,frame_no)
                         VALUES(?,?,?,?,?,?,?,?,?,?)
                         ON CONFLICT(bssid) DO UPDATE SET last_seen=excluded.last_seen,
                         ssid=CASE WHEN excluded.ssid<>'' THEN excluded.ssid ELSE bssid.ssid END,
                         hidden=CASE WHEN excluded.ssid<>'' THEN 0 ELSE bssid.hidden END,
                         channel=COALESCE(excluded.channel,bssid.channel),
                         crypto=COALESCE(excluded.crypto,bssid.crypto),
                         pcap_file=COALESCE(bssid.pcap_file,excluded.pcap_file),
                         frame_no=COALESCE(bssid.frame_no,excluded.frame_no)""",
                      (b, ssid, hidden, ch, crypto_kind, vendor(b), now, now,
                       pcap_file, frame_no))
            if hidden:
                db.finding_once(c, "low", "SSID oculto", f"{b} ({vendor(b)}) emite beacon sin SSID")
            if crypto_kind in ("WEP", "abierta"):
                db.finding_once(c, "high", "Cifrado debil",
                                f"{ssid or b} usa {crypto_kind}")
            c.commit()
            return

        if pkt.haslayer(Dot11ProbeReq):
            cli = norm_mac(d.addr2)
            if not cli:
                return
            ss = _ssid(pkt) or ""
            _upsert_client(c, cli, now)
            if ss:
                c.execute("""INSERT INTO probes(mac,ssid,first_ts,last_ts,hits)
                             VALUES(?,?,?,?,1)
                             ON CONFLICT(mac,ssid) DO UPDATE SET
                               last_ts=excluded.last_ts, hits=probes.hits+1""",
                          (cli, ss, now, now))
            c.commit()
            return

        if pkt.haslayer(Dot11ProbeResp):
            # addr1 = cliente, addr2 = BSSID, addr3 = BSSID
            b = norm_mac(d.addr2) or norm_mac(d.addr3)
            cli = norm_mac(d.addr1)
            ss = _ssid(pkt)
            if b and ss:
                c.execute("UPDATE bssid SET ssid=?, hidden=0 WHERE bssid=?", (ss, b))
            if cli:
                _upsert_client(c, cli, now)
            c.commit()
            return

        if pkt.haslayer(Dot11AssoReq):
            # addr1 = BSSID/AP, addr2 = cliente, addr3 = BSSID
            b = norm_mac(d.addr1) or norm_mac(d.addr3)
            cli = norm_mac(d.addr2)
            ss = _ssid(pkt)
            if b and ss:
                c.execute("UPDATE bssid SET ssid=?, hidden=0 WHERE bssid=?", (ss, b))
            if cli:
                _upsert_client(c, cli, now)
            c.commit()
            return

        if pkt.haslayer(EAPOL) and pkt.haslayer(EAP):
            eap = pkt[EAP]
            # EAP-Response (code=2) / Identity (type=1); el type 2 es Notification.
            if int(eap.code) == 2 and int(eap.type) == 1:
                ident = eap.identity
                if ident:
                    if isinstance(ident, bytes):
                        ident = ident.decode("utf-8", "replace")
                    mac = norm_mac(d.addr2)
                    c.execute("INSERT INTO eap(identity,mac,ts,pcap_file,frame_no) "
                              "VALUES(?,?,?,?,?)", (str(ident), mac, now,
                                                   pcap_file, frame_no))
                    db.finding_once(c, "high", "Identidad EAP expuesta", f"{ident} desde {mac}")
                    c.commit()
    except Exception:
        log.debug("frame descartado", exc_info=True)



def start(cfg, stop, sink=None):
    c = db.conn(cfg.db, "wifi")

    def prn(pkt):
        return handle(c, pkt, sink)
    if cfg.mon and sys.platform != "linux":
        sniffer = AsyncSniffer(iface=cfg.mon, prn=prn, store=0, monitor=True)
    else:
        sniffer = AsyncSniffer(iface=cfg.mon, prn=prn, store=0)
    sniffer.start()
    threading.Thread(target=_hop, args=(cfg, stop), daemon=True).start()
    print(f"[wifi] monitor pasivo en {cfg.mon}, {len(cfg.channels)} canales")
    return sniffer
