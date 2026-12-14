# Archivo: replay.py
# Ruta: redosint/replay.py
"""Replay offline de un pcap por los parsers EAPOL/MSCHAPv2."""

import logging
import os

from scapy.all import EAPOL, Dot11, PcapReader

from . import db
from .modules import eapol, mschapv2
from .profile import validate
from .util import norm_mac, ts

log = logging.getLogger("redosint.replay")


def _seed_bssid(c, bssid, ssid):
    bssid = norm_mac(bssid)
    if not bssid:
        return
    row = c.execute("SELECT 1 FROM bssid WHERE bssid=?", (bssid,)).fetchone()
    if row:
        c.execute("UPDATE bssid SET ssid=? WHERE bssid=? AND COALESCE(ssid,'')=''",
                  (ssid, bssid))
    else:
        now = ts()
        c.execute("""INSERT INTO bssid(bssid,ssid,hidden,channel,crypto,vendor,
                     first_seen,last_seen) VALUES(?,?,0,0,'','',?,?)""",
                  (bssid, ssid, now, now))


def _ap_of(pkt):
    d = pkt.getlayer(Dot11)
    layer = pkt.getlayer(EAPOL)
    if d is None or layer is None:
        return None
    raw = bytes(layer)
    if len(raw) < 7:
        return None
    info = int.from_bytes(raw[5:7], "big")
    return norm_mac(d.addr2 if info & 0x0080 else d.addr1)


def run(cfg, pcap, ssid=None):
    validate(cfg.profile, "air")
    c = db.conn(cfg.db)
    meta = {"pcap": os.path.abspath(pcap), "ssid": ssid or ""}
    run_id = db.start_run(c, "replay", None, str(meta), cfg.profile, "pcap")
    cfg.run_id = run_id
    se = {"m1": {}, "m2": {}, "m1_latest": {}}
    ste = eapol.reset_stats()
    sm = {"challenges": {}, "identity": {}}
    stm = mschapv2.reset_stats()
    frames = 0
    log.info("replay pcap=%s ssid=%s db=%s run=%s", pcap, ssid, cfg.db, run_id)
    try:
        with PcapReader(pcap) as reader:
            for pkt in reader:
                frames += 1
                if ssid:
                    ap = _ap_of(pkt)
                    if ap:
                        _seed_bssid(c, ap, ssid)
                try:
                    eapol.handle(c, pkt, cfg, se, ste)
                    mschapv2.handle(c, pkt, cfg, sm, stm)
                except Exception:
                    log.exception("error en frame %d del pcap %s", frames, pcap)
        c.commit()
        if ssid:
            eapol.rebuild_lines(c)
    finally:
        db.end_run(c, run_id)
        db.close(cfg.db)

    log.info("replay fin frames=%d eapol=%s mschap=%s", frames, ste, stm)
    print(f"[replay] frames={frames} ssid={ssid or '(sin ssid)'}")
    print(f"[replay] eapol pmkid={ste['pmkid']} eapol={ste['eapol']} "
          f"lineas={ste['line_ok']} sin_essid={ste['sin_essid']} "
          f"fcs={ste['fcs']} truncado={ste['eapol_truncado']} "
          f"tipo={ste['tipo_no_key']} msg3_sin_m2={ste['msg3_sin_m2']}")
    print(f"[replay] mschap filas={stm['mschap']} lineas={stm['line_ok']} "
          f"sin_challenge={stm['sin_challenge']}")
    return 0
