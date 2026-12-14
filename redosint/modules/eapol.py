# Archivo: eapol.py
# Ruta: redosint/modules/eapol.py
"""Parser pasivo de EAPOL-Key: PMKID (WPA*01) y 4-way (WPA*02).

No emite. Extrae por offsets con chequeo de limites y descarta lo que no
puede convertir en una linea 22000 valida.
"""

import logging
import sys
import threading
import time

from scapy.all import AsyncSniffer
from scapy.layers.dot11 import Dot11, RadioTap
from scapy.layers.eap import EAPOL

from .. import db
from ..util import norm_mac, ts

log = logging.getLogger("redosint.eapol")

KEY_ACK = 0x0080
KEY_MIC = 0x0100
MAX_EAPOL = 512
HYDRATE_TTL = 120.0

OFF_KEY_INFO = 5
OFF_REPLAY = 9
OFF_NONCE = 17
OFF_MIC = 81
OFF_KEYDATA_LEN = 97
OFF_KEYDATA = 99

KDE_PMKID = b"\xdd\x14\x00\x0f\xac\x04"

STATS_DEFAULT = {
    "frames": 0, "pmkid": 0, "eapol": 0, "line_ok": 0,
    "sin_essid": 0, "fcs": 0, "eapol_corto": 0, "eapol_largo": 0,
    "eapol_truncado": 0, "tipo_no_key": 0, "desc_no_rsn": 0,
    "msg1": 0, "msg2": 0, "msg3": 0, "msg4": 0, "msg3_sin_m2": 0,
    "mic_invalido": 0, "error": 0,
}


def reset_stats():
    return dict(STATS_DEFAULT)


def _mac(mac):
    return (mac or "").replace(":", "").upper()


def _fcs_flag(pkt):
    if not pkt.haslayer(RadioTap):
        return False
    try:
        return bool(int(pkt[RadioTap].Flags) & 0x10)
    except (AttributeError, TypeError, ValueError):
        return False


def _eapol_bytes(pkt, stats=None):
    stats = stats if stats is not None else reset_stats()
    layer = pkt.getlayer(EAPOL)
    if layer is None:
        return None
    raw = bytes(layer)
    if len(raw) < 5:
        stats["eapol_corto"] += 1
        return None
    if raw[1] != 3:                 # EAPOL type KEY
        stats["tipo_no_key"] += 1
        return None
    if raw[4] != 2:                 # descriptor RSN
        stats["desc_no_rsn"] += 1
        return None
    declared = 4 + int.from_bytes(raw[2:4], "big")
    if declared > len(raw):
        stats["eapol_truncado"] += 1
        return None
    return raw[:declared]


def _essid_hex(c, bssid, stats):
    row = c.execute("SELECT ssid FROM bssid WHERE bssid=?", (bssid,)).fetchone()
    ssid = (row["ssid"] if row else "") or ""
    if not ssid:
        stats["sin_essid"] += 1
        pending = c.execute(
            "SELECT 1 FROM osint WHERE kind='bssid' AND value=? "
            "AND status='pending' LIMIT 1", (bssid,)).fetchone()
        if not pending:
            db.queue(c, "bssid", bssid)
        return None
    return ssid.encode("utf-8", "replace")[:32].hex()


def _pmkid_from_kde(key_data):
    i = key_data.find(KDE_PMKID)
    if i < 0 or i + len(KDE_PMKID) + 16 > len(key_data):
        return None
    return key_data[i + len(KDE_PMKID):i + len(KDE_PMKID) + 16]


def _store_pmkid(c, cfg, bssid, sta, pmkid, essid, line, stats,
                 pcap_file=None, frame_no=None):
    now = ts()
    c.execute("""
        INSERT INTO wifi_cred(kind,bssid,sta,essid_hex,pmkid,line,hashcat_mode,
                              run_id,hits,first_ts,last_ts,pcap_file,frame_no)
        VALUES('pmkid',?,?,?,?,?,22000,?,1,?,?,?,?)
        ON CONFLICT(pmkid) WHERE kind='pmkid' DO UPDATE SET
            hits=wifi_cred.hits+1,
            last_ts=excluded.last_ts,
            line=COALESCE(excluded.line, wifi_cred.line),
            essid_hex=COALESCE(excluded.essid_hex, wifi_cred.essid_hex),
            pcap_file=COALESCE(wifi_cred.pcap_file, excluded.pcap_file),
            frame_no=COALESCE(wifi_cred.frame_no, excluded.frame_no)
    """, (bssid, sta, essid, pmkid, line,
          getattr(cfg, "run_id", None), now, now, pcap_file, frame_no))
    stats["pmkid"] += 1
    if line:
        stats["line_ok"] += 1


def _store_eapol(c, cfg, bssid, sta, essid, ap_nonce, sta_nonce, replay,
                 mic, eapol_hex, line, stats, pcap_file=None, frame_no=None):
    now = ts()
    c.execute("""
        INSERT INTO wifi_cred(kind,bssid,sta,essid_hex,ap_nonce,sta_nonce,
                              replay,mic,eapol_hex,line,hashcat_mode,run_id,
                              hits,first_ts,last_ts,pcap_file,frame_no)
        VALUES('eapol',?,?,?,?,?,?,?,?,?,22000,?,1,?,?,?,?)
        ON CONFLICT(bssid,sta,ap_nonce,replay) WHERE kind='eapol' DO UPDATE SET
            hits=wifi_cred.hits+1,
            last_ts=excluded.last_ts,
            mic=excluded.mic,
            eapol_hex=excluded.eapol_hex,
            line=COALESCE(excluded.line, wifi_cred.line),
            pcap_file=COALESCE(wifi_cred.pcap_file, excluded.pcap_file),
            frame_no=COALESCE(wifi_cred.frame_no, excluded.frame_no)
    """, (bssid, sta, essid, ap_nonce, sta_nonce, int(replay), mic, eapol_hex,
          line, getattr(cfg, "run_id", None), now, now, pcap_file, frame_no))
    stats["eapol"] += 1
    if line:
        stats["line_ok"] += 1


def _pmkid_line(pmkid, bssid, sta, essid):
    return f"WPA*01*{pmkid}*{_mac(bssid)}*{_mac(sta)}*{essid}***01"


def _eapol_line(mic, bssid, sta, essid, anonce, eapol_hex, msgpair):
    return (f"WPA*02*{mic}*{_mac(bssid)}*{_mac(sta)}*{essid}*"
            f"{anonce}*{eapol_hex}*{msgpair}")


def rebuild_lines(c):
    """Reconstruye lines NULL cuando el SSID del BSSID ya se conoce."""
    rows = c.execute("""
        SELECT w.id, w.kind, w.pmkid, w.mic, w.bssid, w.sta, w.ap_nonce,
               w.eapol_hex, b.ssid
        FROM wifi_cred w JOIN bssid b ON b.bssid = w.bssid
        WHERE w.line IS NULL AND COALESCE(b.ssid,'') <> ''
          AND w.kind IN ('pmkid','eapol')
          AND (w.kind <> 'eapol' OR w.eapol_hex IS NOT NULL)
    """).fetchall()
    for row in rows:
        essid = row["ssid"].encode("utf-8", "replace")[:32].hex()
        if row["kind"] == "pmkid":
            line = _pmkid_line(row["pmkid"], row["bssid"], row["sta"], essid)
        else:
            line = _eapol_line(row["mic"], row["bssid"], row["sta"], essid,
                               row["ap_nonce"], row["eapol_hex"], "00")
        c.execute("UPDATE wifi_cred SET line=?, essid_hex=? WHERE id=?",
                  (line, essid, row["id"]))
    c.commit()


def _key_info(eapol):
    return int.from_bytes(eapol[OFF_KEY_INFO:OFF_KEY_INFO + 2], "big")


def _nonce(eapol):
    return eapol[OFF_NONCE:OFF_NONCE + 32]


def _mic(eapol):
    return eapol[OFF_MIC:OFF_MIC + 16]


def _zero_mic(eapol):
    out = bytearray(eapol)
    out[OFF_MIC:OFF_MIC + 16] = b"\x00" * 16
    return bytes(out)


def _key_data(eapol):
    if len(eapol) < OFF_KEYDATA_LEN + 2:
        return b""
    ln = int.from_bytes(eapol[OFF_KEYDATA_LEN:OFF_KEYDATA_LEN + 2], "big")
    if ln <= 0:
        return b""
    return eapol[OFF_KEYDATA:OFF_KEYDATA + ln]


def _commit(c, state, force=False):
    state.setdefault("pending", 0)
    state.setdefault("last_commit", time.monotonic())
    state["pending"] += 1
    now = time.monotonic()
    if force or state["pending"] >= 50 or now - state["last_commit"] >= 1.0:
        c.commit()
        state["pending"] = 0
        state["last_commit"] = now


def handle(c, pkt, cfg, state, stats=None, sink=None):
    pcap_file = frame_no = None
    if sink is not None:
        pcap_file, frame_no = sink.write(pkt)
    stats = stats if stats is not None else reset_stats()
    d = pkt.getlayer(Dot11)
    if d is None:
        return
    eapol = _eapol_bytes(pkt, stats)
    if eapol is None:
        return
    stats["frames"] += 1
    if len(eapol) < OFF_KEYDATA:
        stats["eapol_corto"] += 1
        return
    if len(eapol) > MAX_EAPOL:
        stats["eapol_largo"] += 1
        return
    if _fcs_flag(pkt):
        stats["fcs"] += 1

    key_info = _key_info(eapol)
    ack = bool(key_info & KEY_ACK)
    mic_bit = bool(key_info & KEY_MIC)
    if not ack and not mic_bit:
        stats["mic_invalido"] += 1
        return

    if ack:
        bssid = norm_mac(d.addr2)
        sta = norm_mac(d.addr1)
    else:
        bssid = norm_mac(d.addr1)
        sta = norm_mac(d.addr2)
    if not bssid or not sta:
        return

    replay = int.from_bytes(eapol[OFF_REPLAY:OFF_REPLAY + 8], "big")
    nonce_hex = _nonce(eapol).hex()
    mic = _mic(eapol).hex()
    key_data = _key_data(eapol)
    eapol_hex = _zero_mic(eapol).hex()
    essid = _essid_hex(c, bssid, stats)
    now = time.monotonic()

    for bucket in ("m1", "m2", "m1_latest"):
        for k, v in list(state.setdefault(bucket, {}).items()):
            if now - v["ts"] > HYDRATE_TTL:
                state[bucket].pop(k, None)

    if ack and not mic_bit:
        stats["msg1"] += 1
        state["m1"][(bssid, sta, replay)] = {"anonce": nonce_hex, "ts": now}
        state.setdefault("m1_latest", {})[(bssid, sta)] = {
            "anonce": nonce_hex, "replay": replay, "ts": now}
        pmkid = _pmkid_from_kde(key_data)
        if pmkid:
            pmkid_hex = pmkid.hex()
            line = _pmkid_line(pmkid_hex, bssid, sta, essid) if essid else None
            _store_pmkid(c, cfg, bssid, sta, pmkid_hex, essid, line, stats,
                         pcap_file, frame_no)
    elif ack and mic_bit:
        stats["msg3"] += 1
        pmkid = _pmkid_from_kde(key_data)
        if pmkid:
            pmkid_hex = pmkid.hex()
            line = _pmkid_line(pmkid_hex, bssid, sta, essid) if essid else None
            _store_pmkid(c, cfg, bssid, sta, pmkid_hex, essid, line, stats,
                         pcap_file, frame_no)
        m2 = state["m2"].get((bssid, sta))
        if not m2:
            stats["msg3_sin_m2"] += 1
        else:
            line = (_eapol_line(m2["mic"], bssid, sta, essid, nonce_hex,
                                m2["eapol"], "00")
                    if essid else None)
            _store_eapol(c, cfg, bssid, sta, essid, nonce_hex, m2["snonce"],
                         m2["replay"], m2["mic"], m2["eapol"], line, stats,
                         pcap_file, frame_no)
    else:
        keydata_len = int.from_bytes(eapol[OFF_KEYDATA_LEN:OFF_KEYDATA_LEN + 2], "big")
        # M2 puede no traer key data; el SNonce distingue de M4 (nonce cero).
        if keydata_len or any(_nonce(eapol)):
            stats["msg2"] += 1
            state["m2"][(bssid, sta)] = {
                "snonce": nonce_hex, "mic": mic, "eapol": eapol_hex,
                "replay": replay, "ts": now,
            }
            m1 = state["m1"].get((bssid, sta, replay))
            if not m1:
                m1 = state.setdefault("m1_latest", {}).get((bssid, sta))
            if m1:
                line = (_eapol_line(mic, bssid, sta, essid, m1["anonce"],
                                    eapol_hex, "00")
                        if essid else None)
                _store_eapol(c, cfg, bssid, sta, essid, m1["anonce"], nonce_hex,
                             replay, mic, eapol_hex, line, stats,
                             pcap_file, frame_no)
        else:
            stats["msg4"] += 1
    _commit(c, state)


def start(cfg, stop, sink=None):
    c = db.conn(cfg.db, "eapol")
    state = {"m1": {}, "m2": {}, "m1_latest": {},
             "pending": 0, "last_commit": time.monotonic()}
    stats = reset_stats()
    def _prn(pkt):
        try:
            handle(c, pkt, cfg, state, stats, sink)
        except Exception:
            stats["error"] += 1
            log.exception("error procesando frame EAPOL")

    kwargs = {"iface": cfg.mon, "prn": _prn, "store": 0}
    if sys.platform != "linux" and cfg.mon:
        kwargs["monitor"] = True
    sniffer = AsyncSniffer(**kwargs)
    sniffer.start()

    def report():
        while not stop["v"]:
            time.sleep(1)
        try:
            c.commit()
        except Exception:
            log.debug("commit final eapol", exc_info=True)
        print(f"[eapol] pmkid={stats['pmkid']} eapol={stats['eapol']} "
              f"lineas={stats['line_ok']} sin_essid={stats['sin_essid']} "
              f"fcs={stats['fcs']} msg3_sin_m2={stats['msg3_sin_m2']} "
              f"truncado={stats['eapol_truncado']} tipo={stats['tipo_no_key']} "
              f"corto={stats['eapol_corto']} largo={stats['eapol_largo']}")

    threading.Thread(target=report, daemon=True).start()
    print(f"[eapol] parser pasivo en {cfg.mon}")
    return sniffer
