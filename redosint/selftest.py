# Archivo: selftest.py
# Ruta: redosint/selftest.py
"""Selftest de captura pasiva. No emite: solo escucha y valida radiotap/EAPOL."""

import time

from scapy.all import AsyncSniffer, Ether
from scapy.layers.dot11 import Dot11, RadioTap
from scapy.layers.eap import EAPOL

from . import util


def run(iface, seconds=10):
    checks = {"iface": iface, "exists": False, "monitor": False, "frames": 0,
              "radiotap_channel": False, "eapol": False,
              "local_frames": 0, "ok": False, "error": None}
    if not util.iface_exists(iface):
        return checks
    checks["exists"] = True

    try:
        rc, out, _ = util.run(["iw", "dev", iface, "info"])
    except RuntimeError as exc:
        checks["error"] = str(exc)
        return checks
    checks["monitor"] = rc == 0 and "type monitor" in out
    local_mac = util.iface_mac(iface)

    def prn(pkt):
        checks["frames"] += 1
        if pkt.haslayer(RadioTap):
            rt = pkt[RadioTap]
            for attr in ("ChannelFrequency", "Channel"):
                try:
                    if int(getattr(rt, attr)) > 0:
                        checks["radiotap_channel"] = True
                        break
                except (AttributeError, TypeError, ValueError):
                    continue
        if pkt.haslayer(EAPOL):
            checks["eapol"] = True
        d = pkt.getlayer(Dot11)
        if d is not None and local_mac and str(d.addr2).lower() == local_mac:
            checks["local_frames"] += 1
        elif pkt.haslayer(Ether) and local_mac and str(pkt[Ether].src).lower() == local_mac:
            checks["local_frames"] += 1

    sniffer = None
    try:
        sniffer = AsyncSniffer(iface=iface, prn=prn, store=0)
        sniffer.start()
        time.sleep(max(1, int(seconds)))
    except Exception as exc:
        checks["error"] = str(exc)
    finally:
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:
                pass

    checks["ok"] = (checks["monitor"] and checks["radiotap_channel"]
                    and checks["local_frames"] == 0)
    return checks
