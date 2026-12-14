# Archivo: mkpcap.py
# Ruta: tools/mkpcap.py
import hashlib, hmac, os, sys
from scapy.all import RadioTap, Dot11, LLC, SNAP, Raw, wrpcap

def prf512(pmk, ap, sta, an, sn):
    d = min(ap, sta) + max(ap, sta) + min(an, sn) + max(an, sn)
    return b"".join(hmac.new(pmk, b"Pairwise key expansion\x00" + d + bytes([i]),
                             hashlib.sha1).digest() for i in range(0, 4))[:64]

def key(keyinfo, replay, nonce, keydata=b"", mic=b"\x00" * 16):
    body = (b"\x02" + keyinfo.to_bytes(2, "big") + (16).to_bytes(2, "big")
            + replay.to_bytes(8, "big") + nonce + b"\x00" * 16 + b"\x00" * 8
            + b"\x00" * 8 + mic + len(keydata).to_bytes(2, "big") + keydata)
    return b"\x02\x03" + len(body).to_bytes(2, "big") + body

def frame(addr1, addr2, addr3, payload, fcs):
    p = (RadioTap(present="Flags", Flags=0x10 if fcs else 0)
         / Dot11(type=2, subtype=0, addr1=addr1, addr2=addr2, addr3=addr3, SC=0x0010)
         / LLC() / SNAP(code=0x888e) / Raw(payload))
    if fcs:
        p = p / Raw(b"\x00" * 4)
    return p

out, pw, ssid = sys.argv[1], sys.argv[2], sys.argv[3]
ap = bytes.fromhex("020000000001"); sta = bytes.fromhex("020000000002")
pmk = hashlib.pbkdf2_hmac("sha1", pw.encode(), ssid.encode(), 4096, 32)
an, sn = os.urandom(32), os.urandom(32)
kck = prf512(pmk, ap, sta, an, sn)[:16]

pmkid = os.urandom(16)
m1 = key(0x008a, 0, an, b"\xdd\x14\x00\x0f\xac\x04" + pmkid)
m2 = key(0x010a, 0, sn, bytes.fromhex("30140100000fac020100000fac040100000fac020000"))
m2 = m2[:81] + hmac.new(kck, m2, hashlib.sha1).digest()[:16] + m2[97:]

wrpcap(out, [frame(sta, ap, ap, m1, False), frame(ap, sta, ap, m2, True)])
print(out, "ssid:", ssid, "pass:", pw)
