# Archivo: test_mschapv2.py
# Ruta: tests/test_mschapv2.py
import hashlib
import os
import tempfile
import unittest

from scapy.all import Raw, rdpcap
from scapy.layers.dot11 import Dot11, RadioTap
from scapy.layers.eap import EAP

from redosint import capture, db
from redosint.config import Cfg
from redosint.modules import mschapv2 as M

AP = "aa:bb:cc:dd:ee:ff"
STA = "11:22:33:44:55:66"
AUTH = bytes(range(16))
PEER = bytes(range(16, 32))
NT = bytes(range(24))


def _eap(code, eap_type, body):
    return EAP(code=code, id=1, type=eap_type, len=5 + len(body)) / Raw(body)


def challenge():
    body = b"\x01\x01\x00\x00" + bytes([16]) + AUTH
    body = body[:2] + len(body).to_bytes(2, "big") + body[4:]
    return (RadioTap() / Dot11(type=0, subtype=0, addr1=STA, addr2=AP, addr3=AP) /
            _eap(1, 26, body))


def response(name=b"juan"):
    value = PEER + b"\x00" * 8 + NT + b"\x01" + name
    body = b"\x02\x01\x00\x00" + bytes([49]) + value
    body = body[:2] + len(body).to_bytes(2, "big") + body[4:]
    return (RadioTap() / Dot11(type=0, subtype=0, addr1=AP, addr2=STA, addr3=AP) /
            _eap(2, 26, body))


def identity(name):
    return (RadioTap() / Dot11(type=0, subtype=0, addr1=AP, addr2=STA, addr3=AP) /
            _eap(2, 1, name))


class TestMschapv2(unittest.TestCase):
    def _ctx(self):
        p = os.path.join(tempfile.mkdtemp(), "m.db")
        self.addCleanup(db.close, p)
        c = db.conn(p)
        cfg = Cfg(db=p, run_id=1)
        return c, cfg, {"challenges": {}, "identity": {}}, M.reset_stats()

    def _expected(self, user="juan"):
        challenge = hashlib.sha1(PEER + AUTH + user.encode()).digest()[:8]
        return f"{user}::::{NT.hex()}:{challenge.hex()}"

    def test_sink_guarda_pcap_y_frame(self):
        c, cfg, state, stats = self._ctx()
        root = tempfile.mkdtemp()
        sink = capture.Sink(1, "mon0", linktype=capture.LINK_RADIOTAP, root=root)
        self.addCleanup(sink.close)
        M.handle(c, challenge(), cfg, state, stats, sink=sink)
        M.handle(c, response(), cfg, state, stats, sink=sink)
        row = c.execute("SELECT pcap_file, frame_no FROM wifi_cred WHERE kind='mschap'").fetchone()
        self.assertEqual(row["frame_no"], 2)
        self.assertEqual(len(rdpcap(row["pcap_file"])), 2)
        sink.close()

    def test_linea_5500(self):
        c, cfg, state, stats = self._ctx()
        M.handle(c, challenge(), cfg, state, stats)
        M.handle(c, response(), cfg, state, stats)
        row = c.execute("SELECT * FROM wifi_cred WHERE kind='mschap'").fetchone()
        self.assertEqual(row["line"], self._expected())
        self.assertEqual(row["challenge"], self._expected().split(":")[-1])
        self.assertEqual(row["response"], NT.hex())
        self.assertEqual(row["hits"], 1)

    def test_dedupe_mismo_usuario(self):
        c, cfg, state, stats = self._ctx()
        M.handle(c, challenge(), cfg, state, stats)
        M.handle(c, response(), cfg, state, stats)
        M.handle(c, response(), cfg, state, stats)
        rows = c.execute("SELECT * FROM wifi_cred WHERE kind='mschap'").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["hits"], 2)

    def test_dos_usuarios(self):
        c, cfg, state, stats = self._ctx()
        M.handle(c, challenge(), cfg, state, stats)
        M.handle(c, response(b"juan"), cfg, state, stats)
        M.handle(c, response(b"pedro"), cfg, state, stats)
        rows = c.execute("SELECT username FROM wifi_cred WHERE kind='mschap'").fetchall()
        self.assertEqual(sorted(r[0] for r in rows), ["juan", "pedro"])

    def test_sin_challenge(self):
        c, cfg, state, stats = self._ctx()
        M.handle(c, response(), cfg, state, stats)
        self.assertEqual(stats["sin_challenge"], 1)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM wifi_cred").fetchone()[0], 0)

    def test_identity_fallback(self):
        c, cfg, state, stats = self._ctx()
        M.handle(c, identity(b"juan"), cfg, state, stats)
        M.handle(c, challenge(), cfg, state, stats)
        M.handle(c, response(b""), cfg, state, stats)
        row = c.execute("SELECT username, line FROM wifi_cred WHERE kind='mschap'").fetchone()
        self.assertEqual(row["username"], "juan")
        self.assertTrue(row["line"].startswith("juan::::"))

    def test_vector_rfc2759(self):
        auth = bytes.fromhex("5b5d7c7d7b3f2f3e3c2c602132262628")
        peer = bytes.fromhex("21402324255e262a28295f2b3a337c7e")
        nt = bytes.fromhex("82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df")
        c, cfg, state, stats = self._ctx()
        body = b"\x01\x01\x00\x00\x10" + auth
        body = body[:2] + len(body).to_bytes(2, "big") + body[4:]
        M.handle(c, (RadioTap() / Dot11(type=0, subtype=0, addr1=STA, addr2=AP, addr3=AP) /
                     _eap(1, 26, body)), cfg, state, stats)
        value = peer + b"\x00" * 8 + nt + b"\x00User"
        body = b"\x02\x01\x00\x00\x31" + value
        body = body[:2] + len(body).to_bytes(2, "big") + body[4:]
        M.handle(c, (RadioTap() / Dot11(type=0, subtype=0, addr1=AP, addr2=STA, addr3=AP) /
                     _eap(2, 26, body)), cfg, state, stats)
        row = c.execute("SELECT username,challenge,response,line FROM wifi_cred").fetchone()
        self.assertEqual(row["username"], "User")
        self.assertEqual(row["challenge"], "d02e4386bce91226")
        self.assertEqual(row["response"], nt.hex())
        self.assertEqual(row["line"], f"User::::{nt.hex()}:d02e4386bce91226")

    def test_corto_no_crashea(self):
        c, cfg, state, stats = self._ctx()
        pkt = (RadioTap() / Dot11(type=0, subtype=0, addr1=AP, addr2=STA, addr3=AP) /
               _eap(2, 26, b"\x02\x01"))
        M.handle(c, pkt, cfg, state, stats)
        self.assertEqual(stats["corto"], 1)


if __name__ == "__main__":
    unittest.main()
