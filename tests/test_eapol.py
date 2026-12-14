# Archivo: test_eapol.py
# Ruta: tests/test_eapol.py
import os
import tempfile
import unittest

from scapy.all import Raw, rdpcap
from scapy.layers.dot11 import Dot11, RadioTap
from scapy.layers.eap import EAPOL

from redosint import capture, db
from redosint.config import Cfg
from redosint.modules import eapol as E

AP = "aa:bb:cc:dd:ee:ff"
STA = "11:22:33:44:55:66"
AN = b"A" * 32
SN = b"S" * 32
PMKID = bytes.fromhex("00112233445566778899aabbccddeeff")
MIC = b"M" * 16


def frame(key_info, replay, nonce, mic=b"\x00" * 16, key_data=b"", up=True,
          extra=b"", fcs=False, desc=2):
    body = (bytes([desc]) + key_info.to_bytes(2, "big") + (16).to_bytes(2, "little") +
            replay.to_bytes(8, "big") + nonce + b"\x00" * 16 + b"\x00" * 8 +
            b"\x00" * 8 + mic + len(key_data).to_bytes(2, "big") + key_data + extra)
    eapol = EAPOL(version=2, type=3, len=len(body) - len(extra)) / Raw(body)
    if fcs:
        rt = RadioTap(present="Flags", Flags=0x10)
    else:
        rt = RadioTap()
    if up:
        return rt / Dot11(type=0, subtype=0, addr1=STA, addr2=AP, addr3=AP) / eapol
    return rt / Dot11(type=0, subtype=0, addr1=AP, addr2=STA, addr3=AP) / eapol


class TestEapol(unittest.TestCase):
    def _ctx(self, ssid="Coop"):
        p = os.path.join(tempfile.mkdtemp(), "e.db")
        self.addCleanup(db.close, p)
        c = db.conn(p)
        c.execute("INSERT INTO bssid(bssid,ssid,hidden,channel,crypto,vendor,first_seen,last_seen) "
                  "VALUES(?,?,?,?,?,?,?,?)", (AP, ssid, 0 if ssid else 1, 6, "WPA2/3", "x", "t", "t"))
        c.commit()
        cfg = Cfg(db=p, run_id=1)
        return c, cfg, {"m1": {}, "m2": {}}, E.reset_stats()


    def test_eapol_tipo_0_se_descarta(self):
        c, cfg, state, stats = self._ctx()
        pkt = (RadioTap() / Dot11(type=0, subtype=0, addr1=STA, addr2=AP, addr3=AP) /
               EAPOL(version=2, type=0, len=4) / Raw(b"\x02\x00\x00\x00"))
        E.handle(c, pkt, cfg, state, stats)
        self.assertEqual(stats["tipo_no_key"], 1)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM wifi_cred").fetchone()[0], 0)

    def test_descriptor_no_rsn_se_descarta(self):
        c, cfg, state, stats = self._ctx()
        E.handle(c, frame(0x008a, 1, AN, desc=1), cfg, state, stats)
        self.assertEqual(stats["desc_no_rsn"], 1)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM wifi_cred").fetchone()[0], 0)

    def test_eapol_truncado_se_descarta(self):
        c, cfg, state, stats = self._ctx()
        body = b"\x02" + (0x008a).to_bytes(2, "little") + b"\x00" * 90
        pkt = (RadioTap() / Dot11(type=0, subtype=0, addr1=STA, addr2=AP, addr3=AP) /
               EAPOL(version=2, type=3, len=200) / Raw(body))
        E.handle(c, pkt, cfg, state, stats)
        self.assertEqual(stats["eapol_truncado"], 1)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM wifi_cred").fetchone()[0], 0)

    def test_longitud_98_no_crashea(self):
        c, cfg, state, stats = self._ctx()
        self.assertEqual(E._key_data(bytes(98)), b"")
        body = b"\x02" + (0x008a).to_bytes(2, "little") + b"\x00" * 90
        pkt = (RadioTap() / Dot11(type=0, subtype=0, addr1=STA, addr2=AP, addr3=AP) /
               EAPOL(version=2, type=3, len=len(body)) / Raw(body))
        E.handle(c, pkt, cfg, state, stats)
        self.assertEqual(stats["eapol_corto"], 1)

    def test_ssid_oculto_una_cola_y_rebuild(self):
        c, cfg, state, stats = self._ctx(ssid="")
        pkt = frame(0x008a, 1, AN, key_data=E.KDE_PMKID + PMKID)
        E.handle(c, pkt, cfg, state, stats)
        E.handle(c, pkt, cfg, state, stats)
        queued = c.execute("SELECT COUNT(*) FROM osint WHERE kind='bssid' AND value=?", (AP,)).fetchone()[0]
        self.assertEqual(queued, 1)
        self.assertIsNone(c.execute("SELECT line FROM wifi_cred WHERE kind='pmkid'").fetchone()[0])
        c.execute("UPDATE bssid SET ssid='Coop' WHERE bssid=?", (AP,))
        c.commit()
        E.rebuild_lines(c)
        row = c.execute("SELECT line, essid_hex FROM wifi_cred WHERE kind='pmkid'").fetchone()
        self.assertEqual(row["line"], f"WPA*01*{PMKID.hex()}*AABBCCDDEEFF*112233445566*436f6f70***01")
        self.assertEqual(row["essid_hex"], "436f6f70")

    def test_rebuild_eapol_cuando_aparece_ssid(self):
        c, cfg, state, stats = self._ctx(ssid="")
        E.handle(c, frame(0x008a, 1, AN), cfg, state, stats)
        E.handle(c, frame(0x010a, 1, SN, mic=MIC, key_data=b"\x00" * 22, up=False),
                 cfg, state, stats)
        self.assertIsNone(c.execute("SELECT line FROM wifi_cred WHERE kind='eapol'").fetchone()[0])
        c.execute("UPDATE bssid SET ssid='Coop' WHERE bssid=?", (AP,))
        c.commit()
        E.rebuild_lines(c)
        line = c.execute("SELECT line FROM wifi_cred WHERE kind='eapol'").fetchone()[0]
        self.assertIsNotNone(line)
        self.assertEqual(line.split("*")[5], "436f6f70")
        self.assertEqual(line.split("*")[8], "00")

    def test_sink_guarda_pcap_y_frame(self):
        c, cfg, state, stats = self._ctx()
        root = tempfile.mkdtemp()
        sink = capture.Sink(1, "mon0", linktype=capture.LINK_RADIOTAP, root=root)
        self.addCleanup(sink.close)
        E.handle(c, frame(0x008a, 1, AN, key_data=E.KDE_PMKID + PMKID),
                 cfg, state, stats, sink=sink)
        row = c.execute("SELECT pcap_file, frame_no FROM wifi_cred WHERE kind='pmkid'").fetchone()
        self.assertEqual(row["frame_no"], 1)
        self.assertEqual(len(rdpcap(row["pcap_file"])), 1)
        sink.close()

    def test_pmkid_line(self):
        c, cfg, state, stats = self._ctx()
        E.handle(c, frame(0x008a, 1, AN, key_data=E.KDE_PMKID + PMKID), cfg, state, stats)
        row = c.execute("SELECT * FROM wifi_cred WHERE kind='pmkid'").fetchone()
        self.assertEqual(row["pmkid"], PMKID.hex())
        self.assertEqual(row["line"], f"WPA*01*{PMKID.hex()}*AABBCCDDEEFF*112233445566*436f6f70***01")
        self.assertEqual(row["hits"], 1)
        self.assertEqual(stats["pmkid"], 1)

    def test_m1_m2_line_y_dedupe(self):
        c, cfg, state, stats = self._ctx()
        m1 = frame(0x008a, 1, AN)
        m2 = frame(0x010a, 1, SN, mic=MIC, key_data=b"\x00" * 22, up=False)
        E.handle(c, m1, cfg, state, stats)
        E.handle(c, m2, cfg, state, stats)
        E.handle(c, m1, cfg, state, stats)
        E.handle(c, m2, cfg, state, stats)
        rows = c.execute("SELECT * FROM wifi_cred WHERE kind='eapol'").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["hits"], 2)
        parts = rows[0]["line"].split("*")
        self.assertEqual(parts[0:2], ["WPA", "02"])
        self.assertEqual(parts[2], MIC.hex())
        self.assertEqual(parts[3], "AABBCCDDEEFF")
        self.assertEqual(parts[4], "112233445566")
        self.assertEqual(parts[5], "436f6f70")
        self.assertEqual(parts[6], AN.hex())
        self.assertEqual(parts[8], "00")
        blob = bytes.fromhex(parts[7])
        self.assertEqual(blob[81:97], b"\x00" * 16)
        self.assertEqual(stats["eapol"], 2)

    def test_m3_sin_m2_no_genera_linea(self):
        c, cfg, state, stats = self._ctx()
        E.handle(c, frame(0x13ca, 2, AN, mic=MIC), cfg, state, stats)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM wifi_cred").fetchone()[0], 0)
        self.assertEqual(stats["msg3_sin_m2"], 1)

    def test_m2_m3_sin_m1(self):
        c, cfg, state, stats = self._ctx()
        m2 = frame(0x010a, 1, SN, mic=MIC, key_data=b"\x00" * 22, up=False)
        m3 = frame(0x13ca, 2, AN, mic=MIC)
        E.handle(c, m2, cfg, state, stats)
        E.handle(c, m3, cfg, state, stats)
        row = c.execute("SELECT * FROM wifi_cred WHERE kind='eapol'").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["line"].split("*")[8], "00")
        self.assertEqual(row["line"].split("*")[6], AN.hex())

    def test_fcs_se_recorta(self):
        c, cfg, state, stats = self._ctx()
        clean = frame(0x008a, 1, AN, key_data=E.KDE_PMKID + PMKID)
        dirty = frame(0x008a, 1, AN, key_data=E.KDE_PMKID + PMKID,
                      extra=b"\xde\xad\xbe\xef", fcs=True)
        E.handle(c, clean, cfg, state, stats)
        line_clean = c.execute("SELECT line FROM wifi_cred WHERE kind='pmkid'").fetchone()[0]
        E.handle(c, dirty, cfg, state, stats)
        line_dirty = c.execute("SELECT line FROM wifi_cred WHERE kind='pmkid'").fetchone()[0]
        self.assertEqual(line_clean, line_dirty)
        self.assertEqual(stats["fcs"], 1)

    def test_ssid_oculto_linea_null_y_cola(self):
        c, cfg, state, stats = self._ctx(ssid="")
        E.handle(c, frame(0x008a, 1, AN, key_data=E.KDE_PMKID + PMKID), cfg, state, stats)
        row = c.execute("SELECT line FROM wifi_cred WHERE kind='pmkid'").fetchone()
        self.assertIsNone(row["line"])
        self.assertEqual(stats["sin_essid"], 1)
        queued = c.execute("SELECT COUNT(*) FROM osint WHERE kind='bssid' AND value=?", (AP,)).fetchone()[0]
        self.assertEqual(queued, 1)


if __name__ == "__main__":
    unittest.main()
