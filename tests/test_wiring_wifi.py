# Archivo: test_wiring_wifi.py
# Ruta: tests/test_wiring_wifi.py
import os
import tempfile
import unittest

from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt, RadioTap
from scapy.layers.eap import EAPOL

from redosint import capture, db
from redosint.config import Cfg
from redosint.modules import eapol, mschapv2, wifi_passive

AP = "02:00:00:00:00:0a"
STA = "02:00:00:00:00:0b"


def beacon(ssid=b"LabNet"):
    return (RadioTap() / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
                               addr2=AP, addr3=AP) /
            Dot11Beacon() / Dot11Elt(ID=0, info=ssid) / Dot11Elt(ID=48, info=b"\x01\x00"))


def m1_con_pmkid(pmkid=b"\x11" * 16):
    """M1 con KDE PMKID armado por offsets, como lo lee el parser."""
    kd = eapol.KDE_PMKID + pmkid
    raw = bytearray(eapol.OFF_KEYDATA)
    raw[0] = 2
    raw[1] = 3
    raw[4] = 2
    raw[5:7] = (0x0080).to_bytes(2, "big")
    raw[7:9] = (16).to_bytes(2, "big")
    raw[9:17] = (1).to_bytes(8, "big")
    raw[17:49] = b"\x22" * 32
    raw[97:99] = len(kd).to_bytes(2, "big")
    cuerpo = bytes(raw) + kd
    cuerpo = cuerpo[:2] + (len(cuerpo) - 4).to_bytes(2, "big") + cuerpo[4:]
    return (RadioTap() / Dot11(type=2, subtype=8, addr1=STA, addr2=AP, addr3=AP) /
            EAPOL(cuerpo))


class TestWiringWifi(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = Cfg()
        self.cfg.db = os.path.join(self.tmp.name, "x.db")
        self.sink = capture.Sink(1, "mon0", linktype=capture.LINK_RADIOTAP,
                                 root=os.path.join(self.tmp.name, "pcap"), tag="wifi")
        self.addCleanup(self.sink.close)
        self.addCleanup(db.close, self.cfg.db)
        self.c = db.conn(self.cfg.db)

    def test_beacon_guarda_evidencia(self):
        wifi_passive.handle(self.c, beacon(), self.sink)
        row = self.c.execute("SELECT pcap_file, frame_no FROM bssid").fetchone()
        self.assertEqual(row["frame_no"], 1)
        self.assertEqual(row["pcap_file"], self.sink.path)

    def test_eapol_guarda_evidencia_del_pmkid(self):
        eapol.handle(self.c, m1_con_pmkid(), self.cfg, {}, None, self.sink)
        row = self.c.execute(
            "SELECT pmkid, pcap_file, frame_no FROM wifi_cred").fetchone()
        self.assertEqual(row["pmkid"], "11" * 16)
        self.assertEqual(row["frame_no"], 1)
        self.assertEqual(row["pcap_file"], self.sink.path)

    def test_eapol_escribe_frame_sin_material(self):
        eapol.handle(self.c, beacon(), self.cfg, {}, None, self.sink)
        self.assertEqual(self.sink.frames, 1)
        self.assertIsNone(self.c.execute("SELECT 1 FROM wifi_cred").fetchone())

    def test_mschap_escribe_frame_sin_material(self):
        mschapv2.handle(self.c, beacon(), self.cfg, {}, None, self.sink)
        self.assertEqual(self.sink.frames, 1)

    def test_tag_separa_archivos(self):
        otro = capture.Sink(1, "mon0", linktype=capture.LINK_RADIOTAP, root=self.sink.root, tag="eapol")
        self.addCleanup(otro.close)
        otro.write(beacon())
        self.assertIn("eapol", os.path.basename(otro.path))
        self.assertIn("wifi", os.path.basename(self.sink.write(beacon())[0]))


if __name__ == "__main__":
    unittest.main()
