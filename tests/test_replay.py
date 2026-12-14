# Archivo: test_replay.py
# Ruta: tests/test_replay.py
import os
import tempfile
import unittest

from scapy.all import Dot11, EAPOL, LLC, RadioTap, Raw, SNAP, wrpcap

from redosint import db, replay
from redosint.config import Cfg

AP = "aa:bb:cc:dd:ee:ff"
STA = "11:22:33:44:55:66"


def m1_pmkid():
    pmkid = bytes.fromhex("00112233445566778899aabbccddeeff")
    kd = b"\xdd\x14\x00\x0f\xac\x04" + pmkid
    body = (b"\x02" + (0x008a).to_bytes(2, "big") + (16).to_bytes(2, "big") +
            (1).to_bytes(8, "big") + b"A" * 32 + b"\x00" * 16 + b"\x00" * 8 +
            b"\x00" * 8 + b"\x00" * 16 + len(kd).to_bytes(2, "big") + kd)
    payload = b"\x02\x03" + len(body).to_bytes(2, "big") + body
    return (RadioTap() / Dot11(type=2, subtype=0, addr1=STA, addr2=AP, addr3=AP) /
            LLC() / SNAP(code=0x888e) / Raw(payload))


class TestReplay(unittest.TestCase):
    def test_replay_pcap_con_ssid(self):
        tmp = tempfile.mkdtemp()
        pcap = os.path.join(tmp, "lab.pcap")
        wrpcap(pcap, [m1_pmkid()])
        path = os.path.join(tmp, "x.db")
        self.addCleanup(db.close, path)
        cfg = Cfg(db=path, profile="ghost")
        self.assertEqual(replay.run(cfg, pcap, "LabNet"), 0)
        c = db.conn(path)
        row = c.execute("SELECT line FROM wifi_cred WHERE kind='pmkid'").fetchone()
        self.assertIsNotNone(row)
        self.assertTrue(row["line"].startswith("WPA*01*"))
        self.assertTrue(row["line"].endswith("*4c61624e6574***01"))
        self.assertEqual(c.execute("SELECT ssid FROM bssid WHERE bssid=?", (AP,)).fetchone()[0],
                         "LabNet")


if __name__ == "__main__":
    unittest.main()
