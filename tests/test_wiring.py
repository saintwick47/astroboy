# Archivo: test_wiring.py
# Ruta: tests/test_wiring.py
import os
import tempfile
import unittest
from unittest import mock

from scapy.all import ARP, Ether, IP, Raw, rdpcap
from scapy.layers.inet import TCP

from redosint import capture, db
from redosint.config import Cfg
from redosint.modules import creds, lan_passive

ETH = dict(src="02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff")


class TestWiring(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = Cfg()
        self.cfg.db = os.path.join(self.tmp.name, "x.db")
        self.sink = capture.Sink(1, "enp6s0", root=os.path.join(self.tmp.name, "pcap"))
        self.addCleanup(self.sink.close)
        self.addCleanup(db.close, self.cfg.db)
        self.c = db.conn(self.cfg.db)

    def test_lan_escribe_frame_que_no_parsea(self):
        pkt = Ether(**ETH) / IP(src="10.0.0.5") / TCP() / Raw(load=b"hola")
        lan_passive.handle(self.c, pkt, None, self.sink)
        self.assertEqual(self.sink.frames, 1)
        self.assertEqual(len(rdpcap(self.sink.path)), 1)

    def test_lan_registra_arp_y_guarda_frame(self):
        pkt = Ether(**ETH) / ARP(op=1, psrc="10.0.0.5", hwsrc="02:00:00:00:00:01",
                                 pdst="10.0.0.1")
        lan_passive.handle(self.c, pkt, None, self.sink)
        self.assertIsNotNone(self.c.execute(
            "SELECT 1 FROM hosts WHERE ip='10.0.0.5'").fetchone())

    def test_creds_guarda_evidencia(self):
        pkt = (Ether(**ETH) / IP(src="10.0.0.5", dst="10.0.0.9") / TCP(sport=40000,
               dport=21) / Raw(load=b"USER pepe\r\nPASS clave\r\n"))
        creds.handle(self.c, pkt, {}, {}, self.sink)
        row = self.c.execute(
            "SELECT pcap_file, frame_no FROM creds WHERE host='10.0.0.9'").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["frame_no"], 1)
        self.assertEqual(row["pcap_file"], self.sink.path)

    def test_creds_escribe_frame_sin_credenciales(self):
        pkt = (Ether(**ETH) / IP(src="10.0.0.5", dst="10.0.0.9") / TCP(sport=40000,
               dport=21) / Raw(load=b"220 listo\r\n"))
        creds.handle(self.c, pkt, {}, {}, self.sink)
        self.assertEqual(self.sink.frames, 1)

    def test_sin_sink_no_rompe(self):
        pkt = (Ether(**ETH) / IP(src="10.0.0.5", dst="10.0.0.9") / TCP(sport=40000,
               dport=21) / Raw(load=b"USER a\r\nPASS b\r\n"))
        creds.handle(self.c, pkt, {}, {}, None)
        row = self.c.execute("SELECT pcap_file FROM creds").fetchone()
        self.assertIsNone(row["pcap_file"])

class TestPoisonSink(unittest.TestCase):
    def test_escribe_en_el_sink(self):
        from scapy.all import Ether, IP, Raw, UDP
        from redosint.modules import poison

        with tempfile.TemporaryDirectory() as tmp:
            cfg = type("Cfg", (), {"db": os.path.join(tmp, "x.db"),
                                   "iface": "enp6s0", "mon": "mon0",
                                   "profile": "shadow", "pcap": True})()
            sink = mock.Mock()
            capturado = {}

            def falso(**kw):
                capturado.update(kw)
                return mock.Mock()

            with mock.patch("redosint.modules.poison.iface_ipv4",
                            return_value="192.168.1.10"),                  mock.patch("redosint.modules.poison.iface_mac",
                            return_value="02:00:00:00:00:01"),                  mock.patch("redosint.modules.poison.AsyncSniffer",
                            side_effect=falso):
                poison.start(cfg, {"v": False}, sink)

            capturado["prn"](Ether() / IP(dst="10.0.0.1") / UDP() /
                             Raw(load=b"x"))
        sink.write.assert_called_once()


if __name__ == "__main__":
    unittest.main()
