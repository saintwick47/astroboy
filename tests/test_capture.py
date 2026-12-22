# Archivo: test_capture.py
# Ruta: tests/test_capture.py
import contextlib
import io
import os
import stat
import tempfile
import unittest
from unittest import mock

from scapy.all import Ether, IP, Raw, rdpcap
from scapy.layers.dot11 import Dot11, RadioTap
from scapy.layers.inet import UDP

from redosint import capture, db, evidence


def frames(n):
    return [Ether(src="02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff") /
            IP(dst="10.0.0.1") / UDP() / Raw(load=b"x" * 40) for _ in range(n)]


class TestSink(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _sink(self, **kw):
        sink = capture.Sink(7, "enp6s0", root=self.tmp.name, **kw)
        self.addCleanup(sink.close)
        return sink

    def test_archivo_0600(self):
        sink = self._sink()
        path, _ = sink.write(frames(1)[0])
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_write_descarta_sin_radiotap_en_127(self):
        sink = self._sink(linktype=capture.LINK_RADIOTAP)
        self.assertEqual(sink.write(Ether() / IP()), (None, None))
        self.assertEqual(sink.frames, 0)
        self.assertEqual(sink.descartes_linktype, 1)
        self.assertIsNone(sink.path)

    def test_write_acepta_radiotap_en_127(self):
        sink = self._sink(linktype=capture.LINK_RADIOTAP)
        path, frame = sink.write(RadioTap() / Dot11())
        self.assertIsNotNone(path)
        self.assertEqual(frame, 1)
        self.assertEqual(sink.frames, 1)

    def test_write_no_descarta_en_linktype_1(self):
        sink = self._sink()
        path, frame = sink.write(Ether() / IP())
        self.assertIsNotNone(path)
        self.assertEqual(frame, 1)
        self.assertEqual(sink.descartes_linktype, 0)

    def test_descarte_no_incrementa_frame_no(self):
        sink = self._sink(linktype=capture.LINK_RADIOTAP)
        sink.write(Ether() / IP())
        sink.write(Ether() / IP())
        self.assertEqual(sink.frames, 0)
        self.assertEqual(sink.frame_no, 0)
        self.assertEqual(sink.descartes_linktype, 2)

    def test_descarte_loguea_primero_y_cada_1000(self):
        sink = self._sink(linktype=capture.LINK_RADIOTAP)
        with self.assertLogs("redosint.capture", level="WARNING") as cm:
            for _ in range(1000):
                sink.write(Ether() / IP())
        self.assertEqual(len(cm.output), 2)
        self.assertIn("1 descartados", cm.output[0])
        self.assertIn("1000 descartados", cm.output[1])
        self.assertEqual(sink.descartes_linktype, 1000)

    def test_deshabilitado_no_escribe(self):
        sink = self._sink(enabled=False)
        self.assertEqual(sink.write(frames(1)[0]), (None, None))
        self.assertEqual(sink.frames, 0)

    def test_numera_desde_uno(self):
        sink = self._sink()
        primero = sink.write(frames(1)[0])
        segundo = sink.write(frames(1)[0])
        self.assertEqual(primero[1], 1)
        self.assertEqual(segundo[1], 2)
        self.assertEqual(primero[0], segundo[0])

    def test_el_archivo_tiene_los_frames(self):
        sink = self._sink()
        path, _ = sink.write(frames(1)[0])
        sink.write(frames(1)[0])
        sink.close()
        self.assertEqual(len(rdpcap(path)), 2)

    def test_rotacion_por_tamano(self):
        sink = self._sink(max_bytes=4096)
        path1, _ = sink.write(frames(1)[0])
        path2 = path1
        for _ in range(80):
            path2, numero = sink.write(frames(1)[0])
            if path2 != path1:
                break
        self.assertNotEqual(path1, path2)
        self.assertEqual(numero, 1)
        self.assertEqual(sink.files, 2)

    def test_rotacion_por_tiempo(self):
        sink = self._sink(rotate_seconds=5)
        path1, _ = sink.write(frames(1)[0])
        with mock.patch("redosint.capture.time.monotonic",
                        return_value=sink._opened_at + 60):
            path2, numero = sink.write(frames(1)[0])
        self.assertNotEqual(path1, path2)
        self.assertEqual(numero, 1)

    def test_devuelve_propiedad(self):
        with mock.patch("redosint.ownership.give_back") as give:
            sink = capture.Sink(7, "enp6s0", root=self.tmp.name)
            path, _ = sink.write(frames(1)[0])
            sink.close()
        vistos = [c.args[0] for c in give.call_args_list]
        self.assertIn(path, vistos)
        self.assertIn(self.tmp.name, vistos)

    def test_tag_separa_archivos_por_modulo(self):
        sink = capture.Sink(7, "enp6s0", root=self.tmp.name, tag="wifi")
        self.addCleanup(sink.close)
        path, _ = sink.write(frames(1)[0])
        self.assertIn("-wifi-", os.path.basename(path))

    def test_nombre_sanea_la_interfaz(self):
        sink = capture.Sink(1, "wl/an 0", root=self.tmp.name)
        self.addCleanup(sink.close)
        path, _ = sink.write(frames(1)[0])
        self.assertNotIn("/", os.path.basename(path))
        self.assertTrue(path.endswith(".pcap"))

    def test_error_de_escritura_no_corta(self):
        """Un fallo de disco suma error y avisa, pero no aborta la captura."""
        sink = self._sink()
        primero = sink.write(frames(1)[0])
        salida = io.StringIO()
        with self.assertLogs("redosint.capture", level="WARNING"), \
                contextlib.redirect_stdout(salida):
            with mock.patch.object(sink._writer, "write", side_effect=OSError):
                self.assertEqual(sink.write(frames(1)[0]), (None, None))
            sink.close()
        self.assertEqual(sink.errors, 1)
        self.assertIn("sin escribir", salida.getvalue())
        segundo = sink.write(frames(1)[0])
        self.assertIsNotNone(segundo[0])
        self.assertEqual(segundo[1], 1)
        self.assertNotEqual(segundo[0], primero[0])
        sink.errors = 0


class TestEvidence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "pcap")
        os.makedirs(self.root)
        self.cfg = type("Cfg", (), {"db": os.path.join(self.tmp.name, "x.db")})()
        self.path = os.path.join(self.root, "000001-0001-enp6s0.pcap")
        sink = capture.Sink(1, "enp6s0", root=self.root)
        for _ in range(3):
            sink.write(frames(1)[0])
        sink.close()
        c = db.conn(self.cfg.db)
        c.execute("INSERT INTO creds(proto,host,pcap_file,frame_no) VALUES(?,?,?,?)",
                  ("smb", "10.0.0.5", self.path, 2))
        c.execute("INSERT INTO wifi_cred(kind,bssid,pcap_file,frame_no) VALUES(?,?,?,?)",
                  ("pmkid", "02:00:00:00:00:02", self.path, 3))
        c.execute("INSERT INTO hosts(ip,pcap_file,frame_no) VALUES(?,?,?)",
                  ("10.0.0.5", self.path, 2))
        c.execute("INSERT INTO hosts(ip) VALUES('10.0.0.8')")
        c.execute("INSERT INTO creds(proto,host) VALUES(?,?)", ("http", "10.0.0.9"))
        c.commit()
        self.addCleanup(db.close, self.cfg.db)

    def test_abre_wireshark_en_el_frame(self):
        with mock.patch("redosint.evidence.subprocess.Popen") as popen:
            self.assertEqual(evidence.run(self.cfg, creds_id=1, root=self.root,
                                          tool="/usr/bin/wireshark"), 0)
        argv = popen.call_args.args[0]
        self.assertEqual(argv[0], "/usr/bin/wireshark")
        self.assertEqual(argv[argv.index("-g") + 1], "2")
        self.assertEqual(argv[argv.index("-r") + 1], os.path.realpath(self.path))

    def test_wifi_usa_su_tabla(self):
        with mock.patch("redosint.evidence.subprocess.Popen") as popen:
            evidence.run(self.cfg, wifi_id=1, root=self.root, tool="/usr/bin/wireshark")
        argv = popen.call_args.args[0]
        self.assertEqual(argv[argv.index("-g") + 1], "3")

    def test_host_usa_la_ip(self):
        with mock.patch("redosint.evidence.subprocess.Popen") as popen:
            evidence.run(self.cfg, host="10.0.0.5", root=self.root,
                         tool="/usr/bin/wireshark")
        argv = popen.call_args.args[0]
        self.assertEqual(argv[argv.index("-g") + 1], "2")

    def test_host_sin_pcap(self):
        with self.assertRaises(SystemExit):
            evidence.run(self.cfg, host="10.0.0.8", root=self.root)

    def test_host_inexistente(self):
        with self.assertRaises(SystemExit):
            evidence.run(self.cfg, host="10.0.0.99", root=self.root)

    def test_print_usa_tshark(self):
        with mock.patch("redosint.evidence.subprocess.call", return_value=0) as call:
            evidence.run(self.cfg, creds_id=1, show=True, root=self.root,
                         tool="/usr/bin/tshark")
        argv = call.call_args.args[0]
        self.assertIn("-Y", argv)
        self.assertIn("frame.number==2", argv)

    def test_sin_pcap(self):
        with self.assertRaises(SystemExit):
            evidence.run(self.cfg, creds_id=3, root=self.root)

    def test_archivo_fuera_de_la_raiz(self):
        c = db.conn(self.cfg.db)
        c.execute("INSERT INTO creds(proto,host,pcap_file,frame_no) VALUES(?,?,?,?)",
                  ("smb", "10.0.0.6", "/etc/hostname", 1))
        c.commit()
        with self.assertRaises(SystemExit):
            evidence.run(self.cfg, creds_id=4, root=self.root)

    def test_archivo_inexistente(self):
        c = db.conn(self.cfg.db)
        c.execute("INSERT INTO creds(proto,host,pcap_file,frame_no) VALUES(?,?,?,?)",
                  ("smb", "10.0.0.7", os.path.join(self.root, "no.pcap"), 1))
        c.commit()
        with self.assertRaises(SystemExit):
            evidence.run(self.cfg, creds_id=5, root=self.root)

    def test_id_no_numerico(self):
        with self.assertRaises(SystemExit):
            evidence.run(self.cfg, creds_id="abc", root=self.root)

    def test_id_inexistente(self):
        with self.assertRaises(SystemExit):
            evidence.run(self.cfg, creds_id=999, root=self.root)

    def test_exige_un_solo_tipo(self):
        with self.assertRaises(SystemExit):
            evidence.run(self.cfg, root=self.root)
        with self.assertRaises(SystemExit):
            evidence.run(self.cfg, creds_id=1, wifi_id=1, root=self.root)
        with self.assertRaises(SystemExit):
            evidence.run(self.cfg, creds_id=1, host="10.0.0.5", root=self.root)


if __name__ == "__main__":
    unittest.main()
