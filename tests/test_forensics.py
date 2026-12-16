# Archivo: test_forensics.py
# Ruta: tests/test_forensics.py
import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile

from redosint import crypto, db, evidence_export, sweep
from redosint.cli import build_parser
from redosint.config import Cfg
from redosint.modules import report


class TestForensics(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "pcap")
        os.makedirs(self.root)
        self.cfg = Cfg(db=os.path.join(self.tmp.name, "x.db"),
                       out=os.path.join(self.tmp.name, "out"))
        self.c = db.conn(self.cfg.db)
        self.addCleanup(db.close, self.cfg.db)

    def _pcap(self, name, data=b"pcap"):
        path = os.path.join(self.root, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_reporte_con_evidencia_y_manifiesto(self):
        pcap = self._pcap("000001-0001-enp6s0.pcap", b"abc")
        self.c.execute("INSERT INTO creds(proto,host,username,password,pcap_file,frame_no) "
                       "VALUES('ftp','10.0.0.5',?,?,?,1)",
                       (crypto.enc("juan"), crypto.enc("S3cr3t!"), pcap))
        self.c.execute("INSERT INTO hosts(ip,pcap_file,frame_no) VALUES(?,?,?)",
                       ("10.0.0.5", pcap, 2))
        self.c.execute("INSERT INTO wifi_cred(kind,bssid,pcap_file,frame_no) "
                       "VALUES('pmkid','aa:bb:cc:dd:ee:ff',?,3)", (pcap,))
        self.c.commit()
        report.run(self.cfg, show_secrets=False, sign=True)
        with open(os.path.join(self.cfg.out, "informe.html")) as fh:
            html = fh.read()
        with open(os.path.join(self.cfg.out, "informe.json")) as fh:
            data = json.load(fh)
        self.assertIn("redosint evidence --creds 1", html)
        self.assertIn("redosint evidence --host 10.0.0.5", html)
        self.assertIn("redosint evidence --wifi 1", html)
        self.assertEqual(data["creds"][0]["evidence"], "redosint evidence --creds 1")
        self.assertEqual(data["hosts"][0]["evidence"], "redosint evidence --host 10.0.0.5")
        self.assertEqual(data["wifi_cred"][0]["evidence"], "redosint evidence --wifi 1")
        with open(os.path.join(self.cfg.out, "manifest.sha256")) as fh:
            manifest = json.load(fh)
        with open(os.path.join(self.cfg.out, "informe.html"), "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(manifest["files"]["informe.html"], digest)

    def test_creds_list_json_enmascara(self):
        self.c.execute("INSERT INTO creds(proto,host,username,password,pcap_file,frame_no) "
                       "VALUES('ftp','10.0.0.5',?,?,?,1)",
                       (crypto.enc("juan"), crypto.enc("S3cr3t!"), self._pcap("a.pcap")))
        self.c.commit()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            sweep.creds_view(self.cfg, as_json=True)
        data = json.loads(buf.getvalue())
        self.assertEqual(data[0]["secret"], "******")
        self.assertIn("evidence", data[0])
        with contextlib.redirect_stdout(io.StringIO()):
            sweep.creds_view(self.cfg, show_secrets=True, as_json=True)

    def test_cli_nuevos_comandos(self):
        p = build_parser()
        self.assertTrue(p.parse_args(["report", "--sign"]).sign)
        self.assertTrue(p.parse_args(["creds-list", "--json"]).json)
        self.assertEqual(p.parse_args(["db-vacuum"]).cmd, "db-vacuum")
        self.assertEqual(p.parse_args(["export-evidence", "--run", "3"]).run, 3)

    def test_db_vacuum(self):
        self.c.execute("INSERT INTO findings(severity,title,detail,ts) VALUES('x','t','d','now')")
        self.c.commit()
        self.assertEqual(db.vacuum(self.cfg.db), "ok")

    def test_export_evidence_por_run(self):
        a = self._pcap("000001-0001-lan-enp6s0.pcap", b"one")
        b = self._pcap("000002-0001-lan-enp6s0.pcap", b"two")
        outside = os.path.join(self.tmp.name, "000001-0001-outside.pcap")
        with open(outside, "wb") as fh:
            fh.write(b"bad")
        self.c.execute("INSERT INTO creds(proto,host,pcap_file,frame_no) VALUES('ftp','a',?,1)", (a,))
        self.c.execute("INSERT INTO hosts(ip,pcap_file,frame_no) VALUES('b',?,1)", (b,))
        self.c.execute("INSERT INTO creds(proto,host,pcap_file,frame_no) VALUES('ftp','c',?,1)", (outside,))
        self.c.commit()
        out = evidence_export.export(self.cfg, run_id=1, out_dir=self.cfg.out, root=self.root)
        with zipfile.ZipFile(out) as zf:
            names = zf.namelist()
            manifest = json.loads(zf.read("manifest.json"))
        self.assertIn("000001-0001-lan-enp6s0.pcap", names)
        self.assertNotIn("000002-0001-lan-enp6s0.pcap", names)
        self.assertEqual(manifest["files"][0]["sha256"],
                         hashlib.sha256(b"one").hexdigest())
        self.assertEqual(len(manifest["rejected"]), 1)


if __name__ == "__main__":
    unittest.main()
