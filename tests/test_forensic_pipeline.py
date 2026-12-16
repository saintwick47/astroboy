# Archivo: test_forensic_pipeline.py
# Ruta: tests/test_forensic_pipeline.py
import hashlib
import json
import os
import tempfile
import unittest
import zipfile

from scapy.all import Ether, IP, Raw
from scapy.layers.inet import TCP

from redosint import capture, db, evidence_export
from redosint.config import Cfg
from redosint.modules import creds, report


class TestForensicPipeline(unittest.TestCase):
    def test_captura_reporte_export_evidencia(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = os.path.join(tmp.name, "pcap")
        cfg = Cfg(db=os.path.join(tmp.name, "x.db"),
                  out=os.path.join(tmp.name, "out"))
        self.addCleanup(db.close, cfg.db)
        sink = capture.Sink(777, "enp6s0", root=root, tag="creds")
        self.addCleanup(sink.close)
        c = db.conn(cfg.db)
        pkt = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") /
               IP(src="10.0.0.5", dst="10.0.0.9") /
               TCP(sport=40000, dport=21) /
               Raw(load=b"USER pepe\r\nPASS clave\r\n"))
        creds.handle(c, pkt, {}, {}, sink)
        c.commit()
        row = c.execute("SELECT id, pcap_file, frame_no FROM creds").fetchone()
        self.assertIsNotNone(row["pcap_file"])
        self.assertEqual(row["frame_no"], 1)
        sink.close()

        report.run(cfg, show_secrets=False, sign=True)
        with open(os.path.join(cfg.out, "informe.html")) as fh:
            html = fh.read()
        with open(os.path.join(cfg.out, "informe.json")) as fh:
            data = json.load(fh)
        self.assertIn("redosint evidence --creds", html)
        self.assertEqual(data["creds"][0]["evidence"],
                         f"redosint evidence --creds {row['id']}")
        with open(os.path.join(cfg.out, "manifest.sha256")) as fh:
            manifest = json.load(fh)
        with open(os.path.join(cfg.out, "informe.html"), "rb") as fh:
            self.assertEqual(manifest["files"]["informe.html"],
                             hashlib.sha256(fh.read()).hexdigest())

        out = evidence_export.export(cfg, run_id=777, out_dir=cfg.out, root=root)
        with zipfile.ZipFile(out) as zf:
            names = zf.namelist()
            em = json.loads(zf.read("manifest.json"))
        self.assertIn(os.path.basename(row["pcap_file"]), names)
        self.assertIn("manifest.json", names)
        entry = next(f for f in em["files"] if f["name"] == os.path.basename(row["pcap_file"]))
        with open(row["pcap_file"], "rb") as fh:
            self.assertEqual(entry["sha256"], hashlib.sha256(fh.read()).hexdigest())


if __name__ == "__main__":
    unittest.main()
