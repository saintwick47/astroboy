# Archivo: test_export.py
# Ruta: tests/test_export.py
import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

from redosint import db
from redosint.config import Cfg
from redosint.modules import hashcat_export


PMKID = "WPA*01*" + "c" * 32 + "*AABBCCDDEEFF*112233445566*436f6f70***01"
EAPOL = ("WPA*02*" + "a" * 32 + "*AABBCCDDEEFF*112233445566*436f6f70*" +
         "b" * 64 + "*" + "00" * 100 + "*00")
# challenge 8 bytes (16 hex) + response 24 bytes (48 hex), como espera hashcat 5500
MSCHAP = "juan::::" + "d" * 16 + ":" + "e" * 48


class TestExport(unittest.TestCase):
    def _ctx(self):
        p = os.path.join(tempfile.mkdtemp(), "x.db")
        out = os.path.join(tempfile.mkdtemp(), "out")
        self.addCleanup(db.close, p)
        c = db.conn(p)
        rows = [
            ("pmkid", PMKID, 22000, 1, "c" * 32),
            ("eapol", EAPOL, 22000, 1, None),
            ("mschap", MSCHAP, 5500, 1, None),
            ("pmkid", PMKID, 22000, 1, "d" * 32),
            ("eapol", "WPA*02*short", 22000, 1, None),
            ("pmkid", PMKID, 22000, 2, "e" * 32),
        ]
        for kind, line, mode, run_id, pmkid in rows:
            c.execute("""INSERT INTO wifi_cred(kind,bssid,sta,pmkid,line,
                         hashcat_mode,run_id,hits,first_ts,last_ts)
                         VALUES(?,?,?,?,?,?,?,1,'t','t')""",
                      (kind, "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66",
                       pmkid, line, mode, run_id))
        c.commit()
        cfg = Cfg(db=p, out=out)
        return cfg, out

    def test_exporta_por_modo_y_dedupea(self):
        cfg, out = self._ctx()
        res = hashcat_export.export(cfg, run_id=1, out_dir=out)
        self.assertIn(22000, res["paths"])
        self.assertIn(5500, res["paths"])
        with open(res["paths"][22000]) as fh:
            lines = fh.read().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(any(line.startswith("WPA*01") for line in lines))
        self.assertTrue(any(line.startswith("WPA*02") for line in lines))
        with open(res["paths"][5500]) as fh:
            self.assertEqual(fh.read().splitlines(), [MSCHAP])
        self.assertEqual(res["discarded"][22000], 1)
        with open(res["paths"][22000]) as fh:
            self.assertNotIn("run 2", fh.read())

    def test_run_id_filtra(self):
        cfg, out = self._ctx()
        res = hashcat_export.export(cfg, run_id=2, out_dir=out)
        self.assertNotIn(5500, res["paths"])
        with open(res["paths"][22000]) as fh:
            self.assertEqual(fh.read().count("WPA*01"), 1)

    def test_validacion_5500(self):
        self.assertTrue(hashcat_export._valid_5500(MSCHAP))
        self.assertFalse(hashcat_export._valid_5500("juan::::" + "d" * 48 + ":" + "e" * 16))
        self.assertFalse(hashcat_export._valid_5500("juan::::" + "d" * 16))
        self.assertFalse(hashcat_export._valid_5500("juan::::" + "z" * 16 + ":" + "e" * 47))

    def test_crack_sin_hashcat(self):
        cfg, _out = self._ctx()
        with mock.patch("shutil.which", return_value=None), \
             contextlib.redirect_stdout(io.StringIO()) as buf:
            rc = hashcat_export.crack(cfg, run_id=1)
        self.assertEqual(rc, 1)
        self.assertIn("hashcat no esta instalado", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
