# Archivo: test_cpe.py
# Ruta: tests/test_cpe.py
import os
import tempfile
import unittest
from unittest import mock

from redosint import db
from redosint.config import Cfg, UA_POOL
from redosint.modules import cpe


class TestCpe(unittest.TestCase):
    def test_ua_no_fija(self):
        s = cpe._session()
        self.assertIn(s.headers["User-Agent"], UA_POOL)

    def test_fingerprint_una_sola_ruta(self):
        r = mock.MagicMock(status_code=200, text="<title>Router Login</title>",
                           headers={"Content-Type": "text/html", "Server": "X"})
        with mock.patch("redosint.modules.cpe._get", return_value=r) as get:
            model, url, ok = cpe._fingerprint(mock.MagicMock(), "http://192.168.1.1")
        self.assertTrue(ok)
        self.assertEqual(url, "http://192.168.1.1/")
        self.assertEqual(get.call_count, 1)

    def test_ghost_arp_rechaza_http(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "c.db")
        cfg = Cfg(db=path, profile="ghost-arp")
        with self.assertRaises(SystemExit):
            cpe.run(cfg, host="192.168.1.1")

    def test_run_no_prueba_defaults_por_defecto(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "c.db")
        self.addCleanup(db.close, path)
        cfg = Cfg(db=path, profile="shadow")
        s = mock.MagicMock()
        with mock.patch("redosint.modules.cpe._session", return_value=s), \
             mock.patch("redosint.modules.cpe._fingerprint",
                        return_value=("Model", "http://192.168.1.1/", True)), \
             mock.patch("redosint.modules.cpe._try_login") as login, \
             mock.patch("redosint.modules.cpe.db.finding_once"):
            self.assertEqual(cpe.run(cfg, host="192.168.1.1"), 0)
        login.assert_not_called()


if __name__ == "__main__":
    unittest.main()
