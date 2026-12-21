# Archivo: test_auditar.py
# Ruta: tests/test_auditar.py
import os
import tempfile
import unittest
from unittest import mock

from redosint import cli, crypto, db, objetivos


class TestAuditar(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = os.path.join(self.tmp.name, "x.db")
        self.addCleanup(crypto.set_db, None)
        self.addCleanup(crypto.reset)
        crypto.reset()
        c = db.conn(self.db)
        objetivos.encolar(c, "10.0.0.9", 1)
        c.commit()
        db.close(self.db)

    def _estado(self):
        c = db.conn(self.db)
        try:
            return objetivos.resumen(c)
        finally:
            db.close(self.db)

    def test_auditar_parkea_error_de_entorno(self):
        with mock.patch("redosint.modules.cpe.run",
                        side_effect=SystemExit("no existe la interfaz wlan0")):
            cli._main(["auditar", "--db", self.db, "--profile", "shadow"])
        self.assertEqual(self._estado(), {"error": 1})

    def test_auditar_marca_hecho(self):
        with mock.patch("redosint.modules.cpe.run", return_value=None):
            cli._main(["auditar", "--db", self.db, "--profile", "shadow"])
        self.assertEqual(self._estado(), {"hecho": 1})


if __name__ == "__main__":
    unittest.main()
