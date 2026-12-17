# Archivo: test_cli_gate.py
# Ruta: tests/test_cli_gate.py
import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock

from redosint import cli, crypto


class TestGate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(crypto.set_db, None)
        self.addCleanup(crypto.reset)
        crypto.reset()
        self.db = os.path.join(self.tmp.name, "x.db")
        crypto.set_db(self.db)
        patcher = mock.patch.dict(os.environ, {crypto.ENV: ""})
        patcher.start()
        self.addCleanup(patcher.stop)
        crypto.set_passphrase("secreta")

    def test_status_sin_passphrase_corta(self):
        with mock.patch("sys.stdin", io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli._main(["status", "--db", self.db])
        self.assertIn("protegida con passphrase", str(ctx.exception))

    def test_status_con_passphrase_pasa(self):
        salida = io.StringIO()
        with mock.patch.dict(os.environ, {crypto.ENV: "secreta"}):
            with contextlib.redirect_stdout(salida):
                cli._main(["status", "--db", self.db])
        self.assertIn("db:", salida.getvalue())

    def test_passphrase_por_descriptor(self):
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        os.write(w, b"secreta\n")
        os.close(w)
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            cli._main(["--passphrase-fd", str(r), "status", "--db", self.db])
        self.assertIn("db:", salida.getvalue())

    def test_rutas_relativas_se_absolutizan(self):
        a = cli.build_parser().parse_args(["status", "--db", "rel/x.db"])
        cli._absolutas(a)
        self.assertTrue(os.path.isabs(a.db))


if __name__ == "__main__":
    unittest.main()
