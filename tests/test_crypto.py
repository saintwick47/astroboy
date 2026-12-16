# Archivo: test_crypto.py
# Ruta: tests/test_crypto.py
import io
import os
import stat
import tempfile
import unittest
from unittest import mock

from redosint import crypto


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(crypto.set_db, None)
        self.addCleanup(crypto.reset)
        crypto.reset()
        crypto.set_db(os.path.join(self.tmp.name, "x.db"))
        patcher = mock.patch.dict(os.environ, {crypto.ENV: ""})
        patcher.start()
        self.addCleanup(patcher.stop)

    @property
    def keyfile(self):
        return os.path.join(self.tmp.name, "key.bin")

    def _leer(self):
        with open(self.keyfile, "rb") as fh:
            return fh.read()


class TestFormato(Base):
    def test_crea_v1_sin_passphrase(self):
        crypto.enc("x")
        self.assertEqual(len(self._leer()), 44)
        self.assertFalse(self._leer().startswith(crypto.MAGIC))

    def test_permisos_0600(self):
        crypto.enc("x")
        modo = stat.S_IMODE(os.stat(self.keyfile).st_mode)
        self.assertEqual(modo, 0o600)

    def test_clave_junto_a_la_db(self):
        crypto.enc("x")
        self.assertTrue(os.path.exists(self.keyfile))

    def test_archivo_corrupto(self):
        with open(self.keyfile, "wb") as fh:
            fh.write(b"basura")
        with self.assertRaises(SystemExit) as ctx:
            crypto.enc("x")
        self.assertIn("no es una clave", str(ctx.exception))

    def test_v2_truncada(self):
        with open(self.keyfile, "wb") as fh:
            fh.write(crypto.MAGIC + b"\x02\x01")
        with self.assertRaises(SystemExit) as ctx:
            crypto.enc("x")
        self.assertIn("truncada", str(ctx.exception))


class TestCifrado(Base):
    def test_ida_y_vuelta(self):
        self.assertEqual(crypto.dec(crypto.enc("secreto")), "secreto")

    def test_huella_estable(self):
        uno = crypto.fp("a", "b")
        crypto.reset()
        self.assertEqual(crypto.fp("a", "b"), uno)

    def test_dec_roto_da_bad_key(self):
        self.assertEqual(crypto.dec("gAAAAArotisimo"), crypto.BAD_KEY)


class TestPassphrase(Base):
    def test_migra_y_conserva_clave_y_ciphertext(self):
        cifrado = crypto.enc("secreto")
        kid = crypto.key_id()
        crypto.set_passphrase("secreta")
        self.assertTrue(self._leer().startswith(crypto.MAGIC))
        crypto._load("secreta")
        self.assertEqual(crypto.key_id(), kid)
        self.assertEqual(crypto.dec(cifrado), "secreto")

    def test_incorrecta(self):
        crypto.set_passphrase("secreta")
        with self.assertRaises(SystemExit) as ctx:
            crypto._load("mala")
        self.assertIn("incorrecta", str(ctx.exception))

    def test_sin_fuente_avisa(self):
        crypto.set_passphrase("secreta")
        with mock.patch("sys.stdin", io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                crypto._load()
        self.assertIn("passphrase-fd", str(ctx.exception))

    def test_env_abre(self):
        cifrado = crypto.enc("secreto")
        crypto.set_passphrase("secreta")
        with mock.patch.dict(os.environ, {crypto.ENV: "secreta"}):
            self.assertEqual(crypto.dec(cifrado), "secreto")

    def test_getpass_abre(self):
        cifrado = crypto.enc("secreto")
        crypto.set_passphrase("secreta")
        with mock.patch("sys.stdin", io.StringIO()) as stdin:
            stdin.isatty = lambda: True
            with mock.patch("getpass.getpass", return_value="secreta"):
                self.assertEqual(crypto.dec(cifrado), "secreto")

    def test_clear_vuelve_a_v1(self):
        cifrado = crypto.enc("secreto")
        crypto.set_passphrase("secreta")
        crypto._load("secreta")
        crypto.clear_passphrase()
        self.assertEqual(len(self._leer()), 44)
        self.assertEqual(crypto.dec(cifrado), "secreto")

    def test_passphrase_vacia(self):
        with self.assertRaises(SystemExit):
            crypto.set_passphrase("")


if __name__ == "__main__":
    unittest.main()
