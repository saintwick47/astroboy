# Archivo: test_util_json.py
# Ruta: tests/test_util_json.py
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from redosint import util


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.p = os.path.join(self.tmp, "sub", "datos.json")


class TestRoundTrip(Base):
    def test_guarda_y_lee(self):
        util.save_json(self.p, {"a": 1, "b": [1, 2, 3]})
        self.assertEqual(util.load_json(self.p), {"a": 1, "b": [1, 2, 3]})

    def test_crea_el_directorio_si_no_existe(self):
        self.assertFalse(os.path.isdir(os.path.dirname(self.p)))
        util.save_json(self.p, {"x": 1})
        self.assertTrue(os.path.isfile(self.p))

    def test_no_deja_el_tmp(self):
        util.save_json(self.p, {"x": 1})
        self.assertEqual(os.listdir(os.path.dirname(self.p)), ["datos.json"])

    def test_sobrescribe_contenido_previo(self):
        util.save_json(self.p, {"x": 1})
        util.save_json(self.p, {"x": 2})
        self.assertEqual(util.load_json(self.p), {"x": 2})

    def test_load_default_si_no_existe(self):
        self.assertIsNone(util.load_json(self.p))
        self.assertEqual(util.load_json(self.p, default={}), {})

    def test_load_default_si_json_corrupto(self):
        os.makedirs(os.path.dirname(self.p))
        with open(self.p, "w") as fh:
            fh.write("{esto no es json")
        self.assertEqual(util.load_json(self.p, default="x"), "x")


class TestAtomicidad(Base):
    def test_fallo_a_mitad_de_escritura_no_corrompe_el_original(self):
        util.save_json(self.p, {"version": 1})

        real_dump = json.dump

        def dump_que_explota(obj, fh, **kw):
            fh.write('{"version": 2, "a_mita')
            raise OSError("disco lleno simulado")

        with mock.patch("redosint.util.json.dump", side_effect=dump_que_explota):
            with self.assertRaises(OSError):
                util.save_json(self.p, {"version": 2})

        # el archivo real nunca se toco: sigue teniendo la version vieja intacta
        self.assertEqual(util.load_json(self.p), {"version": 1})
        # y no quedo un .tmp corrupto colgado
        self.assertEqual(os.listdir(os.path.dirname(self.p)), ["datos.json"])

    def test_no_sobrescribe_si_fsync_falla(self):
        util.save_json(self.p, {"version": 1})
        with mock.patch("redosint.util.os.fsync", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                util.save_json(self.p, {"version": 2})
        self.assertEqual(util.load_json(self.p), {"version": 1})


if __name__ == "__main__":
    unittest.main()
