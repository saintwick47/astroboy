# Archivo: test_version.py
# Ruta: tests/test_version.py
import contextlib
import io
import os
import tomllib
import unittest

import redosint
from redosint import cli


class TestVersion(unittest.TestCase):
    def test_una_sola_fuente(self):
        self.assertEqual(cli.__version__, redosint.__version__)

    def test_version_en_el_parser(self):
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida), self.assertRaises(SystemExit):
            cli.build_parser().parse_args(["--version"])
        self.assertIn(redosint.__version__, salida.getvalue())

    def test_pyproject_coincide(self):
        raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(raiz, "pyproject.toml"), "rb") as fh:
            datos = tomllib.load(fh)
        self.assertEqual(datos["project"]["version"], redosint.__version__)


if __name__ == "__main__":
    unittest.main()
