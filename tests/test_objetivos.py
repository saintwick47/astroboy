# Archivo: test_objetivos.py
# Ruta: tests/test_objetivos.py
import os
import tempfile
import unittest

from redosint import db, objetivos


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = type("Cfg", (), {"db": os.path.join(self.tmp.name, "x.db")})()
        self.c = db.conn(self.cfg.db)
        self.addCleanup(db.close, self.cfg.db)


class TestCola(Base):
    def test_encola_pendiente(self):
        objetivos.encolar(self.c, "10.0.0.1", 10)
        self.assertEqual(objetivos.pendientes(self.c, 5), ["10.0.0.1"])

    def test_no_duplica_y_actualiza_score(self):
        objetivos.encolar(self.c, "10.0.0.1", 10)
        objetivos.encolar(self.c, "10.0.0.1", 90)
        self.assertEqual(self.c.execute(
            "SELECT COUNT(*) FROM objetivo").fetchone()[0], 1)
        self.assertEqual(self.c.execute(
            "SELECT score FROM objetivo").fetchone()[0], 90)

    def test_ordena_por_score(self):
        objetivos.encolar(self.c, "10.0.0.1", 10)
        objetivos.encolar(self.c, "10.0.0.2", 90)
        self.assertEqual(objetivos.pendientes(self.c, 5),
                         ["10.0.0.2", "10.0.0.1"])

    def test_tope(self):
        for i in range(5):
            objetivos.encolar(self.c, f"10.0.0.{i}", i)
        self.assertEqual(len(objetivos.pendientes(self.c, 2)), 2)

    def test_fallo_dos_veces_sale_de_la_cola(self):
        objetivos.encolar(self.c, "10.0.0.1", 10)
        objetivos.marcar(self.c, "10.0.0.1", "fallo")
        self.assertEqual(objetivos.pendientes(self.c, 5), ["10.0.0.1"])
        objetivos.marcar(self.c, "10.0.0.1", "fallo")
        self.assertEqual(objetivos.pendientes(self.c, 5), [])
        self.assertEqual(objetivos.resumen(self.c), {"fallo": 1})

    def test_hecho_sale_de_la_cola(self):
        objetivos.encolar(self.c, "10.0.0.1", 10)
        objetivos.marcar(self.c, "10.0.0.1", "hecho")
        self.assertEqual(objetivos.pendientes(self.c, 5), [])
        self.assertEqual(objetivos.resumen(self.c), {"hecho": 1})

    def test_encolar_no_revive_un_hecho(self):
        objetivos.encolar(self.c, "10.0.0.1", 10)
        objetivos.marcar(self.c, "10.0.0.1", "hecho")
        objetivos.encolar(self.c, "10.0.0.1", 50)
        self.assertEqual(objetivos.pendientes(self.c, 5), [])

    def test_error_no_consume_intentos(self):
        objetivos.encolar(self.c, "10.0.0.1", 10)
        for _ in range(5):
            objetivos.marcar(self.c, "10.0.0.1", "error")
        self.assertEqual(objetivos.pendientes(self.c, 5), [])
        self.assertEqual(objetivos.resumen(self.c), {"error": 1})

    def test_reintentar_devuelve_a_la_cola(self):
        objetivos.encolar(self.c, "10.0.0.1", 10)
        objetivos.marcar(self.c, "10.0.0.1", "error")
        self.assertEqual(objetivos.reintentar(self.c), 1)
        self.assertEqual(objetivos.pendientes(self.c, 5), ["10.0.0.1"])
        self.assertEqual(self.c.execute(
            "SELECT intentos FROM objetivo").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
