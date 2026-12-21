# Archivo: test_rdap.py
# Ruta: tests/test_rdap.py
import os
import tempfile
import unittest
from unittest import mock

from redosint import db
from redosint.modules import rdap


class Respuesta:
    status_code = 200

    def __init__(self, dato):
        self._dato = dato

    def json(self):
        return self._dato


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg = type("Cfg", (), {
            "db": os.path.join(self.tmp.name, "x.db"), "profile": "shadow",
            "no_third_party": False, "rate_rps": 0})()
        self.c = db.conn(self.cfg.db)
        self.addCleanup(db.close, self.cfg.db)
        self.s = mock.Mock()
        self.s.get.return_value = Respuesta({"handle": "BR-ACME",
                                             "entities": []})
        parche = mock.patch.object(rdap.osint, "session", return_value=self.s)
        parche.start()
        self.addCleanup(parche.stop)
        parche = mock.patch.object(rdap.time, "sleep")
        parche.start()
        self.addCleanup(parche.stop)

    def _host(self, ip, role="host"):
        self.c.execute("INSERT INTO hosts(ip,role,last_seen) VALUES(?,?,datetime('now'))",
                       (ip, role))
        self.c.commit()


class TestGate(Base):
    def test_ghost_corta(self):
        self.cfg.profile = "ghost"
        with self.assertRaises(SystemExit):
            rdap.run(self.cfg)


class TestCorrida(Base):
    def test_consulta_y_guarda(self):
        self._host("200.3.14.7")
        rdap.run(self.cfg)
        self.assertEqual(self.s.get.call_count, 1)
        c = db.conn(self.cfg.db)
        fila = c.execute("SELECT handle FROM rdap").fetchone()
        self.assertEqual(fila["handle"], "BR-ACME")

    def test_un_bloque_una_consulta(self):
        self._host("200.3.14.7")
        self._host("200.3.14.8")
        self._host("200.3.14.9")
        rdap.run(self.cfg)
        self.assertEqual(self.s.get.call_count, 1)

    def test_cache_evita_repetir(self):
        self._host("200.3.14.7")
        rdap.run(self.cfg)
        rdap.run(self.cfg)
        self.assertEqual(self.s.get.call_count, 1)

    def test_presupuesto(self):
        for i in range(1, 6):
            self._host(f"200.3.{i}.7")
        rdap.run(self.cfg, max_objetivos=2)
        self.assertEqual(self.s.get.call_count, 2)

    def test_gateway_primero(self):
        self._host("200.3.9.7", role="host")
        self._host("200.3.8.1", role="gateway")
        rdap.run(self.cfg, max_objetivos=1)
        self.assertIn("200.3.8.0/24", self.s.get.call_args.args[0])

    def test_no_third_party_no_consulta(self):
        self.cfg.no_third_party = True
        self._host("200.3.14.7")
        rdap.run(self.cfg)
        self.assertEqual(self.s.get.call_count, 0)

    def test_fallo_no_corta(self):
        self._host("200.3.14.7")
        self._host("200.3.15.7")
        self.s.get.side_effect = [OSError("boom"),
                                  Respuesta({"handle": "BR-OTRO"})]
        rdap.run(self.cfg)
        c = db.conn(self.cfg.db)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM rdap").fetchone()[0], 1)


class TestScore(Base):
    def test_rol_pesa_mas_que_credenciales(self):
        self.assertGreater(rdap.puntaje("gateway", 0), rdap.puntaje("host", 4))

    def test_credenciales_suben(self):
        self.assertGreater(rdap.puntaje("host", 2), rdap.puntaje("host", 0))

    def test_credenciales_tienen_techo(self):
        self.assertEqual(rdap.puntaje("host", 50), rdap.puntaje("host", 5))

    def test_ordena_por_score(self):
        self._host("200.3.9.7")
        self._host("200.3.10.7")
        self.c.execute("INSERT INTO creds(proto,host) VALUES('ftp','200.3.10.7')")
        self.c.commit()
        rdap.run(self.cfg, max_objetivos=1)
        self.assertIn("200.3.10.0/24", self.s.get.call_args.args[0])

    def test_elige_el_mejor_del_bloque(self):
        self._host("200.3.11.7")
        self._host("200.3.11.1", role="gateway")
        rdap.run(self.cfg, max_objetivos=1)
        self.assertTrue(self.s.get.call_args.args[0].endswith(
            "/200.3.11.0/24"))
        c = db.conn(self.cfg.db)
        self.assertEqual(c.execute(
            "SELECT COUNT(*) FROM rdap").fetchone()[0], 1)


class TestMuestra(Base):
    def test_una_sola_por_bloque_con_muestra_uno(self):
        self._host("200.3.12.7")
        self._host("200.3.12.8")
        rdap.run(self.cfg, max_objetivos=5, muestra=1)
        self.assertEqual(self.s.get.call_count, 1)

    def test_una_consulta_por_bloque_aunque_haya_muestra(self):
        for i in (7, 8, 9):
            self._host(f"200.3.13.{i}")
        rdap.run(self.cfg, max_objetivos=5, muestra=3)
        self.assertEqual(self.s.get.call_count, 1)

    def test_muestra_acota_la_lista(self):
        for i in (7, 8, 9, 10):
            self._host(f"200.3.14.{i}")
        lista = rdap.objetivos(self.c, 10, 2)
        self.assertEqual(len(lista), 2)

    def test_respeta_el_rate(self):
        self.cfg.rate_rps = 2
        self._host("200.3.16.7")
        rdap.run(self.cfg)
        rdap.time.sleep.assert_called_once_with(0.5)


if __name__ == "__main__":
    unittest.main()
