# Archivo: test_sweep.py
# Ruta: tests/test_sweep.py
import os
import re
import tempfile
import unittest
from unittest import mock

from redosint import db, sweep
from redosint.config import Cfg


class TestSweepCollect(unittest.TestCase):
    def _db(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "s.db")
        self.addCleanup(db.close, path)
        c = db.conn(path)
        c.execute("INSERT INTO hosts(ip,mac,hostname,os,first_seen,last_seen) "
                  "VALUES('192.168.1.10','aa:bb:cc:dd:ee:ff','coop-ap','linux',"
                  "'2026-01-01T00:00:00','2026-01-01T00:01:00')")
        c.execute("INSERT INTO bssid(bssid,ssid,hidden,channel,crypto,vendor,first_seen,last_seen) "
                  "VALUES('11:22:33:44:55:66','CooperativaWiFi',0,6,'WPA2/3','TP-Link',"
                  "'2026-01-01T00:00:00','2026-01-01T00:01:00')")
        c.execute("INSERT INTO clients(mac,vendor,first_seen,last_seen) "
                  "VALUES('aa:bb:cc:dd:ee:01','Intel','2026-01-01T00:00:00','2026-01-01T00:01:00')")
        c.execute("INSERT INTO probes(mac,ssid,first_ts,last_ts,hits) "
                  "VALUES('aa:bb:cc:dd:ee:01','CooperativaWiFi','t1','t2',3)")
        c.execute("INSERT INTO eap(identity,mac,ts) VALUES('juan@coop','aa:bb:cc:dd:ee:01','t1')")
        c.execute("INSERT INTO osint(kind,value,status,result,ts) "
                  "VALUES('ip','1.2.3.4','done',?,'t1')",
                  ('{"description": "COOPERATIVA DE INTERNET"}',))
        c.commit()
        return c

    def test_candidatos_por_match_y_provider(self):
        c = self._db()
        nodes = sweep.collect(c,
                              [re.compile("coop", re.I)],
                              [re.compile("COOPERATIVA", re.I)])
        by_kind = {n["kind"]: n for n in nodes}
        self.assertIn("host", by_kind)
        self.assertIn("ap", by_kind)
        self.assertIn("eap", by_kind)
        self.assertIn("osint", by_kind)
        self.assertTrue(by_kind["host"]["candidate"])
        self.assertTrue(by_kind["ap"]["candidate"])
        self.assertTrue(by_kind["eap"]["candidate"])
        self.assertTrue(by_kind["osint"]["candidate"])
        self.assertEqual(by_kind["osint"]["provider"], "COOPERATIVA DE INTERNET")

    def test_sin_patrones_solo_candidatos_por_rol(self):
        """Sin regex, solo gateway/cpe/ap son candidatos."""
        c = self._db()
        nodes = sweep.collect(c)
        self.assertTrue(nodes)
        for n in nodes:
            self.assertEqual(n["candidate"], n["role"] in sweep.FORCE_CANDIDATE,
                             f"{n['kind']} rol={n['role']}")
        by_kind = {n["kind"]: n for n in nodes}
        self.assertTrue(by_kind["ap"]["candidate"])
        self.assertFalse(by_kind["host"]["candidate"])
        self.assertFalse(by_kind["client"]["candidate"])

    def test_gateway_es_candidato_sin_patrones(self):
        c = self._db()
        c.execute("INSERT INTO hosts(ip,role,first_seen,last_seen) "
                  "VALUES('192.168.1.1','gateway','t1','t1')")
        c.commit()
        nodes = sweep.collect(c)
        gw = next(n for n in nodes if n["id"] == "192.168.1.1")
        self.assertTrue(gw["candidate"])
        self.assertEqual(nodes[0]["id"], "192.168.1.1")   # gateway primero

    def test_enricher_respeta_rate_rps(self):
        cfg = Cfg(rate_rps=0.42)
        enr = sweep._enricher(cfg, [re.compile("x")])
        nodes = [{"kind": "osint", "id": "1.2.3.4", "extra": {"kind": "ip"}}]
        calls = []

        def fake(_s, ip, rps=0.0, allow_http=True):
            calls.append((ip, rps, allow_http))
            return {"asn": 1, "description": "X"}

        with mock.patch("redosint.modules.osint.session"), \
             mock.patch("redosint.modules.osint.asn_of", side_effect=fake):
            enr(nodes)
        self.assertEqual(calls, [("1.2.3.4", 0.42, True)])

    def test_filtro_por_rol(self):
        c = self._db()
        nodes = sweep.collect(c, roles=["ap"])
        self.assertEqual([n["kind"] for n in nodes], ["ap"])


if __name__ == "__main__":
    unittest.main()
