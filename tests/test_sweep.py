import os
import re
import tempfile
import unittest

from redosint import db, sweep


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

    def test_sin_patrones_no_hay_candidatos(self):
        c = self._db()
        nodes = sweep.collect(c)
        self.assertTrue(nodes)
        self.assertFalse(any(n["candidate"] for n in nodes))


if __name__ == "__main__":
    unittest.main()
