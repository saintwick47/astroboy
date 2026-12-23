# Archivo: test_neighbors.py
# Ruta: tests/test_neighbors.py
import os
import tempfile
import unittest
from unittest import mock

from redosint import db
from redosint.modules import lan_passive


PROC_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.101.1    0x1         0x2         e0:e8:e6:55:4d:72     *        enp6s0
192.168.101.9    0x1         0x0         00:00:00:00:00:00     *        enp6s0
192.168.101.8    0x1         0x2         aa:bb:cc:dd:ee:08     *        enp6s0
"""

IP4 = """192.168.101.1 lladdr e0:e8:e6:55:4d:72 REACHABLE
192.168.101.3 lladdr fc:19:99:5a:a1:57 STALE
192.168.101.99 FAILED
"""

IP6 = """fe80::e2e8:e6ff:fe55:4d72 lladdr e0:e8:e6:55:4d:72 router STALE
fe80::1 lladdr 00:00:00:00:00:00 router FAILED
"""


class TestNeighbors(unittest.TestCase):
    def _db(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "n.db")
        self.addCleanup(db.close, path)
        return db.conn(path)

    def _seed(self, c, gw="192.168.101.1"):
        def fake_run(cmd):
            return (0, IP4 if cmd[1] == "-4" else IP6, "")

        with mock.patch("redosint.modules.lan_passive._read_proc_arp",
                        return_value=PROC_ARP), \
             mock.patch("redosint.modules.lan_passive.iface_ipv4",
                        return_value="192.168.101.4"), \
             mock.patch("redosint.modules.lan_passive.util_run",
                        side_effect=fake_run):
            return lan_passive._seed_neighbors(c, "enp6s0", gw)

    def test_carga_ipv4_gateway_y_host_sin_ipv6(self):
        c = self._db()
        creados, enriquecidos = self._seed(c)
        rows = {r["ip"]: r for r in c.execute("SELECT ip,mac,role FROM hosts")}
        self.assertEqual(rows["192.168.101.1"]["role"], "gateway")
        self.assertIn("192.168.101.3", rows)
        self.assertIn("192.168.101.8", rows)
        self.assertNotIn("192.168.101.9", rows)
        self.assertFalse(any(":" in ip for ip in rows))
        self.assertEqual(creados, 3)
        self.assertGreaterEqual(enriquecidos, 1)

    def test_propia_no_se_inserta(self):
        c = self._db()
        self._seed(c)
        self.assertIsNone(c.execute("SELECT 1 FROM hosts WHERE ip='192.168.101.4'").fetchone())

    def test_parse_ignora_incompletos(self):
        self.assertNotIn("192.168.101.9",
                         [ip for ip, _ in lan_passive._parse_proc_arp(PROC_ARP, "enp6s0")])
        self.assertNotIn("192.168.101.99",
                         [ip for ip, _ in lan_passive._parse_ip_neigh(IP4)])


if __name__ == "__main__":
    unittest.main()
