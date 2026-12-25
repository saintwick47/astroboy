# Archivo: test_sweep_active.py
# Ruta: tests/test_sweep_active.py
import contextlib
import io
import ipaddress
import os
import tempfile
import time
import unittest
from unittest import mock

from scapy.layers.l2 import ARP, Ether

from redosint import db, sweep
from redosint.config import Cfg


class TestActiveHelpers(unittest.TestCase):
    def test_iface_net_capa_a_slash24(self):
        out = "2: enp6s0    inet 192.168.101.4/16 brd 192.168.255.255 scope global enp6s0\n"
        with mock.patch("redosint.sweep.util_run", return_value=(0, out, "")):
            net, own = sweep._iface_net("enp6s0")
        self.assertEqual(str(net), "192.168.101.0/24")
        self.assertEqual(own, "192.168.101.4")

    def test_scan_targets_excluye_propia_y_limpia_limite(self):
        net = ipaddress.ip_network("192.168.1.0/24")
        got = sweep._scan_targets(net, "192.168.1.10", 5)
        self.assertEqual(len(got), 5)
        self.assertNotIn("192.168.1.10", got)
        self.assertNotIn("0.0.0.0", got)
        self.assertNotIn("192.168.1.0", got)
        self.assertNotIn("192.168.1.255", got)

    def test_scan_targets_salta_gateway(self):
        net = ipaddress.ip_network("192.168.1.0/24")
        got = sweep._scan_targets(net, "192.168.1.10", 5, skip=["192.168.1.1"])
        self.assertNotIn("192.168.1.1", got)
        self.assertEqual(len(got), 5)

    def test_max_hosts_invalido(self):
        with self.assertRaises(ValueError):
            sweep._scan_targets(ipaddress.ip_network("192.168.1.0/24"),
                                "192.168.1.10", 0)


class TestActiveSweep(unittest.TestCase):
    def _cfg(self, profile):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "a.db")
        return Cfg(db=path, profile=profile, vantage_type="wire",
                   iface="enp6s0"), path

    def test_ghost_no_escanea(self):
        cfg, path = self._cfg("ghost")
        self.addCleanup(db.close, path)
        with self.assertRaises(SystemExit) as cm:
            sweep.run(cfg, active=True)
        self.assertIn("ghost-arp", str(cm.exception))
        self.assertFalse(os.path.exists(path))

    def test_activo_registra_respuestas_y_gateway(self):
        cfg, path = self._cfg("shadow")
        self.addCleanup(db.close, path)
        gw = "192.168.1.1"
        host = "192.168.1.20"
        recv_gw = (Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff") /
                   ARP(op=2, psrc=gw, hwsrc="aa:bb:cc:dd:ee:01",
                       pdst="192.168.1.10"))
        recv_host = (Ether(src="aa:bb:cc:dd:ee:02", dst="ff:ff:ff:ff:ff:ff") /
                     ARP(op=2, psrc=host, hwsrc="aa:bb:cc:dd:ee:02",
                         pdst="192.168.1.10"))
        answered = [(recv_gw, recv_gw), (recv_host, recv_host)]
        out = io.StringIO()
        with mock.patch("redosint.sweep._iface_net",
                        return_value=(ipaddress.ip_network("192.168.1.0/24"),
                                      "192.168.1.10")), \
             mock.patch("redosint.sweep.gateway_of", return_value=gw), \
             mock.patch("redosint.sweep.netguard.srp",
                        return_value=(answered, [])) as srp, \
             mock.patch("redosint.sweep.lan_passive.start") as passive, \
             mock.patch("redosint.sweep.creds.start") as creds, \
             contextlib.redirect_stdout(out):
            sweep.run(cfg, active=True, timeout=1, max_hosts=20)
        self.assertEqual(srp.call_count, 4)
        self.assertTrue(all(len(call.args[0]) <= 5 for call in srp.call_args_list))
        passive.assert_not_called()
        creds.assert_not_called()
        c = db.conn(path)
        rows = {r["ip"]: r for r in c.execute("SELECT ip,mac,role,vendor FROM hosts")}
        self.assertEqual(rows[gw]["role"], "gateway")
        self.assertEqual(rows[host]["mac"], "aa:bb:cc:dd:ee:02")
        self.assertEqual(rows[host]["role"], "host")
        self.assertIn("prefijo=192.168.1.0/24", out.getvalue())
        self.assertIn("emitidos=20", out.getvalue())
        self.assertIn("emision: arp", out.getvalue())
        db.close(path)

    def test_activo_mac_random_usa_session(self):
        cfg, path = self._cfg("shadow")
        self.addCleanup(db.close, path)
        with mock.patch("redosint.sweep._iface_net",
                        return_value=(ipaddress.ip_network("192.168.1.0/24"),
                                      "192.168.1.10")), \
             mock.patch("redosint.sweep.gateway_of", return_value=None), \
             mock.patch("redosint.sweep.netguard.srp",
                        return_value=([], [])) as srp, \
             mock.patch("redosint.sweep.netguard.session") as sess, \
             mock.patch("redosint.sweep.lan_passive.start"):
            sess.return_value = mock.MagicMock(__enter__=lambda self: None,
                                               __exit__=lambda self,*a: False)
            sweep.run(cfg, active=True, timeout=1, max_hosts=2,
                      mac_random=True, skip_gateway=False)
        sess.assert_called_once_with("shadow", "wire", "enp6s0", mac_random=True)
        self.assertTrue(srp.called)

    def test_activo_rate_cero_es_burst(self):
        cfg, path = self._cfg("ghost-arp")
        self.addCleanup(db.close, path)
        out = io.StringIO()
        with mock.patch("redosint.sweep._iface_net",
                        return_value=(ipaddress.ip_network("192.168.1.0/24"),
                                      "192.168.1.10")), \
             mock.patch("redosint.sweep.gateway_of", return_value=None), \
             mock.patch("redosint.sweep.netguard.srp",
                        return_value=([], [])) as srp, \
             mock.patch("redosint.sweep.time.sleep") as sleep, \
             contextlib.redirect_stdout(out):
            sweep.run(cfg, active=True, timeout=1, max_hosts=6, arp_rate=0)
        srp.assert_called_once()
        self.assertEqual(sleep.call_count, 0)
        self.assertIn("emision: burst", out.getvalue())

    def test_include_gateway_lo_sondea(self):
        cfg, path = self._cfg("ghost-arp")
        self.addCleanup(db.close, path)
        with mock.patch("redosint.sweep._iface_net",
                        return_value=(ipaddress.ip_network("192.168.1.0/24"),
                                      "192.168.1.10")), \
             mock.patch("redosint.sweep.gateway_of", return_value="192.168.1.1"), \
             mock.patch("redosint.sweep.netguard.srp",
                        return_value=([], [])) as srp, \
             mock.patch("redosint.sweep.time.sleep"):
            sweep.run(cfg, active=True, timeout=1, max_hosts=2,
                      skip_gateway=False)
        self.assertEqual({str(p[ARP].pdst) for p in srp.call_args.args[0]},
                         {"192.168.1.1", "192.168.1.2"})

    @mock.patch("redosint.sweep.netguard.srp")
    @mock.patch("redosint.sweep.gateway_of", return_value=None)
    @mock.patch("redosint.sweep._scan_targets",
                return_value=[f"192.168.1.{i}" for i in range(10, 20)])
    @mock.patch("redosint.sweep._iface_net",
                return_value=(ipaddress.ip_network("192.168.1.0/24"), "192.168.1.50"))
    def test_rate_espacia_el_scan(self, _iface, _targets, _gw, srp):
        def fake(pkts, **kw):
            time.sleep(kw.get("timeout", 0))
            return [], []
        srp.side_effect = fake
        cfg, path = self._cfg("shadow")
        self.addCleanup(db.close, path)
        t0 = time.monotonic()
        sweep._arp_scan(cfg, db.conn(cfg.db), "shadow", 2.0, 10, arp_rate=2)
        self.assertGreaterEqual(time.monotonic() - t0, 3.0)
        self.assertEqual(srp.call_count, 5)

    @mock.patch("redosint.sweep.netguard.srp", return_value=([], []))
    @mock.patch("redosint.sweep.gateway_of", return_value=None)
    @mock.patch("redosint.sweep._scan_targets", return_value=["192.168.1.10"])
    @mock.patch("redosint.sweep._iface_net",
                return_value=(ipaddress.ip_network("192.168.1.0/24"), "192.168.1.50"))
    def test_timeout_nunca_bajo_0375(self, _iface, _targets, _gw, srp):
        cfg, path = self._cfg("shadow")
        self.addCleanup(db.close, path)
        sweep._arp_scan(cfg, db.conn(cfg.db), "shadow", 0.01, 1, arp_rate=20)
        self.assertGreaterEqual(srp.call_args.kwargs["timeout"], 0.37)

    def test_activo_no_inicia_captura_pasiva(self):
        cfg, path = self._cfg("shadow")
        self.addCleanup(db.close, path)
        with mock.patch("redosint.sweep._iface_net",
                        return_value=(ipaddress.ip_network("192.168.1.0/24"),
                                      "192.168.1.10")), \
             mock.patch("redosint.sweep.gateway_of", return_value=None), \
             mock.patch("redosint.sweep.netguard.srp",
                        return_value=([], [])) as srp, \
             mock.patch("redosint.sweep.lan_passive.start") as passive, \
             mock.patch("redosint.sweep.creds.start") as creds:
            sweep.run(cfg, active=True, timeout=1, max_hosts=2)
        passive.assert_not_called()
        creds.assert_not_called()
        self.assertEqual(len(srp.call_args.args[0]), 2)


if __name__ == "__main__":
    unittest.main()
