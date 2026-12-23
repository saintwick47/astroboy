# Archivo: test_network_context.py
# Ruta: tests/test_network_context.py
import unittest
from unittest import mock

from redosint import util


class TestNetworkContext(unittest.TestCase):
    def _run(self, cmd):
        if "-4" in cmd and "addr" in cmd:
            return 0, "2: enp6s0    inet 192.168.101.4/24 brd 192.168.101.255 scope global enp6s0\n", ""
        if "-6" in cmd and "addr" in cmd:
            return 0, "2: enp6s0    inet6 fe80::ea13:5c43:76c6:1ed4/64 scope link\n", ""
        if "route" in cmd:
            return 0, "default via 192.168.101.1 proto dhcp src 192.168.101.4\n", ""
        return 1, "", ""

    def _ctx(self, wireless=False):
        with mock.patch("redosint.util.run", side_effect=self._run), \
             mock.patch("redosint.util.iface_mac", return_value="10:ff:e0:8c:97:a6"), \
             mock.patch("redosint.util._read_sys",
                        side_effect=lambda _i, n, _d=None: {"operstate": "up", "mtu": "1500"}.get(n)), \
             mock.patch("redosint.util.os.path.isdir", return_value=wireless):
            return util.network_context("enp6s0")

    def test_contexto_cableado(self):
        ctx = self._ctx()
        self.assertEqual(ctx["kind"], "cableada")
        self.assertEqual(ctx["ipv4"], ["192.168.101.4/24"])
        self.assertEqual(ctx["network"], "192.168.101.0/24")
        self.assertEqual(ctx["gateway"], "192.168.101.1")
        self.assertEqual(ctx["scope"], "privada (RFC1918)")
        self.assertIn("sin cifrado L2", ctx["security"])

    def test_contexto_wifi_no_inventa_seguridad(self):
        ctx = self._ctx(wireless=True)
        self.assertEqual(ctx["kind"], "wifi")
        self.assertIn("beacons", ctx["security"])

    def test_formato_incluye_datos_clave(self):
        text = util.format_network_context(self._ctx())
        self.assertIn("[red] interfaz=enp6s0", text)
        self.assertIn("ipv4=192.168.101.4/24", text)
        self.assertIn("red=192.168.101.0/24", text)
        self.assertIn("gateway=192.168.101.1", text)
        self.assertIn("seguridad=", text)

    def test_iface_inexistente(self):
        with mock.patch("redosint.util.iface_mac", return_value=None), \
             mock.patch("redosint.util._read_sys", return_value=None):
            self.assertIsNone(util.network_context("noexiste"))


if __name__ == "__main__":
    unittest.main()
