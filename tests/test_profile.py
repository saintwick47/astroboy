# Archivo: test_profile.py
# Ruta: tests/test_profile.py
import unittest
from unittest import mock

from redosint import netguard, profile


class TestProfile(unittest.TestCase):
    def test_default_ghost(self):
        self.assertEqual(profile.DEFAULT_PROFILE, profile.Profile.GHOST)
        self.assertFalse(profile.Profile.GHOST.can_tx)
        self.assertTrue(profile.Profile.SHADOW.can_tx)
        self.assertTrue(profile.Profile.OPERATOR.can_tx)

    def test_parse(self):
        self.assertEqual(profile.Profile.parse("GHOST"), profile.Profile.GHOST)
        self.assertEqual(profile.Profile.parse(profile.Profile.SHADOW), profile.Profile.SHADOW)
        self.assertEqual(profile.Profile.parse(None), profile.DEFAULT_PROFILE)
        with self.assertRaises(ValueError):
            profile.Profile.parse("nope")

    def test_validate(self):
        self.assertEqual(profile.validate("ghost", "wire")[1], "wire")
        with self.assertRaises(ValueError):
            profile.validate("ghost", "satelite")


class TestNetguardTx(unittest.TestCase):
    def test_ghost_no_emite(self):
        with self.assertRaises(netguard.GhostViolation):
            netguard.tx(object(), iface="wlan0", profile="ghost")

    def test_shadow_emite_por_sendp(self):
        with mock.patch("scapy.all.sendp") as sendp:
            netguard.tx(object(), iface="wlan0", profile="shadow")
        self.assertEqual(sendp.call_count, 1)

    def test_operator_emite(self):
        with mock.patch("scapy.all.sendp") as sendp:
            netguard.tx(object(), iface="wlan0", profile="operator")
        self.assertEqual(sendp.call_count, 1)


class TestSession(unittest.TestCase):
    @mock.patch("redosint.netguard.os.geteuid", return_value=0)
    @mock.patch("redosint.netguard._iface_mac", return_value="aa:bb:cc:dd:ee:ff")
    @mock.patch("redosint.netguard._read_txpower", return_value="20.0")
    @mock.patch("redosint.netguard._wpa_units", return_value=["wpa_supplicant"])
    @mock.patch("redosint.netguard._run", return_value=(0, "", ""))
    def test_aplica_y_restaura(self, run, _wpa, _tx, _mac, _uid):
        with netguard.session("ghost", "air", "wlan0"):
            pass
        cmds = [call.args[0] for call in run.call_args_list]
        joined = [" ".join(c) for c in cmds]
        self.assertTrue(any("address" in c and "aa:bb:cc:dd:ee:ff" in c for c in joined))
        self.assertTrue(any("systemctl stop wpa_supplicant" == c for c in joined))
        self.assertTrue(any("systemctl start wpa_supplicant" == c for c in joined))
        self.assertTrue(any("txpower fixed 100" in c for c in joined))
        self.assertTrue(any("txpower fixed 2000" in c for c in joined))

    @mock.patch("redosint.netguard.os.geteuid", return_value=0)
    @mock.patch("redosint.netguard._iface_mac", return_value="aa:bb:cc:dd:ee:ff")
    @mock.patch("redosint.netguard._read_txpower", return_value="20.0")
    @mock.patch("redosint.netguard._wpa_units", return_value=["wpa_supplicant"])
    @mock.patch("redosint.netguard._run", return_value=(0, "", ""))
    def test_sesion_anidada_no_restaura_interior(self, run, _wpa, _tx, mac, _uid):
        with netguard.session("ghost", "air", "wlan0"):
            with netguard.session("ghost", "air", "wlan0") as inner:
                self.assertIsNone(inner)
        self.assertEqual(mac.call_count, 1)
        cmds = [" ".join(c.args[0]) for c in run.call_args_list]
        self.assertEqual(sum("address" in c for c in cmds), 2)

    @mock.patch("redosint.netguard.os.geteuid", return_value=1000)
    def test_sin_root_degrada(self, _uid):
        with self.assertRaises(netguard.GhostDegraded):
            with netguard.session("ghost", "air", "wlan0"):
                pass

    @mock.patch("redosint.netguard.os.geteuid", return_value=0)
    @mock.patch("redosint.netguard._iface_mac", return_value="aa:bb:cc:dd:ee:ff")
    @mock.patch("redosint.netguard._read_txpower", return_value="20.0")
    @mock.patch("redosint.netguard._wpa_units", return_value=[])
    @mock.patch("redosint.netguard._run")
    def test_fallo_al_aplicar_restaura(self, run, *_):
        calls = []

        def fake(cmd, check=True):
            calls.append(" ".join(cmd))
            if "txpower" in cmd and "fixed" in cmd:
                raise netguard.GhostDegraded("iw fallo")
            return 0, "", ""

        run.side_effect = fake
        with self.assertRaises(netguard.GhostDegraded):
            with netguard.session("ghost", "air", "wlan0"):
                pass
        self.assertTrue(any("address" in c and "aa:bb" in c for c in calls))

    @mock.patch("redosint.netguard.os.geteuid", return_value=0)
    def test_wire_no_toca_radio(self, _uid):
        with netguard.session("ghost", "wire", "eth0") as state:
            self.assertIsNone(state)


if __name__ == "__main__":
    unittest.main()
