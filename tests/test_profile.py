# Archivo: test_profile.py
# Ruta: tests/test_profile.py
import unittest
from unittest import mock

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6ND_NS, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from redosint import netguard, profile
from redosint.profile import Layer


class TestProfile(unittest.TestCase):
    def test_default_ghost(self):
        self.assertEqual(profile.DEFAULT_PROFILE, profile.Profile.GHOST)
        self.assertFalse(profile.Profile.GHOST.can_tx)
        self.assertTrue(profile.Profile.GHOST_ARP.can_tx)
        self.assertTrue(profile.Profile.SHADOW.can_tx)
        self.assertTrue(profile.Profile.OPERATOR.can_tx)
        self.assertTrue(profile.Profile.GHOST_ARP.allows(Layer.ARP))
        self.assertTrue(profile.Profile.GHOST_ARP.allows(Layer.ND))
        self.assertFalse(profile.Profile.GHOST_ARP.allows(Layer.TCP))
        self.assertFalse(profile.Profile.GHOST_ARP.allows(Layer.UDP))
        self.assertFalse(profile.Profile.GHOST_ARP.allows(Layer.ICMP))
        self.assertFalse(profile.Profile.GHOST_ARP.allows(Layer.OTHER))
        self.assertTrue(profile.Profile.SHADOW.allows(Layer.ICMP))
        self.assertTrue(profile.Profile.SHADOW.allows(Layer.OTHER))

    def test_parse(self):
        self.assertEqual(profile.Profile.parse("GHOST"), profile.Profile.GHOST)
        self.assertEqual(profile.Profile.parse(profile.Profile.SHADOW), profile.Profile.SHADOW)
        self.assertEqual(profile.Profile.parse("ghost-arp"), profile.Profile.GHOST_ARP)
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
            netguard.tx(Ether() / ARP(), iface="wlan0", profile="ghost")

    def test_shadow_emite_por_sendp(self):
        with mock.patch("scapy.all.sendp") as sendp:
            netguard.tx(Ether() / ARP(), iface="wlan0", profile="shadow")
        self.assertEqual(sendp.call_count, 1)

    def test_operator_emite(self):
        with mock.patch("scapy.all.sendp") as sendp:
            netguard.tx(Ether() / ARP(), iface="wlan0", profile="operator")
        self.assertEqual(sendp.call_count, 1)

    def test_ghost_arp_emite_arp(self):
        with mock.patch("scapy.all.sendp") as sendp:
            netguard.tx(Ether() / ARP(), iface="wlan0", profile="ghost-arp")
        self.assertEqual(sendp.call_count, 1)

    def test_ghost_arp_emite_nd(self):
        with mock.patch("scapy.all.sendp") as sendp:
            netguard.tx(IPv6() / ICMPv6ND_NS(), iface="wlan0",
                        profile="ghost-arp")
        self.assertEqual(sendp.call_count, 1)

    def test_ghost_arp_rechaza_tcp(self):
        with self.assertRaises(netguard.GhostViolation):
            netguard.tx(IP() / TCP(), iface="wlan0", profile="ghost-arp")

    def test_ghost_arp_rechaza_icmp_y_l2(self):
        for pkt in (IP() / ICMP(), Ether() / Raw(b"x")):
            with self.assertRaises(netguard.GhostViolation):
                netguard.tx(pkt, iface="wlan0", profile="ghost-arp")

    def test_shadow_permite_icmp_y_l2(self):
        with mock.patch("scapy.all.sendp") as sendp:
            netguard.tx(IP() / ICMP(), iface="wlan0", profile="shadow")
            netguard.tx(Ether() / Raw(b"x"), iface="wlan0", profile="shadow")
        self.assertEqual(sendp.call_count, 2)

    def test_ghost_arp_rechaza_udp(self):
        with self.assertRaises(netguard.GhostViolation):
            netguard.tx(IP() / UDP(), iface="wlan0", profile="ghost-arp")

    def test_ghost_arp_nd_por_srp(self):
        with mock.patch("scapy.all.srp") as srp:
            netguard.srp(Ether() / ARP(), iface="eth0", profile="ghost-arp")
        srp.assert_called_once()

    def test_srp_ghost_no_emite(self):
        with self.assertRaises(netguard.GhostViolation):
            netguard.srp(Ether() / ARP(), iface="eth0", profile="ghost")

    def test_srp_shadow_emite(self):
        with mock.patch("scapy.all.srp") as srp:
            netguard.srp(Ether() / ARP(), iface="eth0", profile="shadow",
                         timeout=1, verbose=0)
        srp.assert_called_once()
        self.assertEqual(srp.call_args.kwargs["iface"], "eth0")
        self.assertEqual(srp.call_args.kwargs["timeout"], 1)

    def test_srp_ghost_arp_rechaza_tcp(self):
        with self.assertRaises(netguard.GhostViolation):
            netguard.srp(Ether() / IP() / TCP(), iface="eth0", profile="ghost-arp")

    def test_srp_rate_espacia_envios(self):
        with mock.patch("scapy.all.srp") as srp, \
             mock.patch("redosint.netguard.time.sleep") as sleep:
            netguard.srp([Ether() / ARP(), Ether() / ARP()], iface="eth0",
                         profile="shadow", rate=2, jitter=0)
            packets = list(srp.call_args.args[0])
        self.assertEqual(len(packets), 2)
        self.assertEqual(sleep.call_count, 2)
        self.assertTrue(all(call.args[0] == 0.5 for call in sleep.call_args_list))


class TestSession(unittest.TestCase):
    def setUp(self):
        self.addCleanup(mock.patch.stopall)
        mock.patch("redosint.util.monitor_state", return_value=None).start()
        mock.patch("redosint.util.clear_monitor_state").start()
        mock.patch("redosint.util.monitor_tipo", return_value="managed").start()
        mock.patch("redosint.util.iface_exists", return_value=False).start()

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
            j = " ".join(cmd)
            calls.append(j)
            if "address" in j and "02:00" in j:
                raise netguard.GhostDegraded("address fallo")
            return 0, "", ""

        run.side_effect = fake
        with self.assertRaises(netguard.GhostDegraded):
            with netguard.session("ghost", "air", "wlan0"):
                pass
        self.assertTrue(any("address" in c and "aa:bb" in c for c in calls))

    @mock.patch("redosint.netguard.os.geteuid", return_value=0)
    @mock.patch("redosint.netguard._iface_mac", return_value="aa:bb:cc:dd:ee:ff")
    @mock.patch("redosint.netguard._read_txpower", return_value=None)
    @mock.patch("redosint.netguard._wpa_units", return_value=[])
    @mock.patch("redosint.netguard._run")
    def test_txpower_no_soportado_no_degrada(self, run, *_):
        def fake(cmd, check=True):
            if "txpower" in cmd:
                if check:
                    raise netguard.GhostDegraded("no soportado")
                return 1, "", "Operation not supported"
            return 0, "", ""

        run.side_effect = fake
        with netguard.session("ghost", "air", "wlan0") as state:
            self.assertIsNotNone(state)

    @mock.patch("redosint.netguard.os.geteuid", return_value=0)
    @mock.patch("redosint.netguard._iface_mac", return_value="aa:bb:cc:dd:ee:ff")
    @mock.patch("redosint.netguard._read_txpower", return_value=None)
    @mock.patch("redosint.netguard._wpa_units", return_value=[])
    @mock.patch("redosint.netguard._run", return_value=(0, "", ""))
    def test_restaura_tipo_antes_de_mac(self, run, *_):
        mock.patch("redosint.util.monitor_state", return_value={
            "modo": "convertida", "iface": "wlan0", "mon": None,
            "tipo_original": "managed"}).start()
        tipos = iter(["monitor", "managed"])
        mock.patch("redosint.util.monitor_tipo",
                   side_effect=lambda _i: next(tipos)).start()
        with netguard.session("ghost", "air", "wlan0"):
            pass
        cmds = [" ".join(c.args[0]) for c in run.call_args_list]
        i_tipo = max(i for i, c in enumerate(cmds) if "set type managed" in c)
        i_mac = next(i for i, c in enumerate(cmds) if "aa:bb:cc:dd:ee:ff" in c)
        self.assertLess(i_tipo, i_mac)

    @mock.patch("redosint.netguard.os.geteuid", return_value=0)
    @mock.patch("redosint.netguard._iface_mac", return_value="aa:bb:cc:dd:ee:ff")
    @mock.patch("redosint.netguard._read_txpower", return_value=None)
    @mock.patch("redosint.netguard._wpa_units", return_value=[])
    @mock.patch("redosint.netguard._run", return_value=(0, "", ""))
    def test_iface_distinta_no_restaura_tipo(self, run, *_):
        mock.patch("redosint.util.monitor_state", return_value={
            "modo": "convertida", "iface": "wlp9s0", "mon": None,
            "tipo_original": "managed"}).start()
        with netguard.session("ghost", "air", "wlan0"):
            pass
        cmds = [" ".join(c.args[0]) for c in run.call_args_list]
        self.assertFalse(any("set type" in c for c in cmds))

    @mock.patch("redosint.netguard.os.geteuid", return_value=0)
    @mock.patch("redosint.netguard._iface_mac", return_value="aa:bb:cc:dd:ee:ff")
    @mock.patch("redosint.netguard._read_txpower", return_value=None)
    @mock.patch("redosint.netguard._wpa_units", return_value=[])
    @mock.patch("redosint.netguard._run", return_value=(0, "", ""))
    def test_creada_borra_mon(self, run, *_):
        mock.patch("redosint.util.monitor_state", return_value={
            "modo": "creada", "iface": "wlan0", "mon": "mon0",
            "tipo_original": None}).start()
        existe = iter([True, False])
        mock.patch("redosint.util.iface_exists",
                   side_effect=lambda _i: next(existe, False)).start()
        with netguard.session("ghost", "air", "wlan0"):
            pass
        cmds = [" ".join(c.args[0]) for c in run.call_args_list]
        self.assertIn("iw dev mon0 del", cmds)

    @mock.patch("redosint.netguard._run", return_value=(0, "", ""))
    def test_restore_all_restaura_tipo(self, run):
        state = {"iface": "wlan0", "mac": "aa:bb:cc:dd:ee:ff",
                 "txpower": None, "wpa": [], "applied": True}
        mock.patch("redosint.util.monitor_state", return_value={
            "modo": "convertida", "iface": "wlan0", "mon": None,
            "tipo_original": "managed"}).start()
        tipos = iter(["monitor", "managed"])
        mock.patch("redosint.util.monitor_tipo",
                   side_effect=lambda _i: next(tipos)).start()
        clear = mock.patch("redosint.util.clear_monitor_state").start()
        netguard._guardian.stack.append(state)
        self.addCleanup(netguard._guardian.stack.clear)
        netguard._restore_all()
        cmds = [" ".join(c.args[0]) for c in run.call_args_list]
        self.assertTrue(any("set type managed" in c for c in cmds))
        clear.assert_called_once()

    @mock.patch("redosint.netguard._run", return_value=(1, "", "fallo"))
    def test_restore_state_avisa_rc_fallido(self, run):
        state = {"iface": "wlan0", "mac": "aa:bb:cc:dd:ee:ff",
                 "txpower": None, "wpa": [], "applied": True}
        with self.assertLogs("redosint.netguard", "WARNING") as logs:
            netguard._restore_state(state)
        self.assertTrue(any("address" in m for m in logs.output))

    @mock.patch("redosint.netguard.os.geteuid", return_value=0)
    @mock.patch("redosint.netguard._capture_state",
                side_effect=netguard.GhostDegraded("sin mac"))
    @mock.patch("redosint.netguard._run", return_value=(0, "", ""))
    def test_capture_state_fallido_limpia_monitor(self, run, _cap, _uid):
        mock.patch("redosint.util.monitor_state", return_value={
            "modo": "convertida", "iface": "wlan0", "mon": None,
            "tipo_original": "managed"}).start()
        tipos = iter(["monitor", "managed"])
        mock.patch("redosint.util.monitor_tipo",
                   side_effect=lambda _i: next(tipos)).start()
        clear = mock.patch("redosint.util.clear_monitor_state").start()
        with self.assertRaises(netguard.GhostDegraded):
            with netguard.session("ghost", "air", "wlan0"):
                pass
        clear.assert_called_once()

    @mock.patch("redosint.netguard.os.geteuid", return_value=0)
    @mock.patch("redosint.netguard._iface_mac", return_value="aa:bb:cc:dd:ee:ff")
    @mock.patch("redosint.netguard._run", return_value=(0, "", ""))
    def test_wire_shadow_mac_random_restaura(self, run, _mac, _uid):
        with netguard.session("shadow", "wire", "eth0", mac_random=True):
            pass
        cmds = [" ".join(c.args[0]) for c in run.call_args_list]
        self.assertTrue(any("address 02:00:" in c for c in cmds))
        self.assertTrue(any("address aa:bb:cc:dd:ee:ff" in c for c in cmds))
        self.assertFalse(any("txpower" in c or "systemctl" in c for c in cmds))

    @mock.patch("redosint.netguard.os.geteuid", return_value=0)
    @mock.patch("redosint.netguard._iface_mac", return_value="aa:bb:cc:dd:ee:ff")
    @mock.patch("redosint.netguard._run", return_value=(0, "", ""))
    def test_wire_shadow_sin_flag_no_toca(self, run, _mac, _uid):
        with netguard.session("shadow", "wire", "eth0") as state:
            self.assertIsNone(state)
        self.assertEqual(run.call_count, 0)

    @mock.patch("redosint.netguard.os.geteuid", return_value=0)
    def test_wire_no_toca_radio(self, _uid):
        with netguard.session("ghost", "wire", "eth0") as state:
            self.assertIsNone(state)


if __name__ == "__main__":
    unittest.main()
