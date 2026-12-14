# Archivo: test_commands.py
# Ruta: tests/test_commands.py
import unittest

from redosint import commands
from redosint.cli import build_parser


class TestCommands(unittest.TestCase):
    def _st(self, **kw):
        base = dict(profile="ghost", vantage="air", iface="wlan0", mon="mon0",
                    db="/tmp/x.db", out="/tmp/out", channels="1-13", seconds=0,
                    pcap="/tmp/lab.pcap", ssid="LabNet")
        base.update(kw)
        return commands.GuiState(**base)

    def test_sniff_wifi(self):
        cmd = commands.build_command("sniff-wifi", self._st(), python="py")
        self.assertEqual(cmd[0:3], ["py", "-m", "redosint"])
        self.assertIn("--mon", cmd)
        self.assertIn("--profile", cmd)
        self.assertIn("ghost", cmd)
        self.assertIn("--db", cmd)

    def test_poison_ghost_falla(self):
        with self.assertRaises(ValueError):
            commands.build_command("poison", self._st(profile="ghost"))

    def test_poison_shadow(self):
        cmd = commands.build_command("poison", self._st(profile="shadow"), python="py")
        self.assertIn("poison", cmd)
        self.assertIn("shadow", cmd)

    def test_sector_requiere_datos(self):
        with self.assertRaises(ValueError):
            commands.build_command("sector", self._st())
        cmd = commands.build_command("sector", self._st(
            name="Coop", domain="coop.com.ar", lat="-34.6", lon="-58.3", radius="15"),
            python="py")
        self.assertIn("--name", cmd)
        self.assertIn("coop.com.ar", cmd)

    def test_report_secretos(self):
        cmd = commands.build_command("report", self._st(show_secrets=True), python="py")
        self.assertIn("--show-secrets", cmd)
        self.assertIn("--out", cmd)

    def test_monitor_add_usa_wifi_iface(self):
        st = self._st(iface="enp6s0", wifi_iface="wlan1", mon="mon1")
        cmd = commands.build_command("monitor-add", st, python="py")
        self.assertEqual(cmd[3:], ["monitor-add", "wlan1", "--mon", "mon1"])

    def test_replay(self):
        cmd = commands.build_command("replay", self._st(), python="py")
        self.assertIn("--pcap", cmd)
        self.assertIn("/tmp/lab.pcap", cmd)
        self.assertIn("--ssid", cmd)
        self.assertNotIn("--iface", cmd)
        build_parser().parse_args(cmd[3:])

    def test_export_crack(self):
        st = self._st(run_id="3", hashcat_path="/usr/bin/hashcat",
                      potfile="/tmp/pot")
        export = commands.build_command("export", st, python="py")
        self.assertEqual(export[3:], ["export", "--run", "3", "--db", "/tmp/x.db"])
        crack = commands.build_command("crack", st, python="py")
        self.assertIn("--hashcat", crack)
        self.assertIn("/usr/bin/hashcat", crack)
        self.assertIn("--potfile", crack)
        p = build_parser()
        p.parse_args(export[3:])
        p.parse_args(crack[3:])

    def test_root(self):
        self.assertTrue(commands.needs_root("sniff-all"))
        self.assertTrue(commands.needs_root("selftest"))
        self.assertFalse(commands.needs_root("report"))

    def test_hosts_y_creds_list_sin_root(self):
        """Solo leen la DB: pedirles pkexec es un pedido de contraseña gratis."""
        self.assertFalse(commands.needs_root("hosts"))
        self.assertFalse(commands.needs_root("creds-list"))

    def test_root_actions_dentro_de_actions(self):
        self.assertLessEqual(commands.ROOT_ACTIONS, set(commands.ACTIONS))
        self.assertLessEqual(commands.TX_ACTIONS, commands.ROOT_ACTIONS)

    def test_perfil_invalido(self):
        with self.assertRaises(ValueError):
            commands.build_command("status", self._st(profile="nope"))

    def test_todos_los_comandos_parsean(self):
        st = self._st(profile="shadow", name="Coop", domain="coop.com.ar",
                      lat="-34.6", lon="-58.3")
        p = build_parser()
        for action in commands.ACTIONS:
            cmd = commands.build_command(action, st, python="py")
            self.assertEqual(cmd[0:3], ["py", "-m", "redosint"])
            p.parse_args(cmd[3:])

    def test_evidence_host(self):
        a = build_parser().parse_args(["evidence", "--host", "10.0.0.5"])
        self.assertEqual(a.cmd, "evidence")
        self.assertEqual(a.host, "10.0.0.5")
        self.assertIsNone(a.creds)
        self.assertIsNone(a.wifi)

    def test_parser_gui_menu(self):
        p = build_parser()
        self.assertEqual(p.parse_args(["gui"]).cmd, "gui")
        self.assertEqual(p.parse_args(["menu"]).cmd, "menu")


if __name__ == "__main__":
    unittest.main()
