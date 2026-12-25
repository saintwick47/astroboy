# Archivo: test_commands.py
# Ruta: tests/test_commands.py
import os
import unittest
from unittest import mock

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

    def test_sweep_activo_ghost_arp(self):
        st = self._st(profile="ghost-arp", active=True, arp_rate="5",
                      include_gateway=True, mac_random=True)
        cmd = commands.build_command("sweep", st, python="py")
        self.assertIn("--active", cmd)
        self.assertIn("--profile", cmd)
        self.assertIn("ghost-arp", cmd)
        self.assertIn("--arp-rate", cmd)
        self.assertIn("5", cmd)
        self.assertIn("--include-gateway", cmd)
        self.assertIn("--mac-random", cmd)
        build_parser().parse_args(cmd[3:])

    def test_sweep_pasivo_no_lleva_active(self):
        cmd = commands.build_command("sweep", self._st(), python="py")
        self.assertNotIn("--active", cmd)
        self.assertIn("ghost", cmd)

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
        self.assertLessEqual(commands.TX_ACTIONS, set(commands.ACTIONS))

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


    def test_db_vacuum(self):
        cmd = commands.build_command("db-vacuum", self._st(), python="py")
        self.assertEqual(cmd, ["py", "-m", "redosint", "db-vacuum",
                               "--db", "/tmp/x.db"])

    def test_export_evidence(self):
        cmd = commands.build_command("export-evidence", self._st(run_id="3"),
                                     python="py")
        self.assertEqual(cmd[:4], ["py", "-m", "redosint", "export-evidence"])
        self.assertIn("--run", cmd)
        self.assertIn("3", cmd)
        self.assertIn("--out", cmd)

    def test_export_evidence_sin_run(self):
        cmd = commands.build_command("export-evidence", self._st(run_id=""),
                                     python="py")
        self.assertNotIn("--run", cmd)

    def test_report_firma(self):
        self.assertIn("--sign", commands.build_command(
            "report", self._st(sign=True), python="py"))
        self.assertNotIn("--sign", commands.build_command(
            "report", self._st(), python="py"))

    def test_vacuum_y_export_evidence_sin_root(self):
        self.assertFalse(commands.needs_root("db-vacuum"))
        self.assertFalse(commands.needs_root("export-evidence"))

    def test_strict_root_cli_wiring(self):
        p = build_parser()
        self.assertTrue(p.parse_args(["evidence", "--host", "1.2.3.4",
                                      "--strict-root"]).strict_root)
        self.assertTrue(p.parse_args(["export-evidence",
                                      "--strict-root"]).strict_root)

    def test_passphrase_va_por_descriptor(self):
        cmd = commands.build_command("creds", self._st(passphrase="secreta",
                                                       pass_fd=True),
                                     python="py")
        self.assertEqual(cmd[3:5], ["--passphrase-fd", "0"])
        self.assertEqual(cmd[5], "creds")

    def test_sin_passphrase_no_agrega_descriptor(self):
        cmd = commands.build_command("creds", self._st(), python="py")
        self.assertNotIn("--passphrase-fd", cmd)

    def test_db_passwd_no_usa_descriptor(self):
        cmd = commands.build_command("db-passwd", self._st(passphrase="secreta"),
                                     python="py")
        self.assertNotIn("--passphrase-fd", cmd)

    def test_db_passwd_sin_root(self):
        self.assertFalse(commands.needs_root("db-passwd"))

    def test_parser_acepta_passphrase_fd(self):
        a = build_parser().parse_args(["--passphrase-fd", "0", "init",
                                       "--db", "/tmp/x.db"])
        self.assertEqual(a.passphrase_fd, 0)

    def test_leer_passphrase_de_un_tubo(self):
        from redosint import cli
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        os.write(w, b"secreta\n")
        os.close(w)
        with mock.patch.dict(os.environ, {}, clear=False):
            cli._leer_passphrase(r)
            self.assertEqual(os.environ["REDOSINT_PASSPHRASE"], "secreta")

    def test_passphrase_fd_despues_del_subcomando(self):
        from redosint import cli
        argv, fd = cli._extraer_passphrase_fd(
            ["status", "--db", "/tmp/x.db", "--passphrase-fd", "0"])
        self.assertEqual(fd, 0)
        self.assertNotIn("--passphrase-fd", argv)
        a = build_parser().parse_args(argv)
        self.assertEqual(a.cmd, "status")

    def test_pass_fd_inyecta_aunque_el_campo_este_vacio(self):
        cmd = commands.build_command("creds", self._st(pass_fd=True), python="py")
        self.assertEqual(cmd[3:5], ["--passphrase-fd", "0"])

    def test_sin_pass_fd_no_inyecta(self):
        cmd = commands.build_command("creds", self._st(), python="py")
        self.assertNotIn("--passphrase-fd", cmd)

    def test_db_sale_absoluta(self):
        cmd = commands.build_command("db-vacuum", self._st(db="rel/x.db"),
                                     python="py")
        self.assertEqual(cmd[-1], os.path.abspath("rel/x.db"))

    def test_rdap_comando(self):
        cmd = commands.build_command("rdap", self._st(profile="shadow",
                                                      max_items=5), python="py")
        self.assertEqual(cmd[3], "rdap")
        self.assertIn("--max", cmd)
        self.assertIn("5", cmd)
        self.assertIn("shadow", cmd)

    def test_rdap_es_tx(self):
        self.assertTrue(commands.needs_tx("rdap"))

    def test_rdap_sin_root(self):
        self.assertFalse(commands.needs_root("rdap"))


if __name__ == "__main__":
    unittest.main()
