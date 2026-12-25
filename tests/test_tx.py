# Archivo: test_tx.py
# Ruta: tests/test_tx.py
import unittest

from redosint import commands


class TestContratoDeEmision(unittest.TestCase):
    def test_conjunto_tx_exacto(self):
        self.assertEqual(commands.TX_ACTIONS, {"poison", "cpe", "rdap", "auditar"})

    def test_needs_tx(self):
        self.assertTrue(commands.needs_tx("poison"))
        self.assertTrue(commands.needs_tx("cpe"))
        self.assertTrue(commands.needs_tx("rdap"))
        self.assertTrue(commands.needs_tx("auditar"))
        for action in ("sweep", "hosts", "creds-list", "sniff-lan", "report"):
            self.assertFalse(commands.needs_tx(action), action)

    def test_tx_es_subconjunto_de_actions(self):
        self.assertTrue(commands.TX_ACTIONS <= set(commands.ACTIONS))

    def test_ghost_rechaza_las_acciones_que_emiten(self):
        st = commands.GuiState(profile="ghost")
        for action in ("poison", "cpe", "rdap", "auditar"):
            with self.assertRaises(ValueError, msg=action):
                commands.build_command(action, st)

    def test_ghost_arp_rechaza_acciones_http_y_poison(self):
        st = commands.GuiState(profile="ghost-arp")
        for action in ("poison", "cpe", "rdap", "auditar"):
            with self.assertRaises(ValueError, msg=action):
                commands.build_command(action, st)

    def test_shadow_las_permite(self):
        st = commands.GuiState(profile="shadow")
        for action in ("poison", "cpe", "rdap", "auditar"):
            cmd = commands.build_command(action, st)
            self.assertIn("--profile", cmd)
            self.assertIn("shadow", cmd)

    def test_cpe_pasa_host(self):
        st = commands.GuiState(profile="shadow", creds_host="192.168.1.1")
        cmd = commands.build_command("cpe", st)
        self.assertIn("--host", cmd)
        self.assertIn("192.168.1.1", cmd)


if __name__ == "__main__":
    unittest.main()
