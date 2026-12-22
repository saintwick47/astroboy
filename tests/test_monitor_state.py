# Archivo: test_monitor_state.py
# Ruta: tests/test_monitor_state.py
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from redosint import util


class FakeSys:
    """Red simulada: tipo y existencia por interfaz, comandos registrados."""

    def __init__(self):
        self.tipo = "managed"
        self.existen = {"wlp2s0": True, "mon0": False}
        self.cmds = []
        self.fallas = set()

    def existe(self, iface):
        return self.existen.get(iface, False)

    def run(self, cmd, check=False, timeout=30.0):
        j = " ".join(cmd)
        self.cmds.append(j)
        rc, out, err = 0, "", ""
        for f in self.fallas:
            if f in j:
                rc, err = 1, "fallo"
                break
        if rc == 0:
            if cmd[0] == "iw" and cmd[1] == "dev" and len(cmd) >= 4 and cmd[3] == "info":
                out = f"Interface {cmd[2]}\n\twiphy 0\n\ttype {self.tipo}\n"
            elif "set type" in j:
                self.tipo = cmd[-1]
            elif "interface add" in j:
                self.existen[cmd[5]] = True
            elif cmd[0] == "iw" and cmd[-1] == "del":
                self.existen[cmd[2]] = False
        if check and rc != 0:
            raise RuntimeError(j)
        return rc, out, err


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = mock.patch.dict(os.environ, {"REDOSINT_RUN_DIR": self.tmp})
        env.start()
        self.addCleanup(env.stop)
        self.sys = FakeSys()
        for target, value in (
            ("redosint.util._need", lambda _c: None),
            ("redosint.util.run", self.sys.run),
            ("redosint.util.iface_exists", self.sys.existe),
        ):
            p = mock.patch(target, value)
            p.start()
            self.addCleanup(p.stop)

    def estado(self):
        p = os.path.join(self.tmp, "monitor.json")
        if not os.path.exists(p):
            return None
        with open(p, encoding="utf-8") as fh:
            return json.load(fh)


class TestTipo(Base):
    def test_parsea_tipo(self):
        self.assertEqual(util.monitor_tipo("wlp2s0"), "managed")

    def test_rc_fallido_devuelve_none(self):
        self.sys.fallas.add("info")
        self.assertIsNone(util.monitor_tipo("wlp2s0"))


class TestMonitorUp(Base):
    def test_registra_convertida(self):
        util.monitor_up("wlp2s0")
        e = self.estado()
        self.assertEqual(e["modo"], "convertida")
        self.assertEqual(e["iface"], "wlp2s0")
        self.assertEqual(e["tipo_original"], "managed")
        self.assertIsNone(e["mon"])
        self.assertTrue(any("set type monitor" in c for c in self.sys.cmds))

    def test_ya_monitor_no_toca_ni_escribe(self):
        self.sys.tipo = "monitor"
        util.monitor_up("wlp2s0")
        self.assertIsNone(self.estado())
        self.assertFalse(any("link set" in c for c in self.sys.cmds))

    def test_ya_monitor_conserva_estado_previo(self):
        previo = {"modo": "convertida", "iface": "wlp2s0", "mon": None,
                  "tipo_original": "managed"}
        with open(os.path.join(self.tmp, "monitor.json"), "w") as fh:
            json.dump(previo, fh)
        self.sys.tipo = "monitor"
        util.monitor_up("wlp2s0")
        self.assertEqual(self.estado(), previo)

    def test_no_existe_iface(self):
        self.sys.existen["wlp2s0"] = False
        with self.assertRaises(RuntimeError):
            util.monitor_up("wlp2s0")
        self.assertIsNone(self.estado())

    def test_falla_set_type_rollback_y_borra(self):
        self.sys.fallas.add("set type monitor")
        with self.assertRaises(RuntimeError):
            util.monitor_up("wlp2s0")
        self.assertIsNone(self.estado())
        self.assertTrue(any("set type managed" in c for c in self.sys.cmds))
        self.assertTrue(any(c.endswith("up") for c in self.sys.cmds))

    def test_rollback_fallido_deja_estado(self):
        self.sys.fallas.update({"link set wlp2s0 up", "set type managed"})
        with self.assertRaises(RuntimeError):
            util.monitor_up("wlp2s0")
        e = self.estado()
        self.assertEqual(e["tipo_original"], "managed")
        self.assertEqual(self.sys.tipo, "monitor")


class TestMonitorAdd(Base):
    def test_registra_creada(self):
        util.monitor_add("wlp2s0", "mon0")
        e = self.estado()
        self.assertEqual(e["modo"], "creada")
        self.assertEqual(e["mon"], "mon0")
        self.assertEqual(e["iface"], "wlp2s0")
        self.assertIsNone(e["tipo_original"])
        self.assertTrue(self.sys.existen["mon0"])

    def test_falla_antes_de_crear_borra_estado(self):
        self.sys.fallas.add("interface add")
        with self.assertRaises(RuntimeError):
            util.monitor_add("wlp2s0", "mon0")
        self.assertIn("interface add", " ".join(self.sys.cmds))
        self.assertIsNone(self.estado())

    def test_falla_despues_de_crear_borrado_ok_no_deja_estado(self):
        self.sys.fallas.add("link set mon0 up")
        with self.assertRaises(RuntimeError):
            util.monitor_add("wlp2s0", "mon0")
        self.assertTrue(any("dev mon0 del" in c for c in self.sys.cmds))
        self.assertIsNone(self.estado())

    def test_falla_despues_de_crear_borrado_falla_deja_estado(self):
        self.sys.fallas.update({"link set mon0 up", "dev mon0 del"})
        with self.assertRaises(RuntimeError):
            util.monitor_add("wlp2s0", "mon0")
        self.assertIsNotNone(self.estado())

    def test_mon_ya_existe(self):
        self.sys.existen["mon0"] = True
        with self.assertRaises(RuntimeError):
            util.monitor_add("wlp2s0", "mon0")
        self.assertIsNone(self.estado())

    def test_address_antes_de_up(self):
        util.monitor_add("wlp2s0", "mon0")
        i_addr = next(i for i, c in enumerate(self.sys.cmds) if "address" in c)
        i_up = next(i for i, c in enumerate(self.sys.cmds) if c == "ip link set mon0 up")
        self.assertLess(i_addr, i_up)


class TestEstado(Base):
    def test_corrupto_devuelve_none(self):
        with open(os.path.join(self.tmp, "monitor.json"), "w") as fh:
            fh.write("{{{")
        self.assertIsNone(util.monitor_state())

    def test_permisos_0600(self):
        util.monitor_up("wlp2s0")
        p = os.path.join(self.tmp, "monitor.json")
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)

    def test_sin_archivo_devuelve_none(self):
        self.assertIsNone(util.monitor_state())


if __name__ == "__main__":
    unittest.main()
