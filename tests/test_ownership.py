# Archivo: test_ownership.py
# Ruta: tests/test_ownership.py
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from redosint import db, ownership, util

ENV_KEYS = ("PKEXEC_UID", "PKEXEC_GID", "SUDO_UID", "SUDO_GID")


def env(**kw):
    """Entorno sin las variables de pkexec/sudo, con las que pida el test."""
    base = {k: v for k, v in os.environ.items() if k not in ENV_KEYS}
    base.update(kw)
    return mock.patch.dict(os.environ, base, clear=True)


class TestIds(unittest.TestCase):
    def test_pkexec_uid_manda(self):
        with env(PKEXEC_UID="1000"):
            self.assertEqual(ownership.expected_uid(), 1000)

    def test_usuario_normal(self):
        with env(), mock.patch("redosint.ownership.os.getuid", return_value=1001):
            self.assertEqual(ownership.expected_uid(), 1001)

    def test_root_sin_variable_usa_dueno_del_proyecto(self):
        stat = SimpleNamespace(st_uid=1002)
        with env(), mock.patch("redosint.ownership.os.getuid", return_value=0), \
                mock.patch("redosint.ownership.os.stat", return_value=stat):
            self.assertEqual(ownership.expected_uid(), 1002)

    def test_root_sin_stat_no_rompe(self):
        with env(), mock.patch("redosint.ownership.os.getuid", return_value=0), \
                mock.patch("redosint.ownership.os.stat", side_effect=OSError):
            self.assertEqual(ownership.expected_uid(), 0)

    def test_gid_sale_de_la_cuenta(self):
        cuenta = SimpleNamespace(pw_gid=1000)
        with env(PKEXEC_UID="1000"), \
                mock.patch("redosint.ownership.pwd.getpwuid", return_value=cuenta):
            self.assertEqual(ownership.session_ids(), (1000, 1000))

    def test_gid_menos_uno_sin_cuenta(self):
        with env(PKEXEC_UID="4242"), \
                mock.patch("redosint.ownership.pwd.getpwuid", side_effect=KeyError):
            self.assertEqual(ownership.session_ids(), (4242, -1))

    def test_sudo_uid_tambien_vale(self):
        with env(SUDO_UID="1003", SUDO_GID="1003"):
            self.assertEqual(ownership.session_ids(), (1003, 1003))

    def test_real_ids_fuera_de_root(self):
        with mock.patch("redosint.ownership.is_root", return_value=False):
            self.assertEqual(ownership.real_ids(), (None, None))

    def test_real_ids_uid_sin_cuenta(self):
        with mock.patch("redosint.ownership.is_root", return_value=True), \
                mock.patch("redosint.ownership.session_ids", return_value=(4242, -1)), \
                mock.patch("redosint.ownership._account", return_value=None):
            self.assertEqual(ownership.real_ids(), (None, None))

    def test_real_ids_root_como_uid(self):
        with mock.patch("redosint.ownership.is_root", return_value=True), \
                mock.patch("redosint.ownership.session_ids", return_value=(0, 0)), \
                mock.patch("redosint.ownership._account", return_value=None):
            self.assertEqual(ownership.real_ids(), (0, 0))


class TestGiveBack(unittest.TestCase):
    def test_no_hace_nada_sin_root(self):
        with mock.patch("redosint.ownership.is_root", return_value=False), \
                mock.patch("redosint.ownership.os.chown") as chown:
            ownership.give_back("/tmp/x")
        chown.assert_not_called()

    def test_chown_al_usuario_real(self):
        with mock.patch("redosint.ownership.is_root", return_value=True), \
                mock.patch("redosint.ownership.real_ids", return_value=(1000, 1000)), \
                mock.patch("redosint.ownership.os.chown") as chown:
            ownership.give_back("/tmp/x")
        chown.assert_called_once_with("/tmp/x", 1000, 1000)

    def test_gid_desconocido_usa_menos_uno(self):
        with mock.patch("redosint.ownership.is_root", return_value=True), \
                mock.patch("redosint.ownership.real_ids", return_value=(1000, -1)), \
                mock.patch("redosint.ownership.os.chown") as chown:
            ownership.give_back("/tmp/x")
        chown.assert_called_once_with("/tmp/x", 1000, -1)

    def test_sin_uid_no_chownea(self):
        with mock.patch("redosint.ownership.is_root", return_value=True), \
                mock.patch("redosint.ownership.real_ids", return_value=(None, None)), \
                mock.patch("redosint.ownership.os.chown") as chown:
            ownership.give_back("/tmp/x")
        chown.assert_not_called()

    def test_db_incluye_sidecars(self):
        with mock.patch("redosint.ownership.give_back") as give:
            ownership.give_back_db("/tmp/x.db")
        self.assertEqual([c.args[0] for c in give.call_args_list],
                         ["/tmp/x.db", "/tmp/x.db-wal", "/tmp/x.db-shm"])

    def test_arbol_baja_por_los_hijos(self):
        with tempfile.TemporaryDirectory() as tmp:
            sub = os.path.join(tmp, "pcap")
            os.makedirs(sub)
            f = os.path.join(sub, "a.pcap")
            open(f, "w").close()
            with mock.patch("redosint.ownership.give_back") as give:
                ownership.give_back_tree(tmp)
            vistos = {c.args[0] for c in give.call_args_list}
        self.assertEqual(vistos, {tmp, sub, f})


class TestAudit(unittest.TestCase):
    def test_detecta_dueno_ajeno(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = os.path.join(tmp, "x.db")
            open(f, "w").close()
            with mock.patch("redosint.ownership.expected_uid",
                            return_value=os.getuid() + 12345):
                self.assertEqual(ownership.audit([tmp]), sorted({tmp, f}))

    def test_limpio(self):
        with tempfile.TemporaryDirectory() as tmp:
            open(os.path.join(tmp, "x.db"), "w").close()
            with mock.patch("redosint.ownership.expected_uid",
                            return_value=os.getuid()):
                self.assertEqual(ownership.audit([tmp]), [])

    def test_ruta_inexistente_se_ignora(self):
        with mock.patch("redosint.ownership.expected_uid", return_value=0):
            self.assertEqual(ownership.audit(["/no/existe/xyz"]), [])


class TestRepair(unittest.TestCase):
    def test_argv_con_usuario(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch("redosint.ownership.session_ids", return_value=(1000, 1000)):
                argv = ownership.repair_argv([tmp, "/no/existe"])
        self.assertEqual(argv, ["chown", "-R", "1000:1000", tmp])

    def test_sin_rutas_no_hay_argv(self):
        self.assertIsNone(ownership.repair_argv(["/no/existe/xyz"]))

    def test_display_usa_rutas_relativas(self):
        with tempfile.TemporaryDirectory() as tmp:
            argv = ["chown", "-R", "1000:1000", os.path.join(tmp, "data")]
            with mock.patch("redosint.ownership.repair_argv", return_value=argv), \
                    mock.patch("redosint.ownership.BASE", tmp):
                self.assertEqual(ownership.repair_display(), "chown -R 1000:1000 data")


class TestHardenDir(unittest.TestCase):
    def test_crea_bajo_prefijo_compartido(self):
        """Bajo /tmp no se chmod-ea un padre compartido, pero si se crea."""
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "data")
            util.harden_dir(target)
            self.assertTrue(os.path.isdir(target))

    def test_endurece_lo_que_creo(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "data")
            util.harden_dir(target)
            self.assertEqual(os.stat(target).st_mode & 0o777, 0o700)

    def test_no_cambia_el_modo_de_un_compartido_existente(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o755)
            util.harden_dir(tmp)
            self.assertEqual(os.stat(tmp).st_mode & 0o777, 0o755)

    def test_ruta_vacia(self):
        util.harden_dir("")


class TestConnChown(unittest.TestCase):
    def test_conn_devuelve_el_directorio(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "data", "x.db")
            with mock.patch("redosint.ownership.give_back") as give:
                db.conn(target)
                db.close(target)
            dirs = [c.args[0] for c in give.call_args_list]
            self.assertIn(os.path.join(tmp, "data"), dirs)

    def test_conn_devuelve_los_archivos(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "x.db")
            with mock.patch("redosint.ownership.give_back") as give:
                db.conn(target)
                db.close(target)
            archivos = [c.args[0] for c in give.call_args_list]
        self.assertIn(target + "-wal", archivos)
        self.assertIn(target, archivos)


if __name__ == "__main__":
    unittest.main()
