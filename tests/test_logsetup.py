# Archivo: test_logsetup.py
# Ruta: tests/test_logsetup.py
import logging
import os
import stat
import tempfile
import unittest

from redosint import logsetup


class TestLogSetup(unittest.TestCase):
    def test_archivo_debug_traceback_y_permisos(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "x.log")
        old_file = os.environ.get("REDOSINT_LOG_FILE")
        old_console = os.environ.get("REDOSINT_CONSOLE_LEVEL")
        os.environ["REDOSINT_LOG_FILE"] = path
        os.environ["REDOSINT_CONSOLE_LEVEL"] = "CRITICAL"

        def restore():
            for key, val in (("REDOSINT_LOG_FILE", old_file),
                             ("REDOSINT_CONSOLE_LEVEL", old_console)):
                if val is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = val
            logsetup.setup(force=True)

        self.addCleanup(restore)
        got = logsetup.setup(force=True)
        self.assertEqual(got, path)
        self.assertEqual(logsetup.setup(), path)

        log = logging.getLogger("redosint.test")
        log.debug("detalle 123")
        try:
            1 / 0
        except ZeroDivisionError:
            log.exception("fallo controlado")
        for handler in logging.getLogger().handlers:
            handler.flush()

        with open(path, encoding="utf-8") as fh:
            data = fh.read()
        self.assertIn("detalle 123", data)
        self.assertIn("fallo controlado", data)
        self.assertIn("ZeroDivisionError", data)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(tmp).st_mode), 0o700)


if __name__ == "__main__":
    unittest.main()
