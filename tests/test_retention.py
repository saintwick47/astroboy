# Archivo: test_retention.py
# Ruta: tests/test_retention.py
import os
import tempfile
import unittest

from redosint import db, retention


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "pcap")
        os.makedirs(self.root)
        self.cfg = type("Cfg", (), {"db": os.path.join(self.tmp.name, "x.db")})()
        self.c = db.conn(self.cfg.db)
        self.addCleanup(db.close, self.cfg.db)

    def _pcap(self, nombre, tamano=400, mtime=1_000_000):
        path = os.path.join(self.root, nombre)
        with open(path, "wb") as fh:
            fh.write(b"x" * tamano)
        os.utime(path, (mtime, mtime))
        return path

    def _ref(self, path):
        self.c.execute("INSERT INTO creds(proto,host,pcap_file,frame_no) "
                       "VALUES('ftp','a',?,1)", (path,))
        self.c.commit()


class TestPoda(Base):
    def test_borra_del_mas_viejo_al_mas_nuevo(self):
        viejo = self._pcap("a.pcap", mtime=1_000_000)
        nuevo = self._pcap("b.pcap", mtime=2_000_000)
        res = retention.prune(self.cfg, 500, root=self.root)
        self.assertFalse(os.path.exists(viejo))
        self.assertTrue(os.path.exists(nuevo))
        self.assertEqual(res["deleted"], 1)

    def test_no_toca_referenciados(self):
        viejo = self._pcap("a.pcap", mtime=1_000_000)
        self._pcap("b.pcap", mtime=2_000_000)
        self._ref(viejo)
        retention.prune(self.cfg, 500, root=self.root)
        self.assertTrue(os.path.exists(viejo))

    def test_respeta_keep(self):
        uno = self._pcap("a.pcap", mtime=1_000_000)
        self._pcap("b.pcap", mtime=2_000_000)
        retention.prune(self.cfg, 500, root=self.root, keep=[uno])
        self.assertTrue(os.path.exists(uno))

    def test_por_debajo_del_tope_no_hace_nada(self):
        self._pcap("a.pcap", 100)
        res = retention.prune(self.cfg, 10_000, root=self.root)
        self.assertEqual(res["deleted"], 0)

    def test_cero_desactiva(self):
        self._pcap("a.pcap", 400)
        self._pcap("b.pcap", 400)
        res = retention.prune(self.cfg, 0, root=self.root)
        self.assertEqual(res["deleted"], 0)

    def test_avisa_si_todo_esta_referenciado(self):
        uno = self._pcap("a.pcap", tamano=700, mtime=1_000_000)
        dos = self._pcap("b.pcap", tamano=400, mtime=2_000_000)
        self._ref(uno)
        self._ref(dos)
        res = retention.prune(self.cfg, 500, root=self.root, conexion=self.c)
        self.assertEqual(res["deleted"], 0)
        self.assertGreater(res["total"], 500)
        self.assertTrue(os.path.exists(uno))

    def test_archivo_mayor_al_tope_no_referenciado_se_borra(self):
        grande = self._pcap("g.pcap", tamano=5000)
        res = retention.prune(self.cfg, 1000, root=self.root)
        self.assertFalse(os.path.exists(grande))
        self.assertEqual(res["total"], 0)

    def test_ignora_lo_que_no_es_pcap(self):
        otro = os.path.join(self.root, "notas.txt")
        with open(otro, "wb") as fh:
            fh.write(b"x" * 400)
        retention.prune(self.cfg, 10, root=self.root)
        self.assertTrue(os.path.exists(otro))


if __name__ == "__main__":
    unittest.main()
