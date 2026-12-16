# Archivo: test_migrations.py
# Ruta: tests/test_migrations.py
import os
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

from redosint import crypto, db

LATEST = db.MIGRATIONS[-1][0]

OLD_SCHEMA = """
CREATE TABLE runs(id INTEGER PRIMARY KEY, started TEXT, ended TEXT, mode TEXT, iface TEXT, meta TEXT);
CREATE TABLE bssid(id INTEGER PRIMARY KEY, bssid TEXT UNIQUE, ssid TEXT, hidden INT DEFAULT 0,
  channel INT, crypto TEXT, vendor TEXT, first_seen TEXT, last_seen TEXT, lat REAL, lon REAL, dist_km REAL, notes TEXT);
CREATE TABLE clients(mac TEXT PRIMARY KEY, vendor TEXT, first_seen TEXT, last_seen TEXT, notes TEXT);
CREATE TABLE probes(mac TEXT, ssid TEXT, ts TEXT);
CREATE TABLE hosts(ip TEXT PRIMARY KEY, mac TEXT, hostname TEXT, os TEXT, notes TEXT, first_seen TEXT, last_seen TEXT);
CREATE TABLE services(id INTEGER PRIMARY KEY, ip TEXT, port INT, proto TEXT, banner TEXT, first_seen TEXT);
CREATE TABLE creds(id INTEGER PRIMARY KEY, source TEXT, proto TEXT, host TEXT, username TEXT,
  password TEXT, hash_type TEXT, hashval TEXT, ts TEXT, confidence INT DEFAULT 50);
CREATE TABLE eap(id INTEGER PRIMARY KEY, identity TEXT, mac TEXT, ts TEXT);
CREATE TABLE osint(id INTEGER PRIMARY KEY, kind TEXT, value TEXT, status TEXT DEFAULT 'pending',
  attempts INT DEFAULT 0, next_try REAL DEFAULT 0, result TEXT, ts TEXT);
CREATE TABLE findings(id INTEGER PRIMARY KEY, severity TEXT, title TEXT, detail TEXT, ts TEXT);
"""


class TestMigrations(unittest.TestCase):
    def _path(self):
        tmp = tempfile.mkdtemp()
        p = os.path.join(tmp, "m.db")
        self.addCleanup(db.close, p)
        self.addCleanup(crypto.set_db, None)
        crypto.set_db(p)
        return p

    def test_base_nueva(self):
        p = self._path()
        c = db.conn(p)
        self.assertEqual(db.schema_version(c), LATEST)
        for t in ("runs", "bssid", "clients", "probes", "hosts", "services",
                  "creds", "eap", "osint", "findings"):
            self.assertIn(t, [r[0] for r in c.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")])
        for col in ("fp", "hits", "first_ts", "last_ts", "pcap_file", "frame_no",
                    "key_id", "nt_user", "nt_domain", "challenge", "nt_response",
                    "vantage", "vantage_type", "profile", "evidence_ts"):
            self.assertIn(col, db.columns(c, "creds"))
        self.assertIn("profile", db.columns(c, "runs"))
        self.assertIn("vantage_type", db.columns(c, "runs"))
        for col in ("kind", "pmkid", "eapol_hex", "line", "hashcat_mode", "run_id"):
            self.assertIn(col, db.columns(c, "wifi_cred"))
        self.assertIn("id", db.columns(c, "probes"))
        self.assertIn("hits", db.columns(c, "probes"))
        for col in ("role", "role_src", "model", "vendor", "http_title", "ports",
                    "pcap_file", "frame_no"):
            self.assertIn(col, db.columns(c, "hosts"))

    def test_migra_base_vieja(self):
        p = self._path()
        raw = sqlite3.connect(p)
        self.addCleanup(raw.close)
        raw.executescript(OLD_SCHEMA)
        raw.execute("INSERT INTO probes(mac,ssid,ts) VALUES('aa:bb:cc:dd:ee:ff','Coop','2026-01-01T00:00:00')")
        raw.execute("INSERT INTO creds(source,proto,host,username,password,ts,confidence) "
                    "VALUES('wire','ftp','h',?,?,'2026-01-01T00:00:00',50)",
                    (crypto.enc("u"), crypto.enc("p")))
        raw.execute("INSERT INTO creds(source,proto,host,username,password,ts,confidence) "
                    "VALUES('wire','ftp','h',?,?,'2026-01-02T00:00:00',90)",
                    (crypto.enc("u"), crypto.enc("p")))
        raw.execute("PRAGMA user_version=0")
        raw.commit()
        raw.close()

        c = db.conn(p)
        self.assertEqual(db.schema_version(c), LATEST)
        row = c.execute("SELECT COUNT(*) n, MAX(hits) h, MIN(first_ts) f, MAX(last_ts) l FROM creds").fetchone()
        self.assertEqual(row["n"], 1)
        self.assertEqual(row["h"], 2)
        self.assertEqual(row["f"], "2026-01-01T00:00:00")
        self.assertEqual(row["l"], "2026-01-02T00:00:00")
        self.assertIsNotNone(c.execute("SELECT fp FROM creds").fetchone()[0])
        self.assertIn("id", db.columns(c, "probes"))
        self.assertEqual(c.execute("SELECT COUNT(*) FROM probes").fetchone()[0], 1)

    def test_hosts_gana_evidencia_sin_inventar(self):
        """La v7 agrega columnas; las filas viejas quedan con NULL, no se rellenan."""
        p = self._path()
        raw = sqlite3.connect(p)
        self.addCleanup(raw.close)
        raw.executescript(OLD_SCHEMA)
        raw.execute("INSERT INTO hosts(ip,hostname) VALUES('10.0.0.5','router')")
        raw.execute("PRAGMA user_version=0")
        raw.commit()
        raw.close()

        c = db.conn(p)
        self.assertEqual(db.schema_version(c), LATEST)
        self.assertIn("pcap_file", db.columns(c, "hosts"))
        self.assertIn("frame_no", db.columns(c, "hosts"))
        row = c.execute("SELECT pcap_file, frame_no, hostname FROM hosts").fetchone()
        self.assertIsNone(row["pcap_file"])
        self.assertIsNone(row["frame_no"])
        self.assertEqual(row["hostname"], "router")

    def test_smb_identidad_estable(self):
        from scapy.layers.ntlm import NTLM_AUTHENTICATE

        def type3(user, domain=b"COOP"):
            pkt = NTLM_AUTHENTICATE(
                LmChallengeResponse=b"\x00" * 24,
                NtChallengeResponse=b"\x01" * 24,
                DomainName=domain, UserName=user, Workstation=b"WS01",
                NegotiateFlags=0x1)
            return bytes(pkt).hex()

        p = self._path()
        raw = sqlite3.connect(p)
        raw.row_factory = sqlite3.Row
        db._migrate_1(raw)
        raw.execute("PRAGMA user_version=1")
        for user, stamp in ((b"juan", "2026-01-01T00:00:00"),
                            (b"juan", "2026-01-02T00:00:00"),
                            (b"pedro", "2026-01-03T00:00:00")):
            raw.execute("INSERT INTO creds(source,proto,host,hash_type,hashval,ts,confidence) "
                        "VALUES('wire','smb','10.0.0.5','ntlmssp',?,?,80)",
                        (crypto.enc(type3(user)), stamp))
        raw.execute("INSERT INTO creds(source,proto,host,username,password,ts,confidence) "
                    "VALUES('wire','ftp','10.0.0.9','basura','basura','2026-01-01T00:00:00',50)")
        raw.commit()
        raw.close()

        c = db.conn(p)
        self.assertEqual(db.schema_version(c), LATEST)
        rows = c.execute("SELECT * FROM creds WHERE proto='smb' ORDER BY id").fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["hits"], 2)
        self.assertEqual(crypto.dec(rows[0]["nt_user"]), "juan")
        self.assertEqual(crypto.dec(rows[1]["nt_user"]), "pedro")
        self.assertIsNotNone(rows[0]["fp"])
        self.assertIsNotNone(rows[0]["key_id"])
        self.assertIsNone(rows[0]["challenge"])
        ftp = c.execute("SELECT fp, key_id FROM creds WHERE proto='ftp'").fetchone()
        self.assertIsNone(ftp["fp"])
        self.assertIsNone(ftp["key_id"])

    def test_smb_clave_ajena_no_fusiona(self):
        p = self._path()
        raw = sqlite3.connect(p)
        raw.row_factory = sqlite3.Row
        db._migrate_1(raw)
        raw.execute("PRAGMA user_version=1")
        for _ in range(2):
            raw.execute("INSERT INTO creds(source,proto,host,hash_type,hashval,ts,confidence) "
                        "VALUES('wire','smb','10.0.0.7','ntlmssp','no-es-fernet','2026-01-01T00:00:00',80)")
        raw.commit()
        raw.close()

        c = db.conn(p)
        rows = c.execute("SELECT fp, key_id FROM creds WHERE proto='smb'").fetchall()
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(r["fp"] is None for r in rows))
        self.assertTrue(all(r["key_id"] is None for r in rows))

    def test_ventana_de_crash(self):
        p = self._path()
        raw = sqlite3.connect(p)
        raw.row_factory = sqlite3.Row
        db._migrate_1(raw)
        raw.execute("PRAGMA user_version=1")
        raw.commit()
        db._migrate_2(raw)
        raw.execute("PRAGMA user_version=1")
        raw.commit()
        self.assertEqual(db.migrate(raw), LATEST)
        self.assertIn("first_ts", db.columns(raw, "probes"))
        self.assertIn("hits", db.columns(raw, "probes"))
        raw.close()

    def test_concurrente(self):
        p = self._path()
        raw = sqlite3.connect(p)
        raw.row_factory = sqlite3.Row
        db._migrate_1(raw)
        raw.execute("PRAGMA journal_mode=WAL")
        raw.execute("PRAGMA user_version=1")
        raw.commit()
        raw.close()

        barrier = threading.Barrier(2)
        errors = []

        def worker():
            c = sqlite3.connect(p, timeout=30)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA busy_timeout=30000")
            barrier.wait()
            try:
                db.migrate(c)
            except Exception as exc:          # noqa: BLE001
                errors.append(exc)
            finally:
                c.close()

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        c = sqlite3.connect(p)
        self.addCleanup(c.close)
        self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0], LATEST)

    def test_rollback_atomico(self):
        p = self._path()
        c = sqlite3.connect(p)
        self.addCleanup(c.close)
        c.row_factory = sqlite3.Row

        def boom(cc):
            cc.execute("CREATE TABLE parcial(x)")
            raise RuntimeError("fallo simulado")

        with mock.patch.object(db, "MIGRATIONS",
                               [(1, lambda cc: cc.execute("CREATE TABLE uno(x)")), (2, boom)]):
            with self.assertRaises(RuntimeError):
                db.migrate(c)
        self.assertEqual(c.execute("PRAGMA user_version").fetchone()[0], 0)
        names = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        self.assertEqual(names, [])

    def test_idempotente(self):
        p = self._path()
        c = db.conn(p)
        self.assertEqual(db.schema_version(c), LATEST)
        db.close(p)
        c = db.conn(p)
        self.assertEqual(db.schema_version(c), LATEST)
        self.assertEqual(db.migrate(c), LATEST)


if __name__ == "__main__":
    unittest.main()
