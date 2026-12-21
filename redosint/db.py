# Archivo: db.py
# Ruta: redosint/db.py
import atexit
import os
import sqlite3
import stat
import threading
from datetime import datetime

from . import crypto, ownership
from .util import harden_dir

_local = threading.local()

BASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, started TEXT, ended TEXT, mode TEXT, iface TEXT, meta TEXT);
CREATE TABLE IF NOT EXISTS bssid(id INTEGER PRIMARY KEY, bssid TEXT UNIQUE, ssid TEXT, hidden INT DEFAULT 0,
  channel INT, crypto TEXT, vendor TEXT, first_seen TEXT, last_seen TEXT, lat REAL, lon REAL, dist_km REAL, notes TEXT);
CREATE TABLE IF NOT EXISTS clients(mac TEXT PRIMARY KEY, vendor TEXT, first_seen TEXT, last_seen TEXT, notes TEXT);
CREATE TABLE IF NOT EXISTS probes(id INTEGER PRIMARY KEY, mac TEXT, ssid TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS hosts(ip TEXT PRIMARY KEY, mac TEXT, hostname TEXT, os TEXT, notes TEXT, first_seen TEXT, last_seen TEXT);
CREATE TABLE IF NOT EXISTS services(id INTEGER PRIMARY KEY, ip TEXT, port INT, proto TEXT, banner TEXT, first_seen TEXT);
CREATE TABLE IF NOT EXISTS creds(id INTEGER PRIMARY KEY, source TEXT, proto TEXT, host TEXT, username TEXT,
  password TEXT, hash_type TEXT, hashval TEXT, ts TEXT, confidence INT DEFAULT 50);
CREATE TABLE IF NOT EXISTS eap(id INTEGER PRIMARY KEY, identity TEXT, mac TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS osint(id INTEGER PRIMARY KEY, kind TEXT, value TEXT, status TEXT DEFAULT 'pending',
  attempts INT DEFAULT 0, next_try REAL DEFAULT 0, result TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, severity TEXT, title TEXT, detail TEXT, ts TEXT);
CREATE INDEX IF NOT EXISTS idx_osint_status ON osint(status, next_try);
CREATE INDEX IF NOT EXISTS idx_osint_kind_value ON osint(kind, value);
CREATE INDEX IF NOT EXISTS idx_findings_dedup ON findings(severity, title, detail);
CREATE INDEX IF NOT EXISTS idx_probes_mac ON probes(mac);
CREATE INDEX IF NOT EXISTS idx_creds_host ON creds(host);
"""


BASE_STATEMENTS = [stmt.strip() for stmt in BASE_SCHEMA.split(";") if stmt.strip()]


def _migrate_1(c):
    """Esquema base (v1). Sentencia por sentencia para no romper la transaccion."""
    for stmt in BASE_STATEMENTS:
        c.execute(stmt)


def _add_column(c, table, column, decl):
    if column not in columns(c, table):
        c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def _drop_column(c, table, column):
    if column in columns(c, table):
        try:
            c.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
        except sqlite3.OperationalError:
            pass


def _rebuild_probes(c):
    """Normaliza probes a (id, mac, ssid, first_ts, last_ts, hits) con UNIQUE(mac,ssid)."""
    required = {"id", "mac", "ssid", "first_ts", "last_ts", "hits"}
    if required <= set(columns(c, "probes")):
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_probes_mac_ssid ON probes(mac,ssid)")
        return
    c.execute("DROP TABLE IF EXISTS probes_new")
    c.execute("""CREATE TABLE probes_new(
                   id INTEGER PRIMARY KEY, mac TEXT, ssid TEXT,
                   first_ts TEXT, last_ts TEXT, hits INTEGER DEFAULT 1)""")
    c.execute("""INSERT INTO probes_new(mac,ssid,first_ts,last_ts,hits)
                 SELECT mac, COALESCE(ssid,''), MIN(ts), MAX(ts), COUNT(*)
                 FROM probes GROUP BY mac, COALESCE(ssid,'')""")
    c.execute("DROP TABLE probes")
    c.execute("ALTER TABLE probes_new RENAME TO probes")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_probes_mac_ssid ON probes(mac,ssid)")


def _migrate_2(c):
    """Dedupe/rollup. Reserva columnas de evidencia para O-3 sin perder procedencia."""
    from . import crypto

    for table in ("creds", "bssid", "eap"):
        _add_column(c, table, "pcap_file", "TEXT")
        _add_column(c, table, "frame_no", "INTEGER")
    for column, decl in (("fp", "TEXT"), ("hits", "INTEGER DEFAULT 1"),
                         ("first_ts", "TEXT"), ("last_ts", "TEXT")):
        _add_column(c, "creds", column, decl)

    rows = c.execute("SELECT id,proto,host,username,password,hashval,ts FROM creds").fetchall()
    for row in rows:
        fingerprint = None
        if not (row["proto"] == "smb" or row["hashval"]):
            user = crypto.dec_or_none(row["username"])
            pw = crypto.dec_or_none(row["password"])
            if user is not None and pw is not None:
                fingerprint = crypto.fp(row["proto"], row["host"], user, pw)
        c.execute("""UPDATE creds SET fp=?,
                     first_ts=COALESCE(first_ts, ts), last_ts=COALESCE(last_ts, ts),
                     hits=COALESCE(hits, 1) WHERE id=?""", (fingerprint, row["id"]))

    c.execute("""UPDATE creds SET
                 hits=(SELECT COUNT(*) FROM creds c2 WHERE c2.fp=creds.fp),
                 first_ts=(SELECT MIN(ts) FROM creds c2 WHERE c2.fp=creds.fp),
                 last_ts=(SELECT MAX(ts) FROM creds c2 WHERE c2.fp=creds.fp)
                 WHERE fp IS NOT NULL""")
    c.execute("""DELETE FROM creds WHERE fp IS NOT NULL AND id NOT IN
                 (SELECT MIN(id) FROM creds WHERE fp IS NOT NULL GROUP BY fp)""")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_creds_fp ON creds(fp)")

    _rebuild_probes(c)


def _migrate_3(c):
    """Identidad NTLM por (host,user,domain), key_id y evidencia sin perdida."""
    from . import crypto, ntlm

    for column, decl in (("key_id", "TEXT"), ("nt_user", "TEXT"),
                         ("nt_domain", "TEXT"), ("challenge", "TEXT"),
                         ("nt_response", "TEXT")):
        _add_column(c, "creds", column, decl)

    c.execute("DROP INDEX IF EXISTS idx_creds_fp")

    rows = c.execute("""SELECT id,proto,host,username,password,hashval
                        FROM creds""").fetchall()
    for row in rows:
        fpv = key = nt_user = nt_domain = nt_resp = None
        is_smb = (row["proto"] or "").lower() == "smb" or bool(row["hashval"])
        if is_smb:
            blob = crypto.dec_or_none(row["hashval"])
            info = None
            if blob:
                try:
                    info = ntlm.parse_ntlmssp(bytes.fromhex(blob))
                except ValueError:
                    info = None
            if info and info.get("type") == ntlm.TYPE3:
                user = info.get("user") or ""
                domain = info.get("domain") or ""
                fpv = crypto.fp("smb", row["host"], user.lower(), domain.lower())
                key = crypto.key_id()
                nt_user = crypto.enc(user)
                nt_domain = crypto.enc(domain)
                nt_resp = crypto.enc(info["nt"].hex())
        else:
            user = crypto.dec_or_none(row["username"])
            pw = crypto.dec_or_none(row["password"])
            if user is not None and pw is not None:
                fpv = crypto.fp(row["proto"], row["host"], user, pw)
                key = crypto.key_id()
        c.execute("""UPDATE creds SET fp=?, key_id=?, nt_user=?, nt_domain=?,
                     nt_response=? WHERE id=?""",
                  (fpv, key, nt_user, nt_domain, nt_resp, row["id"]))

    groups = {}
    for row in c.execute("SELECT id, fp FROM creds WHERE fp IS NOT NULL").fetchall():
        groups.setdefault(row["fp"], []).append(row["id"])
    for fpv, ids in groups.items():
        if len(ids) < 2:
            continue
        keeper = min(ids)
        c.execute("""UPDATE creds SET
            hits=(SELECT SUM(COALESCE(hits,1)) FROM creds WHERE fp=?),
            first_ts=(SELECT MIN(COALESCE(ts,first_ts)) FROM creds WHERE fp=?),
            last_ts=(SELECT MAX(COALESCE(ts,last_ts)) FROM creds WHERE fp=?),
            confidence=(SELECT MAX(confidence) FROM creds WHERE fp=?),
            pcap_file=(SELECT pcap_file FROM creds WHERE fp=? AND pcap_file IS NOT NULL
                       ORDER BY COALESCE(first_ts,ts), id LIMIT 1),
            frame_no=(SELECT frame_no FROM creds WHERE fp=? AND frame_no IS NOT NULL
                      ORDER BY COALESCE(first_ts,ts), id LIMIT 1),
            hashval=(SELECT hashval FROM creds WHERE fp=? AND hashval IS NOT NULL
                     ORDER BY COALESCE(last_ts,ts) DESC, id DESC LIMIT 1),
            challenge=(SELECT challenge FROM creds WHERE fp=? AND challenge IS NOT NULL
                       ORDER BY COALESCE(last_ts,ts) DESC, id DESC LIMIT 1),
            nt_response=(SELECT nt_response FROM creds WHERE fp=? AND nt_response IS NOT NULL
                         ORDER BY COALESCE(last_ts,ts) DESC, id DESC LIMIT 1),
            nt_user=COALESCE(nt_user,(SELECT nt_user FROM creds WHERE fp=? AND nt_user IS NOT NULL LIMIT 1)),
            nt_domain=COALESCE(nt_domain,(SELECT nt_domain FROM creds WHERE fp=? AND nt_domain IS NOT NULL LIMIT 1)),
            key_id=COALESCE(key_id,(SELECT key_id FROM creds WHERE fp=? AND key_id IS NOT NULL LIMIT 1))
            WHERE id=?""",
                  (fpv, fpv, fpv, fpv, fpv, fpv, fpv, fpv, fpv, fpv, fpv, fpv, keeper))
        c.execute("DELETE FROM creds WHERE fp=? AND id<>?", (fpv, keeper))

    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_creds_fp ON creds(fp)")


def _migrate_4(c):
    """Perfil/vantage por corrida y columnas reservadas para Fase 1/2."""
    for column in ("profile", "vantage_type"):
        _add_column(c, "runs", column, "TEXT")
    for table in ("creds", "bssid", "eap"):
        for column in ("profile", "vantage_type"):
            _add_column(c, table, column, "TEXT")
    for column in ("pmkid", "eapol_hash", "mschap", "vantage", "evidence_ts"):
        _add_column(c, "creds", column, "TEXT")


WIFI_CRED_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS wifi_cred(
         id INTEGER PRIMARY KEY,
         kind TEXT NOT NULL CHECK(kind IN ('pmkid','eapol','mschap')),
         bssid TEXT, sta TEXT, essid_hex TEXT,
         pmkid TEXT, ap_nonce TEXT, sta_nonce TEXT, replay INTEGER,
         mic TEXT, eapol_hex TEXT,
         challenge TEXT, response TEXT, username TEXT,
         line TEXT, hashcat_mode INTEGER,
         pcap_file TEXT, frame_no INTEGER,
         hits INTEGER DEFAULT 1, first_ts TEXT, last_ts TEXT,
         run_id INTEGER)""",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_pmkid ON wifi_cred(pmkid) WHERE kind='pmkid'",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_eapol "
    "ON wifi_cred(bssid,sta,ap_nonce,replay) WHERE kind='eapol'",
    "CREATE UNIQUE INDEX IF NOT EXISTS ux_mschap "
    "ON wifi_cred(bssid,sta,username) WHERE kind='mschap'",
    "CREATE INDEX IF NOT EXISTS idx_wifi_cred_kind ON wifi_cred(kind,last_ts)",
]


def _migrate_5(c):
    """Tabla propia de material WPA; saca las columnas viejas de creds."""
    for stmt in WIFI_CRED_SCHEMA:
        c.execute(stmt)
    for column in ("pmkid", "eapol_hash", "mschap"):
        _drop_column(c, "creds", column)


def _migrate_6(c):
    """Rol, modelo y banner de los hosts: identifica gateway y CPE."""
    for column, decl in (("role", "TEXT"), ("role_src", "TEXT"),
                         ("model", "TEXT"), ("vendor", "TEXT"),
                         ("http_title", "TEXT"), ("ports", "TEXT")):
        _add_column(c, "hosts", column, decl)
    c.execute("CREATE INDEX IF NOT EXISTS idx_hosts_role ON hosts(role)")


def _migrate_7(c):
    """Evidencia de frame en hosts: de que pcap salio cada nodo.

    Igual que en creds: first-wins, la fila conserva el primer frame que la
    origino y no se pisa con las repeticiones.
    """
    for column, decl in (("pcap_file", "TEXT"), ("frame_no", "INTEGER")):
        _add_column(c, "hosts", column, decl)


def _migrate_8(c):
    c.execute("""CREATE TABLE IF NOT EXISTS rdap(
        cidr TEXT PRIMARY KEY,
        handle TEXT,
        org TEXT,
        ts TEXT)""")


def _migrate_9(c):
    c.execute("""CREATE TABLE IF NOT EXISTS objetivo(
        ip TEXT PRIMARY KEY,
        score INTEGER DEFAULT 0,
        estado TEXT DEFAULT 'pendiente',
        intentos INTEGER DEFAULT 0,
        ts TEXT)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_objetivo_cola "
              "ON objetivo(estado, score DESC)")


# Cada migracion es (version, funcion). Se aplican en orden y solo una vez.
# Regla: nunca editar una migracion ya publicada; agregar la siguiente.
MIGRATIONS = [
    (1, _migrate_1),
    (2, _migrate_2),
    (3, _migrate_3),
    (4, _migrate_4),
    (5, _migrate_5),
    (6, _migrate_6),
    (7, _migrate_7),
    (8, _migrate_8),
    (9, _migrate_9),
]


def schema_version(c):
    return int(c.execute("PRAGMA user_version").fetchone()[0])


def migrate(c):
    if not any(version > schema_version(c) for version, _ in MIGRATIONS):
        return schema_version(c)
    c.execute("BEGIN IMMEDIATE")
    try:
        current = schema_version(c)
        for version, fn in MIGRATIONS:
            if version > current:
                fn(c)
                c.execute(f"PRAGMA user_version={int(version)}")
        c.commit()
    except Exception:
        c.rollback()
        raise
    return schema_version(c)


def columns(c, table):
    return [r[1] for r in c.execute(f"PRAGMA table_info({table})")]


def _chmod_private(path, mode=stat.S_IRUSR | stat.S_IWUSR):
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _permission_hint(path):
    """Como devolver la propiedad del padre real de la DB, no del proyecto."""
    parent = os.path.dirname(path) or "."
    uid, gid = ownership.session_ids()
    return (f"[error] no se pudo abrir {path}\n"
            f"        si la creó root, devolvé la propiedad y reintentá:\n"
            f"        chown -R {uid}:{gid} {parent}")


def conn(path, tag=None):
    """Conexion por (hilo, ruta, tag). Un tag por modulo evita compartir conexion."""
    cache = getattr(_local, "conns", None)
    if cache is None:
        cache = _local.conns = {}
    db_path = os.path.abspath(path)
    crypto.set_db(db_path)
    key = db_path + (f"|{tag}" if tag else "")
    c = cache.get(key)
    if c is None:
        parent = os.path.dirname(db_path) or "."
        harden_dir(parent)
        ownership.give_back(parent)
        try:
            c = sqlite3.connect(db_path, timeout=30, check_same_thread=False)
        except sqlite3.OperationalError as exc:
            raise SystemExit(f"{_permission_hint(db_path)}\n        detalle: {exc}")
        c.row_factory = sqlite3.Row
        try:
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=30000")
            migrate(c)
            c.commit()
        except sqlite3.OperationalError as exc:
            try:
                c.close()
            except sqlite3.Error:
                pass
            raise SystemExit(f"{_permission_hint(db_path)}\n        detalle: {exc}")
        for suffix in ("", "-wal", "-shm"):
            _chmod_private(db_path + suffix)
        ownership.give_back_db(db_path)
        cache[key] = c
    return c


def close(path=None):
    """Cierra las conexiones del hilo actual para esa ruta (o todas).

    Coincide tambien con las claves que llevan tag ("ruta|tag").
    Devuelve la propiedad de los archivos al usuario real.
    """
    cache = getattr(_local, "conns", None) or {}
    if path is None:
        items = list(cache.items())
    else:
        base = os.path.abspath(path)
        items = [(k, c) for k, c in cache.items() if k.split("|", 1)[0] == base]
    for k, c in items:
        if c is not None:
            try:
                c.commit()
                c.close()
            except Exception:
                pass
            ownership.give_back_db(k.split("|", 1)[0])
    for k, _c in items:
        cache.pop(k, None)


def x(c, sql, args=()):
    return c.execute(sql, args)


def finding(c, sev, title, detail):
    x(c, "INSERT INTO findings(severity,title,detail,ts) VALUES(?,?,?,?)",
      (sev, title, detail, datetime.now().isoformat(timespec="seconds")))


def finding_once(c, sev, title, detail):
    """Inserta el hallazgo solo si no existe uno identico (evita flood por beacon)."""
    cur = x(c, """INSERT INTO findings(severity,title,detail,ts)
                  SELECT ?,?,?,? WHERE NOT EXISTS(
                    SELECT 1 FROM findings WHERE severity=? AND title=? AND detail=?)""",
            (sev, title, detail, datetime.now().isoformat(timespec="seconds"), sev, title, detail))
    return cur.rowcount > 0


def queue(c, kind, value):
    """Encola un objetivo sin duplicar (kind, value)."""
    cur = x(c, """INSERT INTO osint(kind,value,status,ts)
                  SELECT ?,?,'pending',? WHERE NOT EXISTS(
                    SELECT 1 FROM osint WHERE kind=? AND value=?)""",
            (kind, str(value), datetime.now().isoformat(timespec="seconds"), kind, str(value)))
    return cur.rowcount > 0


def start_run(c, mode, iface, meta=None, profile=None, vantage_type=None):
    cur = x(c, "INSERT INTO runs(started,mode,iface,meta,profile,vantage_type) "
               "VALUES(?,?,?,?,?,?)",
            (datetime.now().isoformat(timespec="seconds"), mode, iface, meta,
             profile, vantage_type))
    c.commit()
    return cur.lastrowid


def end_run(c, run_id):
    if run_id is None:
        return
    x(c, "UPDATE runs SET ended=? WHERE id=?",
      (datetime.now().isoformat(timespec="seconds"), run_id))
    c.commit()


def vacuum(path):
    """Compacta la base y devuelve el resultado de PRAGMA integrity_check."""
    c = conn(path)
    try:
        c.commit()
        c.execute("VACUUM")
        result = c.execute("PRAGMA integrity_check").fetchone()[0]
        c.commit()
        return result
    finally:
        close(path)


def counts(c):
    out = {}
    for t in ("runs", "bssid", "clients", "probes", "hosts", "services",
              "creds", "eap", "osint", "findings"):
        out[t] = c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
    return out


# Red de seguridad: si algun llamador olvido db.close(), se cierra al salir.
atexit.register(close)
