# Archivo: evidence_export.py
# Ruta: redosint/evidence_export.py
"""Empaqueta en un ZIP los pcaps de una corrida, con manifiesto SHA256.

Los pcap de replay viven fuera de data/pcap y no llevan prefijo de run: se
incluyen igual, se listan en `outside` y el filtro por run usa la columna
run_id donde existe y el prefijo del nombre solo como respaldo.
"""

import hashlib
import json
import os
import zipfile
from datetime import datetime, timezone

from . import __version__, db, ownership
from .config import DATA

PCAP_ROOT = os.path.join(DATA, "pcap")
TABLES = ("creds", "wifi_cred", "bssid", "hosts", "eap")


def _inside(path, root):
    real = os.path.realpath(path)
    base = os.path.realpath(root)
    return real == base or real.startswith(base + os.sep)


def _collect(c, run_id=None):
    """Rutas de evidencia del run. run_id manda donde la tabla lo tiene."""
    prefix = f"{int(run_id):06d}-" if run_id else None
    paths = set()
    for table in TABLES:
        has_run = "run_id" in db.columns(c, table)
        sql = f"SELECT DISTINCT pcap_file FROM {table} WHERE pcap_file IS NOT NULL"
        args = ()
        if run_id is not None and has_run:
            sql += " AND run_id=?"
            args = (run_id,)
        for row in c.execute(sql, args):
            path = row[0]
            if not path:
                continue
            if prefix and not has_run and not os.path.basename(path).startswith(prefix):
                continue
            paths.add(path)
    return sorted(paths)


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def export(cfg, run_id=None, out_dir=None, root=None, strict_root=False):
    root = root or PCAP_ROOT
    out_dir = out_dir or cfg.out
    c = db.conn(cfg.db)
    try:
        paths = _collect(c, run_id)
    finally:
        db.close(cfg.db)

    outside = [p for p in paths if not _inside(p, root)]
    if strict_root and outside:
        raise SystemExit(f"[error] {len(outside)} pcap fuera de {root}")

    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, f"evidence-run{run_id or 'all'}.zip")
    manifest = {
        "tool": "redosint",
        "version": __version__,
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files": [],
        "missing": [],
        "outside": [],
        "skipped": [],
    }
    used = {}
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in paths:
            real = os.path.realpath(path)
            if real in used:
                manifest["skipped"].append(os.path.basename(path))
                continue
            if not os.path.isfile(real):
                manifest["missing"].append(os.path.basename(path))
                continue
            base = os.path.basename(real)
            name = base
            if name in used.values():
                # dos directorios distintos con el mismo nombre de archivo
                name = f"{len(used) + 1:03d}-{base}"
            used[real] = name
            if not _inside(real, root):
                manifest["outside"].append(name)
            zf.write(real, name)
            manifest["files"].append({
                "name": name,
                "source": real,
                "bytes": os.path.getsize(real),
                "sha256": _sha256(real),
            })
        zf.writestr("manifest.json",
                    json.dumps(manifest, indent=2, ensure_ascii=False))
    ownership.give_back(out)
    ownership.give_back(out_dir)
    return out
