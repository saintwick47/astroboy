# Archivo: evidence_export.py
# Ruta: redosint/evidence_export.py
"""Empaqueta en un ZIP los pcaps de una corrida, con manifiesto SHA256."""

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


def _collect(c):
    paths = set()
    for table in TABLES:
        for row in c.execute(
                f"SELECT DISTINCT pcap_file FROM {table} "
                f"WHERE pcap_file IS NOT NULL"):
            if row[0]:
                paths.add(row[0])
    return sorted(paths)


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def export(cfg, run_id=None, out_dir=None, root=None):
    root = root or PCAP_ROOT
    out_dir = out_dir or cfg.out
    os.makedirs(out_dir, exist_ok=True)
    c = db.conn(cfg.db)
    try:
        paths = _collect(c)
    finally:
        db.close(cfg.db)

    prefix = f"{int(run_id):06d}-" if run_id else None
    if prefix:
        paths = [p for p in paths if os.path.basename(p).startswith(prefix)]

    out = os.path.join(out_dir, f"evidence-run{run_id or 'all'}.zip")
    manifest = {
        "tool": "redosint",
        "version": __version__,
        "run_id": run_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files": [],
        "missing": [],
        "rejected": [],
    }
    seen = set()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in paths:
            if not _inside(path, root):
                manifest["rejected"].append(path)
                continue
            if not os.path.isfile(path):
                manifest["missing"].append(os.path.basename(path))
                continue
            name = os.path.basename(path)
            if name in seen:
                continue
            seen.add(name)
            zf.write(path, name)
            manifest["files"].append({
                "name": name,
                "bytes": os.path.getsize(path),
                "sha256": _sha256(path),
            })
        zf.writestr("manifest.json",
                     json.dumps(manifest, indent=2, ensure_ascii=False))
    ownership.give_back(out)
    ownership.give_back(out_dir)
    return out
