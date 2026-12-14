# Archivo: hashcat_export.py
# Ruta: redosint/modules/hashcat_export.py
"""Exportacion de wifi_cred a hashcat 22000/5500 y wrapper de crack/show."""

import logging
import os
import shutil
import subprocess

from .. import db, ownership
from ..config import BASE

log = logging.getLogger("redosint.hashcat")

MODES = (22000, 5500)
CHALLENGE_HEX = 16      # 8 bytes
RESPONSE_HEX = 48       # 24 bytes


def _valid_22000(line):
    parts = line.split("*")
    if len(parts) != 9 or parts[0] != "WPA" or parts[1] not in ("01", "02"):
        return False
    if parts[1] == "01":
        return (len(parts[2]) == 32 and len(parts[3]) == 12
                and len(parts[4]) == 12 and len(parts[5]) <= 64)
    return (len(parts[2]) == 32 and len(parts[3]) == 12 and len(parts[4]) == 12
            and len(parts[5]) <= 64 and len(parts[6]) == 64
            and len(parts[7]) <= 512
            and len(parts[8]) == 2)


def _valid_5500(line):
    parts = line.split(":")
    return (len(parts) == 6 and parts[1] == "" and parts[2] == ""
            and parts[3] == "" and len(parts[4]) == CHALLENGE_HEX
            and len(parts[5]) == RESPONSE_HEX)


def _valid(mode, line):
    if mode == 22000:
        return _valid_22000(line)
    if mode == 5500:
        return _valid_5500(line)
    return False


def export(cfg, run_id=None, out_dir=None):
    from . import eapol
    c = db.conn(cfg.db)
    eapol.rebuild_lines(c)

    where = "line IS NOT NULL"
    args = []
    if run_id:
        where += " AND run_id=?"
        args.append(int(run_id))
    rows = c.execute(f"SELECT id,line,hashcat_mode FROM wifi_cred WHERE {where} "
                     f"ORDER BY id", args).fetchall()

    buckets = {22000: [], 5500: []}
    discarded = {22000: 0, 5500: 0}
    for row in rows:
        mode = int(row["hashcat_mode"] or 0)
        if mode not in buckets:
            continue
        if not _valid(mode, row["line"]):
            discarded[mode] += 1
            continue
        buckets[mode].append(row["line"])

    out = out_dir or os.path.join(cfg.out, "hashcat")
    suffix = os.path.splitext(out)[1].lower()
    tag = str(run_id) if run_id else "all"
    paths = {}
    if suffix in (".22000", ".txt", ".hash"):
        out_file = out
        if suffix == ".22000":
            pair = out_file[:-6] + ".5500"
        else:
            pair = os.path.splitext(out_file)[0] + ".5500"
        targets = {22000: out_file, 5500: pair}
        os.makedirs(os.path.dirname(out_file) or ".", exist_ok=True)
    else:
        os.makedirs(out, exist_ok=True)
        targets = {22000: os.path.join(out, f"hashcat-{tag}-22000.txt"),
                   5500: os.path.join(out, f"hashcat-{tag}-5500.txt")}
    for mode, lines in buckets.items():
        unique = list(dict.fromkeys(lines))
        if not unique:
            continue
        path = targets[mode]
        with open(path, "w") as fh:
            fh.write("\n".join(unique) + "\n")
        ownership.give_back(path)
        paths[mode] = path

    c.commit()
    db.close(cfg.db)
    ownership.give_back_db(cfg.db)
    log.info("export run=%s paths=%s discarded=%s", run_id, paths, discarded)
    return {"paths": paths,
            "lines": {mode: len(buckets[mode]) for mode in MODES},
            "unique": {mode: len(dict.fromkeys(buckets[mode])) for mode in MODES},
            "discarded": discarded}


def _hcx_info(path):
    hcx = shutil.which("hcxhashtool")
    if not hcx:
        return None
    p = subprocess.run([hcx, "-i", path, "--info=stdout"],
                       capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()


def crack(cfg, run_id=None, hashcat=None, potfile=None, wordlist=None):
    res = export(cfg, run_id=run_id)
    if not res["paths"]:
        print("[crack] no hay lineas exportables")
        return 1

    for mode, path in res["paths"].items():
        if mode != 22000:
            continue
        info = _hcx_info(path)
        if info is not None:
            rc, text = info
            print(f"[hcxhashtool] {path}: rc={rc}")
            if text:
                print(text)

    hc = hashcat or shutil.which("hashcat")
    if not hc:
        print("[crack] hashcat no esta instalado (sudo pacman -S hashcat)")
        return 1

    potfile = potfile or os.path.join(BASE, "data", "hashcat.potfile")
    os.makedirs(os.path.dirname(potfile) or ".", exist_ok=True)

    wordlist = wordlist or os.path.join(BASE, "data", "wordlist.txt")
    if not os.path.exists(wordlist):
        print(f"[crack] sin diccionario en {wordlist}; solo se mostrara lo ya roto")
        wordlist = None

    rc_all = 0
    for mode, path in res["paths"].items():
        if wordlist:
            cmd = [hc, "-m", str(mode), path, wordlist,
                   "--potfile-path", potfile, "--quiet"]
            log.info("hashcat -m %s %s %s", mode, path, wordlist)
            print("$ " + " ".join(cmd))
            p = subprocess.run(cmd, capture_output=True, text=True)
            if p.returncode == 1:
                print("[crack] agotado sin coincidencias")
            elif p.returncode != 0 and p.stderr:
                print(p.stderr.rstrip()[:2000])
                rc_all = rc_all or p.returncode

        cmd = [hc, "--show", "-m", str(mode), "--potfile-path", potfile, path]
        log.info("hashcat --show mode=%s file=%s", mode, path)
        print("$ " + " ".join(cmd))
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.stdout:
            print(p.stdout.rstrip())
        if p.returncode not in (0, 1):
            print(p.stderr.rstrip()[:2000])
            rc_all = rc_all or p.returncode

    ownership.give_back(potfile)
    return rc_all
