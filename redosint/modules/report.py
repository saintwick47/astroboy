# Archivo: report.py
# Ruta: redosint/modules/report.py
import csv
import hashlib
import html
import json
import os
import stat
from datetime import datetime, timezone

from .. import __version__, crypto, db, ownership

CSS = """body{font:14px system-ui;background:#0e1116;color:#d7dde5;margin:0;padding:32px}
h1,h2{color:#8ad6ff}table{width:100%;border-collapse:collapse;margin:12px 0 28px}
th,td{border:1px solid #23303d;padding:6px 8px;text-align:left;font-size:12.5px;vertical-align:top}
th{background:#18212b}.crit{color:#ff6b6b}.high{color:#ffb057}.med{color:#ffe066}.low{color:#8ad6ff}
code{background:#18212b;padding:1px 4px;border-radius:3px}.muted{color:#7c8a99}
.gw{color:#ffb057;font-weight:600}.cpe{color:#ffe066}"""

SEV_CLASS = {"critical": "crit", "crit": "crit", "high": "high", "medium": "med",
             "med": "med", "low": "low", "info": "muted"}
ROLE_CLASS = {"gateway": "gw", "cpe": "cpe"}

TABLES = ("runs", "bssid", "clients", "probes", "hosts", "services",
          "creds", "eap", "findings", "osint", "wifi_cred")


def _private(path, mode):
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _dec(v):
    return crypto.dec(v) if v else ""


def _creds_view(rows, show_secrets):
    out = []
    for r in rows:
        mask = "******"
        u = _dec(r["username"]) if show_secrets else (mask if r["username"] else "")
        p = _dec(r["password"]) if show_secrets else (mask if r["password"] else "")
        h = _dec(r["hashval"]) if show_secrets else (mask if r["hashval"] else "")
        ntu = _dec(r["nt_user"]) if show_secrets else (mask if r["nt_user"] else "")
        ntd = _dec(r["nt_domain"]) if show_secrets else (mask if r["nt_domain"] else "")
        ntr = _dec(r["nt_response"]) if show_secrets else (mask if r["nt_response"] else "")
        out.append({"id": r["id"], "proto": r["proto"], "host": r["host"],
                    "username": u, "password": p, "hash_type": r["hash_type"],
                    "hashval": h, "nt_user": ntu, "nt_domain": ntd,
                    "nt_response": ntr, "challenge": r["challenge"],
                    "hits": r["hits"], "confidence": r["confidence"],
                    "first_ts": r["first_ts"], "last_ts": r["last_ts"],
                    "pcap_file": r["pcap_file"], "frame_no": r["frame_no"],
                    "evidence": (f"redosint evidence --creds {r['id']}"
                                 if r["pcap_file"] and r["frame_no"] else "")})
    return out


def _hosts_view(rows):
    out = []
    for r in rows:
        d = dict(r)
        d["evidence"] = (f"redosint evidence --host {d['ip']}"
                         if d.get("pcap_file") and d.get("frame_no") else "")
        out.append(d)
    return out


def _wifi_view(rows):
    out = []
    for r in rows:
        d = dict(r)
        d["evidence"] = (f"redosint evidence --wifi {d['id']}"
                         if d.get("pcap_file") and d.get("frame_no") else "")
        out.append(d)
    return out


def sign_report(out_dir):
    """Genera manifest.sha256 con el SHA256 de los archivos del informe."""
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "redosint",
        "version": __version__,
        "files": {},
    }
    for name in ("informe.html", "informe.json", "creds.csv"):
        path = os.path.join(out_dir, name)
        if not os.path.isfile(path):
            continue
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        manifest["files"][name] = h.hexdigest()
    path = os.path.join(out_dir, "manifest.sha256")
    with open(path, "w") as fh:
        json.dump(manifest, fh, indent=2)
    _private(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
    return path


def _assets(hosts, creds):
    """Resumen de los equipos que importan: gateway y CPE con su modelo."""
    by_host = {}
    for r in creds:
        by_host[r["host"]] = by_host.get(r["host"], 0) + 1
    rows = []
    for r in hosts:
        role = r["role"] or ""
        if role not in ("gateway", "cpe"):
            continue
        rows.append({"ip": r["ip"], "role": role,
                     "model": r["model"] or r["http_title"] or "",
                     "vendor": r["vendor"] or "", "hostname": r["hostname"] or "",
                     "creds": by_host.get(r["ip"], 0)})
    rows.sort(key=lambda x: (x["role"] != "gateway", -x["creds"], x["ip"]))
    return rows


def run(cfg, show_secrets=False, sign=False):
    c = db.conn(cfg.db)
    os.makedirs(cfg.out, exist_ok=True)
    _private(cfg.out, stat.S_IRWXU)

    rows = {t: c.execute(f"SELECT * FROM {t}").fetchall() for t in TABLES}
    creds_view = _creds_view(rows["creds"], show_secrets)
    hosts_view = _hosts_view(rows["hosts"])
    wifi_view = _wifi_view(rows["wifi_cred"])
    assets = _assets(rows["hosts"], creds_view)

    def tbl(name, data, cols, cls=None, role_col=None):
        head = "".join(f"<th>{html.escape(h)}</th>" for h in cols)
        out = [f"<h2>{html.escape(name)} ({len(data)})</h2><table><tr>{head}</tr>"]
        for r in data:
            cells = []
            for k in cols:
                v = r.get(k) if isinstance(r, dict) else r[k]
                css = ""
                if cls and k in cls:
                    css = f' class="{SEV_CLASS.get(str(v).lower(), "muted")}"'
                if role_col and k == role_col:
                    css = f' class="{ROLE_CLASS.get(str(v).lower(), "")}"'
                cells.append(f"<td{css}>{html.escape('' if v is None else str(v))}</td>")
            out.append("<tr>" + "".join(cells) + "</tr>")
        return "".join(out) + "</table>"

    body = [f"<h1>Informe redosint</h1>"
            f"<p>Base: <code>{html.escape(cfg.db)}</code>. "
            f"Secretos {'visibles' if show_secrets else 'enmascarados'}.</p>"
            f"<p class='muted'>runs {len(rows['runs'])} &middot; APs {len(rows['bssid'])} &middot; "
            f"clientes {len(rows['clients'])} &middot; hosts {len(rows['hosts'])} &middot; "
            f"credenciales {len(rows['creds'])} &middot; material WPA {len(rows['wifi_cred'])} "
            f"&middot; hallazgos {len(rows['findings'])} &middot; osint {len(rows['osint'])}</p>"]

    body.append(tbl("Equipos de borde", assets,
                    ["ip", "role", "model", "vendor", "hostname", "creds"],
                    role_col="role"))
    body.append(tbl("Hallazgos", rows["findings"], ["severity", "title", "detail", "ts"],
                    cls={"severity"}))
    body.append(tbl("Credenciales", creds_view,
                    ["id", "proto", "host", "username", "password", "hash_type",
                     "nt_user", "nt_domain", "hits", "confidence", "last_ts",
                     "evidence"]))
    body.append(tbl("Material WPA", wifi_view,
                    ["kind", "bssid", "sta", "username", "hashcat_mode", "hits",
                     "last_ts", "evidence"]))
    body.append(tbl("Hosts", hosts_view,
                    ["ip", "role", "mac", "hostname", "model", "vendor",
                     "http_title", "last_seen", "evidence"], role_col="role"))
    body.append(tbl("Servicios", rows["services"],
                    ["ip", "port", "proto", "banner", "first_seen"]))
    body.append(tbl("Identidades EAP", rows["eap"], ["identity", "mac", "ts"]))
    body.append(tbl("Puntos de acceso", rows["bssid"],
                    ["bssid", "ssid", "channel", "crypto", "vendor", "dist_km"]))
    body.append(tbl("Clientes", rows["clients"], ["mac", "vendor", "last_seen"]))
    body.append(tbl("Probes", rows["probes"], ["mac", "ssid", "hits", "first_ts", "last_ts"]))
    body.append(tbl("Cola OSINT", rows["osint"], ["kind", "value", "status", "attempts"]))
    body.append(tbl("Corridas", rows["runs"],
                    ["id", "started", "ended", "mode", "iface", "profile", "vantage_type"]))

    out_mode = (stat.S_IRUSR | stat.S_IWUSR) if show_secrets else (
        stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)

    p_html = os.path.join(cfg.out, "informe.html")
    with open(p_html, "w") as f:
        f.write(f"<!doctype html><meta charset=utf-8><style>{CSS}</style>" + "".join(body))
    _private(p_html, out_mode)

    data = {k: [dict(r) for r in v] for k, v in rows.items()}
    data["creds"] = creds_view
    data["hosts"] = hosts_view
    data["wifi_cred"] = wifi_view
    data["equipos_de_borde"] = assets
    p_json = os.path.join(cfg.out, "informe.json")
    with open(p_json, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, default=str)
    _private(p_json, out_mode)

    p_csv = os.path.join(cfg.out, "creds.csv")
    with open(p_csv, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "proto", "host", "user", "pass", "hash_type", "hits",
                    "conf", "last_ts", "evidence"])
        for r in creds_view:
            w.writerow([r["id"], r["proto"], r["host"], r["username"], r["password"],
                        r["hash_type"], r["hits"], r["confidence"], r["last_ts"],
                        r["evidence"]])
    _private(p_csv, out_mode)

    if sign:
        p_manifest = sign_report(cfg.out)
        print(f"[report] {p_manifest}")
    ownership.give_back_tree(cfg.out)
    ownership.give_back_db(cfg.db)
    db.close(cfg.db)
    print(f"[report] {p_html}")
    print(f"[report] {p_json}")
    print(f"[report] {p_csv}")
    if assets:
        print(f"[report] {len(assets)} equipo(s) de borde en el resumen")
