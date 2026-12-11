import csv
import html
import json
import os
import stat

from .. import crypto, db


CSS = """body{font:14px system-ui;background:#0e1116;color:#d7dde5;margin:0;padding:32px}
h1,h2{color:#8ad6ff}table{width:100%;border-collapse:collapse;margin:12px 0 28px}
th,td{border:1px solid #23303d;padding:6px 8px;text-align:left;font-size:12.5px;vertical-align:top}
th{background:#18212b}.crit{color:#ff6b6b}.high{color:#ffb057}.med{color:#ffe066}.low{color:#8ad6ff}
code{background:#18212b;padding:1px 4px;border-radius:3px}.muted{color:#7c8a99}"""

SEV_CLASS = {"critical": "crit", "crit": "crit", "high": "high", "medium": "med",
             "med": "med", "low": "low", "info": "muted"}

TABLES = ("runs", "bssid", "clients", "probes", "hosts", "services",
          "creds", "eap", "findings", "osint")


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
        u = _dec(r["username"]) if show_secrets else ("******" if r["username"] else "")
        p = _dec(r["password"]) if show_secrets else ("******" if r["password"] else "")
        h = _dec(r["hashval"]) if show_secrets else ("******" if r["hashval"] else "")
        ntu = _dec(r["nt_user"]) if show_secrets else ("******" if r["nt_user"] else "")
        ntd = _dec(r["nt_domain"]) if show_secrets else ("******" if r["nt_domain"] else "")
        ntr = _dec(r["nt_response"]) if show_secrets else ("******" if r["nt_response"] else "")
        out.append({"id": r["id"], "proto": r["proto"], "host": r["host"],
                    "username": u, "password": p, "hash_type": r["hash_type"],
                    "hashval": h, "nt_user": ntu, "nt_domain": ntd,
                    "nt_response": ntr, "challenge": r["challenge"], "key_id": r["key_id"],
                    "hits": r["hits"], "confidence": r["confidence"],
                    "ts": r["ts"], "first_ts": r["first_ts"], "last_ts": r["last_ts"],
                    "pcap_file": r["pcap_file"], "frame_no": r["frame_no"]})
    return out


def run(cfg, show_secrets=False):
    c = db.conn(cfg.db)
    os.makedirs(cfg.out, exist_ok=True)
    _private(cfg.out, stat.S_IRWXU)

    rows = {t: c.execute(f"SELECT * FROM {t}").fetchall() for t in TABLES}
    creds_view = _creds_view(rows["creds"], show_secrets)

    def tbl(name, data, cols, cls=None):
        head = "".join(f"<th>{html.escape(h)}</th>" for h in cols)
        out = [f"<h2>{html.escape(name)} ({len(data)})</h2><table><tr>{head}</tr>"]
        for r in data:
            cells = []
            for k in cols:
                v = r.get(k) if isinstance(r, dict) else r[k]
                css = ""
                if cls and k in cls:
                    css = f' class="{SEV_CLASS.get(str(v).lower(), "muted")}"'
                cells.append(f"<td{css}>{html.escape("" if v is None else str(v))}</td>")
            out.append("<tr>" + "".join(cells) + "</tr>")
        return "".join(out) + "</table>"

    body = [f"<h1>Informe redosint</h1>"
            f"<p>Base: <code>{html.escape(cfg.db)}</code>. "
            f"Secretos {'visibles' if show_secrets else 'enmascarados'}.</p>"
            f"<p class='muted'>runs {len(rows['runs'])} &middot; APs {len(rows['bssid'])} &middot; "
            f"clientes {len(rows['clients'])} &middot; hosts {len(rows['hosts'])} &middot; "
            f"credenciales {len(rows['creds'])} &middot; hallazgos {len(rows['findings'])} &middot; "
            f"osint {len(rows['osint'])}</p>"]

    body.append(tbl("Hallazgos", rows["findings"], ["severity", "title", "detail", "ts"],
                    cls={"severity"}))
    body.append(tbl("Credenciales", creds_view,
                    ["id", "proto", "host", "username", "password", "hash_type",
                     "hits", "confidence", "last_ts"]))
    body.append(tbl("Identidades EAP", rows["eap"], ["identity", "mac", "ts"]))
    body.append(tbl("Puntos de acceso", rows["bssid"],
                    ["bssid", "ssid", "channel", "crypto", "vendor", "dist_km"]))
    body.append(tbl("Clientes", rows["clients"], ["mac", "vendor", "last_seen"]))
    body.append(tbl("Hosts", rows["hosts"], ["ip", "mac", "hostname", "os", "last_seen"]))
    body.append(tbl("Servicios", rows["services"], ["ip", "port", "proto", "banner", "first_seen"]))
    body.append(tbl("Cola OSINT", rows["osint"], ["kind", "value", "status", "attempts"]))
    body.append(tbl("Probes", rows["probes"], ["mac", "ssid", "hits", "first_ts", "last_ts"]))
    body.append(tbl("Corridas", rows["runs"], ["id", "started", "ended", "mode", "iface"]))

    # Con secretos visibles el informe completo queda 0600; sin secretos, 0644.
    out_mode = (stat.S_IRUSR | stat.S_IWUSR) if show_secrets else (
        stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)

    p_html = os.path.join(cfg.out, "informe.html")
    with open(p_html, "w") as f:
        f.write(f"<!doctype html><meta charset=utf-8><style>{CSS}</style>" + "".join(body))
    _private(p_html, out_mode)

    data = {k: [dict(r) for r in v] for k, v in rows.items()}
    data["creds"] = creds_view
    p_json = os.path.join(cfg.out, "informe.json")
    with open(p_json, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False, default=str)
    _private(p_json, out_mode)

    p_csv = os.path.join(cfg.out, "creds.csv")
    with open(p_csv, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "proto", "host", "user", "pass", "hash_type", "hits", "conf", "ts"])
        for r in creds_view:
            w.writerow([r["id"], r["proto"], r["host"], r["username"], r["password"],
                        r["hash_type"], r["hits"], r["confidence"], r["ts"]])
    _private(p_csv, out_mode)

    db.close(cfg.db)
    print(f"[report] {p_html}")
    print(f"[report] {p_json}")
    print(f"[report] {p_csv}")
