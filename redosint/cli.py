# Archivo: cli.py
# Ruta: redosint/cli.py
import argparse
import contextlib
import getpass
import json
import logging
import os
import signal
import sys
import time

from . import __version__, capture, crypto, db
from .config import Cfg
from .util import iface_exists, monitor_add, monitor_up, parse_channels

log = logging.getLogger("redosint.cli")

VIRTUAL_PREFIXES = ("docker", "veth", "br-", "virbr", "tun", "tap", "wg")

# Fallos que no dependen del host: parkear, no quemar intentos.
CONFIG_ERRORES = ("no existe la interfaz", "falta el binario", "necesita root",
                  "usa --profile", "emite", "no se pudo abrir", "passphrase")


def _pcap_args(s):
    s.add_argument("--no-pcap", action="store_true",
                   help="no escribir evidencia en pcap")
    s.add_argument("--pcap-max-mb", type=int, default=32,
                   help="rotacion por tamano en MiB (default 32)")
    s.add_argument("--pcap-rotate-seconds", type=int, default=600,
                   help="rotacion por tiempo en segundos (default 600)")
    s.add_argument("--pcap-max-total-mb", type=int, default=2048, metavar="MB",
                   help="tope total de data/pcap; 0 desactiva la poda (default 2048)")


def build_parser():
    p = argparse.ArgumentParser(prog="redosint", description="Auditoria pasiva + OSINT de sector")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--passphrase-fd", type=int, default=None, metavar="N",
                   help="lee la passphrase de la clave desde el descriptor N")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="crea la base y la clave")
    s.add_argument("--db")

    s = sub.add_parser("db-passwd", help="protege la clave con passphrase (o la quita)")
    s.add_argument("--db")
    s.add_argument("--clear", action="store_true",
                   help="vuelve a la clave sin passphrase (v1)")

    sub.add_parser("gui", help="interfaz de ventana (Tkinter)")
    sub.add_parser("menu", help="menu de texto interactivo")

    m = sub.add_parser("monitor-up", help="convierte una interfaz a modo monitor")
    m.add_argument("iface")

    m = sub.add_parser("monitor-add", help="crea una interfaz monitor sobre un phy")
    m.add_argument("iface")
    m.add_argument("--mon", default="mon0")

    for name in ("sniff-wifi", "sniff-lan", "creds", "poison", "sniff-all"):
        s = sub.add_parser(name)
        s.add_argument("--iface", help="interfaz gestionada (LAN/creds); por defecto wlan0")
        s.add_argument("--mon", help="interfaz monitor (wifi); por defecto mon0")
        s.add_argument("--db")
        s.add_argument("--channels", default="1-13", help="ej: 1-13,36,40-48")
        s.add_argument("--profile", choices=("ghost", "shadow", "operator"), default=None,
                       help="ghost (default, cero emision) | shadow | operator")
        s.add_argument("--vantage-type", choices=("air", "wire"), default=None,
                       help="air (monitor) | wire (espejo/hub)")
        s.add_argument("--no-local-tx", action="store_true",
                       help="no emitir en la LAN (omite poison)")
        s.add_argument("--paranoid", action="store_true",
                       help="[deprecado] equivale a --no-local-tx + --no-third-party")
        s.add_argument("--seconds", type=int, default=0, help="duracion; 0 = hasta Ctrl-C")
        _pcap_args(s)

    s = sub.add_parser("evidence", help="abre el frame de evidencia en Wireshark")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--creds", type=int, help="id de la tabla creds")
    g.add_argument("--wifi", type=int, help="id de la tabla wifi_cred")
    g.add_argument("--host", help="IP de la tabla hosts")
    s.add_argument("--print", dest="show", action="store_true",
                   help="imprime el frame con tshark en vez de abrir la ventana")
    s.add_argument("--strict-root", action="store_true",
                   help="falla si hay pcap fuera de data/pcap (default: avisa o incluye)")
    s.add_argument("--db")

    s = sub.add_parser("db-vacuum", help="compacta la base y verifica integridad")
    s.add_argument("--db")

    s = sub.add_parser("export-evidence",
                       help="empaqueta en ZIP los pcaps de una corrida")
    s.add_argument("--db")
    s.add_argument("--run", type=int, default=0)
    s.add_argument("--out", default=None)
    s.add_argument("--strict-root", action="store_true",
                   help="falla si hay pcap fuera de data/pcap (default: avisa o incluye)")

    s = sub.add_parser("sector")
    s.add_argument("--name", required=True)
    s.add_argument("--domain")
    s.add_argument("--lat", type=float)
    s.add_argument("--lon", type=float)
    s.add_argument("--radius", dest="radius_km", type=float, default=None, help="radio en km")
    s.add_argument("--db")
    s.add_argument("--max-hosts-prefix", type=int, default=None)
    s.add_argument("--no-third-party", action="store_true",
                   help="no consultar APIs HTTP de terceros (DNS se mantiene)")
    s.add_argument("--paranoid", action="store_true",
                   help="[deprecado] equivale a --no-local-tx + --no-third-party")

    s = sub.add_parser("recover")
    s.add_argument("--db")
    s.add_argument("--no-third-party", action="store_true",
                   help="no consultar APIs HTTP de terceros (DNS se mantiene)")
    s.add_argument("--paranoid", action="store_true",
                   help="[deprecado] equivale a --no-local-tx + --no-third-party")
    s.add_argument("--rate", dest="rate_rps", type=float, default=None)
    s.add_argument("--max", dest="max_items", type=int, default=0)

    s = sub.add_parser("report")
    s.add_argument("--db")
    s.add_argument("--out", default=None)
    s.add_argument("--show-secrets", action="store_true")
    s.add_argument("--sign", action="store_true",
                   help="genera manifest.sha256 de los archivos del informe")

    s = sub.add_parser("hosts", help="lista los nodos ya recolectados")
    s.add_argument("--db")
    s.add_argument("--role", action="append", default=[],
                   help="filtra por rol: gateway, cpe, nas, printer, iot, host (repetible)")
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("creds-list", help="lista las credenciales capturadas")
    s.add_argument("--db")
    s.add_argument("--host")
    s.add_argument("--show-secrets", action="store_true")
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("rdap", help="titular de los bloques por RDAP (HTTP)")
    s.add_argument("--db")
    s.add_argument("--max", type=int, default=20,
                   help="tope de objetivos por corrida (default 20)")
    s.add_argument("--muestra", type=int, default=3,
                   help="hosts por bloque en la lista de objetivos (default 3)")
    s.add_argument("--profile", choices=("ghost", "shadow", "operator"), default=None)
    s.add_argument("--no-third-party", action="store_true")

    s = sub.add_parser("auditar", help="audita los objetivos pendientes (activo)")
    s.add_argument("--db")
    s.add_argument("--profile", choices=("ghost", "shadow", "operator"), default=None)
    s.add_argument("--max", type=int, default=5)
    s.add_argument("--no-defaults", action="store_true")
    s.add_argument("--reintentar", action="store_true",
                   help="devuelve los objetivos parkeados a la cola y sale")

    s = sub.add_parser("cpe", help="audita el panel del modem (activo, emite)")
    s.add_argument("--db")
    s.add_argument("--host")
    s.add_argument("--profile", choices=("ghost", "shadow", "operator"), default=None)
    s.add_argument("--defaults", action=argparse.BooleanOptionalAction, default=False,
                   help="probar credenciales por defecto (default: no)")

    s = sub.add_parser("replay")
    s.add_argument("--pcap", required=True)
    s.add_argument("--ssid", default=None)
    s.add_argument("--db")
    s.add_argument("--profile", choices=("ghost", "shadow", "operator"), default=None)

    s = sub.add_parser("export")
    s.add_argument("--db")
    s.add_argument("--run", type=int, default=0)
    s.add_argument("--out", default=None)

    s = sub.add_parser("crack")
    s.add_argument("--db")
    s.add_argument("--run", type=int, default=0)
    s.add_argument("--hashcat", default=None)
    s.add_argument("--potfile", default=None)
    s.add_argument("--wordlist", default=None,
                   help="diccionario; por defecto data/wordlist.txt si existe")

    s = sub.add_parser("status")
    s.add_argument("--db")

    s = sub.add_parser("red", help="muestra IP/prefijo/red/gateway/tipo/seguridad")
    s.add_argument("--iface", help="interfaz a describir (default: cfg.iface)")
    s.add_argument("--json", action="store_true")

    s = sub.add_parser("selftest")
    s.add_argument("--iface", required=True)
    s.add_argument("--seconds", type=int, default=10)

    s = sub.add_parser("sweep", help="barrido de nodos (pasivo; --active hace ARP scan)")
    s.add_argument("--iface", help="interfaz cableada/SPAN")
    s.add_argument("--mon", help="interfaz monitor")
    s.add_argument("--wifi-iface", default="wlan0",
                   help="interfaz WiFi asociada que se baja en GHOST air")
    s.add_argument("--db")
    s.add_argument("--channels", default="1-13")
    s.add_argument("--vantage-type", choices=("auto", "air", "wire", "both"),
                   default="wire")
    s.add_argument("--profile", choices=("ghost", "ghost-arp", "shadow", "operator"), default=None)
    s.add_argument("--seconds", type=int, default=120)
    s.add_argument("--interval", type=int, default=10,
                   help="segundos entre volcados parciales")
    s.add_argument("--active", action="store_true",
                   help="ARP scan activo del prefijo local; exige SHADOW/OPERATOR")
    s.add_argument("--timeout", type=float, default=2.0,
                   help="timeout del ARP scan en segundos (default 2)")
    s.add_argument("--max-hosts", type=int, default=1024,
                   help="máximo de hosts ARP a sondear (default 1024)")
    s.add_argument("--arp-rate", type=float, default=5.0,
                   help="ARP por segundo en modo activo (default 5; 0 = burst; "
                        "el piso de 0.5 s limita el techo a ~40/s)")
    s.add_argument("--skip-gateway", action=argparse.BooleanOptionalAction,
                   default=True, help="no sondear el gateway por ARP (default)")
    s.add_argument("--include-gateway", action="store_false", dest="skip_gateway",
                   help="incluir el gateway en el ARP scan")
    s.add_argument("--mac-random", action="store_true",
                   help="MAC aleatoria durante el ARP scan SHADOW")
    s.add_argument("--role", action="append", default=[],
                   help="filtra por rol (repetible)")
    s.add_argument("--match", action="append", default=[],
                   help="regex sobre MAC/IP/hostname/SSID/dominio/vendor (repetible)")
    s.add_argument("--provider", action="append", default=[],
                   help="regex sobre proveedor/vendor/ASN (repetible)")
    s.add_argument("--no-third-party", action="store_true")
    s.add_argument("--json", action="store_true")
    _pcap_args(s)

    return p


def _cfg(a):
    c = Cfg()
    for k in ("db", "out", "iface", "mon", "lat", "lon", "name", "domain",
              "radius_km", "max_hosts_prefix", "rate_rps", "profile", "vantage_type"):
        v = getattr(a, k, None)
        if v is not None:
            setattr(c, k, v)
    if getattr(a, "paranoid", False):
        c.no_local_tx = True
        c.no_third_party = True
        msg = "--paranoid queda como alias de --no-local-tx --no-third-party"
        log.warning("%s", msg)
        print("[aviso] " + msg, file=sys.stderr)
    if getattr(a, "no_local_tx", False):
        c.no_local_tx = True
    if getattr(a, "no_third_party", False):
        c.no_third_party = True
    if getattr(a, "no_pcap", False):
        c.pcap = False
    if getattr(a, "pcap_max_mb", None):
        c.pcap_max_bytes = max(1, int(a.pcap_max_mb)) * 1024 * 1024
    if getattr(a, "pcap_rotate_seconds", None):
        c.pcap_rotate_seconds = max(5, int(a.pcap_rotate_seconds))
    if getattr(a, "pcap_max_total_mb", None) is not None:
        c.pcap_max_total_mb = max(0, int(a.pcap_max_total_mb))
    return c


def _check_iface(name, what, hint=None):
    if not iface_exists(name):
        msg = (f"[error] no existe la interfaz {name} ({what}). "
               f"Revisa 'ip link' o usa --mon/--iface.")
        if hint:
            msg += " " + hint
        raise SystemExit(msg)


def _warn_virtual(name):
    if name.startswith(VIRTUAL_PREFIXES):
        print(f"[aviso] {name} es una interfaz virtual; no verás la LAN "
              f"(elegí la física, ej. enp6s0)")


def _stop_all(sniffers):
    for s in sniffers:
        try:
            s.stop()
        except Exception:
            pass


def _podar(cfg, max_mb, conexion=None):
    from . import retention
    return retention.aplicar(cfg, max_mb, conexion=conexion)


def _run_sniff(a, cfg):
    from . import netguard
    from .modules import creds, eapol, lan_passive, mschapv2, poison, wifi_passive
    from .profile import validate

    if os.geteuid() != 0:
        raise SystemExit("[error] la captura necesita root: "
                         "sudo .venv/bin/python -m redosint " + a.cmd)

    try:
        profile, vantage = validate(cfg.profile, cfg.vantage_type)
    except ValueError as exc:
        raise SystemExit(f"[error] {exc}")

    if a.cmd == "poison" and not profile.can_tx:
        raise SystemExit("[error] poison emite; usa --profile shadow u operator")
    if a.cmd == "poison" and cfg.no_local_tx:
        raise SystemExit("[error] poison emite trafico; quita --no-local-tx")

    wants_wifi = a.cmd == "sniff-wifi" or (
        a.cmd == "sniff-all" and vantage == "air")
    wants_lan = a.cmd in ("sniff-lan", "creds") or (
        a.cmd == "sniff-all" and vantage == "wire")
    if wants_wifi:
        _check_iface(cfg.mon, "monitor")
    if wants_lan or a.cmd == "poison":
        _check_iface(cfg.iface, "gestionada")
        _warn_virtual(cfg.iface)

    log.info("run mode=%s profile=%s vantage=%s iface=%s mon=%s db=%s pcap=%s",
             a.cmd, profile.value, vantage, cfg.iface, cfg.mon, cfg.db, cfg.pcap)
    c = db.conn(cfg.db)
    meta_obj = {"channels": cfg.channels, "mon": cfg.mon,
                "profile": profile.value, "vantage": vantage,
                "pcap": cfg.pcap}
    run_id = db.start_run(c, a.cmd, cfg.iface, json.dumps(meta_obj),
                          profile.value, vantage)
    cfg.run_id = run_id
    log.info("run_id=%s", run_id)
    if cfg.pcap:
        _podar(cfg, getattr(a, "pcap_max_total_mb", 2048), c)
    stop = {"v": False}

    sinks = []

    def _sink(tag, linktype, iface):
        """Un sink por sniffer: cada modulo tiene su hilo y su archivo."""
        sink = capture.make_sink(cfg, run_id, iface, linktype, tag)
        if sink is not None:
            sinks.append(sink)
        return sink

    def _sig(*_):
        stop["v"] = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _sig)
        except (ValueError, OSError):
            pass

    print(f"[{profile.value}] vantage={vantage} "
          f"({'sin emision' if not profile.can_tx else 'emision permitida'})")
    if cfg.pcap:
        print(f"[pcap] evidencia en {capture.PCAP_DIR} "
              f"(rotacion {cfg.pcap_max_bytes // 1048576} MiB / "
              f"{cfg.pcap_rotate_seconds} s)")
    else:
        print("[pcap] desactivado (--no-pcap): las creds quedan sin frame")
    if profile.value == "ghost" and vantage == "air" and a.cmd in ("sniff-lan", "creds"):
        print("[ghost] aviso: iface gestionada en air; para LAN usa --vantage-type wire")
    if profile.value == "ghost" and a.cmd == "sniff-all":
        if vantage == "wire":
            print("[ghost] sniff-all wire: LAN/creds, sin WiFi")
        else:
            print("[ghost] sniff-all air: WiFi, sin LAN/creds")

    apply_session = (profile.value == "ghost" and vantage == "air" and wants_wifi)
    sniffers = []
    degraded = None
    try:
        ctx = (netguard.session(profile.value, vantage, cfg.iface, cfg.mon)
               if apply_session else contextlib.nullcontext())
        with ctx:
            if wants_wifi:
                sniffers.append(wifi_passive.start(
                    cfg, stop, _sink("wifi", capture.LINK_RADIOTAP, cfg.mon)))
                sniffers.append(eapol.start(
                    cfg, stop, _sink("eapol", capture.LINK_RADIOTAP, cfg.mon)))
                sniffers.append(mschapv2.start(
                    cfg, stop, _sink("mschap", capture.LINK_RADIOTAP, cfg.mon)))
            if wants_lan and a.cmd in ("sniff-lan", "sniff-all"):
                sniffers.append(lan_passive.start(
                    cfg, stop, _sink("lan", capture.LINK_ETHERNET, cfg.iface)))
            if wants_lan and a.cmd in ("creds", "sniff-all"):
                sniffers.append(creds.start(
                    cfg, stop, _sink("creds", capture.LINK_ETHERNET, cfg.iface)))
            if a.cmd == "poison" or (wants_lan and profile.can_tx
                                     and not cfg.no_local_tx):
                print("[!] modulo ACTIVO: se emitiran respuestas LLMNR/NBNS")
                sniffer = poison.start(cfg, stop, _sink(
                    "poison", capture.LINK_ETHERNET, cfg.iface))
                if sniffer is not None:
                    sniffers.append(sniffer)

            t0 = time.time()
            while not stop["v"]:
                time.sleep(0.25)
                if a.seconds and time.time() - t0 >= a.seconds:
                    break
    except netguard.GhostDegraded as exc:
        degraded = str(exc)
        log.error("GHOST degradado: %s", degraded)
    except KeyboardInterrupt:
        log.warning("captura interrumpida por el usuario")
    except Exception:
        log.exception("fallo durante mode=%s", a.cmd)
        raise
    finally:
        stop["v"] = True
        _stop_all(sniffers)
        time.sleep(0.7)
        for sink in sinks:
            try:
                sink.close()
            except Exception:
                log.debug("cierre de sink fallido", exc_info=True)
        if degraded:
            meta_obj["status"] = "ghost-degraded"
            meta_obj["error"] = degraded
            c.execute("UPDATE runs SET meta=? WHERE id=?", (json.dumps(meta_obj), run_id))
            c.commit()
        db.end_run(c, run_id)
        db.close(cfg.db)
        log.info("run_id=%s detenido", run_id)
        print("[stop] cerrado")
    if degraded:
        raise SystemExit(f"[ghost-degraded] {degraded}")


def _interactive():
    display = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    if display:
        try:
            from . import gui
            rc = gui.main()
            if rc == 0:
                return 0
        except Exception:
            logging.getLogger("redosint.cli").exception("fallo al abrir la GUI")
            print("[gui] fallo al abrir la ventana; detalle en el log", file=sys.stderr)
    if sys.stdin.isatty():
        from . import menu
        return menu.main()
    print("redosint: sin pantalla ni TTY; usá --help para la CLI", file=sys.stderr)
    return 1


def _extraer_passphrase_fd(argv):
    """Saca --passphrase-fd de cualquier posicion; devuelve (argv, fd)."""
    out = []
    fd = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--passphrase-fd" and i + 1 < len(argv):
            try:
                fd = int(argv[i + 1])
            except ValueError:
                out.append(arg)
                i += 1
                continue
            i += 2
            continue
        if arg.startswith("--passphrase-fd="):
            try:
                fd = int(arg.split("=", 1)[1])
            except ValueError:
                out.append(arg)
                i += 1
                continue
            i += 1
            continue
        out.append(arg)
        i += 1
    return out, fd


def _absolutas(a):
    """pkexec arranca en /root: ninguna ruta relativa debe sobrevivir."""
    for campo in ("db", "out", "pcap", "wordlist", "potfile", "hashcat"):
        valor = getattr(a, campo, None)
        if isinstance(valor, str) and valor:
            setattr(a, campo, os.path.abspath(os.path.expanduser(valor)))


def _leer_passphrase(fd):
    """Toma la passphrase del descriptor y la deja en el entorno del proceso."""
    if fd is None:
        return
    try:
        raw = os.read(fd, 4096).decode("utf-8", "replace")
    except OSError as exc:
        raise SystemExit(f"[error] no se pudo leer la passphrase del fd {fd}: {exc}")
    os.environ[crypto.ENV] = raw.splitlines()[0] if raw else ""


def _main(argv=None):
    log = logging.getLogger("redosint.cli")
    argv = sys.argv[1:] if argv is None else list(argv)
    log.info("argv=%r", argv)
    if not argv:
        log.info("sin argumentos: interfaz interactiva")
        return _interactive()
    argv, fd = _extraer_passphrase_fd(argv)
    a = build_parser().parse_args(argv)
    _absolutas(a)
    _leer_passphrase(fd)
    log.info("comando=%s", a.cmd)
    log.debug("args=%s", vars(a))

    if a.cmd == "gui":
        from . import gui
        return gui.main()
    if a.cmd == "menu":
        from . import menu
        return menu.main()

    cfg = _cfg(a)
    log.debug("cfg db=%s out=%s iface=%s mon=%s profile=%s vantage=%s pcap=%s",
              cfg.db, cfg.out, cfg.iface, cfg.mon, cfg.profile, cfg.vantage_type,
              cfg.pcap)

    # Gate de la clave: si la base pide passphrase, que falle aca y no a mitad
    # de una captura, cuando ya hay sockets abiertos.
    crypto.set_db(cfg.db)
    if a.cmd != "db-passwd":
        crypto.init()

    if a.cmd == "init":
        crypto.set_db(cfg.db)
        crypto.init()
        c = db.conn(cfg.db)
        c.commit()
        db.close(cfg.db)
        print(f"[ok] base creada en {cfg.db}")
        print(f"[ok] clave en {crypto.keyfile()}")
        return

    if a.cmd == "db-passwd":
        if not sys.stdin.isatty():
            raise SystemExit("[error] db-passwd pide la passphrase nueva por "
                             "terminal; corrélo desde una consola")
        crypto.set_db(cfg.db)
        if a.clear:
            crypto.clear_passphrase()
            print(f"[ok] {crypto.keyfile()} sin passphrase (v1)")
            return
        if crypto.has_passphrase():
            crypto.init()
        nueva = getpass.getpass("nueva passphrase: ")
        if nueva != getpass.getpass("repeti la passphrase: "):
            raise SystemExit("[error] no coinciden")
        crypto.set_passphrase(nueva)
        print(f"[ok] {crypto.keyfile()} protegida (v2); la base no se recifra")
        return

    if a.cmd == "monitor-up":
        try:
            print(monitor_up(a.iface))
        except RuntimeError as exc:
            raise SystemExit(f"[error] {exc}")
        return

    if a.cmd == "monitor-add":
        try:
            print(monitor_add(a.iface, a.mon))
        except RuntimeError as exc:
            raise SystemExit(f"[error] {exc}")
        return

    if a.cmd == "selftest":
        from . import selftest
        if os.geteuid() != 0:
            raise SystemExit("[error] selftest necesita root para el socket raw")
        checks = selftest.run(a.iface, a.seconds)
        for key, value in checks.items():
            print(f"{key:20} {value}")
        if not checks["ok"]:
            raise SystemExit("[selftest] fallo: revisa monitor/radiotap/emision")
        return

    if a.cmd == "red":
        from .util import format_network_context, network_context
        ctx = network_context(a.iface or cfg.iface)
        if a.json:
            print(json.dumps(ctx, ensure_ascii=False, indent=2, default=str))
        else:
            print(format_network_context(ctx))
        return

    if a.cmd == "status":
        c = db.conn(cfg.db)
        for t, n in db.counts(c).items():
            print(f"{t:10} {n}")
        print(f"\ndb: {cfg.db}")
        print(f"clave: {crypto.keyfile()}"
              f"{'' if crypto.key_exists() else ' (se creara al primer uso)'}")
        return

    if a.cmd == "evidence":
        from . import evidence
        return evidence.run(cfg, creds_id=a.creds, wifi_id=a.wifi,
                            host=a.host, show=a.show,
                            strict_root=a.strict_root)

    if a.cmd == "db-vacuum":
        result = db.vacuum(cfg.db)
        print(f"[db] integrity: {result}")
        return 0 if result == "ok" else 1

    if a.cmd == "hosts":
        from . import sweep
        return sweep.hosts_view(cfg, roles=a.role, as_json=a.json)

    if a.cmd == "creds-list":
        from . import sweep
        return sweep.creds_view(cfg, show_secrets=a.show_secrets, host=a.host,
                                as_json=a.json)

    if a.cmd == "rdap":
        from .modules import rdap
        return rdap.run(cfg, max_objetivos=a.max, muestra=a.muestra)

    if a.cmd == "auditar":
        from . import objetivos
        if a.reintentar:
            c = db.conn(cfg.db)
            print(f"[auditar] {objetivos.reintentar(c)} objetivos reencolados")
            return
        from .profile import Layer, Profile
        if not Profile.parse(cfg.profile).allows(Layer.TCP):
            raise SystemExit("[error] auditar emite HTTP; usa --profile shadow u operator")
        from .modules import cpe
        c = db.conn(cfg.db)
        lista = objetivos.pendientes(c, a.max)
        if not lista:
            print("[auditar] sin objetivos pendientes")
            return
        print(f"[auditar] {len(lista)} objetivos")
        for ip in lista:
            try:
                cpe.run(cfg, host=ip, try_defaults=not a.no_defaults)
            except SystemExit as exc:
                texto = str(exc)
                c = db.conn(cfg.db)
                if any(m in texto for m in CONFIG_ERRORES):
                    print(f"[auditar] {ip} error de entorno: {texto}")
                    objetivos.marcar(c, ip, "error")
                else:
                    print(f"[auditar] {ip} fallo: {texto}")
                    objetivos.marcar(c, ip, "fallo")
                continue
            except Exception as exc:
                print(f"[auditar] {ip} error inesperado: {exc}")
                c = db.conn(cfg.db)
                objetivos.marcar(c, ip, "error")
                continue
            c = db.conn(cfg.db)
            objetivos.marcar(c, ip, "hecho")
        c = db.conn(cfg.db)
        print(f"[auditar] cola: {objetivos.resumen(c)}")
        return

    if a.cmd == "cpe":
        from .modules import cpe
        return cpe.run(cfg, host=a.host, try_defaults=a.defaults)

    if a.cmd == "replay":
        from . import replay
        return replay.run(cfg, a.pcap, a.ssid)

    if a.cmd == "export-evidence":
        from . import evidence_export
        path = evidence_export.export(cfg, run_id=a.run or None,
                                      out_dir=a.out or cfg.out,
                                      strict_root=a.strict_root)
        print(f"[evidence-export] {path}")
        return 0

    if a.cmd == "export":
        from .modules import hashcat_export
        res = hashcat_export.export(cfg, run_id=a.run or None, out_dir=a.out)
        for mode, path in res["paths"].items():
            print(f"[export] {mode}: {path} ({res['unique'][mode]} líneas)")
        for mode, count in res["discarded"].items():
            if count:
                print(f"[export] {mode}: descartadas {count}")
        if not res["paths"]:
            print("[export] no hay lineas exportables")
        return 0

    if a.cmd == "crack":
        from .modules import hashcat_export
        return hashcat_export.crack(cfg, run_id=a.run or None,
                                    hashcat=a.hashcat, potfile=a.potfile,
                                    wordlist=a.wordlist)

    if a.cmd == "sweep":
        from . import sweep
        if os.geteuid() != 0:
            raise SystemExit("[error] sweep necesita root para el socket raw")
        from .sweep import resolve_vantage
        vantage, _ = resolve_vantage(cfg, a.wifi_iface)
        if vantage in ("air", "both"):
            _check_iface(cfg.mon, "monitor",
                         f"Creala con: .venv/bin/python -m redosint monitor-add "
                         f"{a.wifi_iface} --mon {cfg.mon}")
            _check_iface(a.wifi_iface, "wifi asociada")
        if vantage in ("wire", "both"):
            _check_iface(cfg.iface, "cableada")
            _warn_virtual(cfg.iface)
            if cfg.iface == a.wifi_iface:
                print("[ghost] aviso: iface wire == wifi-iface; el LAN puede quedar ciego en air")
        if a.active and a.profile is None:
            cfg.profile = "ghost-arp"
        return sweep.run(cfg, seconds=a.seconds, matches=a.match,
                         providers=a.provider, as_json=a.json,
                         wifi_iface=a.wifi_iface, roles=a.role,
                         interval=max(2, a.interval), active=a.active,
                         timeout=a.timeout, max_hosts=a.max_hosts,
                         arp_rate=a.arp_rate, skip_gateway=a.skip_gateway,
                         mac_random=a.mac_random)

    if a.cmd == "sector":
        from .modules import sector
        sector.run(cfg)
        return

    if a.cmd == "recover":
        from .modules import recover
        recover.run(cfg, max_items=a.max_items)
        return

    if a.cmd == "report":
        from .modules import report
        report.run(cfg, show_secrets=a.show_secrets, sign=a.sign)
        return

    cfg.channels = parse_channels(a.channels)
    _run_sniff(a, cfg)


def main(argv=None):
    from . import logsetup
    path = logsetup.setup()
    log = logging.getLogger("redosint.cli")
    try:
        code = _main(argv)
        log.info("fin código=%s", 0 if code is None else code)
        return code
    except SystemExit as exc:
        code = exc.code
        if code not in (0, None):
            log.error("salida controlada código=%s mensaje=%s", code, exc)
        else:
            log.info("salida código=0")
        raise
    except KeyboardInterrupt:
        log.warning("interrumpido por el usuario", exc_info=True)
        return 130
    except Exception:
        log.exception("fallo no controlado; archivo de log=%s", path)
        print(f"[error] fallo no controlado; detalle en {path}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    main()
