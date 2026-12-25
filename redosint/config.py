# Archivo: config.py
# Ruta: redosint/config.py
import os
from dataclasses import dataclass, field

# Raiz del proyecto: un nivel por encima del paquete redosint/
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.environ.get("REDOSINT_DATA") or os.path.join(BASE, "data")
OUT = os.environ.get("REDOSINT_OUT") or os.path.join(BASE, "informes")
KEYFILE = os.path.join(DATA, "key.bin")

UA_POOL = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "curl/8.9.1",
)


@dataclass
class Cfg:
    db: str = os.path.join(DATA, "redosint.db")
    out: str = OUT
    iface: str = "enp6s0"
    mon: str = "mon0"
    no_local_tx: bool = False
    no_third_party: bool = False
    profile: str = "ghost"
    vantage_type: str = "wire"
    dwell_min: float = 0.35
    dwell_max: float = 0.90
    channels: list = field(default_factory=lambda: list(range(1, 14)))
    radius_km: float = 15.0
    lat: float | None = None
    lon: float | None = None
    name: str = ""
    domain: str | None = None
    max_hosts_prefix: int = 32
    rate_rps: float = 0.7
    run_id: int | None = None
    ua_pool: tuple = UA_POOL
    # Evidencia en pcap (Fase 2). Rotacion por tamano y por tiempo.
    pcap: bool = True
    pcap_max_bytes: int = 32 * 1024 * 1024
    pcap_rotate_seconds: int = 600
    pcap_max_total_mb: int = 2048
    arp_rate: float = 1.0
    skip_gateway: bool = True
    mac_random: bool = False

    @property
    def paranoid(self):
        """Compatibilidad: paranoid == no emitir en LAN + no consultar terceros."""
        return self.no_local_tx and self.no_third_party
