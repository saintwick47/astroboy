# Archivo: profile.py
# Ruta: redosint/profile.py
from enum import Enum


class Layer(str, Enum):
    ARP = "arp"
    ND = "nd"
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    OTHER = "other"


PERMITS = {
    "ghost": set(),
    "ghost-arp": {Layer.ARP, Layer.ND},
    "shadow": {Layer.ARP, Layer.ND, Layer.TCP, Layer.UDP, Layer.ICMP, Layer.OTHER},
    "operator": {Layer.ARP, Layer.ND, Layer.TCP, Layer.UDP, Layer.ICMP, Layer.OTHER},
}


class Profile(str, Enum):
    GHOST = "ghost"
    GHOST_ARP = "ghost-arp"
    SHADOW = "shadow"
    OPERATOR = "operator"

    @property
    def can_tx(self):
        return bool(PERMITS[self.value])

    def allows(self, layer):
        try:
            layer = Layer(layer)
        except ValueError:
            return False
        return layer in PERMITS[self.value]

    @classmethod
    def parse(cls, value):
        if value is None:
            return DEFAULT_PROFILE
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value).lower())
        except ValueError as exc:
            raise ValueError(
                f"perfil invalido: {value!r} (ghost|ghost-arp|shadow|operator)"
            ) from exc


VANTAGES = ("air", "wire")
DEFAULT_PROFILE = Profile.GHOST
DEFAULT_VANTAGE = "air"


def validate(profile, vantage):
    p = Profile.parse(profile)
    v = str(vantage).lower()
    if v not in VANTAGES:
        raise ValueError(f"vantage invalido: {vantage!r} (air|wire)")
    return p, v
