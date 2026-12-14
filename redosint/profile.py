# Archivo: profile.py
# Ruta: redosint/profile.py
from enum import Enum


class Profile(str, Enum):
    GHOST = "ghost"
    SHADOW = "shadow"
    OPERATOR = "operator"

    @property
    def can_tx(self):
        return self in (Profile.SHADOW, Profile.OPERATOR)

    @classmethod
    def parse(cls, value):
        if value is None:
            return DEFAULT_PROFILE
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value).lower())
        except ValueError as exc:
            raise ValueError(f"perfil invalido: {value!r} (ghost|shadow|operator)") from exc


VANTAGES = ("air", "wire")
DEFAULT_PROFILE = Profile.GHOST
DEFAULT_VANTAGE = "air"


def validate(profile, vantage):
    p = Profile.parse(profile)
    v = str(vantage).lower()
    if v not in VANTAGES:
        raise ValueError(f"vantage invalido: {vantage!r} (air|wire)")
    return p, v
