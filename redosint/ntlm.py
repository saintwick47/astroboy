# Archivo: ntlm.py
# Ruta: redosint/ntlm.py
"""Parseo minimo de NTLMSSP para extraer Type 2 (challenge) y Type 3 (respuesta).

No asume offsets fijos dentro del paquete: escanea la firma y valida limites.
"""

SIG = b"NTLMSSP\x00"
TYPE2 = 2
TYPE3 = 3
MAX_MESSAGE = 1 << 20


def _u16(data, at):
    return int.from_bytes(data[at:at + 2], "little")


def _u32(data, at):
    return int.from_bytes(data[at:at + 4], "little")


def _utf16(data):
    try:
        return data.decode("utf-16-le", "replace").rstrip("\x00")
    except Exception:
        return ""


def parse_ntlmssp(data):
    """Devuelve dict type=2 (challenge) o type=3 (user/domain/nt), o None."""
    if not data:
        return None
    data = bytes(data)[:MAX_MESSAGE]
    i = data.find(SIG)
    if i < 0 or i + 12 > len(data):
        return None
    mtype = _u32(data, i + 8)

    if mtype == TYPE2:
        # ServerChallenge esta en el offset 24 del mensaje.
        if i + 32 > len(data):
            return None
        return {"type": TYPE2, "challenge": data[i + 24:i + 32]}

    if mtype != TYPE3 or i + 64 > len(data):
        return None

    def sec(off):
        if i + off + 8 > len(data):
            return b""
        ln = _u16(data, i + off)
        at = _u32(data, i + off + 4)
        if ln <= 0 or at <= 0 or i + at + ln > len(data):
            return b""
        return data[i + at:i + at + ln]

    nt = sec(20)
    if not nt:
        return None
    return {
        "type": TYPE3,
        "lm": sec(12),
        "nt": nt,
        "domain": _utf16(sec(28)),
        "user": _utf16(sec(36)),
        "workstation": _utf16(sec(44)),
        "session_key": sec(52),
    }


def hashcat_line(user, domain, challenge, nt):
    """Linea formato hashcat 5600: user::domain:challenge:ntresponse."""
    if not challenge or not nt:
        return None
    return f"{user}::{domain}:{challenge.hex()}:{nt.hex()}"
