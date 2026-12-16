# Archivo: __init__.py
# Ruta: redosint/__init__.py
"""redosint — auditoria pasiva de redes + OSINT de sector."""

import warnings

__version__ = "1.2.0"

# scapy 2.8 convirtio los campos DNS a PacketListField y avisa en cada acceso.
# El codigo ya los trata como lista; se silencia solo ese mensaje.
warnings.filterwarnings(
    "ignore",
    message=r"The DNS fields .* are now PacketListField",
    category=DeprecationWarning,
)
