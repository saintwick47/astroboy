#!/usr/bin/env bash
# Archivo: install.sh
# Ruta: scripts/install.sh
# Instalacion SIN sudo: crea el venv del proyecto e instala el paquete en modo editable.
#
# Niveles de dependencia:
#   obligatorio  - sin esto no hay captura ni gestion de interfaces
#   recomendado  - evidencia pcap (Fase 2) y validacion de hashes
#   opcional     - crackeo WPA
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

CHECK_ONLY=0
[ "${1:-}" = "--check" ] && CHECK_ONLY=1

fail=0
missing=()

err() { echo "[error] $*" >&2; fail=1; }
note() { echo "[aviso] $*" >&2; missing+=("$1"); }

DISTRO="desconocida"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  DISTRO="$(. /etc/os-release && echo "${ID:-desconocida}")"
fi

install_line() {
  case "$DISTRO" in
    arch|cachyos|endeavouros|manjaro)
      echo "  sudo pacman -S --needed $*" ;;
    debian|ubuntu|linuxmint|pop)
      echo "  sudo apt install $*" ;;
    fedora)
      echo "  sudo dnf install $*" ;;
    *)
      echo "  instalá con el gestor de tu distro: $*" ;;
  esac
}

# ---------------------------------------------------------------- python
PYTHON="${PYTHON:-python3}"
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "[error] no encuentro $PYTHON" >&2
  exit 1
fi
if ! "$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
  err "se necesita Python 3.10 o superior"
fi
if ! "$PYTHON" -c 'import tkinter' >/dev/null 2>&1; then
  note tk
  echo "[aviso] falta Tkinter: la ventana no va a abrir" >&2
fi

# ---------------------------------------------------------------- obligatorio
for bin in iw ip; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    err "falta '$bin'"
  fi
done

# ---------------------------------------------------------------- recomendado
# scapy captura por PF_PACKET como root; libpcap y tcpdump solo hacen falta
# para escribir evidencia pcap, no para escuchar.
if ! command -v tcpdump >/dev/null 2>&1; then
  note tcpdump
  echo "[aviso] falta 'tcpdump': sin evidencia pcap (Fase 2)" >&2
fi
if ! "$PYTHON" -c 'import ctypes.util,sys; sys.exit(0 if ctypes.util.find_library("pcap") else 1)' 2>/dev/null; then
  note libpcap
  echo "[aviso] falta libpcap: solo necesario para volcar pcap" >&2
fi

# ---------------------------------------------------------------- opcional
if ! command -v hashcat >/dev/null 2>&1; then
  note hashcat
  echo "[aviso] falta 'hashcat': sin crackeo WPA" >&2
fi
if ! command -v hcxhashtool >/dev/null 2>&1; then
  note hcxtools
  echo "[aviso] falta 'hcxhashtool': sin validacion de lineas 22000" >&2
fi

if ! [ -w /tmp ] || ! [ -x /tmp ]; then
  echo "[aviso] /tmp no es escribible/atravesable; debe ser 1777" >&2
fi

if [ "$fail" -eq 1 ]; then
  cat >&2 <<EOF

Faltan dependencias OBLIGATORIAS:

$(install_line iw iproute2)

Y volvé a correr este script.
EOF
  exit 1
fi

if [ "${#missing[@]}" -gt 0 ]; then
  cat >&2 <<EOF

Faltan dependencias no obligatorias. Para completarlas:

$(install_line "${missing[@]}")

Sin ellas la captura pasiva funciona igual; se pierden evidencia pcap,
validacion de lineas y crackeo.
EOF
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
  echo "[ok] dependencias obligatorias presentes"
  if [ "${#missing[@]}" -gt 0 ]; then
    echo "[ok] con faltantes no obligatorios (ver arriba)"
  fi
  exit 0
fi

# ---------------------------------------------------------------- venv
if [ -d .venv ]; then
  echo "[info] reutilizo el .venv existente"
else
  "$PYTHON" -m venv .venv
fi
# shellcheck disable=SC1091
. .venv/bin/activate

pip install -U pip wheel
pip install -e .

mkdir -p data informes logs
chmod 700 data logs

python -m redosint init
python -m redosint --version

cat <<EOF

[ok] entorno listo.

Activar:   source "$ROOT/.venv/bin/activate"
Comando:   python -m redosint            (abre la ventana)
           python -m redosint --help     (CLI)

Recordatorio: la captura necesita root. Desde la ventana se usa pkexec;
desde la terminal, sudo. Los archivos se devuelven a tu usuario al terminar.
EOF
