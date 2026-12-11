#!/usr/bin/env bash
# Instalacion SIN sudo: crea el venv del proyecto e instala el paquete en modo editable.
# Los binarios del sistema (iw, aircrack-ng, tcpdump, libpcap) se instalan aparte con sudo.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON="${PYTHON:-python3}"
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "[error] no encuentro $PYTHON" >&2
  exit 1
fi

"$PYTHON" -m venv .venv
# shellcheck disable=SC1091
. .venv/bin/activate

pip install -U pip wheel
pip install -e .

mkdir -p data informes
python -m redosint init

cat <<EOF

[ok] entorno listo.

Activar:   source "$ROOT/.venv/bin/activate"
Comando:   python -m redosint --help   (o el script: redosint --help)

Para capturar en modo monitor hacen falta permisos de root y estos binarios:
  Arch:   sudo pacman -S --needed iw aircrack-ng tcpdump libpcap
  Debian: sudo apt install iw aircrack-ng tcpdump libpcap0.8
EOF
