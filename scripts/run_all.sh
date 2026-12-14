#!/usr/bin/env bash
# Archivo: run_all.sh
# Ruta: scripts/run_all.sh
# Pipeline completo: monitor -> sniff pasivo -> recover OSINT -> informe.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IFACE="${1:-wlan0}"
MON="${2:-mon0}"
PY="$ROOT/.venv/bin/python"
DB="$ROOT/data/redosint.db"

if [ ! -x "$PY" ]; then
  echo "[error] falta el venv. Corre primero: bash $ROOT/scripts/install.sh" >&2
  exit 1
fi

sudo "$PY" -m redosint monitor-add "$IFACE" --mon "$MON"
sudo "$PY" -m redosint sniff-all --iface "$IFACE" --mon "$MON" --no-local-tx --db "$DB"
"$PY" -m redosint recover --db "$DB"
"$PY" -m redosint report --db "$DB" --out "$ROOT/informes"
