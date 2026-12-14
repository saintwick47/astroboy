#!/usr/bin/env bash
# Archivo: publish.sh
# Ruta: scripts/publish.sh
# Publica una copia saneada de redosint en el repo publico.
# Uso: ./scripts/publish.sh ["mensaje del commit"]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PUBLIC_REPO="${PUBLIC_REPO:-git@github.com:saintwick47/astroboy.git}"
PUBLIC_BRANCH="${PUBLIC_BRANCH:-main}"
AUTHOR_NAME="${PUBLIC_AUTHOR_NAME:-redosint}"
AUTHOR_EMAIL="${PUBLIC_AUTHOR_EMAIL:-redosint@users.noreply.github.com}"
MSG="${1:-Actualizacion $(date '+%Y-%m-%d %H:%M')}"

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "[publish] no estoy dentro de un repo git" >&2
  exit 1
fi

echo "[publish] commit local"
git add -A
if git diff --cached --quiet; then
  echo "[publish] sin cambios locales"
else
  git -c user.name="$AUTHOR_NAME" -c user.email="$AUTHOR_EMAIL" \
      commit -q -m "$MSG"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
SRC="$TMP/src"
PUB="$TMP/public"
mkdir -p "$SRC"

echo "[publish] exportando HEAD"
git archive HEAD | tar -x -C "$SRC"

# Nunca publicar runtime, evidencia ni reportes generados.
rm -rf "$SRC/data" "$SRC/logs" "$SRC/informes" "$SRC/.venv" \
       "$SRC/redosint.egg-info" "$SRC/dist" "$SRC/build"
rm -f "$SRC"/INFORME-antes-despues.*

echo "[publish] saneando rutas"
find "$SRC" -type f \( -name '*.md' -o -name '*.txt' -o -name '*.sh' \
     -o -name '*.py' -o -name '*.toml' \) -print0 |
  xargs -0 -r sed -i \
    -e "s#$ROOT#/ruta/redosint#g" \
    -e "s#$HOME#/home/usuario#g"

echo "[publish] escaneando secretos"
SCAN_PATTERN='saintwick|nicoweb45|/home/|axioma@local|ghp_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9]{20,}|BEGIN (RSA|OPENSSH|PRIVATE) KEY'
if grep -RInE "$SCAN_PATTERN" "$SRC" \
     --exclude='publish.sh' --exclude-dir='.git' >/tmp/redosint-publish-scan 2>/dev/null; then
  echo "[publish] ABORTADO: posible secreto en:" >&2
  cat /tmp/redosint-publish-scan >&2
  rm -f /tmp/redosint-publish-scan
  exit 1
fi
rm -f /tmp/redosint-publish-scan

echo "[publish] clonando $PUBLIC_REPO"
git clone --quiet "$PUBLIC_REPO" "$PUB"
find "$PUB" -mindepth 1 -maxdepth 1 ! -name .git ! -name LICENSE \
  -exec rm -rf {} +
cp -a "$SRC"/. "$PUB"/
chmod +x "$PUB/scripts/"*.sh 2>/dev/null || true

if grep -RInE 'saintwick|nicoweb45|/home/|axioma@local|ghp_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9]{20,}' \
     "$PUB" --exclude='publish.sh' --exclude-dir='.git' >/tmp/redosint-publish-scan 2>/dev/null; then
  echo "[publish] ABORTADO: secreto en la copia pública:" >&2
  cat /tmp/redosint-publish-scan >&2
  rm -f /tmp/redosint-publish-scan
  exit 1
fi
rm -f /tmp/redosint-publish-scan

git -C "$PUB" add -A
if git -C "$PUB" diff --cached --quiet; then
  echo "[publish] el repo público ya está al día"
  exit 0
fi

git -C "$PUB" -c user.name="$AUTHOR_NAME" -c user.email="$AUTHOR_EMAIL" \
    commit -q -m "$MSG"
git -C "$PUB" push origin "$PUBLIC_BRANCH" >/dev/null

echo "[publish] OK"
git -C "$PUB" log -1 --oneline
git -C "$PUB" remote get-url origin
