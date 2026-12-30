#!/bin/sh
# Stage the pinned Blood compiler symlink from BLOOD, $HOME/.local/blood-<ver>, or $PATH.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VER="$(tr -d ' \t\r\n' < "$ROOT/blood-toolchain.txt")"
BLOOD_PIN="${BLOOD:-$HOME/.local/blood-${VER}/blood}"
[ -x "$BLOOD_PIN" ] || BLOOD_PIN="$(command -v blood 2>/dev/null || true)"
[ -x "$BLOOD_PIN" ] || {
  echo "bootstrap: missing blood ${VER} compiler (run scripts/install-blood.sh ~/.local/blood-${VER})" >&2
  exit 1
}
mkdir -p .blood .build out
ln -sfn "$BLOOD_PIN" .blood/blood
bash "$ROOT/scripts/sync-pkg.sh"
printf 'bootstrap: linked .blood/blood -> %s (%s)\n' "$BLOOD_PIN" "$("$BLOOD_PIN" --version)"