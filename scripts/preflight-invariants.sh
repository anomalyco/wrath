#!/usr/bin/env bash
# Requires origin/dev. Use --allow-dirty only for a checkout with patches applied.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [[ $# -eq 0 ]]; then
  changes=$(git status --porcelain --untracked-files=normal)
  if [[ -n "$changes" ]]; then
    printf 'Preflight requires a clean working tree:\n%s\n' "$changes" >&2
    exit 1
  fi

  git verify-commit HEAD || {
    echo "Preflight requires a signed HEAD that Git can verify." >&2
    exit 1
  }
elif [[ $# -ne 1 || $1 != --allow-dirty ]]; then
  echo "Usage: $0 [--allow-dirty]" >&2
  exit 2
fi

# Include staged, unstaged and newly applied files when checking a patched tree.
github=$(
  git diff --no-renames --name-only origin/dev -- .github/ &&
    git ls-files --others --exclude-standard -- .github/
)
if [[ -n "$github" ]]; then
  printf 'Unexpected changes under .github/:\n%s\n' "$github" >&2
  exit 1
fi

# A rename into tests also creates a new Cargo test target.
tests=':(glob)**/tests/*.rs'
targets=$(
  git diff --no-renames --diff-filter=A --name-only origin/dev -- "$tests" &&
    git ls-files --others --exclude-standard -- "$tests"
)
if [[ -n "$targets" ]]; then
  printf 'Extend existing integration tests instead of adding targets:\n%s\n' "$targets" >&2
  exit 1
fi

bash scripts/file-size.sh
python3 scripts/gen-bundled-js.py --check

command -v cargo >/dev/null 2>&1 || { echo "Preflight requires cargo on PATH." >&2; exit 1; }
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

BLOOD_BIN=""
if [[ -x .blood/blood ]]; then
  BLOOD_BIN="$(readlink .blood/blood 2>/dev/null || echo "$PWD/.blood/blood")"
elif command -v blood >/dev/null 2>&1; then
  BLOOD_BIN="$(command -v blood)"
fi
[[ -n "$BLOOD_BIN" && -x "$BLOOD_BIN" ]] || { echo "Preflight requires the pinned Blood compiler (.blood/blood or PATH)." >&2; exit 1; }

pinned="$(tr -d ' \t\r\n' < blood-toolchain.txt)"
actual="$("$BLOOD_BIN" --version 2>/dev/null || true)"
if ! grep -q "blood $pinned " <<< "$actual"; then
  echo "Preflight requires blood $pinned (found: ${actual:-unknown})." >&2
  exit 1
fi

bash scripts/sync-pkg.sh
"$BLOOD_BIN" --db .blood/store-pf --no-color load .
"$BLOOD_BIN" --db .blood/store-pf --no-color check --all-errors
"$BLOOD_BIN" --db .blood/store-pf --no-color --frozen lint libs/ apps/
echo "preflight: ok"