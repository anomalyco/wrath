#!/usr/bin/env bash
# Stages gitignored pkg/{psychoscript,regex,verify} from pinned public commits.
# Honors optional PSYCHOSCRIPT_DIR and BLOOD_REPO overrides for offline/local caches.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PS_REPO_URL="https://github.com/anomalyco/psychoscript.git"
PS_SHA="336a8a58be83523a3045b5095ba48cc81cdfa249"
PATCH_FILE="$ROOT/scripts/patches/psychoscript-w3.patch"
if command -v sha256sum >/dev/null 2>&1; then
  PATCH_SHA="$(sha256sum "$PATCH_FILE" | awk '{print $1}')"
else
  PATCH_SHA="$(shasum -a 256 "$PATCH_FILE" | awk '{print $1}')"
fi

BL_REPO_URL="https://github.com/anomalyco/blood.git"
BL_TAG="v0.0.23"
BL_SHA="f3fc22cb0beab5bef698feaf274a7d472deb61af"

STAMP="psychoscript=${PS_SHA} ps_patch=${PATCH_SHA} blood=${BL_SHA}"
if [ -f pkg/.pins ] && [ "$(cat pkg/.pins)" = "$STAMP" ] \
   && [ -f pkg/psychoscript/package.blood ] \
   && [ -f pkg/regex/package.blood ] \
   && [ -f pkg/verify/package.blood ]; then
  echo "sync-pkg: up to date ($STAMP)"
  exit 0
fi

CACHE_DIR="${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/wrath-pkg"
mkdir -p pkg "$CACHE_DIR"

ensure_commit() {
  local local_dir="$1" url="$2" sha="$3" ref_hint="$4" cache_name="$5"
  if [ -n "$local_dir" ] && git -C "$local_dir" cat-file -e "${sha}^{commit}" 2>/dev/null; then
    echo "$local_dir"
    return 0
  fi
  local bare="${CACHE_DIR}/${cache_name}.git"
  if [ ! -d "$bare" ]; then
    git init -q --bare "$bare"
  fi
  if ! git -C "$bare" cat-file -e "${sha}^{commit}" 2>/dev/null; then
    git -C "$bare" fetch -q --depth=1 "$url" "$sha" 2>/dev/null \
      || git -C "$bare" fetch -q --depth=1 "$url" "$ref_hint"
  fi
  local got
  got="$(git -C "$bare" rev-parse "${sha}^{commit}" 2>/dev/null || true)"
  if [ "$got" != "$sha" ]; then
    echo "sync-pkg: FAIL: expected commit $sha from $url, got '${got:-<missing>}'" >&2
    exit 1
  fi
  echo "$bare"
}

PS_SRC="$(ensure_commit "${PSYCHOSCRIPT_DIR:-}" "$PS_REPO_URL" "$PS_SHA" "refs/heads/dev" "psychoscript")"
BL_SRC="$(ensure_commit "${BLOOD_REPO:-}" "$BL_REPO_URL" "$BL_SHA" "refs/tags/${BL_TAG}:refs/tags/${BL_TAG}" "blood")"

STAGE="$(mktemp -d pkg/.stage.XXXXXXXX)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/ps"
git -C "$PS_SRC" archive "$PS_SHA" blood/psychoscript | tar -xf - -C "$STAGE/ps"
mv "$STAGE/ps/blood/psychoscript" "$STAGE/psychoscript"
(cd "$STAGE/psychoscript" && git init -q && git apply "$PATCH_FILE" && rm -rf .git && grep -q 'rt_set_modules_enabled' src/runtime.blood)

git -C "$BL_SRC" archive "$BL_SHA" pkg/regex pkg/verify | tar -xf - -C "$STAGE"
mv "$STAGE/pkg/regex" "$STAGE/regex"
mv "$STAGE/pkg/verify" "$STAGE/verify"

rm -rf pkg/psychoscript pkg/regex pkg/verify
mv "$STAGE/psychoscript" pkg/psychoscript
mv "$STAGE/regex" pkg/regex
mv "$STAGE/verify" pkg/verify
printf '%s\n' "$STAMP" > pkg/.pins
echo "sync-pkg: staged $STAMP"