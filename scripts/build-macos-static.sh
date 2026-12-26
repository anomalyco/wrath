#!/usr/bin/env bash
# Builds static-OpenSSL macOS arm64 release binaries (wrathd, wrath, wrath-mcp).
# Only Apple system libraries (/usr/lib/libSystem.B.dylib and /usr/lib/libsqlite3.dylib)
# remain dynamically linked; OpenSSL libssl and libcrypto are linked statically from
# OPENSSL_DIR (or Homebrew's openssl@3 prefix) so release binaries run on any Mac.
set -euo pipefail

WORK_DIR="${WORK_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$WORK_DIR"
VER="$(tr -d ' \t\r\n' < "$WORK_DIR/blood-toolchain.txt")"
OUT_DIR="${OUT_DIR:-out-macos}"
BLOOD_JOBS="${BLOOD_JOBS:-4}"

if [ -z "${BLOOD_DIR:-}" ]; then
  if [ -x "${HOME}/.local/blood-${VER}/blood" ]; then BLOOD_DIR="${HOME}/.local/blood-${VER}"
  elif [ -x "${WORK_DIR}/.blood/blood" ]; then BLOOD_DIR="$(dirname "$(readlink "${WORK_DIR}/.blood/blood" 2>/dev/null || echo "${WORK_DIR}/.blood/blood")")"
  elif command -v blood >/dev/null 2>&1; then BLOOD_DIR="$(dirname "$(command -v blood)")"
  else echo "build-macos-static.sh: missing blood ${VER} compiler" >&2; exit 1; fi
fi

if [ -z "${OPENSSL_DIR:-}" ]; then
  if command -v brew >/dev/null 2>&1; then
    OPENSSL_DIR="$(brew --prefix openssl@3 2>/dev/null || true)"
  elif [ -x /opt/homebrew/bin/brew ]; then
    OPENSSL_DIR="$(/opt/homebrew/bin/brew --prefix openssl@3 2>/dev/null || true)"
  fi
fi
if [ -z "${OPENSSL_DIR:-}" ]; then
  for cand in /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3; do
    if [ -d "$cand" ]; then OPENSSL_DIR="$cand"; break; fi
  done
fi
if [ -z "${OPENSSL_DIR:-}" ] \
   || [ ! -f "${OPENSSL_DIR}/include/openssl/ssl.h" ] \
   || [ ! -f "${OPENSSL_DIR}/lib/libssl.a" ] \
   || [ ! -f "${OPENSSL_DIR}/lib/libcrypto.a" ]; then
  echo "build-macos-static.sh: OpenSSL 3 headers and static libs (libssl.a/libcrypto.a) not found; install openssl@3 (brew install openssl@3) or set OPENSSL_DIR" >&2
  exit 1
fi

CLANG_BIN="${CLANG_BIN:-$(command -v clang)}"
STORE="${BLOOD_STORE_DIR:-.blood/store-macos-${VER}}"
WRAP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/wrath-cc-mac.XXXXXX")"
trap 'rm -rf "$WRAP_DIR"' EXIT
WRAP="${WRAP_DIR}/blood-cc-wrap"

cat > "$WRAP" <<'WRAP'
#!/bin/sh
set -e
CLANG="${WRATH_MAC_CLANG}"
OSSL="${WRATH_MAC_OPENSSL}"
is_compile=0
for a in "$@"; do
  case "$a" in
    -c|-S|-E) is_compile=1 ;;
  esac
done
if [ "$is_compile" = "1" ]; then
  exec "$CLANG" -I"${OSSL}/include" "$@"
fi
out_i=0
for a in "$@"; do
  case "$a" in
    -lssl) a="${OSSL}/lib/libssl.a" ;;
    -lcrypto) a="${OSSL}/lib/libcrypto.a" ;;
  esac
  if [ "$out_i" -eq 0 ]; then set -- "$a"; else set -- "$@" "$a"; fi
  out_i=$((out_i + 1))
done
exec "$CLANG" -I"${OSSL}/include" "$@"
WRAP
chmod +x "$WRAP"

export WRATH_MAC_CLANG="$CLANG_BIN"
export WRATH_MAC_OPENSSL="$OPENSSL_DIR"
export BLOOD_CC="$WRAP"
export BLOOD_JOBS
mkdir -p "${OUT_DIR}"

run_blood() {
  if [ -n "${BLOOD_LOCK:-}" ] && [ -x "${BLOOD_LOCK}" ]; then
    "${BLOOD_LOCK}" nice -n 15 "${BLOOD_DIR}/blood" "$@"
  else
    "${BLOOD_DIR}/blood" "$@"
  fi
}

run_blood --db "${STORE}" --no-color load .
run_blood --db "${STORE}" --no-color check --all-errors
run_blood --db "${STORE}" --no-color --frozen test libs/wrath_hw/src/hw_tests.blood
run_blood --db "${STORE}" --no-color --frozen build wrathd.main -o "${OUT_DIR}/wrathd"
run_blood --db "${STORE}" --no-color --frozen build wrath.main -o "${OUT_DIR}/wrath"
run_blood --db "${STORE}" --no-color --frozen build wrath_mcp_bin.main -o "${OUT_DIR}/wrath-mcp"

for b in wrathd wrath wrath-mcp; do
  bin_path="${OUT_DIR}/${b}"
  [ -x "${bin_path}" ] || { echo "build-macos-static.sh: missing binary ${bin_path}" >&2; exit 1; }
  echo "=== ${b} ==="
  deps="$(otool -L "${bin_path}" | tail -n +2 | awk '{print $1}')"
  printf '%s\n' "${deps}"
  while IFS= read -r lib; do
    [ -n "${lib}" ] || continue
    case "${lib}" in
      /usr/lib/libSystem.B.dylib|/usr/lib/libsqlite3.dylib|/usr/lib/libobjc.A.dylib) ;;
      *) echo "build-macos-static.sh: disallowed dylib in ${b}: ${lib}" >&2; exit 1 ;;
    esac
  done <<< "${deps}"
done
ls -lh "${OUT_DIR}/"