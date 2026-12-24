#!/usr/bin/env bash
# Builds static-external Linux release binaries (wrathd, wrath, wrath-mcp) on Debian 12
# Bookworm (glibc 2.36 ceiling). Only libc.so.6 and libm.so.6 remain dynamically linked;
# sqlite3, ssl, and crypto are linked statically.
#
# Set IN_CONTAINER=1 (or --in-container) when already running inside a Bookworm container
# with clang-16, libsqlite3-dev, libssl-dev, binutils, and Blood installed at BLOOD_DIR.
set -euo pipefail

IN_CONTAINER="${IN_CONTAINER:-0}"
if [ "${1:-}" = "--in-container" ]; then
  IN_CONTAINER=1
  shift
fi

WORK_DIR="${WORK_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
VER="$(tr -d ' \t\r\n' < "$WORK_DIR/blood-toolchain.txt")"
OUT_DIR="${OUT_DIR:-out-linux}"
BLOOD_JOBS="${BLOOD_JOBS:-3}"
ARCH="$(uname -m)"
if [ -z "${BLOOD_CPU:-}" ]; then
  case "$ARCH" in
    x86_64) BLOOD_CPU="x86-64-v2" ;;
    *) BLOOD_CPU="generic" ;;
  esac
fi

if [ "$IN_CONTAINER" != "1" ]; then
  if [ -z "${BLOOD_DIR:-}" ]; then
    if [ -x "/opt/blood-${VER}/blood" ]; then BLOOD_DIR="/opt/blood-${VER}"
    elif [ -x "${HOME}/.local/blood-${VER}/blood" ]; then BLOOD_DIR="${HOME}/.local/blood-${VER}"
    else BLOOD_DIR="/opt/blood-${VER}"; fi
  fi
  IMAGE="${WRATH_BUILDER_IMAGE:-wrath-blood-builder:bookworm}"
  exec docker run --rm --user "$(id -u):$(id -g)" \
    -v "${BLOOD_DIR}:/opt/blood:ro" \
    -v "${WORK_DIR}:/work" \
    -w /work \
    -e HOME=/tmp \
    -e IN_CONTAINER=1 \
    -e BLOOD_DIR=/opt/blood \
    -e "BLOOD_JOBS=${BLOOD_JOBS}" \
    -e "BLOOD_CPU=${BLOOD_CPU}" \
    -e "OUT_DIR=${OUT_DIR}" \
    "${IMAGE}" bash /work/scripts/build-linux-static.sh
fi

BLOOD_DIR="${BLOOD_DIR:-/opt/blood}"
CLANG_BIN="${CLANG_BIN:-$(command -v clang-16 || command -v clang)}"
MULTIARCH="$(dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null || echo "${ARCH}-linux-gnu")"
STORE="${BLOOD_STORE_DIR:-.blood/store-linux-${VER}}"

cat > /tmp/blood-cc-wrap <<WRAP
#!/bin/sh
set -e
CLANG="${CLANG_BIN}"
MULTIARCH="${MULTIARCH}"
is_compile=0
for a in "\$@"; do
  case "\$a" in
    -c|-S|-E) is_compile=1 ;;
    *.ll)
      if [ -f "\$a" ]; then
        for intr in "i64:llvm.fshr.i64:i64, i64, i64" "i64:llvm.fshl.i64:i64, i64, i64" "i32:llvm.fshr.i32:i32, i32, i32" "i32:llvm.fshl.i32:i32, i32, i32"; do
          ty="\${intr%%:*}"; rest="\${intr#*:}"; fn="\${rest%%:*}"; args="\${rest#*:}"
          if grep -q "@\${fn}(" "\$a" && ! grep -q "declare .*@\${fn}(" "\$a"; then
            printf "\\ndeclare %s @%s(%s)\\n" "\$ty" "\$fn" "\$args" >> "\$a"
          fi
        done
      fi ;;
  esac
done
if [ "\${BLOOD_STATIC_EXT:-0}" = "1" ] && [ "\$is_compile" = "0" ]; then
  out_i=0
  for a in "\$@"; do
    case "\$a" in
      -lsqlite3) [ -f "/usr/lib/\${MULTIARCH}/libsqlite3.a" ] && a="/usr/lib/\${MULTIARCH}/libsqlite3.a" ;;
      -lssl) [ -f "/usr/lib/\${MULTIARCH}/libssl.a" ] && a="/usr/lib/\${MULTIARCH}/libssl.a" ;;
      -lcrypto) [ -f "/usr/lib/\${MULTIARCH}/libcrypto.a" ] && a="/usr/lib/\${MULTIARCH}/libcrypto.a" ;;
    esac
    if [ "\$out_i" -eq 0 ]; then set -- "\$a"; else set -- "\$@" "\$a"; fi
    out_i=\$((out_i + 1))
  done
  exec "\$CLANG" "\$@" -ldl -lpthread -lm
fi
exec "\$CLANG" "\$@"
WRAP
chmod +x /tmp/blood-cc-wrap

export BLOOD_CC=/tmp/blood-cc-wrap
export BLOOD_STATIC_EXT=1
export BLOOD_JOBS
export BLOOD_CPU
mkdir -p "${OUT_DIR}"

"${BLOOD_DIR}/blood" --db "${STORE}" --no-color load .
"${BLOOD_DIR}/blood" --db "${STORE}" --no-color check --all-errors
"${BLOOD_DIR}/blood" --db "${STORE}" --no-color --frozen build wrathd.main -o "${OUT_DIR}/wrathd"
"${BLOOD_DIR}/blood" --db "${STORE}" --no-color --frozen build wrath.main -o "${OUT_DIR}/wrath"
"${BLOOD_DIR}/blood" --db "${STORE}" --no-color --frozen build wrath_mcp_bin.main -o "${OUT_DIR}/wrath-mcp"

command -v readelf >/dev/null 2>&1 || { echo "build-linux-static.sh: readelf not found" >&2; exit 1; }
for b in wrathd wrath wrath-mcp; do
  bin_path="${OUT_DIR}/${b}"
  [ -x "${bin_path}" ] || { echo "build-linux-static.sh: missing binary ${bin_path}" >&2; exit 1; }
  needed_lines="$(readelf -d "${bin_path}" | grep -F "(NEEDED)" || true)"
  echo "=== ${b} ==="
  printf '%s\n' "${needed_lines}"
  seen=0
  while IFS= read -r line; do
    [ -n "${line}" ] || continue
    seen=$((seen + 1))
    lib="$(printf '%s\n' "${line}" | sed -n 's/.*\[\([^]]*\)\].*/\1/p')"
    case "${lib}" in
      libc.so.6|libm.so.6|ld-linux*) ;;
      *) echo "build-linux-static.sh: disallowed NEEDED library in ${b}: ${lib}" >&2; exit 1 ;;
    esac
  done <<< "${needed_lines}"
  [ "${seen}" -gt 0 ] || { echo "build-linux-static.sh: no NEEDED entries in ${b}" >&2; exit 1; }
done
ls -lh "${OUT_DIR}/"