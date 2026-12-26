#!/usr/bin/env bash
# Downloads and SHA-256-verifies the pinned Blood compiler archive into <dest>.
# Usage: scripts/install-blood.sh <dest-dir>
set -euo pipefail

if [ $# -ne 1 ]; then
  echo "Usage: $0 <dest-dir>" >&2
  exit 2
fi

dest="$1"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ver="$(tr -d ' \t\r\n' < "$repo/blood-toolchain.txt")"

case "$(uname -sm)" in
  "Linux x86_64")
    host="linux-x86_64"
    sha="22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a"
    ;;
  "Linux aarch64"|"Linux arm64")
    host="linux-arm64"
    sha="d91624e00ac7560d213b17b6e0e44bd147710971a15a4fbd6985bf6efb506d7e"
    ;;
  "Darwin arm64")
    host="macos-arm64"
    sha="f211878a859e2c230a952092a10b07979783afc18d68ab321f4ea927c3e34355"
    ;;
  *)
    echo "install-blood.sh: unsupported host $(uname -sm)" >&2
    exit 1
    ;;
esac

if [ "$ver" != "0.0.23" ]; then
  echo "install-blood.sh: update pinned SHA-256 table for blood $ver" >&2
  exit 1
fi

if [ -x "$dest/blood" ] && "$dest/blood" --version 2>/dev/null | grep -q "blood $ver "; then
  echo "install-blood.sh: $dest already has blood $ver"
  exit 0
fi

archive="blood-${ver}-${host}.tar.gz"
url="https://github.com/anomalyco/blood/releases/download/v${ver}/${archive}"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/blood-dl.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

echo "install-blood.sh: downloading $url"
curl -fsSL "$url" -o "$tmp/$archive"
printf '%s  %s\n' "$sha" "$tmp/$archive" > "$tmp/SHA256"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c "$tmp/SHA256"
else
  shasum -a 256 -c "$tmp/SHA256"
fi

rm -rf "$dest"
mkdir -p "$dest"
tar -xzf "$tmp/$archive" -C "$dest"
"$dest/blood" --version