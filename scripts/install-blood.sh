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
    sha="d04da5052614a835d88a8b8f8e6a49d1a0351bdb8d20b0428f71d397247ab53c"
    ;;
  "Linux aarch64"|"Linux arm64")
    host="linux-arm64"
    sha="6b64e1616218c160e4d42788cf559bff881f454b457e60e7df96f60ffa298870"
    ;;
  "Darwin arm64")
    host="macos-arm64"
    sha="6e9ab48ee402bbec2d22ac5fcf414ab01d2fe5faec5a52c6204df1d299245f5a"
    ;;
  *)
    echo "install-blood.sh: unsupported host $(uname -sm)" >&2
    exit 1
    ;;
esac

if [ "$ver" != "0.0.21" ]; then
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