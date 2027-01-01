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
    sha="634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab"
    ;;
  "Linux aarch64"|"Linux arm64")
    host="linux-arm64"
    sha="db755c912a1de54152ba1cb7bebcc0cf7266356416df4f29e650df3bae96a387"
    ;;
  "Darwin arm64")
    host="macos-arm64"
    sha="302e8fa1c7cdf15822870f8c4577eb7fd1f4796f06beedba6f545f2ac55007ed"
    ;;
  *)
    echo "install-blood.sh: unsupported host $(uname -sm)" >&2
    exit 1
    ;;
esac

if [ "$ver" != "0.0.30" ]; then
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
chmod -R go-w "$dest"
"$dest/blood" --version