#!/bin/sh
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ -d libs/spike ]; then
  echo "check: legacy libs/spike must be removed" >&2
  exit 1
fi

./scripts/b check --all-errors
./scripts/b --frozen lint libs/ apps/
./scripts/b --frozen test --engine native libs/ apps/
