#!/usr/bin/env bash
# Count non-test source lines for Rust (apps/wrath-ui, crates/wrath-{traits,routines}) and
# Blood (apps/wrathd/src). Lower a ceiling when splitting a file; remove it once <= 1500.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export LC_ALL=C

baseline() {
  cat <<'LIMITS'
1636 apps/wrath-ui/src/devices/model.rs
2777 apps/wrath-ui/src/lib.rs
7163 apps/wrath-ui/src/state.rs
2356 apps/wrath-ui/src/view/home.rs
2508 apps/wrath-ui/src/view/routines.rs
5597 crates/wrath-routines/src/reader.rs
LIMITS
}

if [[ ${1:-} == --print-exceptions ]]; then
  baseline
  exit 0
fi

limits=$(baseline)
FILE_SIZE_LIMITS="$limits" find crates apps/wrath-ui/src -type d \( -name tests -o -name target \) -prune -o \
  -type f -name '*.rs' -exec awk '
  BEGIN {
    n = split(ENVIRON["FILE_SIZE_LIMITS"], rows, "\n")
    for (i = 1; i <= n; i++) {
      if (rows[i] ~ /^[[:space:]]*(#|$)/) continue
      split(rows[i], fields)
      ceiling[fields[2]] = fields[1] + 0
    }
  }
  function report(   limit) {
    if (count <= 800) return
    limit = path in ceiling ? ceiling[path] : 1500
    if (count > limit) {
      printf "error: %s: %d lines (limit %d)\n", path, count, limit
      failed = 1
    }
  }
  FNR == 1 { report(); path = FILENAME; count = cfg = skipping = 0 }
  skipping { if (/^}$/) skipping = 0; next }
  cfg && /^(pub(\(crate\))? )?mod [[:alnum:]_]+ \{$/ { count--; cfg = 0; skipping = 1; next }
  { cfg = /^#\[cfg\(test\)\]$/; count++ }
  END { report(); exit failed }
' {} +

# Blood daemon non-test source ceilings (ceilings may only go down).
blood_ceiling() {
  case "$1" in
    apps/wrathd/src/boot.blood) echo 7000 ;;
    apps/wrathd/src/js_plugins.blood) echo 6700 ;;
    apps/wrathd/src/runtime.blood) echo 6000 ;;
    apps/wrathd/src/cli.blood) echo 3400 ;;
    apps/wrathd/src/identity.blood) echo 3200 ;;
    *) echo 1500 ;;
  esac
}

fails=0
while IFS= read -r f; do
  case "$f" in *_tests.blood) continue ;; esac
  n=$(wc -l < "$f" | tr -d ' ')
  cap=$(blood_ceiling "$f")
  if [ "$n" -gt "$cap" ]; then
    echo "error: $f: $n lines (limit $cap)" >&2
    fails=$((fails + 1))
  fi
done < <(find apps/wrathd/src -name '*.blood' | sort)

exit "$fails"