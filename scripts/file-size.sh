#!/usr/bin/env bash
# Count non-test source lines for Rust (apps/wrath-ui, crates/wrath-{traits,routines}) and
# Blood (libs/, apps/{wrath,wrath_mcp,wrathd}/src). Lower a ceiling when splitting a file;
# remove it once <= 1500.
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

# Blood non-test source ceilings (ceilings may only go down; new files cap at 1500).
blood_ceiling() {
  case "$1" in
    apps/wrath/src/commands.blood) echo 1581 ;;
    apps/wrath_mcp/src/bridge.blood) echo 2487 ;;
    apps/wrathd/src/boot.blood) echo 6955 ;;
    apps/wrathd/src/cli.blood) echo 3340 ;;
    apps/wrathd/src/identity.blood) echo 3162 ;;
    apps/wrathd/src/js_plugins.blood) echo 6640 ;;
    apps/wrathd/src/runtime.blood) echo 5979 ;;
    libs/wrath_adapters/src/adaptive_lighting.blood) echo 2040 ;;
    libs/wrath_adapters/src/aladdin.blood) echo 2293 ;;
    libs/wrath_adapters/src/appletv.blood) echo 2145 ;;
    libs/wrath_adapters/src/backup.blood) echo 1645 ;;
    libs/wrath_adapters/src/hue.blood) echo 4135 ;;
    libs/wrath_adapters/src/insteon.blood) echo 3685 ;;
    libs/wrath_adapters/src/lutron.blood) echo 3693 ;;
    libs/wrath_adapters/src/mqtt_dsmr.blood) echo 1753 ;;
    libs/wrath_adapters/src/nest.blood) echo 3613 ;;
    libs/wrath_adapters/src/sunrun.blood) echo 2759 ;;
    libs/wrath_adapters/src/zwave.blood) echo 6438 ;;
    libs/wrath_adapters_ext/src/homekit_controller.blood) echo 2113 ;;
    libs/wrath_adapters_ext/src/lighting.blood) echo 1685 ;;
    libs/wrath_adapters_ext/src/mesh.blood) echo 2951 ;;
    libs/wrath_api/src/devices.blood) echo 3383 ;;
    libs/wrath_api/src/resources.blood) echo 2549 ;;
    libs/wrath_api/src/rooms.blood) echo 2494 ;;
    libs/wrath_api/src/router.blood) echo 1515 ;;
    libs/wrath_api/src/sse.blood) echo 1656 ;;
    libs/wrath_core/src/step.blood) echo 1771 ;;
    libs/wrath_core/src/types.blood) echo 1706 ;;
    libs/wrath_flow/src/rule.blood) echo 1771 ;;
    libs/wrath_mcp/src/dispatch.blood) echo 1576 ;;
    libs/wrath_plugins/src/js_host.blood) echo 2371 ;;
    libs/wrath_plugins/src/loader.blood) echo 3547 ;;
    libs/wrath_store/src/backup.blood) echo 2969 ;;
    libs/wrath_store/src/hub_toml.blood) echo 2739 ;;
    libs/wrath_vault/src/rust_v2.blood) echo 2387 ;;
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
done < <(find libs apps/wrath/src apps/wrath_mcp/src apps/wrathd/src -name '*.blood' | sort)

exit "$fails"