#!/usr/bin/env bash
# Count non-test Blood source lines in blood/{libs,apps}. Lower a ceiling when
# splitting a file; remove it once <= 1500.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
export LC_ALL=C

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
    libs/wrath/adapters/adaptive_lighting.blood) echo 2040 ;;
    libs/wrath/adapters/aladdin.blood) echo 2293 ;;
    libs/wrath/adapters/appletv.blood) echo 2145 ;;
    libs/wrath/adapters/backup.blood) echo 1645 ;;
    libs/wrath/adapters/hue.blood) echo 4135 ;;
    libs/wrath/adapters/insteon.blood) echo 3685 ;;
    libs/wrath/adapters/lutron.blood) echo 3693 ;;
    libs/wrath/adapters/mqtt_dsmr.blood) echo 1753 ;;
    libs/wrath/adapters/nest.blood) echo 3613 ;;
    libs/wrath/adapters/sunrun.blood) echo 2759 ;;
    libs/wrath/adapters/zwave.blood) echo 6438 ;;
    libs/wrath/adapters/ext/homekit_controller.blood) echo 2113 ;;
    libs/wrath/adapters/ext/lighting.blood) echo 1685 ;;
    libs/wrath/adapters/ext/mesh.blood) echo 2951 ;;
    libs/wrath/api/devices.blood) echo 3383 ;;
    libs/wrath/api/resources.blood) echo 2549 ;;
    libs/wrath/api/rooms.blood) echo 2494 ;;
    libs/wrath/api/router.blood) echo 1515 ;;
    libs/wrath/api/sse.blood) echo 1656 ;;
    libs/wrath/core/step.blood) echo 1771 ;;
    libs/wrath/core/types.blood) echo 1706 ;;
    libs/wrath/flow/rule.blood) echo 1771 ;;
    libs/wrath/mcp/dispatch.blood) echo 1576 ;;
    libs/wrath/plugins/js_host.blood) echo 2371 ;;
    libs/wrath/plugins/loader.blood) echo 3547 ;;
    libs/wrath/store/backup.blood) echo 2969 ;;
    libs/wrath/store/hub_toml.blood) echo 2739 ;;
    libs/wrath/vault/rust_v2.blood) echo 2387 ;;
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