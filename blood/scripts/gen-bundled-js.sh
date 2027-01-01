#!/usr/bin/env bash
# Generate or verify blood/libs/wrath/hw/wrath_bundled_js.c from the shared
# crates/wrath-plugin-host/src/kit.js and integrations/*/index.js.
set -euo pipefail
export LC_ALL=C

check=0
if [ "${1:-}" = "--check" ]; then
  check=1
  shift
fi
if [ $# -ne 0 ]; then
  echo "Usage: $0 [--check]" >&2
  exit 2
fi

blood_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo_root="$(cd "$blood_root/.." && pwd)"
kit="$repo_root/crates/wrath-plugin-host/src/kit.js"
int_dir="$repo_root/integrations"
target="$blood_root/libs/wrath/hw/wrath_bundled_js.c"

[ -f "$kit" ] || { echo "gen-bundled-js: missing $kit" >&2; exit 1; }
[ -d "$int_dir" ] || { echo "gen-bundled-js: missing $int_dir" >&2; exit 1; }

raw_rels=()
for d in "$int_dir"/*; do
  if [ -d "$d" ] && [ -f "$d/index.js" ]; then
    name="${d##*/}"
    if [ "$name" = "__kit__" ] || [[ "$name" == *$'\n'* ]] || ! [[ "$name" =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
      printf 'gen-bundled-js: invalid or reserved integration id: %q\n' "$name" >&2
      exit 1
    fi
    raw_rels+=("$name/index.js")
  fi
done

names=("__kit__")
paths=("$kit")
if [ "${#raw_rels[@]}" -gt 0 ]; then
  while IFS= read -r rel; do
    [ -n "$rel" ] || continue
    names+=("${rel%/index.js}")
    paths+=("$int_dir/$rel")
  done < <(printf '%s\n' "${raw_rels[@]}" | sort)
fi

total="${#names[@]}"
n_plugins=$((total - 1))

tmp="$(mktemp "${TMPDIR:-/tmp}/wrath-bundled-js.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

{
  printf '// Auto-generated embedded kit.js + canonical integrations (%d plugins).\n' "$n_plugins"
  printf '#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n\n'

  lens=()
  for ((i = 0; i < total; i++)); do
    p="${paths[$i]}"
    len="$(wc -c < "$p" | tr -d '[:space:]')"
    lens+=("$len")
    printf 'static const uint8_t k_bundle_%d[%s] = {\n' "$i" "$len"
    if [ "$len" -gt 0 ]; then
      od -An -tu1 -v "$p" | awk '
        {
          for (j = 1; j <= NF; j++) {
            if (c == 0) printf "  "
            else printf ","
            printf "%s", $j
            c++
            if (c == 24) { printf ",\n"; c = 0 }
          }
        }
        END { if (c > 0) printf ",\n" }
      '
    else
      printf '\n'
    fi
    printf '};\n'
  done

  printf 'typedef struct { const char *id; const uint8_t *data; uint64_t len; } WrathBundledJs;\n'
  printf 'static const WrathBundledJs k_bundles[%d] = {\n' "$total"
  for ((i = 0; i < total; i++)); do
    printf '  { "%s", k_bundle_%d, %su },\n' "${names[$i]}" "$i" "${lens[$i]}"
  done
  printf '};\n\n'
  printf 'int32_t wrath_hw_bundled_js_count(void) { return %d; }\n\n' "$total"
  cat <<'C_TAIL'
int32_t wrath_hw_bundled_js_id(int32_t idx, uint8_t *out, uint64_t out_cap) {
    if (idx < 0 || (uint64_t)idx >= (uint64_t)(sizeof(k_bundles)/sizeof(k_bundles[0]))) return -1;
    const char *id = k_bundles[idx].id;
    size_t n = strlen(id);
    if (out == NULL || out_cap == 0) return (int32_t)n;
    if ((uint64_t)n > out_cap) return -2;
    memcpy(out, id, n);
    return (int32_t)n;
}

int32_t wrath_hw_bundled_js_get(const uint8_t *id, uint64_t id_len, uint8_t *out, uint64_t out_cap) {
    if (id == NULL || id_len == 0) return -1;
    size_t cnt = sizeof(k_bundles)/sizeof(k_bundles[0]);
    for (size_t i = 0; i < cnt; ++i) {
        size_t n = strlen(k_bundles[i].id);
        if ((uint64_t)n == id_len && memcmp(k_bundles[i].id, id, n) == 0) {
            uint64_t dlen = k_bundles[i].len;
            if (out == NULL || out_cap == 0) return (int32_t)dlen;
            if (dlen > out_cap) return -2;
            memcpy(out, k_bundles[i].data, (size_t)dlen);
            return (int32_t)dlen;
        }
    }
    return -1;
}
C_TAIL
} > "$tmp"

if [ "$check" -eq 1 ]; then
  if [ ! -f "$target" ] || ! cmp -s "$tmp" "$target"; then
    echo "gen-bundled-js: $target is out of date; run blood/scripts/gen-bundled-js.sh" >&2
    exit 1
  fi
  size="$(wc -c < "$target" | tr -d '[:space:]')"
  echo "gen-bundled-js: ok ($size bytes)"
  exit 0
fi

mv -f "$tmp" "$target"
size="$(wc -c < "$target" | tr -d '[:space:]')"
echo "gen-bundled-js: wrote $target ($size bytes)"