#!/usr/bin/env python3
"""Generate or verify libs/wrath_hw/wrath_bundled_js.c from kit.js and integrations/*/index.js."""
import argparse
import pathlib
import sys


def format_bytes(data: bytes) -> str:
    lines = []
    for i in range(0, len(data), 24):
        chunk = data[i : i + 24]
        lines.append("  " + ",".join(str(b) for b in chunk) + ",")
    return "\n".join(lines)


def render(root: pathlib.Path) -> str:
    kit = root / "libs" / "wrath_plugins" / "kit.js"
    if not kit.is_file():
        raise SystemExit(f"missing {kit}")
    entries = [("__kit__", kit.read_bytes())]
    int_dir = root / "integrations"
    for p in sorted(int_dir.iterdir(), key=lambda x: f"{x.name}/index.js"):
        idx = p / "index.js"
        if p.is_dir() and idx.is_file():
            entries.append((p.name, idx.read_bytes()))
    n_plugins = len(entries) - 1
    out = [
        f"// Auto-generated embedded kit.js + canonical integrations ({n_plugins} plugins).",
        "#include <stdint.h>",
        "#include <stddef.h>",
        "#include <string.h>",
        "",
    ]
    for i, (_name, data) in enumerate(entries):
        out.append(f"static const uint8_t k_bundle_{i}[{len(data)}] = {{")
        out.append(format_bytes(data))
        out.append("};")
    out.append("typedef struct { const char *id; const uint8_t *data; uint64_t len; } WrathBundledJs;")
    out.append(f"static const WrathBundledJs k_bundles[{len(entries)}] = {{")
    for i, (name, data) in enumerate(entries):
        out.append(f'  {{ "{name}", k_bundle_{i}, {len(data)}u }},')
    out.append("};")
    out.append("")
    out.append(f"int32_t wrath_hw_bundled_js_count(void) {{ return {len(entries)}; }}")
    out.append("")
    out.append("int32_t wrath_hw_bundled_js_id(int32_t idx, uint8_t *out, uint64_t out_cap) {")
    out.append("    if (idx < 0 || (uint64_t)idx >= (uint64_t)(sizeof(k_bundles)/sizeof(k_bundles[0]))) return -1;")
    out.append("    const char *id = k_bundles[idx].id;")
    out.append("    size_t n = strlen(id);")
    out.append("    if (out == NULL || out_cap == 0) return (int32_t)n;")
    out.append("    if ((uint64_t)n > out_cap) return -2;")
    out.append("    memcpy(out, id, n);")
    out.append("    return (int32_t)n;")
    out.append("}")
    out.append("")
    out.append("int32_t wrath_hw_bundled_js_get(const uint8_t *id, uint64_t id_len, uint8_t *out, uint64_t out_cap) {")
    out.append("    if (id == NULL || id_len == 0) return -1;")
    out.append("    size_t cnt = sizeof(k_bundles)/sizeof(k_bundles[0]);")
    out.append("    for (size_t i = 0; i < cnt; ++i) {")
    out.append("        size_t n = strlen(k_bundles[i].id);")
    out.append("        if ((uint64_t)n == id_len && memcmp(k_bundles[i].id, id, n) == 0) {")
    out.append("            uint64_t dlen = k_bundles[i].len;")
    out.append("            if (out == NULL || out_cap == 0) return (int32_t)dlen;")
    out.append("            if (dlen > out_cap) return -2;")
    out.append("            memcpy(out, k_bundles[i].data, (size_t)dlen);")
    out.append("            return (int32_t)dlen;")
    out.append("        }")
    out.append("    }")
    out.append("    return -1;")
    out.append("}")
    out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="Exit non-zero if wrath_bundled_js.c is stale")
    args = ap.parse_args()
    root = pathlib.Path(__file__).resolve().parent.parent
    target = root / "libs" / "wrath_hw" / "wrath_bundled_js.c"
    rendered = render(root)
    if args.check:
        if not target.is_file() or target.read_text() != rendered:
            print(f"gen-bundled-js: {target} is out of date; run scripts/gen-bundled-js.py", file=sys.stderr)
            return 1
        print(f"gen-bundled-js: ok ({target.stat().st_size} bytes)")
        return 0
    target.write_text(rendered)
    print(f"gen-bundled-js: wrote {target} ({len(rendered)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())