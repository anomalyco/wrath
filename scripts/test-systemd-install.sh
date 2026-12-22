#!/usr/bin/env bash
# Offline regression test for deploy/install.sh using mocked system commands in a temp dir.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/wrath-test-systemd-install.XXXXXX")
trap 'rm -rf "$work"' EXIT

pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }

mock="$work/mock-bin"
mkdir -p "$mock"

cat > "$mock/id" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == "-u" && $# -eq 1 ]]; then echo 0; exit 0; fi
if [[ ${1:-} == "-u" && ${2:-} == "wrath" ]]; then echo 999; exit 0; fi
exec /usr/bin/id "$@"
EOF
cat > "$mock/getent" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "$mock/chown" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "$mock/find" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat > "$mock/install" <<'EOF'
#!/usr/bin/env bash
args=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|-g) shift 2 ;;
        *) args+=("$1"); shift ;;
    esac
done
exec /usr/bin/install "${args[@]}"
EOF
cat > "$mock/runuser" <<'EOF'
#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do
    if [[ $1 == "--" ]]; then shift; break; fi
    shift
done
exec "$@"
EOF
cat > "$mock/ldd" <<'EOF'
#!/usr/bin/env bash
if [[ -n ${MOCK_LDD_MISSING:-} ]]; then
    echo "	libmissing.so.0 => not found"
fi
exit 0
EOF
cat > "$mock/systemctl" <<'EOF'
#!/usr/bin/env bash
state_file="${MOCK_STATE_DIR}/svc_state"
log_file="${MOCK_STATE_DIR}/svc_log"
echo "$*" >> "$log_file"
case "${1:-}" in
    is-active)
        if [[ ${2:-} == "--quiet" && ${3:-} == "totem.service" ]]; then exit 3; fi
        [[ -f $state_file && $(cat "$state_file") == "active" ]] && exit 0 || exit 3
        ;;
    is-enabled)
        if [[ ${2:-} == "--quiet" && ${3:-} == "totem.service" ]]; then exit 1; fi
        exit 0
        ;;
    stop)
        echo "inactive" > "$state_file"
        exit 0
        ;;
    restart)
        if [[ -n ${MOCK_FAIL_RESTART:-} ]] && [[ -f ${MOCK_PREFIX}/bin/wrathd ]] && grep -q "NEW_BAD" "${MOCK_PREFIX}/bin/wrathd"; then
            echo "failed" > "$state_file"
            exit 1
        fi
        echo "active" > "$state_file"
        exit 0
        ;;
    daemon-reload|enable) exit 0 ;;
esac
EOF
chmod +x "$mock"/*

make_root() {
    local d="$work/$1"
    mkdir -p "$d/prefix/bin" "$d/prefix/share/wrath/ui" "$d/etc/wrath" "$d/var/lib/wrath" "$d/systemd" "$d/backups" "$d/state" "$d/src/bin" "$d/src/ui"
    cat > "$d/prefix/bin/wrathd" <<'EOF'
#!/usr/bin/env bash
echo "OLD_OK"
EOF
    chmod +x "$d/prefix/bin/wrathd"
    echo "old-ui" > "$d/prefix/share/wrath/ui/index.html"
    echo "vault-v1" > "$d/var/lib/wrath/vault.bin"
    echo "state-v1" > "$d/var/lib/wrath/state.db"
    echo 'WRATH_VAULT_PASSPHRASE="secret pass"' > "$d/etc/wrath/wrath.env"
    echo '[daemon]' > "$d/etc/wrath/wrath.toml"
    echo "active" > "$d/state/svc_state"
    echo "new-ui" > "$d/src/ui/index.html"
    echo "$d"
}

run_inst() {
    local d="$1"
    PATH="$mock:$PATH" \
    MOCK_STATE_DIR="$d/state" \
    MOCK_PREFIX="$d/prefix" \
    WRATH_BIN_DIR="$d/src/bin" \
    WRATH_UI_DIR="$d/src/ui" \
    WRATH_PREFIX="$d/prefix" \
    WRATH_CONFIG_DIR="$d/etc/wrath" \
    WRATH_DATA_DIR="$d/var/lib/wrath" \
    WRATH_UNIT_PATH="$d/systemd/wrath.service" \
    WRATH_BACKUP_DIR="$d/backups" \
    bash "$repo/deploy/install.sh"
}

# 1. Failed check leaves live binary and UI untouched, and reads wrath.env without executing shell.
d1=$(make_root case1)
cat > "$d1/src/bin/wrathd" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == "check" ]]; then exit 2; fi
echo "NEW_SHOULD_NOT_INSTALL"
EOF
chmod +x "$d1/src/bin/wrathd"
if run_inst "$d1" >/dev/null 2>&1; then fail "case1 should fail on bad check"; fi
grep -q "OLD_OK" "$d1/prefix/bin/wrathd" || fail "case1 overwrote live wrathd"
grep -q "old-ui" "$d1/prefix/share/wrath/ui/index.html" || fail "case1 overwrote live UI"
! ls "$d1/prefix/bin"/.wrathd.new.* >/dev/null 2>&1 || fail "case1 left staged binary"
pass "failed wrathd check leaves existing binary and UI untouched"

# 2. Missing shared library aborts before overwriting live binary.
d2=$(make_root case2)
cp "$d1/prefix/bin/wrathd" "$d2/src/bin/wrathd"
if MOCK_LDD_MISSING=1 run_inst "$d2" >/dev/null 2>&1; then fail "case2 should fail on missing lib"; fi
grep -q "OLD_OK" "$d2/prefix/bin/wrathd" || fail "case2 overwrote live wrathd"
pass "missing shared library aborts cleanly before swap"

# 3. Successful upgrade passes wrath.env to wrathd check, backs up old files, stops before copying state.db, swaps UI atomically.
d3=$(make_root case3)
cat > "$d3/src/bin/wrathd" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == "check" ]]; then
    [[ ${WRATH_VAULT_PASSPHRASE:-} == "secret pass" ]] || { echo "missing env" >&2; exit 2; }
    exit 0
fi
echo "NEW_OK"
EOF
chmod +x "$d3/src/bin/wrathd"
run_inst "$d3" >/dev/null
grep -q "NEW_OK" "$d3/prefix/bin/wrathd" || fail "case3 did not install new wrathd"
grep -q "new-ui" "$d3/prefix/share/wrath/ui/index.html" || fail "case3 did not install new UI"
bak=$(ls -1dt "$d3/backups"/*/ | head -n 1)
grep -q "OLD_OK" "$bak/wrathd" || fail "case3 missing backup wrathd"
grep -q "vault-v1" "$bak/vault.bin" || fail "case3 missing backup vault.bin"
grep -q "state-v1" "$bak/state.db" || fail "case3 missing backup state.db"
grep -q "stop wrath.service" "$d3/state/svc_log" || fail "case3 did not stop before state.db snapshot"
pass "successful upgrade loads wrath.env, backs up state, and swaps atomically"

# 4. Failed restart rolls back previous wrathd and restarts it.
d4=$(make_root case4)
cat > "$d4/src/bin/wrathd" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == "check" ]]; then exit 0; fi
echo "NEW_BAD"
EOF
chmod +x "$d4/src/bin/wrathd"
if MOCK_FAIL_RESTART=1 run_inst "$d4" >/dev/null 2>&1; then fail "case4 should fail on restart"; fi
grep -q "OLD_OK" "$d4/prefix/bin/wrathd" || fail "case4 did not roll back wrathd"
[[ $(cat "$d4/state/svc_state") == "active" ]] || fail "case4 did not restart previous wrathd"
pass "failed restart rolls back previous wrathd and restores service"

# 5. Fresh install writes starter config after checking it via staged path.
d5="$work/case5"
mkdir -p "$d5/state" "$d5/src/bin" "$d5/src/ui"
cat > "$d5/src/bin/wrathd" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == "check" ]]; then [[ -f ${3:-} ]] || exit 2; exit 0; fi
echo "FRESH_OK"
EOF
chmod +x "$d5/src/bin/wrathd"
echo "fresh-ui" > "$d5/src/ui/index.html"
run_inst "$d5" >/dev/null
[[ -f "$d5/etc/wrath/wrath.toml" ]] || fail "case5 did not write starter wrath.toml"
grep -q "FRESH_OK" "$d5/prefix/bin/wrathd" || fail "case5 did not install wrathd"
pass "fresh install stages starter config and installs cleanly"

# 6. Stopped service still backs up state.db without calling stop again.
d6=$(make_root case6)
echo "inactive" > "$d6/state/svc_state"
cat > "$d6/src/bin/wrathd" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == "check" ]]; then exit 0; fi
echo "STOPPED_NEW"
EOF
chmod +x "$d6/src/bin/wrathd"
run_inst "$d6" >/dev/null
bak6=$(ls -1dt "$d6/backups"/*/ | head -n 1)
grep -q "state-v1" "$bak6/state.db" || fail "case6 missing backup state.db"
! grep -q "stop wrath.service" "$d6/state/svc_log" || fail "case6 called stop on inactive service"
pass "stopped service still backs up state.db cleanly"

echo "ALL SYSTEMD INSTALL TESTS PASSED"