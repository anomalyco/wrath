#!/usr/bin/env bash
# Installs the Wrath hub as a systemd service on Linux.
#
# Works from either an unpacked release archive (bin/ and share/wrath/ui/) or a source
# checkout built with:
#   scripts/bootstrap.sh && scripts/build-linux-static.sh (places binaries in out-linux/)
#   apps/wrath-ui/web/build.sh
# Then install:
#   sudo deploy/install.sh
#
# What it does, and nothing else:
#   - creates the system user and group "wrath" if they do not exist
#   - verifies the new wrathd binary (shared libraries and `wrathd check`) before replacing it
#   - backs up any existing binaries, unit file, vault.bin, and state.db to /var/backups/wrath
#   - atomically installs wrathd, wrath, and wrath-mcp (when present) to /usr/local/bin
#   - atomically installs the web app to /usr/local/share/wrath/ui (skipped when not built)
#   - writes /etc/wrath/wrath.toml from deploy/systemd/wrath.toml, unless one exists
#   - installs /etc/systemd/system/wrath.service, then enables and starts it
#   - rolls back the previous binaries and unit file if an upgrade fails to start
#
# Running it again upgrades the binaries and the web app and keeps your configuration and
# data. Override paths with WRATH_BIN_DIR, WRATH_UI_DIR, WRATH_PREFIX, WRATH_CONFIG_DIR,
# WRATH_DATA_DIR, WRATH_UNIT_PATH, and WRATH_BACKUP_DIR.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if [[ -n ${WRATH_BIN_DIR:-} ]]; then
    bin_dir=$WRATH_BIN_DIR
elif [[ -x $repo/bin/wrathd ]]; then
    bin_dir=$repo/bin
elif [[ -x $repo/out/wrathd ]]; then
    bin_dir=$repo/out
elif [[ -x $repo/out-linux/wrathd ]]; then
    bin_dir=$repo/out-linux
else
    bin_dir=$repo/target/release
fi
if [[ -n ${WRATH_UI_DIR:-} ]]; then
    ui_src=$WRATH_UI_DIR
elif [[ -f $repo/share/wrath/ui/index.html ]]; then
    ui_src=$repo/share/wrath/ui
else
    ui_src=$repo/apps/wrath-ui/dist
fi
prefix=${WRATH_PREFIX:-/usr/local}
config_dir=${WRATH_CONFIG_DIR:-/etc/wrath}
data_dir=${WRATH_DATA_DIR:-/var/lib/wrath}
unit=${WRATH_UNIT_PATH:-/etc/systemd/system/wrath.service}
backup_root=${WRATH_BACKUP_DIR:-/var/backups/wrath}

fail() {
    echo "install.sh: $*" >&2
    exit 1
}

staged_paths=()
cleanup() {
    local p
    for p in "${staged_paths[@]:-}"; do
        [[ -n $p ]] && rm -rf "$p"
    done
}
trap cleanup EXIT

# Load KEY=VALUE entries from a systemd-style EnvironmentFile without executing shell code.
run_as_wrath_with_env() {
    local env_file=$1
    shift
    local -a env_args=()
    if [[ -r $env_file ]]; then
        local line key val
        while IFS= read -r line || [[ -n $line ]]; do
            line=${line#"${line%%[![:space:]]*}"}
            [[ -z $line || $line == \#* || $line == \;* ]] && continue
            [[ $line == *=* ]] || continue
            key=${line%%=*}
            val=${line#*=}
            key=${key%"${key##*[![:space:]]}"}
            [[ $key =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
            val=${val#"${val%%[![:space:]]*}"}
            if [[ $val == \"*\" && $val == *\" && ${#val} -ge 2 ]]; then
                val=${val:1:${#val}-2}
            elif [[ $val == \'*\' && $val == *\' && ${#val} -ge 2 ]]; then
                val=${val:1:${#val}-2}
            fi
            env_args+=("${key}=${val}")
        done < "$env_file"
    fi
    if [[ ${#env_args[@]} -gt 0 ]]; then
        runuser -u wrath -- env "${env_args[@]}" "$@"
    else
        runuser -u wrath -- "$@"
    fi
}

rollback_upgrade() {
    local reason=$1
    if $had_prev && [[ -n $backup_dir && -x $backup_dir/wrathd ]]; then
        echo "install.sh: $reason; rolling back to $backup_dir" >&2
        local b
        for b in wrathd wrath wrath-mcp; do
            [[ -x $backup_dir/$b ]] && install -m 0755 "$backup_dir/$b" "$prefix/bin/$b"
        done
        [[ -f $backup_dir/wrath.service ]] && install -m 0644 "$backup_dir/wrath.service" "$unit"
        systemctl daemon-reload
        if $was_active; then
            systemctl restart wrath.service || true
        fi
    fi
    fail "$reason. Check logs with: journalctl -u wrath -n 40 --no-pager"
}

[[ $(id -u) -eq 0 ]] || fail "run it as root: sudo deploy/install.sh"
command -v systemctl >/dev/null 2>&1 || fail "this system does not use systemd; see docs/install-docker.md instead"
[[ -x $bin_dir/wrathd ]] || fail "no hub binary at $bin_dir/wrathd. Build it first: scripts/bootstrap.sh && scripts/build-linux-static.sh"

if ! getent group wrath >/dev/null; then
    groupadd --system wrath
    echo "Created group wrath"
fi
if ! id -u wrath >/dev/null 2>&1; then
    useradd --system --gid wrath --home-dir "$data_dir" --no-create-home \
        --shell /usr/sbin/nologin wrath
    echo "Created user wrath"
fi

install -d -m 0755 "$prefix/bin" "$(dirname "$unit")"
install -d -o root -g wrath -m 0750 "$config_dir"
install -d -o wrath -g wrath -m 0700 "$data_dir"

# Fix stray non-wrath ownership left by earlier root commands without re-walking clean files.
if [[ -n $(find "$data_dir" \( ! -user wrath -o ! -group wrath \) -print -quit 2>/dev/null) ]]; then
    chown -R wrath:wrath "$data_dir"
    echo "Fixed ownership on files in $data_dir"
fi

staged_config=""
check_config=$config_dir/wrath.toml
if [[ ! -e $check_config ]]; then
    # Stage the starter config under config_dir so the wrath user can read it even if $repo is private.
    staged_config=$config_dir/.wrath.toml.new.$$
    staged_paths+=("$staged_config")
    install -m 0640 -o root -g wrath "$repo/deploy/systemd/wrath.toml" "$staged_config"
    check_config=$staged_config
fi

# Stage the new hub binary and verify libraries + config before touching the live binary.
staged_wrathd=$prefix/bin/.wrathd.new.$$
staged_paths+=("$staged_wrathd")
install -m 0755 "$bin_dir/wrathd" "$staged_wrathd"

if command -v ldd >/dev/null 2>&1; then
    missing_libs=$(ldd "$staged_wrathd" 2>&1 | grep 'not found' || true)
    if [[ -n $missing_libs ]]; then
        echo "$missing_libs" >&2
        fail "the new wrathd binary is missing required shared libraries (shown above); existing installation was left untouched"
    fi
fi

if ! run_as_wrath_with_env "$config_dir/wrath.env" "$staged_wrathd" check --config "$check_config"; then
    fail "the configuration has a problem (shown above). Fix $config_dir/wrath.toml, then run this script again; existing installation was left untouched"
fi

was_active=false
if systemctl is-active --quiet wrath.service 2>/dev/null; then
    was_active=true
fi

had_prev=false
backup_dir=""
if [[ -x $prefix/bin/wrathd || -f $unit || -f $data_dir/vault.bin || -f $data_dir/state.db ]]; then
    had_prev=true
    install -d -m 0700 "$backup_root"
    backup_dir=$backup_root/$(date -u +%Y%m%dT%H%M%SZ)-$$
    install -d -m 0700 "$backup_dir"
    for b in wrathd wrath wrath-mcp; do
        if [[ -x $prefix/bin/$b ]]; then
            cp -a "$prefix/bin/$b" "$backup_dir/$b"
        fi
    done
    if [[ -f $unit ]]; then
        cp -a "$unit" "$backup_dir/wrath.service"
    fi
    if [[ -f $data_dir/vault.bin ]]; then
        cp -a "$data_dir/vault.bin" "$backup_dir/vault.bin"
    fi
    echo "Backed up previous installation to $backup_dir"
fi

# Stop briefly before snapshotting state.db so WAL frames are consistent during an upgrade.
if [[ -n $backup_dir && -f $data_dir/state.db ]]; then
    if $was_active; then
        systemctl stop wrath.service
    fi
    cp -a "$data_dir/state.db" "$backup_dir/state.db"
    for suf in -wal -shm; do
        if [[ -f $data_dir/state.db$suf ]]; then
            cp -a "$data_dir/state.db$suf" "$backup_dir/state.db$suf"
        fi
    done
fi

mv -f "$staged_wrathd" "$prefix/bin/wrathd"
echo "Installed $prefix/bin/wrathd"
for b in wrath wrath-mcp; do
    if [[ -x $bin_dir/$b ]]; then
        staged_bin=$prefix/bin/.${b}.new.$$
        staged_paths+=("$staged_bin")
        install -m 0755 "$bin_dir/$b" "$staged_bin"
        mv -f "$staged_bin" "$prefix/bin/$b"
        echo "Installed $prefix/bin/$b"
    fi
done

ui_dest=$prefix/share/wrath/ui
if [[ -f $ui_src/index.html ]]; then
    install -d -m 0755 "$prefix/share/wrath"
    ui_stage=$prefix/share/wrath/.ui.new.$$
    ui_old=$prefix/share/wrath/.ui.old.$$
    staged_paths+=("$ui_stage" "$ui_old")
    rm -rf "$ui_stage" "$ui_old"
    install -d -m 0755 "$ui_stage"
    cp -R "$ui_src"/. "$ui_stage"/
    chmod -R u=rwX,go=rX "$ui_stage"
    if [[ -e $ui_dest ]]; then
        mv "$ui_dest" "$ui_old"
    fi
    if mv "$ui_stage" "$ui_dest"; then
        rm -rf "$ui_old"
    else
        [[ -e $ui_old ]] && mv "$ui_old" "$ui_dest"
        fail "failed to replace $ui_dest"
    fi
    echo "Installed the web app in $ui_dest"
else
    echo "No web app at $ui_src, so the hub will show a page explaining how to add it."
    echo "  Build it with apps/wrath-ui/web/build.sh, then run this script again."
fi

if [[ -n $staged_config ]]; then
    mv -f "$staged_config" "$config_dir/wrath.toml"
    echo "Wrote $config_dir/wrath.toml"
else
    echo "Kept your configuration in $config_dir/wrath.toml"
fi

install -m 0644 "$repo/deploy/systemd/wrath.service" "$unit"
echo "Installed $unit"

systemctl daemon-reload
systemctl enable wrath.service
if ! systemctl restart wrath.service; then
    rollback_upgrade "wrath.service failed to start"
fi

if $had_prev && [[ -x $backup_dir/wrathd ]]; then
    started=false
    for _ in 1 2 3 4 5; do
        if systemctl is-active --quiet wrath.service 2>/dev/null; then
            started=true
            break
        fi
        sleep 1
    done
    if ! $started; then
        rollback_upgrade "wrath.service did not stay active after upgrade"
    fi
fi

# Keep the 5 most recent pre-upgrade backups.
if [[ -d $backup_root ]]; then
    old_backups=$(ls -1dt "$backup_root"/*/ 2>/dev/null | tail -n +6 || true)
    if [[ -n $old_backups ]]; then
        while IFS= read -r old_dir; do
            [[ -n $old_dir ]] && rm -rf "$old_dir"
        done <<< "$old_backups"
    fi
fi

if systemctl is-active --quiet totem.service 2>/dev/null || systemctl is-enabled --quiet totem.service 2>/dev/null; then
    echo "Warning: legacy totem.service is still present and may contend for port 8787."
    echo "  Disable it with: sudo systemctl disable --now totem.service"
fi

echo
echo "Wrath is installed and running."
echo "  Status    systemctl status wrath"
echo "  Logs      journalctl -u wrath -f"
echo "  Sign in   sudo -u wrath wrathd token --config $config_dir/wrath.toml"