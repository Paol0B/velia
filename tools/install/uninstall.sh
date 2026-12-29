#!/usr/bin/env bash
# Remove a local install of Velia made by tools/install/install.sh. Run it as your normal user, from
# the kit folder or from ~/.local/share/velia-local/uninstall.sh; it asks for your password through
# sudo for the system part.
# Usage: uninstall.sh [--purge] [--force]
#   --purge  also remove your Velia settings, cache and state (~/.config/velia, ~/.local/state/velia,
#            ~/.cache/velia) and the helper's state folder /var/lib/velia
#   --force  go on even while the tunnel velia0 is up
# Order: closes the app and stops velia-daemon (so nothing puts the kill switch back), runs
# `velia-helper --recover` (no kill switch table, ip rule or eBPF pin is left), stops and disables
# the units, removes exactly the files listed in the manifests written at install time, and
# removes the system user velia-helper only if the installer created it. A half-done install works:
# a file of the manifest that is not there is skipped. NetworkManager connections are never touched.
set -euo pipefail

self="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/$(basename "${BASH_SOURCE[0]}")"
sysmanifest=/etc/velia-local/manifest

purge=no
force=no
system=no
for a in "$@"; do
    case "$a" in
        --purge) purge=yes ;;
        --force) force=yes ;;
        --system-part) system=yes ;;
        *)
            echo "usage: $0 [--purge] [--force]" >&2
            exit 2
            ;;
    esac
done

current="starting"
step() {
    current="$*"
    echo "uninstall: $*"
}
die() {
    echo "uninstall: ERROR: $*" >&2
    exit 1
}
trap 'rc=$?; [ "$rc" -eq 0 ] || echo "uninstall: ERROR: stopped at: $current (exit $rc). Fix it and run uninstall.sh again: it skips what is already gone." >&2' EXIT

# remove_listed MANIFEST: removes each file=PATH of the manifest that exists.
remove_listed() {
    local line path
    while IFS= read -r line; do
        case "$line" in
            file=*)
                path=${line#file=}
                if [ -e "$path" ] || [ -L "$path" ]; then
                    rm -f -- "$path"
                    echo "  removed $path"
                fi
                ;;
        esac
    done <"$1"
}

# ---- system part (root) -----------------------------------------------------------------------
system_part() {
    if [ ! -f "$sysmanifest" ]; then
        step "no $sysmanifest: the system part was never installed by this kit, nothing to remove"
        return
    fi
    local helper
    helper=$(sed -n 's|^file=\(.*/velia-helper\)$|\1|p' "$sysmanifest" | head -n1)

    if [ -n "$helper" ] && [ -x "$helper" ]; then
        step "recovery: $helper --recover (removes every kill switch rule, ip rule and eBPF pin of Velia)"
        "$helper" --recover
    else
        step "no helper binary: checking by hand that no table of Velia is left"
        local t
        for t in "inet velia_ks" "ip6 velia_ks_ipv6"; do
            if nft list table $t >/dev/null 2>&1; then
                nft delete table $t
                echo "  removed nft table $t"
            fi
        done
    fi

    step "stopping and disabling velia-helper.service, velia-helper-boot.service, run-velia-bpf.mount"
    systemctl unmask --runtime velia-helper.service >/dev/null 2>&1 || true
    systemctl stop velia-helper.service velia-helper-boot.service >/dev/null 2>&1 || true
    if [ -f /etc/systemd/system/velia-helper-boot.service ]; then
        systemctl disable --quiet velia-helper-boot.service
    fi
    systemctl stop run-velia-bpf.mount >/dev/null 2>&1 || true

    step "removing the files listed in $sysmanifest"
    remove_listed "$sysmanifest"
    rm -rf /run/velia-helper
    rmdir /run/velia/bpf /run/velia 2>/dev/null || true

    step "systemctl daemon-reload and reloading the system bus"
    systemctl daemon-reload
    systemctl reset-failed velia-helper.service velia-helper-boot.service >/dev/null 2>&1 || true
    busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig

    if grep -qxF "created-user=yes" "$sysmanifest"; then
        if getent passwd velia-helper >/dev/null; then
            step "removing the system user velia-helper (made by install.sh)"
            userdel velia-helper
        fi
        if getent group velia-helper >/dev/null; then groupdel velia-helper; fi
    else
        step "keeping the system user velia-helper: it was there before install.sh"
    fi

    if [ -d /var/lib/velia ]; then
        if [ "$purge" = yes ]; then
            step "--purge: removing /var/lib/velia"
            rm -rf /var/lib/velia
        elif rmdir /var/lib/velia 2>/dev/null; then
            step "removed the empty /var/lib/velia"
        else
            step "keeping /var/lib/velia (not empty: $(ls -A /var/lib/velia | tr '\n' ' ')); --purge removes it"
        fi
    fi

    local d
    # Folders made by install.sh, deepest first, only when empty.
    while IFS= read -r d; do
        if rmdir "$d" 2>/dev/null; then echo "  removed empty folder $d"; fi
    done < <(sed -n 's|^dir=||p' "$sysmanifest" | sort -r)
    rm -f "$sysmanifest"
    rmdir /etc/velia-local 2>/dev/null || true
    step "system part done"
}

if [ "$system" = yes ]; then
    [ "$(id -u)" -eq 0 ] || die "--system-part runs as root, through sudo from uninstall.sh"
    system_part
    exit 0
fi

# ---- user part --------------------------------------------------------------------------------
[ "$(id -u)" -ne 0 ] || die "run uninstall.sh as your normal user, not with sudo: it calls sudo itself"
data="${XDG_DATA_HOME:-$HOME/.local/share}"
conf="${XDG_CONFIG_HOME:-$HOME/.config}"
manifest="$data/velia-local/manifest"

if [ -e /sys/class/net/velia0 ] && [ "$force" = no ]; then
    die "Velia is connected (velia0 is up): run 'velia-cli disconnect' first, or uninstall.sh --force"
fi

for app in velia velia-gtk; do
    if pgrep -u "$(id -u)" -x "$app" >/dev/null 2>&1; then
        step "closing the Velia app ($app)"
        pkill -u "$(id -u)" -x "$app" || true
    fi
done
step "stopping and disabling velia-daemon.service"
# The D-Bus file goes first, so that nothing starts the daemon again in the meantime.
rm -f "$data/dbus-1/services/io.github.paol0b.Velia.Daemon1.service"
busctl --user call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig >/dev/null 2>&1 || true
systemctl --user disable --quiet velia-daemon.service 2>/dev/null || true
systemctl --user stop velia-daemon.service 2>/dev/null || true

if [ -f "$sysmanifest" ]; then
    step "the system part needs administrator rights: sudo will now ask for your password"
    args=(--system-part)
    [ "$purge" = yes ] && args+=(--purge)
    sudo -- "$self" "${args[@]}"
else
    step "no $sysmanifest: no system part to remove"
fi

if [ -f "$manifest" ]; then
    step "removing the files listed in $manifest"
    remove_listed "$manifest"
    rm -f "$manifest"
    rmdir "$data/velia-local" 2>/dev/null || true
else
    step "no $manifest: no user files to remove"
fi
# Written by velia-daemon when "open the window at login" is on; it would start a program that is gone.
if [ -f "$conf/autostart/io.github.paol0b.Velia.desktop" ]; then
    rm -f "$conf/autostart/io.github.paol0b.Velia.desktop"
    echo "  removed $conf/autostart/io.github.paol0b.Velia.desktop"
fi
for d in "$data/metainfo" "$data/icons/hicolor/symbolic/apps" "$data/icons/hicolor/symbolic" "$data/icons/hicolor/scalable/status" "$data/icons/hicolor/scalable/apps" "$data/icons/hicolor/scalable" \
    "$data/icons/hicolor" "$data/icons" "$data/velia" "$data/dbus-1/services" "$data/dbus-1"; do
    rmdir "$d" 2>/dev/null || true
done
systemctl --user daemon-reload
systemctl --user reset-failed velia-daemon.service >/dev/null 2>&1 || true

if [ "$purge" = yes ]; then
    step "--purge: removing ~/.config/velia, ~/.local/state/velia, ~/.cache/velia"
    rm -rf "$conf/velia" "${XDG_STATE_HOME:-$HOME/.local/state}/velia" "${XDG_CACHE_HOME:-$HOME/.cache}/velia"
else
    step "keeping your settings in $conf/velia (uninstall.sh --purge removes them)"
fi
current="done"
echo "uninstall: done. The saved Proton session stays in your keyring until 'velia-cli logout' (run it before uninstalling to remove it)."
