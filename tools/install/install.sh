#!/usr/bin/env bash
# Install Velia on this computer from the kit folder made by tools/install/build.sh (target/velia-local).
# Run it from the kit, as your normal user (not root). The system part (the privileged helper) asks
# for your password through sudo; the rest goes to your home.
# Usage: ./install.sh [--dry-run | --check]
#   --dry-run  print every step it would take, write nothing, never call sudo
#   --check    only the read-only checks of this computer (search paths, SELinux, libraries); exit 1 if one fails
# Made for image-based systems such as Fedora Silverblue: nothing goes under /usr except /usr/local.
#   system: /usr/local/libexec/velia-helper, /etc/systemd/system/{velia-helper,velia-helper-boot}.service,
#           /etc/systemd/system/run-velia-bpf.mount, /etc/dbus-1/system.d/io.github.paol0b.Velia.Helper1.conf,
#           /usr/local/share/dbus-1/system-services/io.github.paol0b.Velia.Helper1.service,
#           /etc/polkit-1/actions/io.github.paol0b.Velia.policy, /etc/sysusers.d/velia-helper.conf,
#           and the list of all of them in /etc/velia-local/manifest
#   user:   ~/.local/bin/{velia-daemon,velia-cli,velia,velia-gtk,velia-gtk-captcha},
#           ~/.local/share/velia/captcha.qml,
#           ~/.config/systemd/user/velia-daemon.service, ~/.local/share/dbus-1/services/io.github.paol0b.Velia.Daemon1.service,
#           ~/.local/share/applications/io.github.paol0b.Velia{,.Gtk}.desktop, ~/.local/share/icons/hicolor/...,
#           ~/.local/share/metainfo/io.github.paol0b.Velia.Gtk.metainfo.xml,
#           and the list in ~/.local/share/velia-local/manifest
# It runs again to upgrade in place. It never turns on the kill switch, never connects, and never
# touches a NetworkManager connection.
set -euo pipefail

kit="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

libexecdir=/usr/local/libexec
unitdir=/etc/systemd/system
busconfdir=/etc/dbus-1/system.d
# dbus-broker reads <standard_system_servicedirs/>: /etc, /run, /usr/local/share, /usr/share, /lib
# + /dbus-1/system-services. /usr/local/share keeps the program files together.
bussvcdir=/usr/local/share/dbus-1/system-services
# polkit 121 and later read /etc/polkit-1/actions, /run/polkit-1/actions and
# /usr/local/share/polkit-1/actions besides /usr/share/polkit-1/actions.
polkitdir=/etc/polkit-1/actions
sysusersdir=/etc/sysusers.d
sysmanifestdir=/etc/velia-local
sysmanifest=$sysmanifestdir/manifest

mode=install
case "${1:-}" in
    "") ;;
    --dry-run) mode=dry ;;
    --check) mode=check ;;
    --system-part) mode=system ;;
    *)
        echo "usage: $0 [--dry-run | --check]" >&2
        exit 2
        ;;
esac
[ "$#" -le 1 ] || { echo "usage: $0 [--dry-run | --check]" >&2; exit 2; }

current="starting"
step() {
    current="$*"
    echo "install: $*"
}
die() {
    echo "install: ERROR: $*" >&2
    exit 1
}
trap 'rc=$?; [ "$rc" -eq 0 ] || echo "install: ERROR: stopped at: $current (exit $rc). Nothing after this step was done; run ./install.sh again after fixing it, or ./uninstall.sh to remove what is there." >&2' EXIT

dry() { [ "$mode" = dry ]; }

# run CMD...: runs it, or prints it in a dry run.
run() {
    if dry; then
        echo "  would run: $*"
    else
        "$@"
    fi
}

# put SRC DEST MODE [SED-EXPRESSION]: writes DEST (owned by the caller) from SRC, through sed when an
# expression is given, by a temporary file next to DEST and a rename.
put() {
    local src=$1 dest=$2 perm=$3 expr=${4:-}
    if dry; then
        echo "  would write: $dest (mode $perm)"
        return
    fi
    mkdir -p "$(dirname "$dest")"
    if [ -n "$expr" ]; then
        sed "$expr" "$src" >"$dest.velia-new"
    else
        cp "$src" "$dest.velia-new"
    fi
    chmod "$perm" "$dest.velia-new"
    mv -f "$dest.velia-new" "$dest"
}

need_files() {
    local f
    for f in bin/velia-daemon bin/velia-cli bin/velia bin/velia-gtk bin/velia-gtk-captcha bin/velia-helper VERSION runtime-libs.txt uninstall.sh \
        data/helper/velia-helper.service data/helper/velia-helper-boot.service data/helper/run-velia-bpf.mount \
        data/helper/io.github.paol0b.Velia.Helper1.conf data/helper/io.github.paol0b.Velia.Helper1.service \
        data/helper/io.github.paol0b.Velia.policy data/helper/velia-helper.sysusers \
        data/daemon/velia-daemon.service data/daemon/io.github.paol0b.Velia.Daemon1.service \
        data/app/io.github.paol0b.Velia.desktop data/app/captcha.qml \
        data/gtk/io.github.paol0b.Velia.Gtk.desktop data/gtk/io.github.paol0b.Velia.Gtk.metainfo.xml; do
        [ -f "$kit/$f" ] || die "the kit is incomplete: $kit/$f is missing (run tools/install/build.sh again)"
    done
    for f in velia-daemon velia-cli velia velia-gtk velia-gtk-captcha; do
        if grep -a -q VELIA_API_URL "$kit/bin/$f"; then
            die "$f in this kit was built with the test transport: never install it"
        fi
    done
}

# ---- read-only checks of this computer --------------------------------------------------------------
check_fail=0
ok() { echo "check: OK   $*"; }
bad() {
    echo "check: FAIL $*"
    check_fail=1
}
warn() { echo "check: WARN $*"; }

checks() {
    local c
    for c in sudo systemctl systemd-sysusers restorecon matchpathcon busctl pkaction nft ldconfig; do
        if command -v "$c" >/dev/null 2>&1; then :; else bad "command $c not found"; fi
    done
    [ -x /usr/sbin/nft ] && [ -x /usr/sbin/ip ] && [ -x /usr/bin/flock ] && [ -x /usr/bin/chown ] \
        && ok "/usr/sbin/nft, /usr/sbin/ip, /usr/bin/flock, /usr/bin/chown (named by the helper and its units)" \
        || bad "one of /usr/sbin/nft /usr/sbin/ip /usr/bin/flock /usr/bin/chown is missing"

    if systemctl is-active -q dbus-broker.service 2>/dev/null; then
        if grep -q '<standard_system_servicedirs/>' /usr/share/dbus-1/system.conf 2>/dev/null \
            && grep -a -q /usr/local/share "$(command -v dbus-broker-launch 2>/dev/null || echo /usr/bin/dbus-broker-launch)" 2>/dev/null; then
            ok "dbus-broker reads $bussvcdir"
        else
            bad "dbus-broker may not read $bussvcdir (no <standard_system_servicedirs/> or no /usr/local/share in dbus-broker-launch)"
        fi
    else
        bad "the system bus is not dbus-broker: this kit is tested with dbus-broker only"
    fi
    if grep -q "<includedir>$busconfdir</includedir>" /usr/share/dbus-1/system.conf 2>/dev/null; then
        ok "the system bus reads its policy from $busconfdir"
    else
        bad "the system bus does not include $busconfdir"
    fi
    local polkitd
    polkitd=$(ls /usr/lib/polkit-1/polkitd /usr/libexec/polkitd 2>/dev/null | head -n1 || true)
    if [ -n "$polkitd" ] && grep -a -q "$polkitdir" "$polkitd"; then
        ok "polkit reads actions from $polkitdir ($(rpm -q polkit 2>/dev/null || echo polkit))"
    else
        bad "polkit does not read $polkitdir (polkit 121 or later is needed)"
    fi

    if command -v getenforce >/dev/null 2>&1; then
        ok "SELinux: $(getenforce)"
        local p t
        for p in "$libexecdir/velia-helper" "$bussvcdir" "$polkitdir/x.policy" "$unitdir/x.service"; do
            t=$(matchpathcon -n "$p" 2>/dev/null | cut -d: -f3 || true)
            case "$p:$t" in
                "$libexecdir/velia-helper:"usr_t | "$libexecdir/velia-helper:"bin_t) ok "SELinux label of $p will be $t" ;;
                "$bussvcdir:"usr_t) ok "SELinux label of $p will be $t (dbus-broker may watch it)" ;;
                "$polkitdir/x.policy:"etc_t) ok "SELinux label of $polkitdir files will be $t" ;;
                "$unitdir/x.service:"systemd_unit_file_t) ok "SELinux label of $unitdir units will be $t" ;;
                *) bad "SELinux label of $p would be '${t:-unknown}': not the one tested" ;;
            esac
        done
    else
        warn "no getenforce: SELinux not checked"
    fi

    if [ -e /usr/libexec/velia-helper ] || [ -e /usr/lib/systemd/system/velia-helper.service ] \
        || [ -e /usr/share/dbus-1/system-services/io.github.paol0b.Velia.Helper1.service ]; then
        bad "another install of Velia is under /usr (a package or a test install): remove it first"
    else
        ok "no other install of Velia under /usr"
    fi

    local kind name where app qmldir missing=0
    qmldir=$(qtpaths6 --query QT_INSTALL_QML 2>/dev/null || echo /usr/lib64/qt6/qml)
    local ldcache
    ldcache=$(ldconfig -p 2>/dev/null || true)
    while read -r kind name where; do
        case "$kind" in
            lib | gtk)
                app="the app (velia)"
                [ "$kind" = gtk ] && app="the GNOME app (velia-gtk)"
                # By soname in the linker cache, or at the path it had in the build environment (a private
                # folder such as /usr/lib64/libproxy is not in the cache).
                if awk -v n="$name" '$1 == n {f = 1} END {exit !f}' <<<"$ldcache" || [ -e "${where:-/nonexistent}" ]; then :; else
                    warn "library $name not found: $app will not start"
                    missing=1
                fi
                ;;
            qml)
                if [ -d "$qmldir/${name//.//}" ]; then :; else
                    warn "QML module $name not found in $qmldir: the app (or the CAPTCHA window) will not work"
                    missing=1
                fi
                ;;
        esac
    done <"$kit/runtime-libs.txt"
    [ "$missing" -eq 0 ] && ok "all $(wc -l <"$kit/runtime-libs.txt") libraries and QML modules of the apps are here"
    if command -v qml6 >/dev/null 2>&1 || command -v qml-qt6 >/dev/null 2>&1 || [ -x /usr/lib64/qt6/bin/qml ]; then
        ok "the qml runtime for the CAPTCHA window is here"
    else
        warn "no qml runtime (qml6, qml-qt6, /usr/lib64/qt6/bin/qml): if Proton asks for a CAPTCHA, 'velia-cli login' cannot show it; run that login where Qt's qml program is installed"
    fi
}

# ---- system part (root) -----------------------------------------------------------------------
# manifest_get KEY: a "KEY=yes" line of the current manifest.
manifest_has() { [ -f "$sysmanifest" ] && grep -qxF "$1" "$sysmanifest"; }

system_part() {
    local created_user=no created_dirs=() d
    if manifest_has "created-user=yes"; then created_user=yes; fi
    if [ "$created_user" = no ] && ! getent passwd velia-helper >/dev/null; then created_user=yes; fi
    for d in "$libexecdir" "$bussvcdir" "$(dirname "$bussvcdir")" "$polkitdir" "$sysusersdir"; do
        if manifest_has "dir=$d" || [ ! -d "$d" ]; then created_dirs+=("$d"); fi
    done

    step "writing the list of installed files: $sysmanifest"
    if dry; then
        echo "  would write: $sysmanifest"
    else
        mkdir -p "$sysmanifestdir"
        {
            echo "# Velia local install (tools/install). Read by uninstall.sh."
            echo "version=$(head -n1 "$kit/VERSION")"
            echo "created-user=$created_user"
            for d in "${created_dirs[@]}"; do echo "dir=$d"; done
            echo "file=$libexecdir/velia-helper"
            echo "file=$unitdir/velia-helper.service"
            echo "file=$unitdir/velia-helper-boot.service"
            echo "file=$unitdir/run-velia-bpf.mount"
            echo "file=$busconfdir/io.github.paol0b.Velia.Helper1.conf"
            echo "file=$bussvcdir/io.github.paol0b.Velia.Helper1.service"
            echo "file=$polkitdir/io.github.paol0b.Velia.policy"
            echo "file=$sysusersdir/velia-helper.conf"
        } >"$sysmanifest.velia-new"
        chmod 0644 "$sysmanifest.velia-new"
        mv -f "$sysmanifest.velia-new" "$sysmanifest"
    fi

    if systemctl is-active -q velia-helper.service 2>/dev/null; then
        step "stopping the running velia-helper (the kill switch rules stay in the kernel; D-Bus starts the new one)"
        run systemctl stop velia-helper.service
    fi

    step "system user velia-helper: $sysusersdir/velia-helper.conf and systemd-sysusers"
    put "$kit/data/helper/velia-helper.sysusers" "$sysusersdir/velia-helper.conf" 0644
    run systemd-sysusers "$sysusersdir/velia-helper.conf"

    step "helper binary: $libexecdir/velia-helper"
    put "$kit/bin/velia-helper" "$libexecdir/velia-helper" 0755

    step "systemd units in $unitdir (@libexecdir@ = $libexecdir)"
    put "$kit/data/helper/velia-helper.service" "$unitdir/velia-helper.service" 0644 "s|@libexecdir@|$libexecdir|g"
    put "$kit/data/helper/velia-helper-boot.service" "$unitdir/velia-helper-boot.service" 0644 "s|@libexecdir@|$libexecdir|g"
    put "$kit/data/helper/run-velia-bpf.mount" "$unitdir/run-velia-bpf.mount" 0644

    step "D-Bus policy $busconfdir and activation file $bussvcdir"
    put "$kit/data/helper/io.github.paol0b.Velia.Helper1.conf" "$busconfdir/io.github.paol0b.Velia.Helper1.conf" 0644
    put "$kit/data/helper/io.github.paol0b.Velia.Helper1.service" "$bussvcdir/io.github.paol0b.Velia.Helper1.service" 0644

    step "polkit actions: $polkitdir/io.github.paol0b.Velia.policy"
    put "$kit/data/helper/io.github.paol0b.Velia.policy" "$polkitdir/io.github.paol0b.Velia.policy" 0644

    step "SELinux labels (restorecon)"
    if command -v restorecon >/dev/null 2>&1; then
        # Only the files and folders of this install: never -R over folders shared with other programs.
        run restorecon "$libexecdir" "$libexecdir/velia-helper" "$(dirname "$bussvcdir")" "$bussvcdir" \
            "$bussvcdir/io.github.paol0b.Velia.Helper1.service" "$polkitdir" "$polkitdir/io.github.paol0b.Velia.policy" \
            "$sysusersdir" "$sysusersdir/velia-helper.conf" "$unitdir/velia-helper.service" \
            "$unitdir/velia-helper-boot.service" "$unitdir/run-velia-bpf.mount" \
            "$busconfdir/io.github.paol0b.Velia.Helper1.conf" "$sysmanifestdir" "$sysmanifest"
        if ! dry && command -v matchpathcon >/dev/null 2>&1; then
            # dbus-broker stops for good when it may not watch a service folder (seen with a /run
            # folder of the wrong type): never reload it with a label other than the policy's.
            local want have
            for d in "$bussvcdir" "$(dirname "$bussvcdir")"; do
                want=$(matchpathcon -n "$d" | cut -d: -f3)
                have=$(stat -c %C "$d" | cut -d: -f3)
                [ "$want" = "$have" ] || die "SELinux type of $d is $have, not $want: the system bus is NOT reloaded"
            done
        fi
    fi

    step "systemctl daemon-reload, enable velia-helper-boot.service, start run-velia-bpf.mount"
    run systemctl daemon-reload
    run systemctl enable --quiet velia-helper-boot.service
    run systemctl start run-velia-bpf.mount

    step "reloading the system bus configuration"
    run busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig
    if ! dry; then
        systemctl is-active -q dbus-broker.service || die "the system bus is not running after the reload"
        busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ListActivatableNames \
            | grep -qF '"io.github.paol0b.Velia.Helper1"' \
            || die "the system bus does not list io.github.paol0b.Velia.Helper1 as activatable"
    fi

    step "checking that polkit knows the actions"
    if ! dry; then
        local i
        for i in 1 2 3 4 5 6 7 8 9 10; do
            pkaction --action-id io.github.paol0b.Velia.kill-switch >/dev/null 2>&1 && break
            sleep 0.5
        done
        if ! pkaction --action-id io.github.paol0b.Velia.kill-switch >/dev/null 2>&1; then
            # polkitd watches only the folders that existed when it started.
            step "polkit did not see the new folder $polkitdir: restarting polkit"
            systemctl try-restart polkit.service
            for i in 1 2 3 4 5 6 7 8 9 10; do
                pkaction --action-id io.github.paol0b.Velia.kill-switch >/dev/null 2>&1 && break
                sleep 0.5
            done
            pkaction --action-id io.github.paol0b.Velia.kill-switch >/dev/null 2>&1 \
                || die "polkit does not know io.github.paol0b.Velia.kill-switch"
        fi
    fi
    step "system part done"
}

# ---- user part --------------------------------------------------------------------------------
user_part() {
    local bindir="$HOME/.local/bin" data="${XDG_DATA_HOME:-$HOME/.local/share}" conf="${XDG_CONFIG_HOME:-$HOME/.config}"
    local manifest="$data/velia-local/manifest" icon rel
    local icons=() gtkicons=()
    while IFS= read -r icon; do icons+=("$icon"); done < <(cd "$kit/data/app" && find icons -type f -name '*.svg' | sort)
    while IFS= read -r icon; do gtkicons+=("$icon"); done < <(cd "$kit/data/gtk" && find icons -type f -name '*.svg' | sort)

    step "writing the list of installed files: $manifest"
    if dry; then
        echo "  would write: $manifest"
    else
        mkdir -p "$(dirname "$manifest")"
        {
            echo "# Velia local install (tools/install). Read by uninstall.sh."
            echo "version=$(head -n1 "$kit/VERSION")"
            echo "file=$bindir/velia-daemon"
            echo "file=$bindir/velia-cli"
            echo "file=$bindir/velia"
            echo "file=$bindir/velia-gtk"
            echo "file=$bindir/velia-gtk-captcha"
            echo "file=$data/velia/captcha.qml"
            echo "file=$data/velia-local/uninstall.sh"
            echo "file=$conf/systemd/user/velia-daemon.service"
            echo "file=$data/dbus-1/services/io.github.paol0b.Velia.Daemon1.service"
            echo "file=$data/applications/io.github.paol0b.Velia.desktop"
            echo "file=$data/applications/io.github.paol0b.Velia.Gtk.desktop"
            echo "file=$data/metainfo/io.github.paol0b.Velia.Gtk.metainfo.xml"
            for rel in "${icons[@]}" "${gtkicons[@]}"; do echo "file=$data/$rel"; done
        } >"$manifest.velia-new"
        mv -f "$manifest.velia-new" "$manifest"
    fi

    step "programs: $bindir/velia-daemon, velia-cli, velia, velia-gtk, velia-gtk-captcha"
    put "$kit/bin/velia-daemon" "$bindir/velia-daemon" 0755
    put "$kit/bin/velia-cli" "$bindir/velia-cli" 0755
    put "$kit/bin/velia" "$bindir/velia" 0755
    put "$kit/bin/velia-gtk" "$bindir/velia-gtk" 0755
    put "$kit/bin/velia-gtk-captcha" "$bindir/velia-gtk-captcha" 0755
    put "$kit/data/app/captcha.qml" "$data/velia/captcha.qml" 0644
    put "$kit/uninstall.sh" "$data/velia-local/uninstall.sh" 0755

    step "user unit and session D-Bus file (@bindir@ = $bindir)"
    put "$kit/data/daemon/velia-daemon.service" "$conf/systemd/user/velia-daemon.service" 0644 "s|@bindir@|%h/.local/bin|g"
    put "$kit/data/daemon/io.github.paol0b.Velia.Daemon1.service" "$data/dbus-1/services/io.github.paol0b.Velia.Daemon1.service" 0644 "s|@bindir@|$bindir|g"

    step "menu entries and icons in $data"
    put "$kit/data/app/io.github.paol0b.Velia.desktop" "$data/applications/io.github.paol0b.Velia.desktop" 0644 "s|^Exec=velia\$|Exec=$bindir/velia|"
    for rel in "${icons[@]}"; do
        put "$kit/data/app/$rel" "$data/$rel" 0644
    done
    put "$kit/data/gtk/io.github.paol0b.Velia.Gtk.desktop" "$data/applications/io.github.paol0b.Velia.Gtk.desktop" 0644 "s|^Exec=velia-gtk\$|Exec=$bindir/velia-gtk|"
    put "$kit/data/gtk/io.github.paol0b.Velia.Gtk.metainfo.xml" "$data/metainfo/io.github.paol0b.Velia.Gtk.metainfo.xml" 0644
    for rel in "${gtkicons[@]}"; do
        put "$kit/data/gtk/$rel" "$data/$rel" 0644
    done

    step "systemctl --user daemon-reload, enable velia-daemon.service (starts at login; not started now)"
    run systemctl --user daemon-reload
    run systemctl --user enable --quiet velia-daemon.service
    run busctl --user call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig
    if dry || systemctl --user is-active -q velia-daemon.service; then
        step "restarting the running velia-daemon on the new binary (an open tunnel stays up)"
        run systemctl --user try-restart velia-daemon.service
    fi
    if command -v kbuildsycoca6 >/dev/null 2>&1; then
        step "refreshing the KDE menu (kbuildsycoca6)"
        if dry; then
            echo "  would run: kbuildsycoca6 --noincremental"
        else
            kbuildsycoca6 --noincremental >/dev/null 2>&1 || echo "install: kbuildsycoca6 failed: the menu entry appears at the next login"
        fi
    fi
}

# ---- main -------------------------------------------------------------------------------------
case "$mode" in
    check)
        checks
        if [ "$check_fail" -eq 0 ]; then echo "check: all required checks passed"; else echo "check: some checks FAILED"; fi
        exit "$check_fail"
        ;;
    system)
        [ "$(id -u)" -eq 0 ] || die "--system-part runs as root, through sudo from install.sh"
        need_files
        system_part
        exit 0
        ;;
esac

[ "$(id -u)" -ne 0 ] || die "run install.sh as your normal user, not with sudo: it calls sudo itself for the system part"
step "kit $(head -n1 "$kit/VERSION")"
need_files
step "checking this computer (read-only)"
checks
[ "$check_fail" -eq 0 ] || die "a required check failed (lines with FAIL above)"

if dry; then
    echo "install: DRY RUN: nothing is written and sudo is not called"
    system_part
else
    step "the system part needs administrator rights: sudo will now ask for your password"
    sudo -- "$kit/install.sh" --system-part
fi
user_part

current="done"
if dry; then
    echo "install: DRY RUN done: nothing was written"
    exit 0
fi
cat <<EOF
install: done ($(head -n1 "$kit/VERSION"))
Next:
  - open Velia from the application menu, or run: velia (velia-gtk for the GNOME app, "Velia (GNOME)")
  - check it in a terminal:  velia-cli status
  - before connecting with Velia, disconnect the NetworkManager VPN "ProtonVPN" (never both at once)
  - the kill switch is as you left it (off on a first install); turn it on later from the app or with
    velia-cli settings set kill-switch standard
If the network is ever blocked: velia-cli kill-switch off, then sudo $libexecdir/velia-helper --recover
EOF
