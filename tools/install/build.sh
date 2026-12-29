#!/usr/bin/env bash
# Build the release binaries of Velia (through tools/build-env.sh), without the test transport, and
# collect everything tools/install/install.sh needs into one folder: target/velia-local/.
# Usage: tools/install/build.sh
# The folder holds bin/ (velia-daemon, velia-cli, velia, velia-gtk, velia-gtk-captcha, velia-helper),
# data/ (units, D-Bus files, polkit policy, sysusers, desktop files, icons, captcha.qml, all as
# templates with @...@ markers),
# install.sh, uninstall.sh, VERSION (git commit) and runtime-libs.txt (the shared libraries and QML
# modules the apps need, read by `install.sh --check`).
# It refuses to make a kit when a binary carries the test transport or the helper's test fakes.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
root="$(cd "$here/../.." && pwd -P)"
cd "$root"
out="$root/target/velia-local"

step() { echo "build: $*"; }
die() { echo "build: ERROR: $*" >&2; exit 1; }

step "building velia-daemon and velia-cli (release, no test transport)"
tools/build-env.sh cargo build --release --quiet -p velia-daemon -p velia-cli
step "building velia-helper (release, binary only, no test-support)"
tools/build-env.sh cargo build --release --quiet -p velia-helper --bin velia-helper
step "building velia (the app)"
tools/build-env.sh cargo build --release --quiet -p velia
step "building velia-gtk and velia-gtk-captcha (the GNOME app)"
tools/build-env.sh cargo build --release --quiet -p velia-gtk

step "collecting files into $out"
rm -rf "$out"
mkdir -p "$out/bin" "$out/data/helper" "$out/data/daemon" "$out/data/app" "$out/data/gtk"
for b in velia-daemon velia-cli velia velia-gtk velia-gtk-captcha velia-helper; do
    install -m 0755 "target/release/$b" "$out/bin/$b"
done

# The checks run on the copies, so that a build made meanwhile by another command cannot slip in.
# A daemon built with insecure-test-transport carries the name of the variable it reads.
for b in velia-daemon velia-cli velia velia-gtk velia-gtk-captcha; do
    if grep -a -q VELIA_API_URL "$out/bin/$b"; then
        rm -rf "$out"
        die "$b contains VELIA_API_URL: it was built with the test transport"
    fi
done
# The same fakes that vm/guest/install-helper.sh refuses (feature test-support).
for fake in FakeAuthority FakeCallers RecordingKernel MemoryStore; do
    if grep -a -q "$fake" "$out/bin/velia-helper"; then
        rm -rf "$out"
        die "velia-helper contains $fake: it was built with test-support"
    fi
done
step "no test transport and no test fakes in the binaries"

for f in velia-helper.service velia-helper-boot.service run-velia-bpf.mount io.github.paol0b.Velia.Helper1.conf \
    io.github.paol0b.Velia.Helper1.service io.github.paol0b.Velia.policy velia-helper.sysusers; do
    install -m 0644 "crates/velia-helper/data/$f" "$out/data/helper/$f"
done
for f in velia-daemon.service io.github.paol0b.Velia.Daemon1.service; do
    install -m 0644 "crates/velia-daemon/data/$f" "$out/data/daemon/$f"
done
install -m 0644 crates/velia/data/io.github.paol0b.Velia.desktop "$out/data/app/io.github.paol0b.Velia.desktop"
cp -r crates/velia/data/icons "$out/data/app/icons"
install -m 0644 crates/velia-captcha/qml/captcha.qml "$out/data/app/captcha.qml"
install -m 0644 crates/velia-gtk/data/io.github.paol0b.Velia.Gtk.{desktop,metainfo.xml} "$out/data/gtk/"
cp -r crates/velia-gtk/data/icons "$out/data/gtk/icons"
install -m 0755 "$here/install.sh" "$out/install.sh"
install -m 0755 "$here/uninstall.sh" "$out/uninstall.sh"

commit=$(git rev-parse HEAD)
dirty=""
if ! git diff --quiet HEAD -- crates Cargo.toml Cargo.lock; then
    dirty=" (with uncommitted changes in crates/)"
fi
printf 'velia %s%s\nbuilt %s\n' "$commit" "$dirty" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$out/VERSION"

# What the apps need at run time: the shared libraries (from ldd in the build environment; `gtk` for
# the GNOME app) and the QML modules of velia (from the imports of its QML files and of captcha.qml).
{
    tools/build-env.sh ldd "$out/bin/velia" | awk '$1 ~ /^lib/ {print "lib " $1 " " $3}' | sort -u
    grep -rhoE '^import [A-Za-z][A-Za-z0-9.]*' crates/velia/qml crates/velia-captcha/qml/captcha.qml \
        | awk '$2 != "Velia" {print "qml " $2}' | sort -u
    for b in velia-gtk velia-gtk-captcha; do
        tools/build-env.sh ldd "$out/bin/$b"
    done | awk '$1 ~ /^lib/ {print "gtk " $1 " " $3}' | sort -u
} >"$out/runtime-libs.txt"
for kind in lib qml gtk; do
    grep -q "^$kind " "$out/runtime-libs.txt" || die "could not list what the apps need at run time ($kind)"
done

step "VERSION: $(head -n1 "$out/VERSION")"
step "done: $out ($(du -sh "$out" | cut -f1))"
