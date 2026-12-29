#!/usr/bin/env bash
# Extracts the translatable texts into templates:
#   target/i18n/velia.pot         the app: QML and JS (KI18n.i18n, i18nc,
#                                 i18np, i18ncp) and C++ (i18n)
#   target/i18n/velia-daemon.pot  the daemon: Rust (t!, tn!; xgettext's
#                                 Rust parser, which reads lifetimes right)
#   target/i18n/velia-gtk.pot     the GNOME app: Rust, as the daemon
# The templates are not committed. Checks that a known text of the app,
# "Sign in", was found, so that a broken keyword list cannot pass unseen.
#
# Usage: tools/build-env.sh tools/i18n/extract.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
out=target/i18n
mkdir -p "$out"
# The issues page takes the reports of wrong texts; dates do not come from git.
common=(--from-code=UTF-8 --no-git --msgid-bugs-address="$(sed -n 's/^pub const REPORT_ISSUE_URL: &str = "\(.*\)";$/\1/p' crates/velia-core/src/lib.rs)")

# xgettext matches the last component of a call: KI18n.i18n( is i18n(.
mapfile -t qml < <(find crates/velia/qml \( -name '*.qml' -o -name '*.js' \) | sort)
mapfile -t cpp < <(find crates/velia/cpp -name '*.cpp' | sort)
xgettext "${common[@]}" --language=JavaScript \
    -ki18n -ki18nc:1c,2 -ki18np:1,2 -ki18ncp:1c,2,3 --package-name=velia \
    -o "$out/velia-qml.pot" "${qml[@]}"
xgettext "${common[@]}" --language=C++ -ki18n --package-name=velia \
    -o "$out/velia-cpp.pot" "${cpp[@]}"
msgcat --use-first -o "$out/velia.pot" "$out/velia-qml.pot" "$out/velia-cpp.pot"
rm -f "$out/velia-qml.pot" "$out/velia-cpp.pot"

# The macros t! and tn! of the i18n.rs of velia-daemon and velia-gtk. xgettext
# does not look inside other macros: glib::clone! is read as a function.
sources="$(mktemp -d)"
trap 'rm -rf "$sources"' EXIT
for crate in velia-daemon velia-gtk; do
    mapfile -t rust < <(find "crates/$crate/src" -name '*.rs' | sort)
    for file in "${rust[@]}"; do
        mkdir -p "$sources/$(dirname "$file")"
        sed 's/glib::clone!(/glib::clone(/' "$file" >"$sources/$file"
    done
    xgettext "${common[@]}" --directory="$sources" --language=Rust -k't!' -k'tn!:1,2' \
        --package-name="$crate" -o "$out/$crate.pot" "${rust[@]}"
done

if ! grep -qx 'msgid "Sign in"' "$out/velia.pot"; then
    echo "extract.sh: \"Sign in\" is not in $out/velia.pot: the keywords miss KI18n.i18n(" >&2
    exit 1
fi
echo "$out/velia.pot: $(grep -c '^msgid ' "$out/velia.pot") texts"
echo "$out/velia-daemon.pot: $(grep -c '^msgid ' "$out/velia-daemon.pot") texts"
echo "$out/velia-gtk.pot: $(grep -c '^msgid ' "$out/velia-gtk.pot") texts"
