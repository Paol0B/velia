#!/usr/bin/env bash
# Build test executables with tools/build-env.sh and run their #[ignore]d tests in the VM.
# Usage: cargo-test.sh [--root] <cargo test arguments, e.g. -p velia-net --test nm_wireguard>
#   --root  runs each test executable as root, with sudo env VELIA_TEST_VM=1.
set -euo pipefail

as_root=no
if [ "${1:-}" = --root ]; then
    as_root=yes
    shift
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
root="$(cd "$here/.." && pwd -P)"
cd "$root"

json=$(mktemp)
wrappers=$(mktemp -d)
fenced=no
# The uplink fence (guest/fence.sh) goes up before the first test and comes down after the last.
fence_down() { [ "$fenced" = yes ] && "$here/run.sh" --env VELIA_TEST_VM=1 "$here/guest/fence.sh" down >&2; return 0; }
trap 'fence_down; rm -rf "$json" "$wrappers"' EXIT
tools/build-env.sh cargo test "$@" --no-run --message-format=json >"$json"

mapfile -t exes < <(python3 -I -c '
import json, sys
for line in open(sys.argv[1]):
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") == "compiler-artifact" and m.get("profile", {}).get("test") and m.get("executable"):
        print(m["executable"])
' "$json")

if [ "${#exes[@]}" -eq 0 ]; then
    echo "no test executable built" >&2
    exit 1
fi

"$here/run.sh" --env VELIA_TEST_VM=1 "$here/guest/fence.sh" up >&2 || { echo "the uplink fence could not be installed" >&2; exit 1; }
fenced=yes
rc=0
for exe in "${exes[@]}"; do
    echo "== $(basename "$exe")"
    if [ "$as_root" = yes ]; then
        # run.sh runs a file as the user; this wrapper runs the copied executable through sudo.
        name=$(basename "$exe")
        "$here/copy.sh" "$exe" "velia-run/root-tests/$name" || { rc=1; continue; }
        wrapper="$wrappers/$name-root"
        printf '#!/bin/sh\nexec sudo env VELIA_TEST_VM=1 "$HOME/velia-run/root-tests/%s" "$@"\n' "$name" >"$wrapper"
        chmod 755 "$wrapper"
        "$here/run.sh" --env VELIA_TEST_VM=1 "$wrapper" --ignored --test-threads=1 || rc=$?
    else
        "$here/run.sh" --env VELIA_TEST_VM=1 "$exe" --ignored --test-threads=1 || rc=$?
    fi
done
exit "$rc"
