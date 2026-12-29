#!/usr/bin/env bash
# Start a GUI command, wait 5 seconds, print its PSS/USS line, then stop it.
# Usage: measure-window.sh <name> <command> [args...]
set -euo pipefail

if [ "$#" -lt 2 ]; then
    echo "usage: $0 <name> <command> [args...]" >&2
    exit 2
fi
name=$1
shift

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

"$@" >/dev/null 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT

sleep 5
if ! kill -0 "$pid" 2>/dev/null; then
    echo "$name: process exited before measurement" >&2
    exit 1
fi
echo "$name $("$here/pss.sh" "$pid")"
kill "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true
