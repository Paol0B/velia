#!/usr/bin/env bash
# Run a command with the build toolchain, in the current directory.
# Usage: tools/build-env.sh <cmd> [args...]
# The command runs as it is. If the untracked file .build-env exists at the repository root, its
# first line is a command prefix that enters another build environment (a container, for
# example), and the command runs through it.
set -euo pipefail

if [ "$#" -eq 0 ]; then
    echo "usage: $0 <cmd> [args...]" >&2
    exit 2
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
prefix=()
if [ -f "$root/.build-env" ]; then
    read -r -a prefix <"$root/.build-env"
fi

exec "${prefix[@]}" "$@"
