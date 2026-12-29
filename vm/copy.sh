#!/usr/bin/env bash
# Copy a local file into the test VM through the stdin of ssh.sh.
# Keeps the execute bit when the local file has it.
# Usage: copy.sh <file> <path-in-vm>   (a relative path is relative to the velia home)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <file> <path-in-vm>" >&2
    exit 2
fi
src=$1
dest=$2
[ -f "$src" ] || { echo "not a file: $src" >&2; exit 1; }

mode=644
if [ -x "$src" ]; then
    mode=755
fi

# The destination is quoted for the remote shell. A leading ~/ stays expandable.
case "$dest" in
    "~/"*) rdest="~/$(printf '%q' "${dest#\~/}")" ;;
    *) rdest=$(printf '%q' "$dest") ;;
esac

"$here/ssh.sh" "mkdir -p \"\$(dirname $rdest)\" && cat > $rdest.part && chmod $mode $rdest.part && mv -f $rdest.part $rdest" <"$src"
