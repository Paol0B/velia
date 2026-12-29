#!/usr/bin/env bash
# Run a command (or open a shell) in the test VM as user velia.
# Optional env override: VM_SSH_PORT (default 2222).
# Usage: ssh.sh [cmd...]
set -euo pipefail

host=()
if [ -e /.flatpak-info ]; then
    host=(flatpak-spawn --host)
fi

key="$HOME/.local/share/velia-vm/id_ed25519"
# The VM is rebuilt from scratch often, so host keys are not remembered.
exec "${host[@]}" ssh -i "$key" -p "${VM_SSH_PORT:-2222}" \
    -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    -o ConnectTimeout=10 -o BatchMode=yes \
    velia@127.0.0.1 "$@"
