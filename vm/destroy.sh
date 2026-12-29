#!/usr/bin/env bash
# Delete the domain (default velia-test-f45, override with VM_NAME) and its own image files (not the base image, not the SSH key).
# Usage: destroy.sh [--yes]
set -euo pipefail

host=()
if [ -e /.flatpak-info ]; then
    host=(flatpak-spawn --host)
fi
h() { if [ "${#host[@]}" -eq 0 ]; then command "$@"; else "${host[@]}" "$@"; fi; }
virsh() { h virsh -c qemu:///session "$@"; }

name=${VM_NAME:-velia-test-f45}
imgdir="$HOME/.local/share/libvirt/images/velia"

if [ "${1:-}" != "--yes" ]; then
    echo "This deletes the domain $name and $imgdir/$name.qcow2 and $name-seed.iso."
    read -r -p "Continue? [y/N] " answer
    case $answer in
        y|Y|yes) ;;
        *) echo "Aborted."; exit 1 ;;
    esac
fi

if virsh dominfo "$name" >/dev/null 2>&1; then
    if [ "$(virsh domstate "$name")" != "shut off" ]; then
        virsh destroy "$name"
    fi
    virsh undefine "$name" --nvram 2>/dev/null || virsh undefine "$name"
fi
rm -f "$imgdir/$name.qcow2" "$imgdir/$name-seed.iso"
echo "Done. The base image and the SSH key were kept."
