#!/usr/bin/env bash
# Create (or start) the Fedora 45 KDE test VM velia-test-f45 in qemu:///session.
# Optional env overrides: VM_NAME, VM_SSH_PORT, VM_SPICE_PORT.
# Idempotent: every step is skipped when already done.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
host=()
if [ -e /.flatpak-info ]; then
    host=(flatpak-spawn --host)
fi
h() { if [ "${#host[@]}" -eq 0 ]; then command "$@"; else "${host[@]}" "$@"; fi; }
virsh() { h virsh -c qemu:///session "$@"; }

name=${VM_NAME:-velia-test-f45}
ssh_port=${VM_SSH_PORT:-2222}
spice_port=${VM_SPICE_PORT:-5930}
base_url=https://download.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images
imgdir="$HOME/.local/share/libvirt/images/velia"
keydir="$HOME/.local/share/velia-vm"
disk="$imgdir/$name.qcow2"
seed="$imgdir/$name-seed.iso"

mkdir -p "$imgdir" "$keydir"
chmod 700 "$keydir"

# 1. Dedicated SSH key (never the user's own keys).
if [ ! -f "$keydir/id_ed25519" ]; then
    h ssh-keygen -q -t ed25519 -N '' -C velia-test-vm -f "$keydir/id_ed25519"
fi

# 2. Base image, name and SHA-256 taken from the CHECKSUM file.
if [ ! -f "$imgdir/.base-image-name" ] || [ ! -f "$imgdir/$(cat "$imgdir/.base-image-name")" ]; then
    checksum=$(curl -fsSL "$base_url/Fedora-Cloud-45-1.4-x86_64-CHECKSUM" 2>/dev/null || true)
    if [ -z "$checksum" ]; then
        # Image revision may differ: find the CHECKSUM name from the directory listing.
        cname=$(curl -fsSL "$base_url/" | grep -o 'Fedora-Cloud-45-[^"]*-x86_64-CHECKSUM' | head -1)
        checksum=$(curl -fsSL "$base_url/$cname")
    fi
    line=$(grep -E '^SHA256 \(Fedora-Cloud-Base-Generic-45-.*\.x86_64\.qcow2\) = ' <<<"$checksum" | head -1)
    [ -n "$line" ] || { echo "Generic qcow2 not found in CHECKSUM" >&2; exit 1; }
    img=$(sed -E 's/^SHA256 \((.*)\) = .*/\1/' <<<"$line")
    sha=${line##* = }
    echo "Downloading $img"
    curl -fL --retry 3 -C - -o "$imgdir/$img.part" "$base_url/$img"
    echo "$sha  $imgdir/$img.part" | sha256sum -c -
    mv "$imgdir/$img.part" "$imgdir/$img"
    echo "$img" >"$imgdir/.base-image-name"
fi
base="$imgdir/$(cat "$imgdir/.base-image-name")"

# 3. 40 GB qcow2 disk backed by the base image.
if [ ! -f "$disk" ]; then
    h qemu-img create -f qcow2 -F qcow2 -b "$base" "$disk" 40G
fi

# 4. cloud-init seed ISO (label cidata).
if [ ! -f "$seed" ]; then
    work=$(mktemp -d -p "$imgdir")
    trap 'rm -rf "$work"' EXIT
    pub=$(cat "$keydir/id_ed25519.pub")
    sed "s|@SSH_PUBKEY@|$pub|" "$here/cloud-init/user-data.in" >"$work/user-data"
    cp "$here/cloud-init/meta-data" "$work/meta-data"
    h xorriso -as mkisofs -output "$seed" -volid cidata -joliet -rock \
        "$work/user-data" "$work/meta-data"
fi

# 5. Define the domain.
if ! virsh dominfo "$name" >/dev/null 2>&1; then
    emulator=$(h sh -c 'command -v qemu-kvm || echo /usr/bin/qemu-kvm')
    xml=$(mktemp -p "$imgdir")
    sed -e "s|@NAME@|$name|" -e "s|@SSH_PORT@|$ssh_port|" -e "s|@SPICE_PORT@|$spice_port|" -e "s|@EMULATOR@|$emulator|" -e "s|@DISK@|$disk|" -e "s|@SEED@|$seed|" \
        "$here/domain.xml.in" >"$xml"
    virsh define "$xml"
    rm -f "$xml"
fi

# 6. Start.
if [ "$(virsh domstate "$name")" != "running" ]; then
    virsh start "$name"
fi

# 7. Wait for provisioning (KDE install, 10-30 min) and the final reboot.
echo "Waiting for provisioning (up to 60 min)..."
deadline=$((SECONDS + 3600))
while [ "$SECONDS" -lt "$deadline" ]; do
    if out=$("$here/ssh.sh" 'test -f /var/lib/velia-provisioned && test -f /etc/plasma-setup-done && [ "$(systemctl is-enabled sddm)" = enabled ] && cloud-init status | grep -q "status: done" && systemctl is-active sddm' 2>/dev/null); then
        if [ "$out" = "active" ]; then
            echo "VM ready: vm/ssh.sh, SPICE on 127.0.0.1:$spice_port"
            exit 0
        fi
    fi
    sleep 15
done
echo "Timed out waiting for the VM" >&2
exit 1
