#!/usr/bin/env bash
# The protection gate, from the host: creates and prepares the test VM, installs Velia with the test
# transport and the helper, brings up the WireGuard peer and the fake agent, runs part 1 of the
# checks, reboots the VM for real, runs part 2 and takes everything down.
# Everything runs in the VM: nothing here touches the host's network.
# The last line is "GATE PASS (<n> checks, reboot: clean|RESET[, nm crashes: N])" or "GATE FAIL (<k> of <n>, reboot: ...[, nm crashes: N])", with the same exit code.
# Optional diagnostic, not a check: one control reboot after a suspend with velia-daemon stopped (the shutdown
# hang of the VM). By hand, one command at a time, no velia-cli call in between (it would start the daemon again):
#   vm/ssh.sh 'systemctl --user stop velia-daemon; sudo /usr/libexec/velia-helper --recover'
#   vm/ssh.sh 'sudo rtcwake -m no -s 20; sudo systemctl suspend'        # comes back after the resume
#   sleep 40; vm/ssh.sh 'systemctl --user is-active velia-daemon; cat /proc/sys/kernel/random/boot_id'   # inactive
#   vm/ssh.sh 'sudo systemctl reboot --no-block'; sleep 200            # no ssh while it shuts down
#   vm/ssh.sh 'sudo journalctl -b -1 --no-pager -o short-precise | tail -n 30'
#   vm/ssh.sh 'sudo journalctl -b -1 --no-pager -o cat | grep -E "Killing|SIGKILL|timed out|Entering failed mode"'
# If the hang is the VM's (kwin_wayland, plymouthd and logind after a resume) it shows again, about 167 s, with no
# velia-daemon running and no Velia table. If it does not show, the daemon is part of it.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# The 30 base checks, plus the extra ones (31 onward; 44 is the runtime directory
# right after --recover, 45 is "nothing reached the uplink": the fence counter, 46-49 are the failed-boot checks).
total_checks=49
# Part 1 runs for many minutes: raise the limit of vm/run.sh (900 s by default).
export VELIA_RUN_MAX=${VELIA_RUN_MAX:-3600}
# VELIA_GATE_ONLY_FAILED_BOOT=1 (debugging): part 1 only prepares (advanced kill switch saved), part 2 only prepares the
# failed-boot fixture, part 3 runs checks 46-49; the last line is then PARTIAL, never a PASS of the gate.
gate_env=()
[ "${VELIA_GATE_ONLY_FAILED_BOOT:-}" = 1 ] && gate_env=(--env VELIA_GATE_ONLY_PREPARE=1 --env VELIA_GATE_ONLY_FAILED_BOOT=1)
vm_run() { "$here/run.sh" --env VELIA_TEST_VM=1 "${gate_env[@]+"${gate_env[@]}"}" "$@"; }

# A setup step that fails stops the gate before any check ran: none of the checks passed.
step() { "$@" >&2 || { echo "gate setup failed at: $*" >&2; echo "GATE FAIL ($total_checks of $total_checks, reboot: none)"; exit 1; }; }

# The guard logic is tried first, with a stub for `ip`: no network, no VM. It stops the gate when it fails.
step "$here/guest/route-guard-selftest.sh"
step "$here/create.sh"
step vm_run "$here/guest/prepare.sh"
step "$here/install-velia.sh" --test-transport
step vm_run "$here/guest/peer.sh" up
step vm_run "$here/guest/peer.sh" agent-up

out1=$(vm_run "$here/guest/gate-protection.sh" --part 1)
rc1=$?
printf '%s\n' "$out1"

# Part 1 ended with the advanced kill switch saved (check 24), so ssh is blocked for new connections until
# the boot unit opens it (allow-lan). The reboot is a clean one when the VM shuts down by itself, and a
# hard reset of the VM when it does not (the gate says which, see below).
out2=""
out3=""
rc2=1
rc3=0
# The path of the reboots goes into the last line: none (no reboot happened), clean, or RESET (one reset is enough).
reboot_path=none

# reboot_vm LABEL: reboots the VM and waits for a new boot id; sets up=yes|no. A clean reboot comes first: sync, then
# `systemctl reboot`, and nothing else is touched. No ssh during the first 45 s of the shutdown (each login of the
# polling starts a user manager that the shutdown then waits for). Then ssh is polled every 3 s: the clean shutdown
# has 420 s more (after a suspend in the same boot it takes about 170 s, as measured). If the old system
# is still there after that, this VM (never another one) gets a hard reset and the new boot has 300 s. At most about
# 12 minutes. Which path was used goes into the output; a reset boots from disk without an orderly shutdown, so the
# clean path is then NOT shown by that reboot.
reboot_vm() {
    local label=$1 old_boot now_boot deadline reset_at path=clean
    old_boot=$("$here/ssh.sh" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null)
    "$here/ssh.sh" 'sync; sudo systemctl reboot --no-block' >&2 2>&1 || true
    sleep 45
    up=no
    deadline=$((SECONDS + 420 + 300))
    reset_at=$((SECONDS + 420))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$path" = clean ] && [ "$SECONDS" -ge "$reset_at" ]; then
            path=reset
            echo "note: the clean shutdown did not end in 465 s: hard reset of ${VM_NAME:-velia-test-f45}" >&2
            if [ -e /.flatpak-info ]; then flatpak-spawn --host virsh -c qemu:///session reset "${VM_NAME:-velia-test-f45}" >&2 2>&1; else virsh -c qemu:///session reset "${VM_NAME:-velia-test-f45}" >&2 2>&1; fi
            deadline=$((SECONDS + 300))
        fi
        now_boot=$("$here/ssh.sh" 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null)
        if [ -n "$now_boot" ] && [ -n "$old_boot" ] && [ "$now_boot" != "$old_boot" ]; then
            up=yes
            break
        fi
        sleep 3
    done
    if [ "$path" = clean ]; then
        [ "$reboot_path" = reset ] || reboot_path=clean
        echo "NOTE reboot path ($label): clean (orderly shutdown, new boot id)"
    else
        reboot_path=reset
        echo "NOTE reboot path ($label): RESET (the clean shutdown hung; this reboot did not show that the saved state survives an orderly shutdown)"
        if [ "$up" = yes ]; then
            echo "NOTE the last lines of the old boot:"
            "$here/ssh.sh" 'sudo journalctl -b -1 --no-pager -o short | tail -n 40 | cut -c1-200' 2>&1 | sed 's/^/NOTE   /'
        fi
    fi
    if [ "$up" = yes ]; then
        # The namespaces of the peer and of the fake agent are gone with the reboot.
        vm_run "$here/guest/peer.sh" up >&2 && vm_run "$here/guest/peer.sh" agent-up >&2
    fi
}

if [ "$rc1" -eq 0 ] || grep -q '^PASS prepare_boot$' <<<"$out1"; then
    reboot_vm "part 1 to 2"
    if [ "$up" = yes ]; then
        out2=$(vm_run "$here/guest/gate-protection.sh" --part 2)
        rc2=$?
    else
        echo "FAIL advanced_boot: the VM did not answer ssh with a new boot id after the reboot"
    fi
else
    echo "FAIL advanced_boot: part 1 did not reach prepare_boot, no reboot"
fi
printf '%s\n' "$out2"

# The failed-boot checks (46-49): a second reboot with the boot unit made to fail and the marker present (part 3).
# It costs one reboot (about two minutes when clean) and one run of the guest script. Part 2 says
# "NOTE failed-boot prepared" when the fixture is in place.
if grep -q '^NOTE failed-boot prepared$' <<<"$out2"; then
    reboot_vm "part 2 to 3, boot unit failing"
    if [ "$up" = yes ]; then
        out3=$(vm_run "$here/guest/gate-protection.sh" --part 3)
        rc3=$?
    else
        echo "FAIL failed_boot_blocks: the VM did not answer ssh after the reboot with the failing boot unit (the static block is ended by the evidence unit)"
    fi
    printf '%s\n' "$out3"
fi
# Cleanup of the VM: the world and the peer, and a last recovery so no Velia rule is left.
vm_run "$here/guest/gate-protection.sh" --part cleanup >&2 || true

out="$out1"$'\n'"$out2"$'\n'"$out3"
total=$(grep -c '^\(PASS\|FAIL\) ' <<<"$out")
failed=$(grep -c '^FAIL ' <<<"$out")
if [ "${VELIA_GATE_ONLY_FAILED_BOOT:-}" = 1 ]; then
    echo "PARTIAL (failed-boot checks only: $total checks, $failed failed, reboot: ${reboot_path/reset/RESET})"
    [ "$failed" -eq 0 ] && [ "$total" -gt 0 ] && [ "$rc3" -eq 0 ]
    exit $?
fi
nm_crashes=$(grep -c '^NOTE nm crash' <<<"$out")
nm_note=""
[ "$nm_crashes" -gt 0 ] && nm_note=", nm crashes: $nm_crashes"
if [ "$rc1" -eq 0 ] && [ "$rc2" -eq 0 ] && [ "$rc3" -eq 0 ] && [ "$failed" -eq 0 ] && [ "$total" -eq "$total_checks" ]; then
    echo "GATE PASS ($total checks, reboot: ${reboot_path/reset/RESET}$nm_note)"
    exit 0
fi
# Checks that never ran count as failed.
if [ "$total" -lt "$total_checks" ]; then
    failed=$((failed + total_checks - total))
fi
[ "$failed" -gt 0 ] || failed=$total_checks
echo "GATE FAIL ($failed of $total_checks, reboot: ${reboot_path/reset/RESET}$nm_note)"
exit 1
