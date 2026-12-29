#!/usr/bin/env bash
# Measure velia-helper against its targets, in four measures:
#   idle-exit        exited_after_s: seconds from the last call to the idle exit (kill switch on, split
#                    off); OVER above 40 s (the service waits 30 s)
#   split-active     pss_kb and cpu_ticks: PSS of the service with split tunneling on, and the CPU ticks
#                    it uses in 60 s; OVER above 10240 KB or 6 ticks
#   apply            median_ms of 20 Apply calls from the cgroup of velia-daemon.service (the client,
#                    busctl, starts in each: its start is part of the time); OVER above 150 ms
#   connect-overhead median_ms: the median of 5 `velia-cli connect` with the standard kill switch minus
#                    the median of 5 without; OVER above 300 ms
# velia-helper rescans the cgroups of the user's slice at each event (a new session scope counts), a few
# milliseconds each. vm/run.sh looks at this script with a new ssh session every 2 s, which would be
# 30 events a minute in the split-active window: run it as
#   VELIA_RUN_POLL=45 vm/run.sh --env VELIA_TEST_VM=1 vm/guest/measure-helper.sh
# (the line "split-active: note" says so when the polling is faster than 30 s).
# Runs inside the VM, as velia (vm/run.sh --env VELIA_TEST_VM=1 ...), with peer.sh up and
# peer.sh agent-up done and vm/install-velia.sh --test-transport. Exits 1 when a measure is OVER or
# cannot be taken. It cleans up: no Velia table, rule, pin or state is left, the daemon logged out.
# Usage: measure-helper.sh
set -u

if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=fake-env.sh
. "$here/fake-env.sh"
# The uplink fence: in place before the first product command, removed (with a report) by the cleanup.
fence_up || { echo "the uplink fence could not be installed" >&2; exit 1; }
pss="$bin/pss.sh"
helper=/usr/libexec/velia-helper
over=0
unit_cgroup=/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/velia-daemon.service

cleanup() {
    "$CLI" settings set kill-switch off >/dev/null 2>&1
    "$CLI" disconnect >/dev/null 2>&1
    "$CLI" logout >/dev/null 2>&1
    systemctl --user stop velia-daemon 2>/dev/null
    sudo "$helper" --recover >/dev/null 2>&1
    sudo systemctl unmask --runtime velia-helper.service >/dev/null 2>&1
    fake_env_cleanup
    rm -rf "$HOME/.config/velia" "$HOME/.local/state/velia"
    fence_down
}
trap cleanup EXIT

fail_measure() {
    echo "$1: ERROR $2"
    over=1
}

is_int() { [[ "$1" =~ ^[0-9]+$ ]]; }
now_ms() { echo $(($(date +%s%N) / 1000000)); }

# as_daemon_unit SCRIPT: bash as velia inside the cgroup of velia-daemon.service, the caller the
# helper accepts.
as_daemon_unit() {
    systemctl --user start velia-daemon.service
    sudo sh -c "echo \$\$ > $unit_cgroup/cgroup.procs && exec runuser -u velia -- env -i HOME=/home/velia PATH=/usr/bin XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus bash -c \"\$1\"" sh "$1" 2>&1
}

# busctl_apply LAN MODE APPS [engaged]: Apply of an advanced kill switch. Split tunneling applies only
# while engaged, and an engaged policy names the server it lets through.
busctl_apply() {
    local engaged=false server="ServerIps as 0 ServerUdpPorts aq 0 ServerTcpPorts aq 0"
    if [ "${4:-}" = engaged ]; then
        engaged=true
        server="ServerIps as 1 198.18.77.2 ServerUdpPorts aq 1 51820 ServerTcpPorts aq 1 443"
    fi
    echo "busctl --system call io.github.paol0b.Velia.Helper1 /io/github/paol0b/Velia/Helper1 io.github.paol0b.Velia.Helper1 Apply a{sv} 10 KillSwitch s advanced Engaged b $engaged AllowLan b $1 TunnelIpv6 b false $server SplitMode s $2 SplitApps as $3 SplitIps as 0"
}

helper_pid() { systemctl show -p MainPID --value velia-helper.service; }
helper_active() { [ "$(systemctl is-active velia-helper.service)" = active ]; }

# utime + stime of a process, in clock ticks.
ticks() {
    local line rest
    read -r line <"/proc/$1/stat" || return 1
    rest=${line##*) }
    # rest starts at field 3 (state); utime is field 14, stime field 15.
    set -- $rest
    echo $((${12} + ${13}))
}

# The ticks of each thread, "name:ticks" separated by spaces.
thread_ticks() {
    local t out=""
    for t in /proc/"$1"/task/*; do
        out+="$(cat "$t/comm" 2>/dev/null):$(awk '{print $14 + $15}' "$t/stat" 2>/dev/null) "
    done
    echo "$out"
}

median() { sort -n | awk '{ a[NR] = $1 } END { if (NR % 2) print a[(NR + 1) / 2]; else print int((a[NR / 2] + a[NR / 2 + 1]) / 2) }'; }

reset_helper() {
    sudo "$helper" --recover >/dev/null 2>&1
    sudo systemctl unmask --runtime velia-helper.service >/dev/null 2>&1
}

# ---- Preparation ------------------------------------------------------------------------
[ -s /run/velia-peer/agent-ca.pem ] || {
    echo "no fake agent CA: run peer.sh up and peer.sh agent-up first" >&2
    exit 1
}
systemctl --user stop velia-daemon 2>/dev/null
secret-tool clear application io.github.paol0b.Velia 2>/dev/null
rm -rf "$HOME/.cache/velia" "$HOME/.config/velia" "$HOME/.local/state/velia"
install_dropin
write_extra_dropin zz-agent VELIA_API_URL=http://127.0.0.1:18080 VELIA_AGENT_CA=/run/velia-peer/agent-ca.pem
reset_helper

# ---- idle-exit --------------------------------------------------------------------------
# The kill switch is on (advanced, idle) and split is off: the service leaves 30 s after the last call.
out=$(as_daemon_unit "$(busctl_apply true off 0)")
if ! grep -q 'Blocking' <<<"$out"; then
    fail_measure idle-exit "the Apply call failed: $out"
else
    t0=$(now_ms)
    exited=""
    while [ $(($(now_ms) - t0)) -lt 90000 ]; do
        if ! helper_active; then
            exited=$((($(now_ms) - t0 + 500) / 1000))
            break
        fi
        sleep 0.5
    done
    if [ -z "$exited" ]; then
        fail_measure idle-exit "the service was still running 90 s after the last call"
    else
        verdict=OK
        [ "$exited" -gt 40 ] && { verdict=OVER; over=1; }
        echo "idle-exit: exited_after_s=$exited $verdict"
    fi
fi

# ---- split-active -----------------------------------------------------------------------
out=$(as_daemon_unit "$(busctl_apply true exclude '1 org.example.measure' engaged)")
sleep 5
if ! grep -q '"Split" b true' <<<"$out"; then
    fail_measure split-active "split tunneling did not turn on: $out"
    reset_helper
    out=""
fi
pid=$(helper_pid)
if [ -z "$out" ]; then
    :  # already reported
elif ! is_int "$pid" || [ "$pid" = 0 ] || [ ! -d "/proc/$pid" ]; then
    fail_measure split-active "the service is not running after Apply with split on: $out"
else
    sample=$(sudo "$pss" "$pid")
    pss_kb=$(sed -n 's/.*pss_kb=\([0-9]*\).*/\1/p' <<<"$sample")
    t0=$(ticks "$pid")
    threads0=$(thread_ticks "$pid")
    sleep 60
    t1=$(ticks "$pid")
    threads1=$(thread_ticks "$pid")
    if [ "$(helper_pid)" != "$pid" ]; then
        fail_measure split-active "the service restarted or left during the window (pid $pid, then $(helper_pid))"
    elif ! is_int "$pss_kb" || ! is_int "$t0" || ! is_int "$t1"; then
        fail_measure split-active "a value could not be read (pss_kb='$pss_kb' ticks='$t0'/'$t1')"
    else
        used=$((t1 - t0))
        verdict=OK
        { [ "$pss_kb" -gt 10240 ] || [ "$used" -gt 6 ]; } && { verdict=OVER; over=1; }
        echo "split-active: pss_kb=$pss_kb cpu_ticks=$used $verdict"
        if [ "${VELIA_RUN_POLL:-2}" -lt 30 ]; then
            echo "split-active: note: vm/run.sh looked at this script every ${VELIA_RUN_POLL:-2} s (a new ssh session and cgroup each time); run it with VELIA_RUN_POLL=45 to measure the service at rest"
        fi
        [ "$verdict" = OK ] || echo "split-active: threads before [$threads0] after [$threads1]"
    fi
fi
reset_helper

# ---- apply ------------------------------------------------------------------------------
# One shell inside the daemon's cgroup makes the 20 calls, each timed in milliseconds, after one
# call that starts the service.
timing=$(as_daemon_unit "$(busctl_apply false off 0) >/dev/null
for i in \$(seq 1 20); do
    if [ \$((i % 2)) = 0 ]; then lan=true; else lan=false; fi
    t0=\$(date +%s%N)
    $(busctl_apply '$lan' off 0) >/dev/null || echo ERROR
    t1=\$(date +%s%N)
    echo \$(((t1 - t0) / 1000000))
done")
if grep -q ERROR <<<"$timing" || [ "$(grep -c '^[0-9][0-9]*$' <<<"$timing")" -ne 20 ]; then
    fail_measure apply "not 20 good calls: $(tr '\n' ' ' <<<"$timing" | cut -c1-200)"
else
    med=$(grep '^[0-9][0-9]*$' <<<"$timing" | median)
    verdict=OK
    [ "$med" -gt 150 ] && { verdict=OVER; over=1; }
    echo "apply: median_ms=$med $verdict"
fi
reset_helper

# ---- connect-overhead -------------------------------------------------------------------
connect_times() {
    # connect_times MODE COUNT: the milliseconds of COUNT `connect`, one per line.
    local mode=$1 count=$2 i t0 t1 o
    "$CLI" settings set kill-switch "$mode" >/dev/null 2>&1
    for i in $(seq 1 "$count"); do
        "$CLI" disconnect >/dev/null 2>&1
        sleep 2
        t0=$(now_ms)
        o=$("$CLI" connect 2>&1)
        t1=$(now_ms)
        if grep -qF 'Connected to CH#1.' <<<"$o"; then
            echo $((t1 - t0))
        else
            echo "ERROR $o" | tr '\n' ' '
            echo
        fi
    done
    "$CLI" disconnect >/dev/null 2>&1
}
# The tunnel's packets go to the peer's endpoint: through vpeer-host or nowhere, never through passt.
"$here/route-guard.sh" 198.18.77.2 || {
    echo "the route to the peer endpoint 198.18.77.2 is not a test link (peer.sh up?): nothing sent" >&2
    exit 1
}
start_fake --tls-ports 443 || fail_measure connect-overhead "the fake server did not start"
systemctl --user restart velia-daemon
if ! wait_for 30 bash -c "\"$CLI\" status 2>&1 | grep -qF 'Session: logged-out'"; then
    fail_measure connect-overhead "the daemon did not come up logged out"
else
    out=$(printf '%s\n%s\n' "$password" "$totp" | "$CLI" login --username "$username" --password-stdin 2>&1)
    if ! grep -qF "Logged in as $username." <<<"$out"; then
        fail_measure connect-overhead "login failed: $out"
    else
        # The peer learns this login's key once; the tunnel keeps it across the connections.
        add_peer_client 60 &
        pc=$!
        first=$("$CLI" connect 2>&1)
        wait "$pc"
        "$CLI" disconnect >/dev/null 2>&1
        if ! grep -qF 'Connected to CH#1.' <<<"$first"; then
            fail_measure connect-overhead "the first connect failed: $first"
        else
            without=$(connect_times off 5)
            with=$(connect_times standard 5)
            if grep -q ERROR <<<"$without$with"; then
                fail_measure connect-overhead "a connect failed: $(grep ERROR <<<"$without$with" | head -n 1)"
            else
                m_without=$(median <<<"$without")
                m_with=$(median <<<"$with")
                overhead=$((m_with - m_without))
                verdict=OK
                [ "$overhead" -gt 300 ] && { verdict=OVER; over=1; }
                echo "connect-overhead: median_ms=$overhead without_ms=$m_without with_ms=$m_with $verdict"
            fi
        fi
    fi
fi

[ "$over" -eq 0 ]
