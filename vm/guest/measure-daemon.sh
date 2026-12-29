#!/usr/bin/env bash
# Measure velia-daemon at rest in five phases: logged out, logged in and disconnected, connected
# (with the fake agent and port forwarding), connected-ks (connected with the standard kill
# switch, the helper in the loop) and refresh (a periodic server list refresh).
# Per phase: wait 60 s, PSS and USS of the main PID, then the CPU ticks used in another 60 s.
# Runs inside the VM, as velia (vm/run.sh --env VELIA_TEST_VM=1 ...).
# Exits 1 when a phase is OVER (PSS > 30720 KB or CPU > 6 ticks) or cannot be measured.
# Usage: measure-daemon.sh --fake | --real
#   --fake  uses the test installation (vm/install-velia.sh --test-transport) with a fake
#           server of 15000 servers, the WireGuard peer and the fake agent (peer.sh up and
#           peer.sh agent-up), then cleans up.
#   --real  prepares nothing: measures the one phase it finds, in the real installation.
set -u

if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=fake-env.sh
. "$here/fake-env.sh"
pss="$bin/pss.sh"
pss_limit=30720
tick_limit=6
over=0

mode=${1:-}
case "$mode" in
    --fake | --real) ;;
    *)
        echo "usage: $0 --fake | --real" >&2
        exit 2
        ;;
esac

cleanup_fake() {
    "$CLI" settings set kill-switch off >/dev/null 2>&1
    "$CLI" disconnect >/dev/null 2>&1
    "$CLI" logout >/dev/null 2>&1
    systemctl --user stop velia-daemon 2>/dev/null
    # No Velia table, rule or saved state is left behind by the kill switch phase.
    sudo /usr/libexec/velia-helper --recover >/dev/null 2>&1
    fake_env_cleanup
    rm -rf "$HOME/.config/velia"
    fence_down
}

main_pid() { systemctl --user show -p MainPID --value velia-daemon; }

# utime + stime of a process, in clock ticks.
ticks() {
    local line rest
    read -r line <"/proc/$1/stat" || return 1
    rest=${line##*) }
    # rest starts at field 3 (state); utime is field 14, stime field 15.
    set -- $rest
    echo $((${12} + ${13}))
}

is_int() { [[ "$1" =~ ^[0-9]+$ ]]; }

measure_error() {
    echo "$1: ERROR $2"
    over=1
}

measure() {
    local phase=$1 pid pid2 sample uss pss_kb t0 t1 ticks_used verdict
    sleep 60
    pid=$(main_pid)
    if ! is_int "$pid" || [ "$pid" = 0 ] || [ ! -d "/proc/$pid" ]; then
        measure_error "$phase" "velia-daemon is not running"
        return
    fi
    sample=$("$pss" "$pid")
    pss_kb=$(sed -n 's/.*pss_kb=\([0-9]*\).*/\1/p' <<<"$sample")
    # USS of the main process alone.
    uss=$(awk '$1 == "Private_Clean:" || $1 == "Private_Dirty:" { s += $2 } END { print s + 0 }' "/proc/$pid/smaps_rollup")
    t0=$(ticks "$pid")
    sleep 60
    t1=$(ticks "$pid")
    pid2=$(main_pid)
    if [ "$pid2" != "$pid" ]; then
        measure_error "$phase" "velia-daemon restarted during the window (pid $pid, then $pid2)"
        return
    fi
    for v in "$pss_kb" "$uss" "$t0" "$t1"; do
        if ! is_int "$v"; then
            measure_error "$phase" "a value could not be read (pss_kb='$pss_kb' uss_kb='$uss' ticks='$t0'/'$t1')"
            return
        fi
    done
    ticks_used=$((t1 - t0))
    verdict=OK
    if [ "$pss_kb" -gt "$pss_limit" ] || [ "$ticks_used" -gt "$tick_limit" ]; then
        verdict=OVER
        over=1
    fi
    echo "$phase: pid=$pid pss_kb=$pss_kb uss_kb=$uss cpu_ticks=$ticks_used $verdict"
}

# The refresh phase: the daemon restarts with 90 s intervals against a server that never answers
# 304; the PSS is read every 0.5 s until 30 s after the first list parse the timer causes.
measure_refresh() {
    local phase=refresh pid cur base n peak=0 settled t_end deadline
    pid=$(main_pid)
    if ! is_int "$pid" || [ "$pid" = 0 ]; then
        measure_error "$phase" "velia-daemon is not running"
        return
    fi
    parsed_count() { journalctl --user -u velia-daemon -o cat --no-pager --after-cursor="$refresh_cursor" 2>/dev/null | grep -c 'parsed in'; }
    sample_pss() { "$pss" "$pid" | sed -n 's/.*pss_kb=\([0-9]*\).*/\1/p'; }
    # The parses of the start are not the timer's: let the daemon settle and count them.
    sleep 20
    base=$(parsed_count)
    deadline=$((SECONDS + 240))
    t_end=""
    while [ "$SECONDS" -lt "$deadline" ]; do
        cur=$(sample_pss)
        if is_int "$cur" && [ "$cur" -gt "$peak" ]; then peak=$cur; fi
        if [ -z "$t_end" ]; then
            n=$(parsed_count)
            if [ "$n" -gt "$base" ]; then t_end=$((SECONDS + 30)); fi
        elif [ "$SECONDS" -ge "$t_end" ]; then
            break
        fi
        sleep 0.5
    done
    if [ -z "$t_end" ]; then
        measure_error "$phase" "no list refresh by the timer within 240 s"
        return
    fi
    settled=$(sample_pss)
    if [ "$(main_pid)" != "$pid" ] || ! is_int "$settled"; then
        measure_error "$phase" "velia-daemon restarted or the PSS could not be read (settled='$settled')"
        return
    fi
    verdict=OK
    if [ "$settled" -gt "$pss_limit" ]; then
        verdict=OVER
        over=1
    fi
    echo "$phase: pid=$pid peak_pss_kb=$peak settled_pss_kb=$settled $verdict"
}

if [ "$mode" = --fake ]; then
    # The uplink fence: in place before the first product command, removed (with a report) by the cleanup.
    fence_up || { echo "the uplink fence could not be installed" >&2; exit 1; }
    trap cleanup_fake EXIT
    # The tunnel's packets go to the peer's endpoint: through vpeer-host or nowhere, never through passt.
    "$here/route-guard.sh" 198.18.77.2 || {
        echo "the route to the peer endpoint 198.18.77.2 is not a test link (peer.sh up?): nothing sent" >&2
        exit 1
    }
[ -s /run/velia-peer/agent-ca.pem ] || {
        echo "no fake agent CA: run peer.sh up and peer.sh agent-up first" >&2
        exit 1
    }
    systemctl --user stop velia-daemon 2>/dev/null
    stop_fake
    secret-tool clear application io.github.paol0b.Velia 2>/dev/null
    rm -rf "$HOME/.cache/velia"
    install_dropin
    write_extra_dropin zz-agent VELIA_API_URL=http://127.0.0.1:18080 VELIA_AGENT_CA=/run/velia-peer/agent-ca.pem
    start_fake --tls-ports 443 || {
        echo "the fake server did not start" >&2
        exit 1
    }
    # Start the daemon (D-Bus activation) and let the session settle.
    wait_for 30 bash -c "\"$CLI\" status 2>&1 | grep -qF 'Session: logged-out'" || {
        echo "the daemon did not come up logged out" >&2
        exit 1
    }
    measure logged-out

    out=$(printf '%s\n%s\n' "$password" "$totp" | "$CLI" login --username "$username" --password-stdin 2>&1)
    grep -qF "Logged in as $username." <<<"$out" || {
        echo "login failed: $out" >&2
        exit 1
    }
    measure logged-in

    # The connected phase has the agent and port forwarding: their CPU counts.
    "$CLI" settings set port-forwarding on >/dev/null 2>&1 || {
        echo "settings failed" >&2
        exit 1
    }
    # Smart tries the tunnel: the peer must know this login's key before connect.
    add_peer_client 60 &
    out=$("$CLI" connect 2>&1)
    wait
    grep -qF 'Connected to CH#1.' <<<"$out" || {
        echo "connect failed: $out" >&2
        exit 1
    }
    wait_for 30 bash -c "\"$CLI\" status 2>&1 | grep -qF 'Agent: connected'" || {
        echo "the agent did not connect" >&2
        exit 1
    }
    # The NAT-PMP renewals count only once a port is forwarded.
    wait_for 30 bash -c "\"$CLI\" status 2>&1 | grep -qF 'Forwarded port: '" || {
        echo "no port was forwarded" >&2
        exit 1
    }
    measure connected

    # Connected with the standard kill switch: the table is in, the daemon has nothing more to do
    # at rest. Back to "off" afterwards, so the refresh phase is the one of the earlier runs.
    "$CLI" settings set kill-switch standard >/dev/null 2>&1 || {
        echo "settings failed" >&2
        exit 1
    }
    wait_for 30 bash -c "\"$CLI\" status 2>&1 | grep -qF 'Kill switch: standard, blocking'" || {
        echo "the standard kill switch did not engage: $("$CLI" status 2>&1 | tr '\n' ' ')" >&2
        exit 1
    }
    measure connected-ks
    "$CLI" settings set kill-switch off >/dev/null 2>&1
    wait_for 30 bash -c "\"$CLI\" status 2>&1 | grep -qF 'Kill switch: off'" || {
        echo "the kill switch did not turn off" >&2
        exit 1
    }

    refresh_cursor=$(journalctl --user -n 0 --show-cursor --no-pager 2>/dev/null | sed -n 's/^-- cursor: //p')
    write_extra_dropin zz-intervals VELIA_TEST_INTERVALS=logicals=90,loads=90
    start_fake --tls-ports 443 --always-modified || {
        echo "the fake server did not restart" >&2
        exit 1
    }
    # A new fake server knows no session: log in and connect again, then restart the daemon
    # so that it restores the session and takes the tunnel over.
    "$CLI" logout >/dev/null 2>&1
    out=$(printf '%s\n%s\n' "$password" "$totp" | "$CLI" login --username "$username" --password-stdin 2>&1)
    grep -qF "Logged in as $username." <<<"$out" || {
        echo "login failed: $out" >&2
        exit 1
    }
    add_peer_client 60 &
    out=$("$CLI" connect 2>&1)
    wait
    grep -qF 'Connected to CH#1.' <<<"$out" || {
        echo "connect failed: $out" >&2
        exit 1
    }
    refresh_cursor=$(journalctl --user -n 0 --show-cursor --no-pager 2>/dev/null | sed -n 's/^-- cursor: //p')
    systemctl --user restart velia-daemon
    wait_for 30 bash -c "\"$CLI\" status 2>&1 | grep -qF 'Connection: connected'" || {
        echo "the session and the tunnel were not restored" >&2
        exit 1
    }
    measure_refresh
else
    out=$("$CLI" status 2>&1)
    if grep -qF 'Session: logged-out' <<<"$out"; then
        measure logged-out
    elif grep -qF 'Connection: connected' <<<"$out"; then
        measure connected
    elif grep -qF 'Session: logged-in' <<<"$out"; then
        measure logged-in
    else
        echo "unknown state: $out" >&2
        exit 1
    fi
fi

[ "$over" -eq 0 ]
