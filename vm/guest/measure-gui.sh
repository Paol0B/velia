#!/usr/bin/env bash
# Measure the velia GUI in the graphical session of the test VM, outside the account (the login page).
#   startup  5 starts with VELIA_TRACE_STARTUP=1; the median of the "first frame after <n> ms" lines.
#            Limit 1000 ms.
#   idle     velia open for 60 s after 15 s to settle; the CPU ticks (utime + stime) of the main PID
#            in those 60 s. Limit 6 ticks.
# Runs inside the VM, as velia (vm/run.sh --env VELIA_TEST_VM=1 vm/guest/measure-gui.sh startup|idle).
# Exits 1 when a line is OVER or cannot be measured.
# Needs velia in ~/.local/bin (vm/measure-velia-gui.sh and vm/install-velia.sh put it there).
set -u

if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

velia="$HOME/.local/bin/velia"
startup_limit_ms=1000
tick_limit=6
trace="$(mktemp)"
pid=
trap 'stop; rm -f "$trace"' EXIT

stop() {
    if [ -n "$pid" ] && [ -d "/proc/$pid" ]; then
        kill "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
    fi
    pid=
}

# Starts velia with the start-up trace; the PID is in $pid.
start() {
    : >"$trace"
    VELIA_TRACE_STARTUP=1 "$velia" 2>"$trace" &
    pid=$!
}

is_int() { [[ "$1" =~ ^[0-9]+$ ]]; }

# utime + stime of a process, in clock ticks.
ticks() {
    local line rest
    read -r line <"/proc/$1/stat" || return 1
    rest=${line##*) }
    set -- $rest
    echo $((${12} + ${13}))
}

[ -x "$velia" ] || { echo "no $velia: run vm/measure-velia-gui.sh first" >&2; exit 1; }
if pgrep -x velia >/dev/null; then
    echo "velia is already running: a second start would only activate it" >&2
    exit 1
fi

case "${1:-}" in
startup)
    values=()
    for run in 1 2 3 4 5; do
        start
        ms=
        for _ in $(seq 100); do
            ms=$(sed -n 's/^velia: first frame after \([0-9]*\) ms$/\1/p' "$trace" | head -1)
            [ -n "$ms" ] && break
            [ -d "/proc/$pid" ] || break
            sleep 0.2
        done
        stop
        if ! is_int "$ms"; then
            echo "startup: ERROR no first frame line in run $run" >&2
            tail -5 "$trace" >&2
            exit 1
        fi
        values+=("$ms")
        sleep 2
    done
    median=$(printf '%s\n' "${values[@]}" | sort -n | sed -n 3p)
    verdict=OK
    [ "$median" -gt "$startup_limit_ms" ] && verdict=OVER
    echo "startup: runs_ms=${values[*]} median_ms=$median $verdict"
    [ "$verdict" = OK ]
    ;;
idle)
    start
    sleep 15
    if [ ! -d "/proc/$pid" ]; then
        echo "idle: ERROR velia stopped" >&2
        tail -5 "$trace" >&2
        exit 1
    fi
    t0=$(ticks "$pid")
    sleep 60
    [ -d "/proc/$pid" ] || { echo "idle: ERROR velia stopped during the window" >&2; exit 1; }
    t1=$(ticks "$pid")
    if ! is_int "$t0" || ! is_int "$t1"; then
        echo "idle: ERROR the CPU ticks could not be read" >&2
        exit 1
    fi
    used=$((t1 - t0))
    verdict=OK
    [ "$used" -gt "$tick_limit" ] && verdict=OVER
    echo "idle: cpu_ticks=$used $verdict"
    [ "$verdict" = OK ]
    ;;
*)
    echo "usage: $0 startup | idle" >&2
    exit 2
    ;;
esac
