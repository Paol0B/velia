# Shared by measure-official.sh and measure-velia-gui.sh. Sourced, not run.
# measure_gui <label> <unit> <command> <runs> <wait_seconds> [remote-snippet]
# Starts the command as a user unit in the graphical session of the test VM, waits, measures
# the PSS of its main PID with pss.sh, optionally runs the snippet (while the app still runs),
# stops it. Repeats <runs> times. Needs $here (the vm directory) and $root (the repository).
measure_gui() {
    local label=$1 unit=$2 cmd=$3 runs=$4 wait_s=$5 extra=${6:-}
    "$here/ssh.sh" 'cat > /tmp/pss.sh && chmod +x /tmp/pss.sh' <"$root/tools/measure/pss.sh"
    # ssh joins its arguments into one remote command line: quote each one.
    local args
    args=$(printf ' %q' "$label" "$unit" "$cmd" "$runs" "$wait_s" "$extra")
    "$here/ssh.sh" "bash -s --$args" <<'REMOTE'
set -euo pipefail
export XDG_RUNTIME_DIR=/run/user/$(id -u)
label=$1 unit=$2 cmd=$3 runs=$4 wait_s=$5 extra=$6
for run in $(seq "$runs"); do
    systemctl --user stop "$unit" 2>/dev/null || true
    systemctl --user reset-failed "$unit" 2>/dev/null || true
    systemd-run --user --quiet --unit="$unit" $cmd
    sleep "$wait_s"
    pid=$(systemctl --user show -p MainPID --value "$unit")
    if [ "$pid" = 0 ] || [ ! -d "/proc/$pid" ]; then
        echo "$label is not running" >&2
        journalctl --user -u "$unit" -o cat --no-pager | tail -20 >&2
        exit 1
    fi
    if [ "$runs" -gt 1 ]; then
        echo "$label, run $run: $(/tmp/pss.sh "$pid")"
    else
        echo "$label: $(/tmp/pss.sh "$pid")"
    fi
    if [ -n "$extra" ]; then
        eval "$extra"
    fi
    systemctl --user stop "$unit"
done
REMOTE
}
