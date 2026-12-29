# Route test of the guards: sourced by route-guard.sh and by the gate, never run. Needs only `ip`
# (the self-test replaces it by a function: route-guard-selftest.sh). Sends nothing.
# A destination is safe when BOTH its plain route and its route with the split tunneling mark go out
# through a link of the test: velia0, a link of the test namespaces, or lo. No exception for any address.

guard_devs="velia0 vworld-host vpeer-host lo"
guard_mark=0x56454c41
route_refusal=""

# route_dev ADDR [MARK]: the device `ip route get` names, or nothing.
route_dev() {
    local fam=()
    [[ "$1" == *:* ]] && fam=(-6)
    ip "${fam[@]}" route get "$1" ${2:+mark "$2"} 2>/dev/null | sed -n '1s/.* dev \([^ ]*\).*/\1/p'
}

test_link() {
    [ -n "$1" ] || return 1
    case " $guard_devs " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

# route_safe ADDR: both routes are test links. Else route_refusal says which one is not.
route_safe() {
    local m dev
    for m in "" "$guard_mark"; do
        dev=$(route_dev "$1" $m)
        if ! test_link "$dev"; then
            route_refusal="route to $1 ${m:+(mark $m) }leaves through '${dev:-no route}'"
            return 1
        fi
    done
    return 0
}

# all_routes_safe ADDR...: every address is safe; the first that is not stops it.
all_routes_safe() {
    local a
    for a in "$@"; do
        route_safe "$a" || return 1
    done
    return 0
}

# The peer's two endpoints (the tunnel's packets go there), and the file where a refusal is written for the gate.
guard_endpoints=(198.18.77.2 198.18.77.6)
guard_refused_file() { echo "${refused_file:-${XDG_RUNTIME_DIR:-/tmp}/velia-gate-refused}"; }

# endpoint_guard: both peer endpoints are safe (the first that is not stops it); else the refusal goes to the
# refused file, which fails the check it belongs to.
endpoint_guard() {
    all_routes_safe "${guard_endpoints[@]}" && return 0
    echo "$route_refusal: nothing sent" >>"$(guard_refused_file)"
    return 1
}

# cli_guard_main ARGS...: velia-cli ($VELIA_CLI_BIN, or the installed one) with the commands that open a tunnel
# (connect, reconnect, change-server) behind endpoint_guard: exit 97 and nothing sent when it refuses.
cli_guard_main() {
    case "${1:-}" in
        connect | reconnect | change-server)
            endpoint_guard || {
                echo "velia-cli: not sent: $route_refusal" >&2
                return 97
            }
            ;;
    esac
    exec "${VELIA_CLI_BIN:-$HOME/.local/bin/velia-cli}" "$@"
}

# probe_targets_safe: the two addresses probe.sh sends to; probe.sh asks before every round.
probe_targets_safe() { all_routes_safe 203.0.113.10 2001:db8:5645:99::10; }
