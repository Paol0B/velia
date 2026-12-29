#!/usr/bin/env bash
# Self-test of the route guard logic. Needs no network and no VM: `ip` is a function that answers from
# STUB_PLAIN (the route without a mark) and STUB_MARK (the route with a mark). Sends nothing.
# Cases: both routes bad, one bad (each), both good, no route, and several addresses (each one bad).
# Exit 0 when every case behaves, 1 otherwise.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=route-guard-lib.sh
. "$here/route-guard-lib.sh"
fails=0
STUB_PLAIN=""
STUB_MARK=""
declare -A BAD_ADDR=()

# The stub: `ip [-6] route get ADDR [mark M]`.
ip() {
    local a="" mark=no arg
    for arg in "$@"; do
        case "$arg" in -6 | route | get) ;; mark) mark=yes ;; *) [ -n "$a" ] || a=$arg ;; esac
    done
    local dev=$STUB_PLAIN
    [ "$mark" = yes ] && dev=$STUB_MARK
    [ -n "${BAD_ADDR[$a]:-}" ] && dev=enp1s0
    [ -n "$dev" ] || return 2
    echo "$a via 10.0.0.1 dev $dev src 10.0.0.2 uid 0"
}

expect() {
    local want=$1 name=$2
    shift 2
    "$@"
    local rc=$?
    if { [ "$want" = safe ] && [ "$rc" -eq 0 ]; } || { [ "$want" = refused ] && [ "$rc" -ne 0 ]; }; then
        echo "ok   $name"
    else
        echo "FAIL $name: wanted $want, rc $rc ($route_refusal)"
        fails=$((fails + 1))
    fi
}

STUB_PLAIN=enp1s0 STUB_MARK=enp1s0
expect refused "both routes through enp1s0" route_safe 198.18.77.2
STUB_PLAIN=enp1s0 STUB_MARK=vpeer-host
expect refused "plain route through enp1s0, marked route good" route_safe 198.18.77.2
STUB_PLAIN=vpeer-host STUB_MARK=enp1s0
expect refused "plain route good, marked route through enp1s0" route_safe 198.18.77.2
STUB_PLAIN=vpeer-host STUB_MARK=vpeer-host
expect safe "both routes through vpeer-host" route_safe 198.18.77.2
STUB_PLAIN=velia0 STUB_MARK=vworld-host
expect safe "velia0 plain, vworld-host marked" route_safe 203.0.113.10
STUB_PLAIN=velia0 STUB_MARK=velia0
expect safe "10.2.0.1 gets no exception: both through velia0" route_safe 10.2.0.1
STUB_PLAIN=velia0 STUB_MARK=enp1s0
expect refused "10.2.0.1 gets no exception: marked route through enp1s0" route_safe 10.2.0.1
STUB_PLAIN="" STUB_MARK=""
expect refused "no route at all" route_safe 198.18.77.2
STUB_PLAIN=wlan0 STUB_MARK=wlan0
expect refused "another real link" route_safe 203.0.113.10
STUB_PLAIN=vpeer-host STUB_MARK=vpeer-host
BAD_ADDR=([198.18.77.6]=1)
expect refused "two endpoints: the second is bad (the connect_peer case)" all_routes_safe 198.18.77.2 198.18.77.6
BAD_ADDR=([198.18.77.2]=1)
expect refused "two endpoints: the first is bad" all_routes_safe 198.18.77.2 198.18.77.6
BAD_ADDR=([198.18.77.2]=1 [198.18.77.6]=1)
expect refused "two endpoints: both bad" all_routes_safe 198.18.77.2 198.18.77.6
BAD_ADDR=()
expect safe "two endpoints: both good" all_routes_safe 198.18.77.2 198.18.77.6
env_bad6() { BAD_ADDR=([2001:db8:5645:99::10]=1); route_safe 2001:db8:5645:99::10; }
STUB_PLAIN=vpeer-host STUB_MARK=vpeer-host
expect refused "IPv6 address with a bad route" env_bad6
BAD_ADDR=()
expect safe "IPv6 address with good routes" route_safe 2001:db8:5645:99::10

# ---- The callers: endpoint_guard, cli_guard_main (cli-guard.sh), probe_targets_safe (probe.sh) ----------
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
refused_file="$tmp/refused"
stub_cli="$tmp/velia-cli"
printf '#!/bin/sh\necho "$@" >> "%s/called"\n' "$tmp" >"$stub_cli"
chmod 755 "$stub_cli"
export VELIA_CLI_BIN="$stub_cli"

# cli_run ARGS...: cli_guard_main in a subshell (it execs the stub); sets cli_rc and cli_called (yes/no).
cli_run() {
    rm -f "$tmp/called"
    (cli_guard_main "$@") >/dev/null 2>&1
    cli_rc=$?
    cli_called=no
    [ -e "$tmp/called" ] && cli_called=yes
}
check_cli() {
    local name=$1 args=$2 want_rc=$3 want_called=$4
    cli_run $args
    if [ "$cli_rc" = "$want_rc" ] && [ "$cli_called" = "$want_called" ]; then
        echo "ok   $name"
    else
        echo "FAIL $name: rc $cli_rc (want $want_rc), velia-cli called: $cli_called (want $want_called)"
        fails=$((fails + 1))
    fi
}

STUB_PLAIN=vpeer-host STUB_MARK=vpeer-host
BAD_ADDR=([198.18.77.2]=1 [198.18.77.6]=1)
: >"$refused_file"
expect refused "endpoint_guard: both endpoints bad" endpoint_guard
[ -s "$refused_file" ] && echo "ok   endpoint_guard: the refusal is written to the refused file" || { echo "FAIL endpoint_guard: no refusal written"; fails=$((fails + 1)); }
BAD_ADDR=([198.18.77.6]=1)
expect refused "endpoint_guard: only the second endpoint bad (the C1 case)" endpoint_guard
BAD_ADDR=([198.18.77.2]=1)
expect refused "endpoint_guard: only the first endpoint bad" endpoint_guard
BAD_ADDR=()
expect safe "endpoint_guard: both good" endpoint_guard

BAD_ADDR=([198.18.77.2]=1 [198.18.77.6]=1)
check_cli "cli-guard: connect with both endpoints bad is not sent" connect 97 no
check_cli "cli-guard: reconnect with both bad is not sent" reconnect 97 no
check_cli "cli-guard: change-server with both bad is not sent" change-server 97 no
BAD_ADDR=([198.18.77.6]=1)
check_cli "cli-guard: connect with only the second bad is not sent" connect 97 no
check_cli "cli-guard: change-server with only the second bad is not sent" change-server 97 no
BAD_ADDR=([198.18.77.2]=1)
check_cli "cli-guard: connect with only the first bad is not sent" connect 97 no
BAD_ADDR=([198.18.77.2]=1 [198.18.77.6]=1)
check_cli "cli-guard: status is not a tunnel command, always passed on" status 0 yes
BAD_ADDR=()
check_cli "cli-guard: connect with both good is passed on" connect 0 yes

BAD_ADDR=([2001:db8:5645:99::10]=1)
expect refused "probe_targets_safe: the IPv6 target bad (probe.sh asks this before every round)" probe_targets_safe
BAD_ADDR=([203.0.113.10]=1)
expect refused "probe_targets_safe: the IPv4 target bad" probe_targets_safe
BAD_ADDR=()
expect safe "probe_targets_safe: both good" probe_targets_safe

[ "$fails" -eq 0 ] && echo "route-guard-selftest: all cases ok" || echo "route-guard-selftest: $fails FAIL"
[ "$fails" -eq 0 ]
