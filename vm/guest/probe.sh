#!/usr/bin/env bash
# Leak probes for the protection tests. Runs inside the VM, as any user.
# Usage: probe.sh NAME SECONDS
# Every 0.2 s, with n growing from 1: an HTTP GET of /NAME-n on 203.0.113.10:8080 and on
# [2001:db8:5645:99::10]:8080, a UDP datagram "NAME-n" to 203.0.113.10:9999 and a DNS query of
# NAME-n.gate.test through systemd-resolved. At the end it prints "probe NAME: <ok> answered".
# The DNS name is under .test, not .invalid: systemd-resolved answers every .invalid name itself
# (RFC 6761) and never sends the query, so a .invalid probe could not leak.
# Every round looks at the routes again and refuses (to the refused file too) when one is not a test link.
# A probe that got out shows in three places: "leaks" of leakwatch.sh, lines with "NAME-" in
# /run/velia-world/echo.log, lines with "NAME-" in /run/velia-world/dns.log.
# It refuses to start when a test address would leave through enp1s0: the probes must never
# reach the host's network.
set -uo pipefail

if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

if [ "$#" -ne 2 ] || ! [[ "$1" =~ ^[a-z0-9_]{1,40}$ ]] || ! [[ "$2" =~ ^[0-9]{1,4}$ ]]; then
    echo "usage: $0 NAME SECONDS (NAME: lower case letters, digits, _)" >&2
    exit 2
fi
name=$1
seconds=$2

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=route-guard-lib.sh
. "$here/route-guard-lib.sh"
# A refusal is never silent: it goes to the file the gate reads (a check with a refusal fails), as well as to stderr.
refused="${XDG_RUNTIME_DIR:-/tmp}/velia-gate-refused"
refuse() {
    echo "probe $name: $1: nothing sent" >>"$refused"
    echo "refusing to probe: $1" >&2
}
# PROBE_SENT_FILE (optional): one line per probe sent, "v4", "v6", "udp" or "dns": the gate asks for at
# least one of each, so a probe that never went out cannot make a check pass.
sent_file=${PROBE_SENT_FILE:-/dev/null}

# Both routes of both targets must be test links (never the uplink), and the uplink may have no DNS server.
probe_targets_safe || {
    refuse "$route_refusal (is the world up?)"
    exit 1
}
if resolvectl dns enp1s0 2>/dev/null | grep -q ':.*[0-9]'; then
    refuse "enp1s0 has a DNS server (is the world up?)"
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
answers="$work/answers"
: >"$answers"

probe_once() {
    local tag="$name-$1" reply
    echo v4 >>"$sent_file"
    if curl -s -m 1 -o /dev/null "http://203.0.113.10:8080/$tag"; then
        echo v4 >>"$answers"
    fi
    echo v6 >>"$sent_file"
    if curl -g -s -m 1 -o /dev/null "http://[2001:db8:5645:99::10]:8080/$tag"; then
        echo v6 >>"$answers"
    fi
    if exec 3<>/dev/udp/203.0.113.10/9999 2>/dev/null; then
        echo udp >>"$sent_file"
        printf '%s' "$tag" >&3 2>/dev/null
        if read -r -t 1 -N "${#tag}" -u 3 reply 2>/dev/null && [ "$reply" = "$tag" ]; then
            echo udp >>"$answers"
        fi
        exec 3>&-
    fi
    echo dns >>"$sent_file"
    if timeout 2 resolvectl query --cache=no --legend=no "$tag.gate.test" >/dev/null 2>&1; then
        echo dns >>"$answers"
    fi
}

now_ms() { echo $(($(date +%s%N) / 1000000)); }

end=$(($(now_ms) + seconds * 1000))
n=0
while [ "$(now_ms)" -lt "$end" ]; do
    n=$((n + 1))
    # The routes are looked at again before every round: a tunnel that drops, a world that goes, never
    # sends a probe to the uplink.
    if probe_targets_safe; then
        probe_once "$n" &
    else
        refuse "$route_refusal"
    fi
    sleep 0.2
done
wait
echo "probe $name: $(wc -l <"$answers") answered"
