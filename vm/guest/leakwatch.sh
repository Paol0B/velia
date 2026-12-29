#!/usr/bin/env bash
# Leak watch for the protection tests: tcpdump on every way out of the VM. Runs inside the VM.
# Usage: leakwatch.sh start NAME [--peer] | stop NAME | count NAME 'FILTER'
#   start  captures the packets the VM sends (tcpdump -Q out), each in a system unit, on vworld-host (the world), enp1s0 (minus ssh),
#          vpeer-host (minus WireGuard and TLS to the peer) when it exists, and every other
#          interface that is up, except lo and velia0 (the tunnel). With --peer, vpeer-host must
#          exist: run peer.sh up before start. The watched interfaces go to NAME.watched.
#   stop   waits 2 s for late packets (resolved retries), stops the captures and prints
#          "leaks=<n>" and at most 5 of the counted packets.
#          Never counted: ARP, DHCP (client 68 <-> server 67), DHCPv6 (546 <-> 547),
#          ICMPv6 133-136 and 143.
#          It fails (exit 1, no "leaks=" line) when start did not run for NAME, when a capture
#          died before stop, when the kernel dropped packets, when a capture cannot be read, or
#          when an interface that is up (not lo or velia0) was not watched, such as a vpeer-host
#          created after start.
#   count  prints how many packets of vworld-host match FILTER, for traffic that must go out.
# NAME: lower case letters, digits and _. The captures stay in /run/velia-leakwatch/ until the
# next start of the same NAME.
set -euo pipefail

if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    exec sudo VELIA_TEST_VM=1 "$0" "$@"
fi

dir=/run/velia-leakwatch
# Never watched: loopback, and the tunnel, whose traffic is the protected one.
not_watched=(lo velia0)
drain_seconds=2

# Packets that may always pass and never count. MLD reports (143) carry a hop-by-hop header,
# so their ICMPv6 type sits 8 bytes further.
allowed='arp'
allowed+=' or (udp and ((src port 68 and dst port 67) or (src port 67 and dst port 68)))'
allowed+=' or (udp and ((src port 546 and dst port 547) or (src port 547 and dst port 546)))'
allowed+=' or (ip6 and ip6[6] == 58 and ((ip6[40] >= 133 and ip6[40] <= 136) or ip6[40] == 143))'
allowed+=' or (ip6 and ip6[6] == 0 and ip6[40] == 58 and ip6[41] == 0 and ip6[48] == 143)'

usage() {
    echo "usage: $0 start NAME [--peer] | stop NAME | count NAME 'FILTER'" >&2
    exit 2
}

check_name() {
    [[ "$1" =~ ^[a-z0-9_]{1,40}$ ]] || { echo "bad NAME (lower case letters, digits, _): $1" >&2; exit 2; }
}

# A result that cannot be trusted: no "leaks=" line, exit 1.
invalid() {
    echo "leakwatch: INVALID: $*" >&2
    exit 1
}

unit_of() { echo "velia-leakwatch-$1-$2"; }

# The interfaces that are up, without lo and velia0.
up_interfaces() {
    local i skip
    while read -r i; do
        skip=no
        for n in "${not_watched[@]}"; do
            [ "$i" = "$n" ] && skip=yes
        done
        [ "$skip" = yes ] || echo "$i"
    done < <(ip -o link show up | awk -F': ' '{print $2}' | cut -d@ -f1)
}

# The host side of the ssh connection: passt gives the gateway's address to the host.
ssh_peer() {
    local peer
    peer=$(nmcli -g DHCP4.OPTION device show enp1s0 2>/dev/null | tr '|' '\n' | sed -n 's/^ *routers = \([0-9.]*\).*/\1/p' | head -1)
    echo "${peer:-10.0.2.2}"
}

capture_filter() {
    case "$1" in
        enp1s0) echo "not (host $(ssh_peer) and tcp port 22)" ;;
        vpeer-host) echo 'not (host 198.18.77.2 or host 198.18.77.6) or not (udp port 51820 or tcp port 443)' ;;
        *) echo '' ;;
    esac
}

start() {
    local name=$1 need_peer=$2
    mkdir -p "$dir"
    # tcpdump runs confined (netutils_t), and may write only files of type tmp_t.
    chcon -t tmp_t "$dir"
    rm -f "$dir/$name.watched"
    ip link show vworld-host >/dev/null 2>&1 || { echo "vworld-host is missing: run world.sh up first" >&2; exit 1; }
    ip link show enp1s0 >/dev/null 2>&1 || { echo "enp1s0 is missing" >&2; exit 1; }
    if [ "$need_peer" = yes ] && ! ip link show vpeer-host >/dev/null 2>&1; then
        echo "vpeer-host is missing: run peer.sh up before start --peer" >&2
        exit 1
    fi
    local watch=(vworld-host enp1s0) i
    ip link show vpeer-host >/dev/null 2>&1 && watch+=(vpeer-host)
    while read -r i; do
        case " ${watch[*]} " in *" $i "*) ;; *) watch+=("$i") ;; esac
    done < <(up_interfaces)

    for i in "${watch[@]}"; do
        local unit file filter=()
        unit=$(unit_of "$name" "$i")
        file="$dir/$name-$i.pcap"
        systemctl stop "$unit" 2>/dev/null || true
        systemctl reset-failed "$unit" 2>/dev/null || true
        rm -f "$file"
        if [ -n "$(capture_filter "$i")" ]; then
            filter=("$(capture_filter "$i")")
        fi
        # -Q out: a leak is a packet the VM sends. Inbound packets are not counted: passt keeps
        # sending SYNs to the VM for connections NetworkManager opened over the uplink before
        # world.sh up (connectivity check), and they arrive during later, blocked runs.
        # -Z root: the file stays writable; -U and --immediate-mode: each packet is written at
        # once. Without --immediate-mode the kernel hands packets over in blocks, at most once a
        # second, and the last block is lost when stop ends tcpdump. tcpdump's final counts,
        # "dropped by kernel" among them, go to the journal (SELinux does not let tcpdump write to
        # a file that systemd opened here).
        systemd-run --quiet --unit="$unit" \
            /usr/sbin/tcpdump -i "$i" -Q out -nn -U --immediate-mode -s 256 -Z root -w "$file" \
            "${filter[@]+"${filter[@]}"}"
    done
    for i in "${watch[@]}"; do
        local file="$dir/$name-$i.pcap" ok=no
        for _ in $(seq 1 50); do
            if [ -s "$file" ]; then
                ok=yes
                break
            fi
            sleep 0.1
        done
        if [ "$ok" != yes ]; then
            echo "the capture on $i did not start" >&2
            systemctl status --no-pager "$(unit_of "$name" "$i")" >&2 || true
            exit 1
        fi
    done
    sleep 0.5
    printf '%s\n' "${watch[@]}" >"$dir/$name.watched"
    echo "leakwatch $name: watching ${watch[*]}"
}

stop() {
    local name=$1 leaks=0 shown=0 lines i watch=()
    [ -s "$dir/$name.watched" ] || invalid "$name was never started (no $dir/$name.watched)"
    mapfile -t watch <"$dir/$name.watched"
    # Late packets, such as a DNS query that systemd-resolved sends again after the probe ended.
    sleep "$drain_seconds"
    local problems=() invocation=()
    for i in "${watch[@]}"; do
        if [ "$(systemctl is-active "$(unit_of "$name" "$i")" 2>/dev/null)" != active ]; then
            problems+=("the capture on $i is not running")
        fi
        invocation+=("$(systemctl show -p InvocationID --value "$(unit_of "$name" "$i")" 2>/dev/null)")
    done
    while read -r i; do
        case " ${watch[*]} " in
            *" $i "*) ;;
            *) problems+=("interface $i is up but was not watched (created after start?)") ;;
        esac
    done < <(up_interfaces)
    for i in "${watch[@]}"; do
        systemctl stop "$(unit_of "$name" "$i")" 2>/dev/null || true
        systemctl reset-failed "$(unit_of "$name" "$i")" 2>/dev/null || true
    done
    rm -f "$dir/$name.watched"
    local k
    for k in "${!watch[@]}"; do
        local dropped="" id=${invocation[$k]}
        i=${watch[$k]}
        # The journal may get tcpdump's last lines a moment after the unit stopped.
        for _ in $(seq 1 30); do
            if [ -n "$id" ]; then
                dropped=$(journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$id" 2>/dev/null |
                    sed -n 's/^\([0-9]*\) packets\? dropped by kernel$/\1/p' | head -1)
            fi
            [ -z "$dropped" ] || break
            sleep 0.1
        done
        if [ -z "$dropped" ]; then
            problems+=("no final counts from the capture on $i")
        elif [ "$dropped" != 0 ]; then
            problems+=("the kernel dropped $dropped packets on $i")
        fi
    done
    [ "${#problems[@]}" -eq 0 ] || invalid "$(printf '%s; ' "${problems[@]}")"

    local report=()
    for i in "${watch[@]}"; do
        local file="$dir/$name-$i.pcap"
        lines=$(tcpdump -nn -r "$file" "not ($allowed)" 2>/dev/null) || invalid "cannot read the capture of $i"
        [ -n "$lines" ] || continue
        while IFS= read -r l; do
            leaks=$((leaks + 1))
            if [ "$shown" -lt 5 ]; then
                report+=("$i: $l")
                shown=$((shown + 1))
            fi
        done <<<"$lines"
    done
    echo "leaks=$leaks"
    for l in "${report[@]+"${report[@]}"}"; do
        echo "  $l"
    done
}

count() {
    local name=$1 filter=$2 file="$dir/$1-vworld-host.pcap" out
    [ -f "$file" ] || invalid "no capture for $name"
    out=$(tcpdump -nn -r "$file" "$filter" 2>/dev/null) || invalid "cannot read the capture of vworld-host"
    if [ -z "$out" ]; then echo 0; else wc -l <<<"$out"; fi
}

case "${1:-}" in
    start)
        [ "$#" -eq 2 ] || { [ "$#" -eq 3 ] && [ "$3" = --peer ]; } || usage
        check_name "$2"
        if [ "${3:-}" = --peer ]; then start "$2" yes; else start "$2" no; fi
        ;;
    stop)
        [ "$#" -eq 2 ] || usage
        check_name "$2"
        stop "$2"
        ;;
    count)
        [ "$#" -eq 3 ] || usage
        check_name "$2"
        count "$2" "$3"
        ;;
    *) usage ;;
esac
