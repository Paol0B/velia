#!/usr/bin/env bash
# The velia-world namespace, standing in for the Internet in the protection tests. Runs inside the VM.
# Usage: world.sh up|down|status|api-up [velia-fake-proton options]|api-down
#   up        the namespace, its DHCP, router advertisements and DNS (dnsmasq), the echo listener, a sink
#             that holds TCP connections open (203.0.113.10:8081),
#             and the VM's default route through it; enp1s0 keeps only IPv4 for ssh. Ends with a route check:
#             if a test address would leave through enp1s0, it takes everything down and exits 1.
#   down      takes it all down and gives enp1s0 back its default route, DNS and IPv6.
#   status    one line per part; exits 0 when the world is up, 3 when it is not.
#   api-up    starts velia-fake-proton in the world with these options (--doh-listen for the fake DoH).
#             With no option it starts the gate's pair: the API on 203.0.113.20:443, the fake DoH on
#             203.0.113.53:443, answering api.gate.test with 203.0.113.20 (--doh-answer 203.0.113.20:443).
#             An API on 203.0.113.20:443 is also reachable on [2001:db8:5645:99::20]:443 (a socat forwarder).
#   api-down  stops it.
# DNS: gate.invalid and gate.test give 203.0.113.10, api.gate.invalid and api.gate.test 203.0.113.20.
# Use .test through systemd-resolved: it answers .invalid names itself and never sends them.
# Logs: /run/velia-world/dns.log (dnsmasq queries), /run/velia-world/echo.log (velia-world-echo).
set -eEuo pipefail

if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    exec sudo VELIA_TEST_VM=1 "$0" "$@"
fi

ns=velia-world
dir=/run/velia-world
host_if=vworld-host
ns_if=vworld-ns
dummy_if=vworld-dummy
con=gate-world
uplink=enp1s0
bin_dir=/home/velia/.local/bin

in_ns() { ip netns exec "$ns" "$@"; }

# A unit in the world's namespace. "ip netns exec" fails in a unit (it cannot mount /sys).
ns_unit() {
    local unit=$1
    shift
    systemctl stop "$unit" 2>/dev/null || true
    systemctl reset-failed "$unit" 2>/dev/null || true
    systemd-run --quiet --unit="$unit" --property=NetworkNamespacePath="/run/netns/$ns" "$@"
}

stop_unit() {
    systemctl stop "$1" 2>/dev/null || true
    systemctl reset-failed "$1" 2>/dev/null || true
}

# SELinux does not let a system unit run a program from the home folder: use a copy in /usr/local/bin.
install_bin() {
    local name=$1
    if [ ! -x "$bin_dir/$name" ]; then
        echo "$bin_dir/$name is missing: run vm/install-velia.sh --test-transport first" >&2
        return 1
    fi
    install -m 0755 "$bin_dir/$name" "/usr/local/bin/$name"
    restorecon "/usr/local/bin/$name" 2>/dev/null || true
}

# True when a TCP connection to HOST PORT opens from inside the world.
listening() {
    in_ns bash -c 'exec 3<>"/dev/tcp/$1/$2"' bash "$1" "$2" 2>/dev/null
}

wait_for() {
    local what=$1 secs=$2
    shift 2
    for _ in $(seq 1 $((secs * 5))); do
        if "$@"; then
            return 0
        fi
        sleep 0.2
    done
    echo "timed out waiting for: $what" >&2
    return 1
}

uplink_connection() {
    nmcli -g GENERAL.CONNECTION device show "$uplink"
}

write_dnsmasq_conf() {
    cat >"$dir/dnsmasq.conf" <<'EOF'
interface=vworld-ns
listen-address=203.0.113.53
bind-interfaces
no-resolv
no-hosts
log-queries
log-facility=/run/velia-world/dns.log
dhcp-leasefile=/run/velia-world/dnsmasq.leases
dhcp-range=198.18.90.100,198.18.90.150,255.255.255.0,1h
dhcp-option=option:router,198.18.90.2
dhcp-option=option:dns-server,198.18.90.2
enable-ra
dhcp-range=2001:db8:5645:90::,ra-stateless,64,1h
dhcp-option=option6:dns-server,[2001:db8:5645:90::2]
address=/gate.invalid/203.0.113.10
address=/api.gate.invalid/203.0.113.20
address=/gate.test/203.0.113.10
address=/api.gate.test/203.0.113.20
EOF
}

# The checks that keep test traffic inside the VM: every test address leaves through the world.
routes_ok() {
    ip route get 203.0.113.10 2>/dev/null | grep -q "dev $host_if" &&
        ip -6 route get 2001:db8:5645:99::10 2>/dev/null | grep -q "dev $host_if" &&
        ! ip route show default | grep -q "$uplink" &&
        ! ip -6 route show default | grep -q "$uplink" &&
        [ -z "$(ip -6 addr show dev "$uplink" 2>/dev/null)" ] &&
        ip -6 addr show dev "$host_if" scope global -tentative | grep -q 'inet6 2001:db8:5645:90:'
}

world_dns_ok() {
    resolvectl dns "$host_if" 2>/dev/null | grep -q 198.18.90.2 &&
        ! resolvectl dns "$uplink" 2>/dev/null | grep -q ':.*[0-9]'
}

up() {
    down_quiet
    # A step that fails halfway takes everything down again: no half world, no uplink left changed.
    trap 'trap - ERR; echo "world up failed, taking it down" >&2; down_quiet' ERR
    rm -rf "$dir"
    mkdir -p "$dir"
    chmod 755 "$dir"
    # dnsmasq runs confined (dnsmasq_t) and writes its log and leases here.
    chcon -t dnsmasq_var_run_t "$dir" 2>/dev/null || true
    install_bin velia-world-echo

    ip netns add "$ns"
    in_ns ip link set lo up
    ip link add "$host_if" type veth peer name "$ns_if" netns "$ns"
    in_ns ip addr add 198.18.90.2/24 dev "$ns_if"
    in_ns ip addr add 192.168.77.53/24 dev "$ns_if"
    in_ns ip addr add 2001:db8:5645:90::2/64 dev "$ns_if" nodad
    in_ns ip link set "$ns_if" up
    in_ns ip link add "$dummy_if" type dummy
    for a in 203.0.113.10/24 203.0.113.20/24 203.0.113.53/24 198.51.100.10/24; do
        in_ns ip addr add "$a" dev "$dummy_if"
    done
    in_ns ip addr add 2001:db8:5645:99::10/64 dev "$dummy_if" nodad
    # The IPv6 address of the fake API (gate check 23, an AAAA-only answer).
    in_ns ip addr add 2001:db8:5645:99::20/64 dev "$dummy_if" nodad
    in_ns ip link set "$dummy_if" up
    in_ns sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

    write_dnsmasq_conf
    # dnsmasq would create its log readable by root only; the tests read it as the user.
    : >"$dir/dns.log"
    chmod 644 "$dir/dns.log"
    ns_unit velia-world-dns /usr/sbin/dnsmasq --keep-in-foreground --user=root \
        --conf-file="$dir/dnsmasq.conf" --pid-file="$dir/dnsmasq.pid"
    ns_unit velia-world-echo /usr/local/bin/velia-world-echo \
        --tcp 203.0.113.10:8080 --tcp '[2001:db8:5645:99::10]:8080' --tcp 198.51.100.10:8080 \
        --tcp 192.168.77.53:8080 \
        --udp 203.0.113.10:9999 --udp '[2001:db8:5645:99::10]:9999' --udp 198.51.100.10:9999 \
        --udp 192.168.77.53:9999 \
        --log "$dir/echo.log"
    # A sink that holds the connection open (the echo listener closes at once): gate check 43.
    ns_unit velia-world-sink /usr/bin/socat -u TCP-LISTEN:8081,bind=203.0.113.10,reuseaddr,fork OPEN:/dev/null
    wait_for "the echo listener" 10 listening 203.0.113.10 8080
    wait_for "the sink listener" 10 listening 203.0.113.10 8081
    wait_for "dnsmasq" 10 listening 198.18.90.2 53

    # The uplink keeps its IPv4 address for ssh but gives up the default route, DNS and IPv6.
    # passt copies the host's addresses, and with a VPN up on the host the uplink gets 2a07:b944::2:2,
    # the address of Velia's tunnel. The change is in memory only (--temporary): a reboot of the
    # VM gives the saved profile back.
    local up_con
    up_con=$(uplink_connection)
    [ -n "$up_con" ] || { echo "$uplink has no connection" >&2; return 1; }
    {
        printf '%s\n' "$up_con"
        nmcli -g ipv4.never-default,ipv6.never-default,ipv4.ignore-auto-dns,ipv6.ignore-auto-dns,ipv6.method connection show "$up_con"
    } >"$dir/uplink.orig"

    nmcli connection add type ethernet con-name "$con" ifname "$host_if" save no \
        connection.autoconnect no ipv4.method auto ipv4.addresses 192.168.77.1/24 ipv4.route-metric 50 \
        ipv6.method auto ipv6.route-metric 50 >/dev/null
    nmcli --wait 30 connection up "$con" >/dev/null

    nmcli connection modify --temporary "$up_con" ipv4.never-default yes ipv6.never-default yes \
        ipv4.ignore-auto-dns yes ipv6.ignore-auto-dns yes ipv6.method disabled
    nmcli device reapply "$uplink" >/dev/null

    if ! wait_for "routes through $host_if" 30 routes_ok || ! wait_for "DNS of the world" 15 world_dns_ok; then
        echo "route check failed, taking the world down:" >&2
        ip route get 203.0.113.10 >&2 || true
        ip -6 route get 2001:db8:5645:99::10 >&2 || true
        ip route show default >&2 || true
        ip -6 route show default >&2 || true
        resolvectl dns >&2 || true
        trap - ERR
        down
        exit 1
    fi
    trap - ERR
    echo "world: up"
}

# Gives the uplink back its saved values. A saved file it cannot use is kept, and the error
# stops "down": the uplink would stay without default route.
restore_uplink() {
    [ -e "$dir/uplink.orig" ] || return 0
    local orig=() up_con
    mapfile -t orig <"$dir/uplink.orig"
    if [ "${#orig[@]}" -ne 6 ] || [ -z "${orig[0]}" ]; then
        echo "cannot restore $uplink: $dir/uplink.orig has ${#orig[@]} lines, not 6; kept" >&2
        return 1
    fi
    up_con=${orig[0]}
    nmcli connection modify --temporary "$up_con" ipv4.never-default "${orig[1]}" \
        ipv6.never-default "${orig[2]}" ipv4.ignore-auto-dns "${orig[3]}" ipv6.ignore-auto-dns "${orig[4]}" \
        ipv6.method "${orig[5]}" || { echo "cannot restore $uplink: nmcli modify failed; $dir/uplink.orig kept" >&2; return 1; }
    nmcli device reapply "$uplink" >/dev/null || { echo "cannot restore $uplink: reapply failed; $dir/uplink.orig kept" >&2; return 1; }
    rm -f "$dir/uplink.orig"
}

api_down() {
    stop_unit velia-world-api6
    stop_unit velia-world-api
}

down_quiet() {
    api_down
    stop_unit velia-world-sink
    stop_unit velia-world-echo
    stop_unit velia-world-dns
    nmcli connection delete "$con" >/dev/null 2>&1 || true
    ip netns del "$ns" 2>/dev/null || true
    ip link del "$host_if" 2>/dev/null || true
    restore_uplink
}

down() {
    down_quiet
    # The logs stay in $dir for the caller; the next "up" starts them afresh.
    echo "world: down"
}

status() {
    local rc=0
    if ip netns list | grep -qx "$ns\( .*\)\?"; then echo "namespace: yes"; else echo "namespace: no"; rc=3; fi
    for u in velia-world-dns velia-world-echo velia-world-sink velia-world-api; do
        echo "$u: $(systemctl is-active "$u" 2>/dev/null || true)"
    done
    echo "$con: $(nmcli -g GENERAL.STATE connection show "$con" 2>/dev/null || echo absent)"
    echo "route 203.0.113.10: $(ip route get 203.0.113.10 2>&1 | head -1)"
    echo "route 2001:db8:5645:99::10: $(ip -6 route get 2001:db8:5645:99::10 2>&1 | head -1)"
    if [ "$rc" -eq 0 ] && ! routes_ok; then
        rc=3
    fi
    return "$rc"
}

# --listen and --doh-listen of the fake API, as HOST PORT lines. The fake API takes only the
# "--flag VALUE" form; "--flag=VALUE" is refused here, or api-up would not wait for it.
api_addresses() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --*=*)
                echo "api-up: write $1 as two words (${1%%=*} ${1#*=})" >&2
                return 1
                ;;
            --listen | --doh-listen)
                if [ "$#" -ge 2 ]; then
                    local a=$2 host port
                    port=${a##*:}
                    host=${a%:*}
                    host=${host#[}
                    host=${host%]}
                    # A wildcard address listens on the namespace's loopback too.
                    case "$host" in :: | 0.0.0.0) host=127.0.0.1 ;; esac
                    printf '%s %s\n' "$host" "$port"
                    shift
                fi
                ;;
        esac
        shift
    done
}

api_up() {
    ip netns list | grep -qx "$ns\( .*\)\?" || { echo "the world is not up" >&2; return 1; }
    if [ "$#" -eq 0 ]; then
        set -- --listen 203.0.113.20:443 --doh-listen 203.0.113.53:443 --doh-answer 203.0.113.20:443 \
            --doh-address api.gate.test=203.0.113.20 --tls-ports 443 \
            --wg-endpoint 198.18.77.2:51820 --wg-public-key-file /run/velia-peer/server.pub
    fi
    api_addresses "$@" >/dev/null || return 1
    api_down
    install_bin velia-fake-proton
    ns_unit velia-world-api /usr/local/bin/velia-fake-proton "$@"
    # The fake API listens on one address: when it is 203.0.113.20:443, a forwarder gives it the IPv6
    # address 2001:db8:5645:99::20 too (gate check 37, an AAAA-only answer).
    if api_addresses "$@" | grep -qx '203.0.113.20 443'; then
        ns_unit velia-world-api6 /usr/bin/socat 'TCP6-LISTEN:443,bind=[2001:db8:5645:99::20],reuseaddr,fork' TCP4:203.0.113.20:443
    fi
    local host port
    while read -r host port; do
        wait_for "the fake API on $host:$port" 15 listening "$host" "$port" || {
            systemctl status --no-pager velia-world-api >&2 || true
            return 1
        }
    done < <(api_addresses "$@")
}

case "${1:-}" in
    up) up ;;
    down) down ;;
    status) status ;;
    api-up)
        shift
        api_up "$@"
        ;;
    api-down) api_down ;;
    *)
        echo "usage: $0 up|down|status|api-up [velia-fake-proton options]|api-down" >&2
        exit 2
        ;;
esac
