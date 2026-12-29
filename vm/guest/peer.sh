#!/usr/bin/env bash
# WireGuard peer in a network namespace, standing in for a Proton server. Runs inside the VM.
# Usage: peer.sh up|down|add-client <base64-public-key>|agent-up [velia-fake-agent options]|agent-down
set -euo pipefail

if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    exec sudo VELIA_TEST_VM=1 "$0" "$@"
fi

ns=velia-peer
dir=/run/velia-peer

up() {
    mkdir -p "$dir"
    if [ ! -s "$dir/server.key" ]; then
        (umask 077 && wg genkey >"$dir/server.key")
    fi
    chmod 600 "$dir/server.key"
    wg pubkey <"$dir/server.key" >"$dir/server.pub"
    chmod 644 "$dir/server.pub"

    ip netns list | grep -qx "$ns\( .*\)\?" || ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up

    if ! ip link show vpeer-host >/dev/null 2>&1; then
        ip link add vpeer-host type veth peer name vpeer-ns netns "$ns"
    fi
    ip addr replace 198.18.77.1/30 dev vpeer-host
    ip link set vpeer-host up
    ip -n "$ns" addr replace 198.18.77.2/30 dev vpeer-ns
    # A second server address of the peer, reached through 198.18.77.2.
    ip -n "$ns" addr replace 198.18.77.6/32 dev vpeer-ns
    ip -n "$ns" link set vpeer-ns up
    ip route replace 198.18.77.6/32 via 198.18.77.2 dev vpeer-host
    # The veth must not become a NetworkManager connection.
    local unmanaged=no
    for _ in $(seq 1 10); do
        if nmcli device set vpeer-host managed no 2>/dev/null; then
            unmanaged=yes
            break
        fi
        sleep 1
    done
    if [ "$unmanaged" != yes ]; then
        echo "NetworkManager did not let go of vpeer-host in 10 s" >&2
        exit 1
    fi

    if ! ip -n "$ns" link show wg-peer >/dev/null 2>&1; then
        ip -n "$ns" link add wg-peer type wireguard
    fi
    ip netns exec "$ns" wg set wg-peer listen-port 51820 private-key "$dir/server.key"
    ip -n "$ns" addr replace 10.2.0.1/32 dev wg-peer
    ip -n "$ns" addr replace 2a07:b944::2:1/128 dev wg-peer
    ip -n "$ns" link set wg-peer up
    ip -n "$ns" route replace 10.2.0.2/32 dev wg-peer
    ip -n "$ns" -6 route replace 2a07:b944::2:2/128 dev wg-peer
}

# The fake local agent and NAT-PMP gateway inside the peer's namespace, as a system unit.
# The CA stays in $dir across agent-down and agent-up, so a daemon keeps trusting it.
agent_up() {
    agent_down
    mkdir -p "$dir"
    # SELinux does not let a system unit run a program from the home folder: use a copy in
    # /usr/local/bin.
    install -m 0755 /home/velia/.local/bin/velia-fake-agent /usr/local/bin/velia-fake-agent
    restorecon /usr/local/bin/velia-fake-agent 2>/dev/null || true
    # NetworkNamespacePath puts the unit in the peer's namespace: "ip netns exec" fails in a unit
    # (it cannot mount /sys).
    systemd-run --quiet --unit=velia-fake-agent --property=NetworkNamespacePath="/run/netns/$ns" \
        /usr/local/bin/velia-fake-agent \
        --listen 10.2.0.1:65432 --nat-pmp 10.2.0.1:5351 --tls-sink 198.18.77.2:443 \
        --ca-dir "$dir" --log "$dir/agent.log" "$@"
    for _ in $(seq 1 15); do
        if [ -s "$dir/agent-ca.pem" ] && ip netns exec "$ns" bash -c 'exec 3<>/dev/tcp/10.2.0.1/65432' 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    echo "the fake agent did not start" >&2
    systemctl status --no-pager velia-fake-agent >&2 || true
    return 1
}

agent_down() {
    systemctl stop velia-fake-agent 2>/dev/null || true
    systemctl reset-failed velia-fake-agent 2>/dev/null || true
}

down() {
    agent_down
    ip netns del "$ns" 2>/dev/null || true
    ip link del vpeer-host 2>/dev/null || true
    rm -rf "$dir"
}

case "${1:-}" in
    up) up ;;
    down) down ;;
    agent-up)
        shift
        agent_up "$@"
        ;;
    agent-down) agent_down ;;
    add-client)
        [ -n "${2:-}" ] || { echo "usage: $0 add-client <base64-public-key>" >&2; exit 2; }
        ip netns exec "$ns" wg set wg-peer peer "$2" allowed-ips 10.2.0.2/32,2a07:b944::2:2/128
        ;;
    *)
        echo "usage: $0 up|down|add-client <base64-public-key>|agent-up [options]|agent-down" >&2
        exit 2
        ;;
esac
