#!/usr/bin/env bash
# The uplink fence: defence in depth under the route guards. Runs inside the VM, as root (it re-runs itself
# with sudo). Never outside the test VM.
# Usage: fence.sh up | reset | down | count | dests | status | boot-install | boot-remove
#   up      installs the nft table `inet velia_test_fence` unless it is already there (then it changes nothing and
#           keeps the counter: the boot-time unit may have installed it). Output hook, priority 100: after
#           conntrack and AFTER Velia's chains (priority 0), so the kill switch judges first and the fence counts
#           only what the product let through (a drop of the kill switch is final and never reaches it). On the
#           uplink enp1s0 it lets through only: replies and related packets of flows
#           that came in (the host's ssh), link-local and multicast destinations (ARP is not in this table),
#           broadcast, and the DHCP renewal to the passt gateway 10.100.1.1. Every other packet is logged
#           (kernel journal, prefix "velia-fence", rate limited), COUNTED and DROPPED. Nothing else is touched.
#   reset   removes the table if it is there and installs it again: the counter starts from 0.
#   down    removes the table.
#   boot-install  installs the VM-only systemd unit velia-test-fence-boot.service (a test fixture, guarded by
#           /var/lib/velia-provisioned, ordered Before=network-pre.target) and the copy of this script it runs
#           (/usr/local/bin/velia-test-fence: SELinux does not let a system unit run a program from the home
#           folder). At every boot it installs the same table, so traffic between power-on and the gate's next
#           part is fenced and counted.
#   boot-remove   removes the unit and the copy.
#   count   prints how many packets the fence dropped since `up` (0 when it is not installed).
#   dests   prints "<count> <address>" per destination of the logged drops since `up`.
#   status  prints whether the table is installed.
# A test packet to a VM-external address never reaches passt (and so never the host's network): the fence drops
# it first. The table name does not contain "velia_ks": checks that count Velia tables do not see it.
set -u
if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    exec sudo VELIA_TEST_VM=1 "$0" "$@"
fi

table=velia_test_fence
uplink=enp1s0
since_file=/run/velia-test-fence.since
gateway=10.100.1.1

installed() { nft list table inet "$table" >/dev/null 2>&1; }

up() {
    installed && return 0
    reset
}

reset() {
    installed && nft delete table inet "$table"
    date '+%Y-%m-%d %H:%M:%S' >"$since_file"
    nft -f - <<RULES
table inet $table {
    chain out {
        type filter hook output priority 100; policy accept;
        oifname != "$uplink" accept
        ct state established,related accept
        ip daddr { 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept
        ip6 daddr { fe80::/10, ff00::/8 } accept
        ip daddr $gateway udp sport 68 udp dport 67 accept
        limit rate 10/second burst 20 packets log prefix "velia-fence " level info
        counter drop
    }
}
RULES
}

down() {
    installed && nft delete table inet "$table"
    rm -f "$since_file"
    return 0
}

boot_install() {
    install -m 0755 -o root -g root "$0" /usr/local/bin/velia-test-fence
    cat >/etc/systemd/system/velia-test-fence-boot.service <<'UNIT'
[Unit]
Description=VM test fixture of Velia: the uplink fence before the network (never on a real system)
ConditionPathExists=/var/lib/velia-provisioned
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=VELIA_TEST_VM=1
ExecStart=/usr/local/bin/velia-test-fence up

[Install]
WantedBy=sysinit.target
UNIT
    restorecon /usr/local/bin/velia-test-fence /etc/systemd/system/velia-test-fence-boot.service 2>/dev/null
    systemctl daemon-reload
    systemctl enable velia-test-fence-boot.service >/dev/null 2>&1
}

boot_remove() {
    systemctl disable velia-test-fence-boot.service >/dev/null 2>&1
    rm -f /etc/systemd/system/velia-test-fence-boot.service /usr/local/bin/velia-test-fence
    systemctl daemon-reload
    return 0
}

count() {
    installed || { echo 0; return; }
    nft list chain inet "$table" out | sed -n 's/.*counter packets \([0-9]*\) bytes [0-9]* drop.*/\1/p' | head -n 1
}

dests() {
    local since
    since=$(cat "$since_file" 2>/dev/null) || return 0
    journalctl -k --since "$since" --no-pager -o cat 2>/dev/null | grep 'velia-fence' |
        sed -n 's/.* DST=\([^ ]*\) .*/\1/p' | sort | uniq -c | awk '{print $1, $2}'
}

case "${1:-}" in
    up) up ;;
    reset) reset ;;
    boot-install) boot_install ;;
    boot-remove) boot_remove ;;
    down) down ;;
    count) count ;;
    dests) dests ;;
    status) if installed; then echo "installed"; else echo "absent"; fi ;;
    *)
        echo "usage: $0 up|reset|down|count|dests|status|boot-install|boot-remove" >&2
        exit 2
        ;;
esac
