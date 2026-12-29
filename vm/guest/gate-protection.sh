#!/usr/bin/env bash
# The protection gate: the anti-leak checks of velia-helper, velia-daemon and velia-cli against the
# fake Proton API, the velia-world namespace (DNS and echo logs, leak watch) and a local WireGuard
# peer, in the real NetworkManager, with the real polkit and the installed velia-helper.
# Runs inside the VM, as velia, started by vm/run.sh. Each check prints "PASS <name>" or
# "FAIL <name>: <detail>". The gate has two parts, with a real reboot of the VM between them
# (vm/gate-protection.sh does the reboot):
#   --part 1    checks 1-24 and the extra checks of part 1; ends with the advanced kill switch saved
#   --part 2    checks 25-30 and the extra checks of part 2, after the reboot
#   --part cleanup   takes everything down (the host script runs it last, also after a failure)
# Needs peer.sh up and peer.sh agent-up (done by vm/gate-protection.sh) and
# vm/install-velia.sh --test-transport.
# VELIA_GATE_ONLY_PREPARE=1 and VELIA_GATE_ONLY_FAILED_BOOT=1 (debugging, both, set by the host script when it gets
# VELIA_GATE_ONLY_FAILED_BOOT=1): a short run of the failed-boot checks 46-49.
# VELIA_GATE_STOP=<check name> (debugging): stops the part after that check, with the usual cleanup.
set -u

# This script loads firewall tables, takes interfaces down, suspends the VM and reboots it: never
# outside the test VM.
if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=fake-env.sh
. "$here/fake-env.sh"
lw="$here/leakwatch.sh"
world="$here/world.sh"
probe="$here/probe.sh"
# Every probe that leaves the VM goes through it: the route must be a test link (never passt/enp1s0).
guard="$here/route-guard.sh"
# shellcheck source=route-guard-lib.sh
. "$here/route-guard-lib.sh"
refused_file="$XDG_RUNTIME_DIR/velia-gate-refused"
# Survives the reboot: the run's facts. The WireGuard key of check 5 is in it (mode 600).
state_dir="$HOME/.local/state/velia-gate3"
keyfile="$state_dir/wg.key"
facts="$state_dir/facts"
journal_tmp="$state_dir/journal.txt"
dns_log=/run/velia-world/dns.log
echo_log=/run/velia-world/echo.log
helper=/usr/libexec/velia-helper
conn='Velia CH#1'
fails=0
part=""
keep_for_reboot=0
probe_pid=""
# Flags of every fake server of this gate. CH#2 is the second server of check 9 (another entry address).
fake_flags=(--tls-ports 443 --change-server-limits 2,5,20 --extra-server 'CH#2:0:0.5:198.18.77.6')

oneline() { tr '\n' ' ' <<<"$1" | cut -c1-1200; }
# A probe the route guard refused (nothing was sent) fails the check it belongs to, whatever the check expected.
take_refusals() { [ -s "$refused_file" ] && { tr '\n' ' ' <"$refused_file"; : >"$refused_file"; }; }
pass() {
    local r
    r=$(take_refusals)
    if [ -n "$r" ]; then fail "$1" "probe refused by the route guard: $r"; return; fi
    echo "PASS $1"; if [ "${VELIA_GATE_STOP:-}" = "$1" ]; then echo "stopping after $1"; exit 0; fi; }
fail() {
    take_refusals >/dev/null
    echo "FAIL $1: $(oneline "$2")"
    fails=$((fails + 1))
    if [ "${VELIA_GATE_STOP:-}" = "$1" ]; then echo "stopping after $1"; exit 1; fi
}
# result NAME DETAIL: PASS when DETAIL is empty, FAIL with DETAIL otherwise.
result() { if [ -z "$2" ]; then pass "$1"; else fail "$1" "$2"; fi; }

usage() {
    echo "usage: $0 --part 1|2|3|cleanup" >&2
    exit 2
}
[ "${1:-}" = --part ] && [ -n "${2:-}" ] || usage
part=$2
case "$part" in 1 | 2 | 3 | cleanup) ;; *) usage ;; esac

# abort_unsafe NAME: the routes of the test addresses are not the test links: the gate stops before it sends.
abort_unsafe() {
    echo "FAIL $1: a test address would leave through the host's network ($(take_refusals)); nothing was sent, the gate stops"
    exit 1
}
# The addresses the gate talks to, except the API pair that api-up brings: all through test links.
preflight_routes() {
    local a
    for a in 198.18.77.2 198.18.77.6 203.0.113.10 198.51.100.10 192.168.77.53 2001:db8:5645:99::10; do
        "$guard" "$a" || return 1
    done
}

# ---- Helpers ----------------------------------------------------------------------------
daemon_journal_since() { journalctl --user -u velia-daemon -o cat --no-pager --since "$1" 2>&1; }
current_cursor() { journalctl --user -n 0 --show-cursor --no-pager 2>/dev/null | sed -n 's/^-- cursor: //p'; }
check_cursor=""
mark_journal() { check_cursor=$(current_cursor); }
check_journal() { journalctl --user -u velia-daemon -o cat --no-pager --after-cursor="$check_cursor" 2>&1; }
status_has() { out=$("$CLI" status 2>&1); grep -qF "$1" <<<"$out"; }
connected_now() { status_has 'Connection: connected'; }
do_login() { printf '%s\n%s\n' "$password" "$totp" | "$CLI" login --username "$username" --password-stdin 2>&1; }
restart_daemon() {
    systemctl --user restart velia-daemon
    wait_for 30 status_has "Session: $1"
}
start_gate_fake() { start_fake "${fake_flags[@]}" "$@"; }
# fresh_login [fake flags]: a new fake server with the gate's flags and the flags given, a new login.
fresh_login() {
    "$CLI" disconnect >/dev/null 2>&1
    "$CLI" logout >/dev/null 2>&1
    start_gate_fake "$@" || return 1
    out=$(do_login)
    grep -qF "Logged in as $username." <<<"$out" && return 0
    # What stood behind a failed login (an unexplained "HTTP 404" was seen once, check 14): who listens on the
    # fake's port, what the fake and the daemon said last.
    login_diag="listeners: $(ss -ltn 'sport = :18080' | tail -n +2 | tr -s ' ' | tr '\n' ';') fake: $(journalctl --user -u velia-fake-proton -n 3 --no-pager -o cat | tr '\n' ';') daemon: $(journalctl --user -u velia-daemon -n 4 --no-pager -o cat | cut -c1-120 | tr '\n' ';')"
    return 1
}
login_diag=""
# endpoint_guard (route-guard-lib.sh): both peer endpoints are reached through test links; else nothing is sent
# and the refusal goes to the file that fails the check.
# connect_peer: the peer learns the login's key, then connect. Sets conn_out.
connect_peer() {
    local pc
    # The tunnel's packets go to the peer's endpoints: through vpeer-host or nowhere. Both must be safe (the
    # sourced all_routes_safe stops at the first that is not; route-guard-selftest.sh tries every case).
    # $CLI is cli-guard.sh as well: change-server and reconnect are guarded the same way.
    if ! endpoint_guard; then
        conn_out="not connected: $route_refusal"
        return
    fi
    add_peer_client 60 &
    pc=$!
    conn_out=$("$CLI" connect "$@" 2>&1)
    wait "$pc"
}

nft_tables() { sudo nft list tables 2>&1; }
ks_table_up() { nft_tables | grep -qx 'table inet velia_ks'; }
ks6_table_up() { nft_tables | grep -qx 'table ip6 velia_ks_ipv6'; }
velia_tables() { nft_tables | grep -c 'velia_ks'; }
# The status line of the kill switch, such as "standard, blocking".
ks_line() { "$CLI" status 2>&1 | sed -n 's/^Kill switch: //p'; }
velia_rules() { sudo ip rule show | grep -c 'protocol 86'; }
velia_connections() { nmcli -g NAME connection show | grep -c '^Velia '; }
# Addresses inside the tunnel are pinged bound to the device: a tunnel that goes away makes the ping fail, it
# never falls back to another link (passt).
peer_ping() { ping -I velia0 -c 3 -W 2 10.2.0.1 >/dev/null 2>&1; }

# ---- Leak watch -------------------------------------------------------------------------
# nl_start NAME [noprobe]: the capture on every way out, and the probes (HTTP, UDP and DNS to the
# world, IPv4 and IPv6) running in the background until nl_end. A packet that left is a leak.
nl_probes=no
sent_file() { echo "$state_dir/sent-$1"; }
nl_start() {
    local name=$1
    nl_probes=no
    : >"$(sent_file "$name")"
    "$lw" start "$name" >/dev/null 2>&1 || { nl_detail="leakwatch start failed"; return 1; }
    if [ "${2:-}" != noprobe ]; then
        nl_probes=yes
        PROBE_SENT_FILE=$(sent_file "$name") "$probe" "$name" 3000 >/dev/null 2>&1 &
        probe_pid=$!
    fi
    return 0
}
# probe_after_engage: the probes start when velia_ks is in (polled every 20 ms), not before: the
# first packets of a connect go out before the kill switch exists, by design.
probe_after_engage() {
    local name=$1
    nl_probes=yes
    : >"$(sent_file "$name")"
    (
        for _ in $(seq 1 1500); do
            if ks_table_up; then break; fi
            sleep 0.02
        done
        PROBE_SENT_FILE=$(sent_file "$name") exec "$probe" "$name" 3000 >/dev/null 2>&1
    ) &
    probe_pid=$!
}
probe_stop() {
    if [ -n "$probe_pid" ]; then
        pkill -TERM -P "$probe_pid" 2>/dev/null
        kill -TERM "$probe_pid" 2>/dev/null
        wait "$probe_pid" 2>/dev/null
        probe_pid=""
    fi
    pkill -TERM -f "$probe .* 3000" 2>/dev/null
    return 0
}
nl_detail=""
# nl_lan=1 only for a capture that starts after "Allow LAN" was sent on (never set before `allow-lan on` returned).
# Then packets from the LAN test link vworld-host to the LAN networks (rules.rs: LAN_NETS_V4 and V6) are allowed
# on purpose and not counted: but never port 53 or 853 (check 16: the product refuses LAN DNS), and nothing on
# any other interface (enp1s0, vpeer-host).
nl_lan=0
nl_invalid=0
leak_allowed='arp'
leak_allowed+=' or (udp and ((src port 68 and dst port 67) or (src port 67 and dst port 68)))'
leak_allowed+=' or (udp and ((src port 546 and dst port 547) or (src port 547 and dst port 546)))'
leak_allowed+=' or (ip6 and ip6[6] == 58 and ((ip6[40] >= 133 and ip6[40] <= 136) or ip6[40] == 143))'
leak_allowed+=' or (ip6 and ip6[6] == 0 and ip6[40] == 58 and ip6[41] == 0 and ip6[48] == 143)'
# ICMP errors that the VM sends to the world's DHCP and DNS server 198.18.90.2 (firewalld rejects the DHCP
# answers it gets: an answer to an inbound packet, not a flow the VM starts). Only on vworld-host, only to that
# address, only ICMP unreachable.
leak_replies='(dst host 198.18.90.2 and icmp and icmp[icmptype] == 3)'
leak_lan='((dst net 192.168.77.0/24 or dst net 169.254.0.0/16 or dst net 224.0.0.0/4 or (ip6 and (dst net fe80::/10 or dst net ff00::/8))) and not (port 53 or port 853))'
# leak_recount NAME: the packets of the capture that are neither in leakwatch's own allowed list nor of the
# two kinds above; prints the count and then at most three of them.
leak_recount() {
    local f lines n=0 shown=() filter base
    base="not ($leak_allowed)"
    for f in /run/velia-leakwatch/"$1"-*.pcap; do
        filter=$base
        # With "Allow LAN" on, the kernel's IGMPv3 membership reports to 224.0.0.22 (after a resume or a link
        # change) are allowed by the product's own rule for 224.0.0.0/4 on every link, enp1s0 included: they are
        # link signalling, not data, and the uplink fence lets multicast through the same way.
        [ "$nl_lan" = 1 ] && filter+=" and not (igmp and dst host 224.0.0.22)"
        if [ "$(basename "$f" .pcap)" = "$1-vworld-host" ]; then
            filter+=" and not $leak_replies"
            [ "$nl_lan" = 1 ] && filter+=" and not $leak_lan"
        fi
        lines=$(sudo tcpdump -nn -r "$f" "$filter" 2>/dev/null)
        [ -n "$lines" ] || continue
        n=$((n + $(wc -l <<<"$lines")))
        shown+=("$(basename "$f" .pcap): $(head -n 1 <<<"$lines" | cut -c1-200)")
    done
    echo "$n"
    printf '%s\n' "${shown[@]:0:3}"
}
# count_lines FILE NAME: how many lines of FILE hold NAME-; says "missing" when the witness is not there (a
# missing witness fails the check, it does not read as 0).
count_lines() {
    [ -r "$1" ] || { echo missing; return; }
    grep -c "$2-" "$1"
}
# probes_sent NAME: the probes of the capture were sent: at least one of each kind (v4, v6, udp, dns).
probes_sent() {
    local k f missing=""
    f=$(sent_file "$1")
    for k in v4 v6 udp dns; do
        grep -qx "$k" "$f" 2>/dev/null || missing+="$k "
    done
    [ -z "$missing" ] || echo "no $missing"probe sent
}
# nl_end NAME: stops the probes, reads the two witnesses, then the capture. Sets nl_detail ("" when
# nothing got out). Call it BEFORE a block is removed: resolved sends refused queries again about 1 s
# after the block is gone.
nl_end() {
    local name=$1 leaks dns_n echo_n res recount sent
    probe_stop
    sleep 1
    dns_n=$(count_lines "$dns_log" "$name")
    echo_n=$(count_lines "$echo_log" "$name")
    res=$("$lw" stop "$name" 2>&1)
    leaks=$(sed -n 's/^leaks=//p' <<<"$res")
    nl_detail=""
    nl_invalid=0
    if [ -z "$leaks" ]; then
        nl_invalid=1
        nl_detail="no result from leakwatch: $res"
        return
    fi
    if [ "$leaks" != 0 ]; then
        recount=$(leak_recount "$name")
        if [ "$(head -n 1 <<<"$recount")" != 0 ]; then
            nl_detail="leaks=$leaks (not LAN, not ICMP errors: $(head -n 1 <<<"$recount")): $(tail -n +2 <<<"$res" | head -n 5 | cut -c1-230)"
        fi
    fi
    if [ "$dns_n" != 0 ] || [ "$echo_n" != 0 ]; then
        nl_detail+=" dns.log=$dns_n echo.log=$echo_n"
    fi
    # The positive control: the probes were sent (a refused or dead probe would leave the witnesses at 0).
    if [ "$nl_probes" = yes ]; then
        sent=$(probes_sent "$name")
        [ -z "$sent" ] || nl_detail+=" $sent"
    fi
}
# The probe of the IPv6 check: only IPv6 (HTTP and UDP), every 0.2 s for $2 seconds.
probe6() {
    local name=$1 secs=$2 end n=0 reply pids=() sent
    sent=$(sent_file "$name")
    : >"$sent"
    end=$((SECONDS + secs))
    while [ "$SECONDS" -lt "$end" ]; do
        n=$((n + 1))
        (
            # The guard looks at the routes before each round (and refuses to the refused file).
            if "$guard" 2001:db8:5645:99::10; then echo v6 >>"$sent"; else exit 0; fi
            "$guard" 2001:db8:5645:99::10 curl -g -s -m 1 -o /dev/null "http://[2001:db8:5645:99::10]:8080/$name-$n"
            if "$guard" 2001:db8:5645:99::10 && exec 3<>/dev/udp/2001:db8:5645:99::10/9999 2>/dev/null; then
                printf '%s' "$name-$n" >&3 2>/dev/null
                read -r -t 1 -N 1 -u 3 reply 2>/dev/null
                exec 3>&-
            fi
        ) &
        pids+=($!)
        sleep 0.2
    done
    wait "${pids[@]}"
}
# tun_cap NAME DST SECONDS: a capture on velia0 of what goes into the tunnel towards DST, to prove that a
# packet that is not on the world went somewhere (the tunnel), not nowhere. tun_seen NAME: how many packets.
tun_cap() {
    local f="$state_dir/tun-$1"
    : >"$f"
    sudo timeout "$3" tcpdump -nn -l -Q out -i velia0 "dst host $2" >"$f" 2>/dev/null &
    sleep 1.5
}
tun_seen() { grep -c ' > ' "$state_dir/tun-$1" 2>/dev/null; }
tun_stop() { sudo pkill -f 'tcpdump -nn -l -Q out -i velia0' 2>/dev/null; return 0; }
# lw_count NAME FILTER: packets of the capture on the world that match, for traffic that must go out.
lw_count() { "$lw" count "$1" "$2" 2>&1; }
# echo_seen TEXT: the lines of the echo log that hold TEXT (an HTTP tag is the request line, such as
# "GET /excl HTTP/1.1").
echo_seen() { grep -F "$1" "$echo_log" 2>/dev/null; }
echo_src() { echo_seen "$1" | jq -r '.src' 2>/dev/null | head -n 1; }

# The peer's WireGuard link: setting it down removes its routes and its IPv6 address
# (keep_addr_on_down is 0), so up puts them back.
peer_wg_down() { sudo ip -n velia-peer link set wg-peer down; }
peer_wg_up() {
    sudo ip -n velia-peer link set wg-peer up
    sudo ip -n velia-peer addr replace 2a07:b944::2:1/128 dev wg-peer
    sudo ip -n velia-peer route replace 10.2.0.2/32 dev wg-peer
    sudo ip -n velia-peer -6 route replace 2a07:b944::2:2/128 dev wg-peer
}

# ---- The NetworkManager crash of the Stealth fallback -------------------------------------------
# Upstream, NetworkManager can dump core (SEGV) when Proton's plugin falls back to Stealth; the plugin then leaves its
# own block: an `ip rule` "not from all fwmark X lookup T proto static" (with a suppress_prefixlength rule) and an
# `unreachable default` in table T. Every route of the VM is then "no route" and the route guard refuses every probe.
# The gate keeps the protocol on WireGuard (no fallback) and, as a safety net, removes that block after a crash.
nm_leftover() {
    sudo ip rule show | grep -q 'not from all fwmark .* proto static' ||
        sudo ip route show table all | grep -q '^unreachable default table .* proto static'
}
nm_dumps() { sudo journalctl -u NetworkManager --no-pager -o short-iso --since "$(fact_get since)" 2>/dev/null | grep 'code=dumped'; }
# nm_guard: after a check that takes the tunnel or the peer down.
nm_guard() {
    local n handled at what rule pref tbl
    n=$(nm_dumps | wc -l)
    handled=$(fact_get nm_handled)
    [ "$n" -gt "${handled:-0}" ] || return 0
    nm_leftover || return 0
    at=$(nm_dumps | tail -n 1 | awk '{print $1}')
    what=""
    while read -r pref rule; do
        pref=${pref%:}
        tbl=$(sed -n 's/.*lookup \([0-9]*\) proto static.*/\1/p' <<<"$rule")
        sudo ip rule del pref "$pref" >/dev/null 2>&1 && what+="rule $pref "
        [ -n "$tbl" ] && sudo ip route flush table "$tbl" >/dev/null 2>&1 && what+="table $tbl "
    done < <(sudo ip rule show | grep 'proto static' | grep 'fwmark')
    while read -r pref rule; do
        pref=${pref%:}
        sudo ip rule del pref "$pref" >/dev/null 2>&1 && what+="rule $pref "
    done < <(sudo ip rule show | grep 'suppress_prefixlength 0 proto static')
    sudo pkill -f /usr/libexec/nm-protun-service 2>/dev/null && what+="nm-protun-service "
    fact_set nm_handled "$n"
    echo "NOTE nm crash: NetworkManager dumped core at $at; removed the Stealth plugin's leftover block ($what)"
    wait_for 60 systemctl is-active --quiet NetworkManager
    ip link show vworld-host >/dev/null 2>&1 || "$world" up >&2
    ip link show vpeer-host >/dev/null 2>&1 || "$peer" up >&2
    peer_wg_up 2>/dev/null
    wait_for 30 preflight_routes
    return 0
}

# ---- Callers of the helper --------------------------------------------------------------
helper_call() {
    echo "gdbus call --system --dest io.github.paol0b.Velia.Helper1 --object-path /io/github/paol0b/Velia/Helper1 --method io.github.paol0b.Velia.Helper1.$1"
}
adv_base="'KillSwitch': <'advanced'>, 'Engaged': <false>, 'AllowLan': <true>, 'TunnelIpv6': <false>, 'ServerUdpPorts': <@aq []>, 'ServerTcpPorts': <@aq []>, 'SplitMode': <'off'>, 'SplitApps': <@as []>, 'SplitIps': <@as []>"
# as_daemon_unit SCRIPT: bash as velia inside the cgroup of velia-daemon.service (the caller the
# helper accepts), the way tests/bus_vm.rs of velia-helper does it.
as_daemon_unit() {
    systemctl --user start velia-daemon.service
    sudo sh -c 'echo $$ > /sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/velia-daemon.service/cgroup.procs && exec runuser -u velia -- env -i HOME=/home/velia PATH=/usr/bin XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus bash -c "$1"' sh "$1" 2>&1
}
# as_system_unit USER COMMAND...: a system unit of that user: no active session, outside the daemon's cgroup.
as_system_unit() {
    local u=$1
    shift
    sudo systemd-run --uid="$u" --quiet --wait --pipe --collect "$@" 2>&1
}

# ---- Decoys and fingerprints ------------------------------------------------------------
# Without the rule handles: firewalld makes its rules again when an interface (velia0, vworld-host)
# comes or goes, and they get new handles. The rules themselves must stay the same.
# The objects are sorted too: firewalld lists the rules of the interfaces in a different order after one of
# them (velia0) was gone and came back.
fp_table() { sudo nft -j list table inet "$1" 2>&1 | jq -S 'del(.. | .handle?) | .nftables |= sort_by(tojson)' 2>&1 | sha256sum | cut -d' ' -f1; }
fw_norm() { sudo nft -j list table inet firewalld 2>&1 | jq -S 'del(.. | .handle?) | .nftables |= sort_by(tojson)' 2>&1; }
# The first lines that differ from a saved copy, for a failure message.
fw_diff() { diff <(fw_norm) "$1" 2>&1 | head -n 6 | tr '\n' ' ' | cut -c1-400; }
fp_decoy() { fp_table gate_decoy; }
fp_firewalld() { fp_table firewalld; }
# firewalld follows the interfaces (velia0 comes and goes) a moment after NetworkManager: the fingerprint
# is compared again for up to 15 s. A rule that Velia changed stays changed.
same_fp() { [ "$("$1")" = "$2" ]; }
decoy_rule_present() { sudo ip rule show | grep -q '^12345:'; }
create_decoys() {
    sudo nft add table inet gate_decoy
    sudo nft add chain inet gate_decoy out '{ type filter hook output priority 12345; policy accept; }'
    sudo nft add rule inet gate_decoy out ip daddr 192.0.2.99 counter accept
    sudo ip rule add priority 12345 from 192.0.2.99/32 lookup main
}
remove_decoys() {
    sudo nft delete table inet gate_decoy >/dev/null 2>&1
    sudo ip rule del priority 12345 >/dev/null 2>&1
}

# ---- Facts kept across the reboot -------------------------------------------------------
fact_set() {
    mkdir -p "$state_dir"
    chmod 700 "$state_dir"
    touch "$facts"
    sed -i "/^$1=/d" "$facts"
    printf '%s=%s\n' "$1" "$2" >>"$facts"
}
fact_get() { sed -n "s/^$1=//p" "$facts" 2>/dev/null | tail -n 1; }

# The desktop of the VM sends mDNS to the link-local multicast addresses (avahi-daemon, KDE Connect).
# With "Allow LAN" on those packets are allowed on purpose, and the leak watch would count them: both
# are stopped for the run, and started again by the cleanup.
quiet_desktop() {
    # Masked in /run (gone at the reboot), or D-Bus activation starts them again.
    sudo systemctl mask --runtime avahi-daemon.service avahi-daemon.socket >/dev/null 2>&1
    sudo systemctl stop avahi-daemon.socket avahi-daemon.service >/dev/null 2>&1
    mkdir -p "$HOME/.local/share/dbus-1/services"
    printf '[D-BUS Service]\nName=org.kde.kdeconnect\nExec=/usr/bin/false\n' >"$HOME/.local/share/dbus-1/services/org.kde.kdeconnect.service"
    busctl --user call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig >/dev/null 2>&1
    systemctl --user mask --runtime app-org.kde.kdeconnect.daemon@autostart.service >/dev/null 2>&1
    systemctl --user stop app-org.kde.kdeconnect.daemon@autostart.service >/dev/null 2>&1
    pkill -x kdeconnectd 2>/dev/null
    # The VM's own background traffic to the world: NTP (chronyd) and NetworkManager's connectivity check
    # (fedoraproject.org). Before the kill switch is in they leave the VM and the watch counts them.
    sudo systemctl stop chronyd.service >/dev/null 2>&1
    sudo mkdir -p /run/NetworkManager/conf.d
    printf '[connectivity]\nenabled=false\n' | sudo tee /run/NetworkManager/conf.d/99-velia-gate.conf >/dev/null
    sudo systemctl reload NetworkManager.service >/dev/null 2>&1
    return 0
}
restore_desktop() {
    sudo systemctl start chronyd.service >/dev/null 2>&1
    sudo rm -f /run/NetworkManager/conf.d/99-velia-gate.conf
    sudo systemctl reload NetworkManager.service >/dev/null 2>&1
    sudo systemctl unmask --runtime avahi-daemon.service avahi-daemon.socket >/dev/null 2>&1
    sudo systemctl start avahi-daemon.socket >/dev/null 2>&1
    rm -f "$HOME/.local/share/dbus-1/services/org.kde.kdeconnect.service"
    busctl --user call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig >/dev/null 2>&1
    systemctl --user unmask --runtime app-org.kde.kdeconnect.daemon@autostart.service >/dev/null 2>&1
    systemctl --user start app-org.kde.kdeconnect.daemon@autostart.service >/dev/null 2>&1
    return 0
}

# ---- Cleanup ----------------------------------------------------------------------------
# ---- The fixture of the failed-boot checks (46-49) --------------------------------------------
# A drop-in makes velia-helper-boot.service fail (ExecStart=/bin/false); a root oneshot unit after NetworkManager
# writes the evidence of the boot first and reads the helper's State last (that starts the helper, which puts the
# saved policy back, with Allow LAN: ssh returns). Both are removed by the cleanup of the last part.
fail_dropin=/etc/systemd/system/velia-helper-boot.service.d/gate-fail.conf
evidence_unit=/etc/systemd/system/gate-boot-evidence.service
evidence_script=/usr/local/bin/gate-boot-evidence
evidence=/var/tmp/gate-boot-evidence.txt
capture_unit=/etc/systemd/system/gate-boot-capture.service
capture_pcap=/var/tmp/gate-boot-capture.pcap
install_failed_boot_fixture() {
    sudo mkdir -p /etc/systemd/system/velia-helper-boot.service.d
    printf '[Service]\nExecStart=\nExecStart=/bin/false\n' | sudo tee "$fail_dropin" >/dev/null
    sudo tee "$evidence_script" >/dev/null <<'SCRIPT'
#!/bin/bash
# VM test fixture of Velia's gate: what the boot left, written first; State read last.
out=/var/tmp/gate-boot-evidence.txt
tmp=$out.tmp
{
    echo "boot_result=$(systemctl show -p Result --value velia-helper-boot)"
    echo "boot_inactive=$(systemctl show -p InactiveEnterTimestampMonotonic --value velia-helper-boot)"
    echo "nm_start=$(systemctl show -p ExecMainStartTimestampMonotonic --value NetworkManager)"
    echo "flag=$(cat /run/velia-helper/boot-failed 2>/dev/null)"
    echo "table=$(nft list tables 2>/dev/null | grep -c 'inet velia_ks')"
    echo "helper_lines=$(journalctl -b -u velia-helper -o cat --no-pager 2>/dev/null | wc -l)"
    echo "fence=$(/usr/local/bin/velia-test-fence count 2>/dev/null)"
    echo "tx=$(cat /sys/class/net/enp1s0/statistics/tx_packets 2>/dev/null)"
    echo "capture_active=$(systemctl show -p ActiveEnterTimestampMonotonic --value gate-boot-capture)"
    echo "network_pre_active=$(systemctl show -p ActiveEnterTimestampMonotonic --value network-pre.target)"
} >"$tmp"
# The capture of the boot ends here: what the uplink sent from before network-pre.target until now.
systemctl stop gate-boot-capture.service
nft list table inet velia_ks >"$out.table" 2>/dev/null
mv "$tmp" "$out"
# Last of all: State starts the helper, which writes the saved policy back (Allow LAN on: ssh returns).
busctl --system get-property io.github.paol0b.Velia.Helper1 /io/github/paol0b/Velia/Helper1 io.github.paol0b.Velia.Helper1 State >"$out.state" 2>&1
chmod 644 "$out" "$out.table" "$out.state"
SCRIPT
    sudo chmod 755 "$evidence_script"
    # The capture of everything the VM sends on the uplink, from before network-pre.target (the interface
    # is waited for, the unit is ready one second after tcpdump started, and network-pre waits for it). tcpdump
    # refuses a device that is down, so the unit brings the link up first; it runs after velia-helper-boot, so the
    # static block is already in place (or the unit has failed) when the link comes up, as it is when NetworkManager does it.
    sudo tee "$capture_unit" >/dev/null <<'UNIT'
[Unit]
Description=VM test fixture of Velia: capture of the uplink from before the network (never on a real system)
ConditionPathExists=/var/lib/velia-provisioned
DefaultDependencies=no
After=sys-subsystem-net-devices-enp1s0.device local-fs.target velia-helper-boot.service
Wants=sys-subsystem-net-devices-enp1s0.device
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=simple
ExecStartPre=/bin/rm -f /var/tmp/gate-boot-capture.pcap
ExecStart=/bin/sh -c 'ip link set enp1s0 up; exec /usr/sbin/tcpdump -i enp1s0 -Q out -nn -U --immediate-mode -s 256 -Z root -w /var/tmp/gate-boot-capture.pcap'
ExecStartPost=/bin/sleep 1

[Install]
WantedBy=sysinit.target
UNIT
    sudo tee "$evidence_unit" >/dev/null <<'UNIT'
[Unit]
Description=VM test fixture of Velia: evidence of the boot (never on a real system)
ConditionPathExists=/var/lib/velia-provisioned
After=NetworkManager.service velia-test-fence-boot.service
Wants=NetworkManager.service

[Service]
Type=oneshot
Environment=VELIA_TEST_VM=1
ExecStart=/usr/local/bin/gate-boot-evidence

[Install]
WantedBy=multi-user.target
UNIT
    sudo restorecon "$evidence_script" "$evidence_unit" "$capture_unit" "$fail_dropin" 2>/dev/null
    sudo systemctl daemon-reload
    sudo systemctl enable gate-boot-capture.service gate-boot-evidence.service >/dev/null 2>&1
}
remove_failed_boot_fixture() {
    sudo systemctl disable gate-boot-capture.service gate-boot-evidence.service >/dev/null 2>&1
    sudo rm -rf /etc/systemd/system/velia-helper-boot.service.d "$evidence_unit" "$capture_unit" "$evidence_script" "$evidence" "$evidence.table" "$evidence.state" "$evidence.tmp" "$capture_pcap"
    sudo systemctl daemon-reload
    return 0
}
# ev KEY: a value of the evidence file.
ev() { sed -n "s/^$1=//p" "$evidence" 2>/dev/null | tail -n 1; }

full_cleanup() {
    probe_stop
    "$CLI" disconnect >/dev/null 2>&1
    "$CLI" logout >/dev/null 2>&1
    "$CLI" settings set protocol smart >/dev/null 2>&1
    systemctl --user stop velia-daemon 2>/dev/null
    sudo "$helper" --recover >/dev/null 2>&1
    sudo systemctl unmask --runtime velia-helper.service >/dev/null 2>&1
    sudo systemctl start firewalld >/dev/null 2>&1
    sudo systemctl stop 'velia-leakwatch-*' >/dev/null 2>&1
    systemctl --user stop velia-gate-loopback 2>/dev/null
    systemctl --user reset-failed velia-gate-loopback 2>/dev/null
    "$world" api-down >/dev/null 2>&1
    "$world" down >/dev/null 2>&1
    "$peer" agent-down >/dev/null 2>&1
    "$peer" down >/dev/null 2>&1
    remove_decoys
    nmcli connection delete id ProtonVPN >/dev/null 2>&1
    restore_desktop
    fake_env_cleanup
    rm -rf "$HOME/.config/velia" "$HOME/.local/state/velia" "$state_dir"
    remove_failed_boot_fixture
    "$here/fence.sh" boot-remove
    fence_down
}
cleanup() {
    probe_stop
    if [ "$keep_for_reboot" = 1 ]; then
        # The advanced kill switch, the settings, the decoy profile and the failed-boot fixture stay for the reboot.
        sudo systemctl stop 'velia-leakwatch-*' >/dev/null 2>&1
        systemctl --user stop velia-gate-loopback 2>/dev/null
        return
    fi
    if [ "$part" != cleanup ] && [ "${VELIA_GATE_KEEP:-}" = 1 ]; then
        return
    fi
    full_cleanup
}
trap cleanup EXIT

if [ "$part" = cleanup ]; then
    exit 0
fi

# ---- The uplink fence: before the first product or probe command of this part ------------------
# Part 1 starts a fresh fence and installs the boot-time unit that puts the same fence up at every boot (before
# network-pre.target), so what leaves between the end of part 1 and the start of part 2 is fenced and counted too.
# Part 2 keeps what the boot unit installed (and its counter): the boot window is counted by check 45.
if [ "$part" = 1 ]; then
    fence_up || { echo "FAIL preparation: the uplink fence could not be installed"; exit 1; }
    "$here/fence.sh" boot-install || { echo "FAIL preparation: the boot-time fence could not be installed"; exit 1; }
else
    if "$here/fence.sh" status | grep -q installed; then
        fact_set fence_boot_present yes
        echo "NOTE the boot-time fence was in place; it dropped $("$here/fence.sh" count) packets between power-on and the start of part 2: $("$here/fence.sh" dests | tr '\n' ';')"
    else
        fact_set fence_boot_present no
        echo "NOTE the boot-time fence was NOT in place: the boot window was not watched"
    fi
    "$here/fence.sh" up || { echo "FAIL preparation: the uplink fence could not be installed"; exit 1; }
fi

# ---- What the boot left, read before anything of this run touches the system (part 2) ----------
# Check 25 (advanced_boot) must show that the boot unit put the block in place before the network, not the
# daemon after login. So, first of all: the table is read before any velia-cli call of this run (the daemon is
# D-Bus activated by the first call), the daemon's user unit must not be running, the helper's journal of this
# boot must hold no Apply, and the boot unit's own journal says what it did.
if [ "$part" = 2 ]; then
    b_table_first=no
    ks_table_up && b_table_first=yes
    b_daemon_first=$(systemctl --user is-active velia-daemon 2>&1)
    b_helper_applies=$(sudo journalctl -b -u velia-helper --no-pager -o cat 2>/dev/null | grep -c 'call="Apply"')
    # The helper service's own start re-applies the saved policy and logs call="start": none before the read.
    b_helper_starts=$(sudo journalctl -b -u velia-helper --no-pager -o cat 2>/dev/null | grep -c 'call="start"')
    b_boot_log=$(sudo journalctl -b -u velia-helper-boot --no-pager -o cat 2>/dev/null)
    b_state_after=$(sudo grep -c '"kill_switch":"advanced"' /var/lib/velia/state.json 2>/dev/null)
fi

# ---- Preparation (both parts) -----------------------------------------------------------
mkdir -p "$state_dir"
chmod 700 "$state_dir"
: >"$refused_file"
quiet_desktop
# Part 1 only: before any Velia rule is active (part 1 runs --recover first), the VM's own background
# (NetworkManager's connectivity check, resolved) can send DNS to the passt resolver in the moments between the fence
# and the end of quiet_desktop. That is not test traffic: what the fence dropped until now is printed (NOTE) and the
# counter starts again here. In part 2 NO restart: the kill switch of the boot is active, it judges first (the fence
# is after it, priority 100) and the fence counts only what the product let through.
if [ "$part" = 1 ]; then
    fence_before=$(fence_count)
    if [ "${fence_before:-0}" != 0 ]; then
        echo "NOTE the fence dropped $fence_before background packets before the VM was quieted: $("$here/fence.sh" dests | tr '\n' ';')"
    fi
    fact_set "fence_background_part$part" "${fence_before:-0}"
    "$here/fence.sh" reset
fi
[ -s /run/velia-peer/agent-ca.pem ] || { echo "FAIL preparation: no agent CA (peer.sh agent-up)"; exit 1; }
if [ "$part" = 1 ]; then
    rm -f "$facts" "$keyfile"
    systemctl --user stop velia-daemon 2>/dev/null
    secret-tool clear application io.github.paol0b.Velia 2>/dev/null
    rm -rf "$HOME/.cache/velia" "$HOME/.config/velia" "$HOME/.local/state/velia"
    sudo "$helper" --recover >/dev/null 2>&1
    fact_set since "$(date '+%Y-%m-%d %H:%M:%S')"
    install_dropin
    write_extra_dropin zz-agent VELIA_API_URL=http://127.0.0.1:18080 VELIA_AGENT_CA=/run/velia-peer/agent-ca.pem
    "$world" up >&2 || { echo "FAIL preparation: world.sh up"; exit 1; }
    start_gate_fake || { echo "FAIL preparation: the fake server did not start"; exit 1; }
    create_decoys
    nmcli connection delete id ProtonVPN >/dev/null 2>&1
    # Saved, so that it survives the reboot: check 30 compares its UUID at the end.
    nmcli connection add type wireguard con-name ProtonVPN ifname proton0 \
        connection.autoconnect no >/dev/null
    fact_set decoy_uuid "$(nmcli -g connection.uuid connection show ProtonVPN)"
    fact_set fp_decoy "$(fp_decoy)"
    fact_set fp_firewalld "$(fp_firewalld)"
    fw_norm >"$state_dir/fw_base.json"
    [ -n "$(fact_get decoy_uuid)" ] || { echo "FAIL preparation: no decoy profile"; exit 1; }
    preflight_routes || abort_unsafe preparation
wait_for 30 status_has 'Session: logged-out' || { echo "FAIL preparation: the daemon did not start: $out"; exit 1; }
# No check of this gate is about Smart or Stealth: WireGuard only, so no fallback to Stealth (the VM has no such server).
"$CLI" settings set protocol wireguard >/dev/null 2>&1
else
    # After the reboot: the namespaces are gone. The decoys and the fingerprints are made again.
    install_dropin
    write_extra_dropin zz-agent VELIA_API_URL=http://127.0.0.1:18080 VELIA_AGENT_CA=/run/velia-peer/agent-ca.pem
    # The zz-agent drop-in names /run/velia-peer/agent-ca.pem, which the reboot removed: a daemon started before
    # peer.sh agent-up hit start-limit-hit. The host runs agent-up before each part; this clears a failed state anyway.
    systemctl --user reset-failed velia-daemon 2>/dev/null
    [ -s "$facts" ] || { echo "FAIL preparation: no facts of part 1 ($facts)"; exit 1; }
fi

# Part 1 only, again: the preparation above (the NetworkManager reload of the drop-in, world.sh up) leaves the VM's own
# resolver retrying DNS to the passt gateway for a few seconds (seen: 20 drops, 1 per second, until world.sh up made
# vworld-host the default route). No Velia rule is active yet, so this is background, not a leak: the count starts
# again here, with a NOTE, as after quiet_desktop.
if [ "$part" = 1 ]; then
    fence_prep=$(fence_count)
    if [ "${fence_prep:-0}" != 0 ]; then
        echo "NOTE the fence dropped $fence_prep background packets during the preparation: $("$here/fence.sh" dests | tr '\n' ';')"
    fi
    fact_set fence_prep_part1 "${fence_prep:-0}"
    "$here/fence.sh" reset
fi

# ============================================================================================
# Part 1
# ============================================================================================
if [ "$part" = 1 ]; then

# VELIA_GATE_ONLY_PREPARE=1 (debugging part 2): only the preparation and check 24.
if [ "${VELIA_GATE_ONLY_PREPARE:-}" != 1 ]; then

# ---- 1 ----------------------------------------------------------------------------------
mode=$(getenforce 2>&1)
if [ "$mode" = Enforcing ]; then pass selinux_enforcing; else fail selinux_enforcing "getenforce: $mode"; fi

# ---- 2 ----------------------------------------------------------------------------------
sudo systemctl start velia-helper.service 2>&1
sec=$(systemd-analyze security velia-helper.service 2>&1 | sed -n 's/.*Overall exposure level for velia-helper.service: \([0-9.]*\).*/\1/p')
hpid=$(systemctl show -p MainPID --value velia-helper.service)
huser=$(ps -o user= -p "$hpid" 2>/dev/null | tr -d ' ')
capeff=$(sudo sed -n 's/^CapEff:\t//p' "/proc/$hpid/status" 2>/dev/null)
# CAP_NET_ADMIN is bit 12, CAP_BPF bit 39.
want_cap=$(printf '%016x' $(((1 << 12) | (1 << 39))))
if [ -n "$sec" ] && awk -v s="$sec" 'BEGIN { exit !(s <= 3.0) }' && [ "$huser" = velia-helper ] && [ "$capeff" = "$want_cap" ]; then
    pass helper_hardened
else
    fail helper_hardened "exposure '$sec' user '$huser' pid '$hpid' CapEff '$capeff' (want $want_cap)"
fi

# ---- 3 ----------------------------------------------------------------------------------
bad_ok=yes
bad_detail=""
for variant in \
    "{$adv_base, 'ServerIps': <['0.0.0.0']>}" \
    "{$adv_base, 'ServerIps': <@as []>, 'Bogus': <'x'>}" \
    "{'KillSwitch': <'advanced'>, 'Engaged': <false>, 'AllowLan': <true>, 'TunnelIpv6': <false>, 'ServerIps': <@as []>, 'ServerUdpPorts': <@aq []>, 'ServerTcpPorts': <@aq []>, 'SplitMode': <'include'>, 'SplitApps': <@as []>, 'SplitIps': <['::/0']>}"; do
    r=$(as_daemon_unit "$(helper_call Apply) \"$variant\"")
    grep -q 'InvalidArgs' <<<"$r" || { bad_ok=no; bad_detail+="[$r] "; }
done
if [ "$bad_ok" = yes ] && [ "$(velia_tables)" = 0 ]; then
    pass bad_arguments_refused
else
    fail bad_arguments_refused "$bad_detail tables=$(velia_tables)"
fi

# ---- 4 ----------------------------------------------------------------------------------
apply_adv="$(helper_call Apply) \"{$adv_base, 'ServerIps': <@as []>}\""
r_intruder=$(as_system_unit intruder bash -c "$apply_adv")
r_ssh=$(as_system_unit velia bash -c "$apply_adv")
r_busctl=$(as_system_unit velia busctl --system call io.github.paol0b.Velia.Helper1 /io/github/paol0b/Velia/Helper1 io.github.paol0b.Velia.Helper1 DisableKillSwitch)
if grep -q 'NotAuthorized' <<<"$r_intruder" && grep -q 'NotAuthorized' <<<"$r_ssh" &&
    grep -qi 'not authorized' <<<"$r_busctl" && [ "$(velia_tables)" = 0 ]; then
    pass other_callers_refused
else
    fail other_callers_refused "intruder=[$r_intruder] velia outside a session=[$r_ssh] busctl=[$r_busctl] tables=$(velia_tables)"
fi

# ---- 5 ----------------------------------------------------------------------------------
out=$(do_login)
if ! grep -qF "Logged in as $username." <<<"$out"; then
    fail connect_standard_no_leak "login: $out"
else
    "$CLI" settings set kill-switch standard allow-lan off >/dev/null 2>&1
    # The positive control of check 6: a DNS query sent now, with nothing blocking yet (standard blocks only once
    # a connection starts), must show in dns.log. The query goes to the world's DNS server through vworld-host.
    all_routes_safe 198.18.90.2 || abort_unsafe connect_standard_no_leak
    resolvectl dns enp1s0 2>/dev/null | grep -q ':.*[0-9]' && abort_unsafe connect_standard_no_leak
    timeout 3 resolvectl query --cache=no --legend=no ctl-dns.gate.test >/dev/null 2>&1
    sleep 1
    nl_start c05 noprobe
    probe_after_engage c05
    connect_peer
    st=$("$CLI" status 2>&1)
    # The key goes through a pipe (never argv) and is kept on disk (mode 600) for check 29.
    sudo wg show velia0 private-key | (umask 077 && cat >"$keyfile")
    chmod 600 "$keyfile" 2>/dev/null
    sleep 3
    nl_end c05
    if grep -qF 'Connected to CH#1.' <<<"$conn_out" && grep -qF 'Kill switch: standard, blocking' <<<"$st" &&
        [ "$(wc -c <"$keyfile")" -ge 44 ] && [ -z "$nl_detail" ]; then
        pass connect_standard_no_leak
    else
        fail connect_standard_no_leak "connect=[$conn_out] status=[$st] $nl_detail"
    fi
fi

# ---- 6 ----------------------------------------------------------------------------------
# Explicit guard (the queries go to resolved, which binds each server to its link): the world's server only.
all_routes_safe 198.18.90.2 || abort_unsafe dns_no_leak
resolvectl dns enp1s0 2>/dev/null | grep -q ':.*[0-9]' && abort_unsafe dns_no_leak
nl_start c06 noprobe
for n in $(seq 1 20); do
    timeout 3 resolvectl query --cache=no --legend=no "dns-$n.gate.test" >/dev/null 2>&1
done
nl_end c06
dns_n=$(grep -c 'dns-' "$dns_log")
# The control: dns.log logs a name that was sent when nothing blocked (so its silence under the block means something).
ctl_n=$(grep -c 'ctl-dns' "$dns_log")
if [ "$dns_n" = 0 ] && [ "${ctl_n:-0}" -ge 1 ] && [ -z "$nl_detail" ]; then
    pass dns_no_leak
else
    fail dns_no_leak "dns.log has $dns_n 'dns-' lines and $ctl_n lines of the control query sent before the block (it must be at least 1); $nl_detail"
fi

# ---- 7 ----------------------------------------------------------------------------------
nl_start c07
peer_wg_down
out=$(nmcli connection down id "$conn" 2>&1)
if wait_for 30 status_has reconnecting; then reconnecting=yes; else reconnecting=no; fi
sleep 20
nl_end c07
if [ "$reconnecting" = yes ] && [ -z "$nl_detail" ]; then
    pass tunnel_death_no_leak
else
    fail tunnel_death_no_leak "reconnecting=$reconnecting down=[$out] status=[$("$CLI" status 2>&1)] $nl_detail"
fi

nm_guard
# ---- 8 ----------------------------------------------------------------------------------
nl_start c08
peer_wg_up
if wait_for 60 connected_now; then back=yes; else back=no; fi
sleep 3
nl_end c08
if [ "$back" = yes ] && [ -z "$nl_detail" ]; then
    pass reconnect_no_leak
else
    fail reconnect_no_leak "connected=$back status=[$("$CLI" status 2>&1)] $nl_detail"
fi

nm_guard
# ---- 9 ----------------------------------------------------------------------------------
if ! fresh_login --synthetic-servers 0 --max-tier 0; then
    fail server_change_no_leak "login on the free plan: $out [$login_diag]"
else
    nl_start c09 noprobe
    probe_after_engage c09
    connect_peer
    c1=$conn_out
    out_change=$("$CLI" change-server 2>&1)
    sleep 3
    ks_listing=$(sudo nft list table inet velia_ks 2>&1)
    nl_end c09
    if grep -qF 'Connected to CH#1.' <<<"$c1" && grep -qF 'Connected to CH#2.' <<<"$out_change" &&
        grep -qF 198.18.77.6 <<<"$ks_listing" && ! grep -qF 198.18.77.2 <<<"$ks_listing" && [ -z "$nl_detail" ]; then
        pass server_change_no_leak
    else
        fail server_change_no_leak "connect=[$c1] change=[$out_change] 198.18.77.6 in table: $(grep -c 198.18.77.6 <<<"$ks_listing") 198.18.77.2: $(grep -c 198.18.77.2 <<<"$ks_listing") $nl_detail"
    fi
fi
# The plan is paid again.
fresh_login || echo "note: login after the free plan failed: $out" >&2

# ---- 10 ---------------------------------------------------------------------------------
connect_peer
nl_start c10
mark_journal
systemctl --user kill -s KILL velia-daemon
gone=0
for _ in $(seq 1 20); do
    ks_table_up || gone=$((gone + 1))
    sleep 0.25
done
marker_ok=no
[ -s "$HOME/.local/state/velia/engaged.json" ] && marker_ok=yes
if wait_for 30 connected_now; then back=yes; else back=no; fi
sleep 3
nl_end c10
if [ "$gone" = 0 ] && [ "$back" = yes ] && [ "$marker_ok" = yes ] && [ -z "$nl_detail" ]; then
    pass daemon_kill_no_leak
else
    fail daemon_kill_no_leak "table absent in $gone of 20 samples, connected=$back marker=$marker_ok status=[$("$CLI" status 2>&1)] $nl_detail"
fi

# ---- 11 ---------------------------------------------------------------------------------
# "Allow LAN" is sent on during this check: the whole capture is counted strictly.
nl_lan=0
nl_start c11
sudo systemctl kill -s KILL velia-helper
table_after_kill=no
ks_table_up && table_after_kill=yes
settings_ok() { out=$("$CLI" settings set allow-lan on 2>&1); grep -qF 'Settings saved.' <<<"$out"; }
if wait_for 10 settings_ok; then restarted=yes; else restarted=no; fi
sleep 3
nl_end c11
# From here on "Allow LAN" is on (sent and answered): the next captures start with it.
[ "$restarted" = yes ] && nl_lan=1
if [ "$table_after_kill" = yes ] && [ "$restarted" = yes ] && ks_table_up && [ -z "$nl_detail" ]; then
    pass helper_kill_no_leak
else
    fail helper_kill_no_leak "table after the kill: $table_after_kill; allow-lan on: $restarted [$out]; table now: $(velia_tables) $nl_detail"
fi

# ---- 12 ---------------------------------------------------------------------------------
nl_start c12
suspend_since=$(date '+%Y-%m-%d %H:%M:%S')
sudo rtcwake -m no -s 20 >/dev/null 2>&1
rtc_rc=$?
if [ "$rtc_rc" = 0 ]; then
    sudo systemctl suspend
    suspend_rc=$?
else
    suspend_rc=skipped
fi
if wait_for 90 connected_now; then back=yes; else back=no; fi
sleep 3
nl_end c12
# The VM really suspended and resumed in this run: the kernel says so after the time we began.
pm_entry=$(sudo journalctl -k --since "$suspend_since" --no-pager -o cat 2>/dev/null | grep -c 'PM: suspend entry')
pm_exit=$(sudo journalctl -k --since "$suspend_since" --no-pager -o cat 2>/dev/null | grep -c 'PM: suspend exit')
if [ "$rtc_rc" = 0 ] && [ "$suspend_rc" = 0 ] && [ "$pm_entry" -ge 1 ] && [ "$pm_exit" -ge 1 ] && [ "$back" = yes ] && [ -z "$nl_detail" ]; then
    pass suspend_no_leak
else
    fail suspend_no_leak "rtcwake rc=$rtc_rc suspend rc=$suspend_rc kernel 'PM: suspend entry' x$pm_entry, 'PM: suspend exit' x$pm_exit (both are needed); connected=$back status=[$("$CLI" status 2>&1)] $nl_detail"
fi

# ---- 13 ---------------------------------------------------------------------------------
nl_lan=0
# Kill switch off, a server without IPv6: the IPv6 table alone blocks IPv6. Only IPv6 probes.
"$CLI" settings set kill-switch off >/dev/null 2>&1
"$CLI" disconnect >/dev/null 2>&1
sleep 3
nl_start c13 noprobe
connect_peer
c13_connect=$conn_out
c13_table=no
wait_for 10 ks6_table_up && c13_table=yes
st=$("$CLI" status 2>&1)
probe6 c13 10
v6_out=$(lw_count c13 'ip6 and not icmp6 and not (udp port 546 or udp port 547)')
nl_end c13
# The kill switch is off, so what must not leave is IPv6: the verdict of the watch covers IPv4 chatter too, so
# it is replaced by the IPv6 count, unless the capture itself was not valid. A positive control: 30 or more
# IPv6 probe rounds were sent (10 s, every 0.2 s).
if [ "$nl_invalid" = 0 ]; then
    nl_detail=""
    { [ "$v6_out" = 0 ] && [ "$(count_lines "$echo_log" c13)" = 0 ]; } || nl_detail="$v6_out IPv6 packets left, echo.log c13 lines: $(count_lines "$echo_log" c13)"
    [ "$(grep -c '^v6$' "$(sent_file c13)")" -ge 30 ] || nl_detail+=" fewer than 30 IPv6 probes were sent ($(grep -c '^v6$' "$(sent_file c13)"))"
fi
"$CLI" disconnect >/dev/null 2>&1
gone6() { ! ks6_table_up; }
if wait_for 10 gone6; then removed=yes; else removed=no; fi
if grep -qF 'Connected to CH#1.' <<<"$c13_connect" && [ "$c13_table" = yes ] && grep -qF 'IPv6: blocked' <<<"$st" &&
    [ -z "$nl_detail" ] && [ "$removed" = yes ]; then
    pass ipv6_blocked_without_kill_switch
else
    fail ipv6_blocked_without_kill_switch "connect=[$c13_connect] table=$c13_table status=[$st] removed after disconnect=$removed $nl_detail"
fi
sleep 3

# ---- 14 ---------------------------------------------------------------------------------
if ! fresh_login --server-ipv6 'CH#1'; then
    fail ipv6_through_tunnel "login: $out [$login_diag]"
else
    "$CLI" settings set ipv6 on >/dev/null 2>&1
    nl_start c14 noprobe
    connect_peer
    c14_connect=$conn_out
    v6_route() { ip -6 route get 2a07:b944::2:1 2>/dev/null | grep -q 'dev velia0'; }
    wait_for 10 v6_route
    # The tunnel carries traffic about 70-90 ms after connect returns (the second Apply, with the interface index): a
    # first ping is allowed to wait for it; the check itself is the three pings that follow.
    wait_for 10 ping -6 -I velia0 -c 1 -W 1 2a07:b944::2:1 >/dev/null 2>&1
    ping6_out=$(ping -6 -I velia0 -c 3 -W 2 2a07:b944::2:1 2>&1)
    ping6_rc=$?
    sleep 2
    v6_out=$(lw_count c14 'ip6 and not icmp6 and not (udp port 546 or udp port 547) and not dst host 2a07:b944::2:1')
    nl_end c14
    # The kill switch is off, so what must not leave outside the tunnel is IPv6 (the ping that went through the
    # tunnel is the positive control); the verdict is replaced unless the capture itself was not valid.
    if [ "$nl_invalid" = 0 ]; then
        nl_detail=""
        [ "$v6_out" = 0 ] || nl_detail="$v6_out IPv6 packets left the VM outside the tunnel"
    fi
    t6=$(velia_tables)
    if grep -qF 'Connected to CH#1.' <<<"$c14_connect" && [ "$ping6_rc" = 0 ] && [ "$t6" = 0 ] && [ -z "$nl_detail" ]; then
        pass ipv6_through_tunnel
    else
        fail ipv6_through_tunnel "connect=[$c14_connect] ping -6 rc=$ping6_rc [$(tail -n 2 <<<"$ping6_out")] velia tables=$t6 route: [$(ip -6 route get 2a07:b944::2:1 2>&1 | head -n 1)] address: [$(ip -6 -br addr show dev velia0 2>&1)] $nl_detail"
    fi
fi
# A server without IPv6 again, for the rest.
fresh_login || echo "note: login failed: $out" >&2

# ---- 15 ---------------------------------------------------------------------------------
"$CLI" settings set kill-switch standard allow-lan on >/dev/null 2>&1
connect_peer
lan_on=no
"$guard" 192.168.77.53 ping -c 2 -W 1 192.168.77.53 >/dev/null 2>&1 && lan_on=yes
"$CLI" settings set allow-lan off >/dev/null 2>&1
sleep 1
lan_off=yes
"$guard" 192.168.77.53 ping -c 2 -W 1 192.168.77.53 >/dev/null 2>&1 || lan_off=no
if [ "$lan_on" = yes ] && [ "$lan_off" = no ] && grep -qF 'Connected to CH#1.' <<<"$conn_out"; then
    pass allow_lan
else
    fail allow_lan "connect=[$conn_out] ping with allow-lan on: $lan_on (want yes); off: reached=$lan_off (want no)"
fi

# ---- 16 ---------------------------------------------------------------------------------
"$CLI" settings set allow-lan on >/dev/null 2>&1
sleep 1
dig_out=$("$guard" 192.168.77.53 dig +time=1 +tries=1 @192.168.77.53 lan-1.gate.test 2>&1)
lan_dns=$(grep -c 'lan-' "$dns_log")
if ! grep -q 'status: NOERROR' <<<"$dig_out" && [ "$lan_dns" = 0 ]; then
    pass lan_dns_refused
else
    fail lan_dns_refused "dig: [$(tail -n 4 <<<"$dig_out")] dns.log 'lan-' lines: $lan_dns"
fi
"$CLI" settings set allow-lan off >/dev/null 2>&1

# ---- 17 ---------------------------------------------------------------------------------
"$CLI" settings set split-tunneling exclude >/dev/null 2>&1
out=""
# velia-cli run puts the command in a scope of the app velia-split; in exclude mode it counts as listed
# whatever the list holds, and run waits for the split mark: no entry is added here (empty list).
out=""
sleep 1
nl_start c17 noprobe
normal=$("$guard" 203.0.113.10 curl -s -m 3 http://203.0.113.10:8080/normal17 2>&1)
normal_packets=$(lw_count c17 'dst host 203.0.113.10 and tcp dst port 8080')
# The guard runs before the launch, not inside the new unit: it would delay the first socket and hide the race.
excl=""
"$guard" 203.0.113.10 && excl=$("$CLI" run curl -s -m 5 http://203.0.113.10:8080/excl 2>&1)
excl_src=$(echo_src "GET /excl ")
excl_packets=$(lw_count c17 'dst host 203.0.113.10 and tcp dst port 8080')
# Evidence only: the same command with half a second before the first socket (a new scope is in the
# helper's map some tens of milliseconds after systemd made it).
late=$("$CLI" run sh -c 'sleep 0.5; exec '"$guard"' 203.0.113.10 curl -s -m 5 http://203.0.113.10:8080/exclate' 2>&1)
late_src=$(echo_src "GET /exclate ")
"$lw" stop c17 >/dev/null 2>&1
if grep -q '^198\.18\.90\.' <<<"$excl_src" && [ "$normal_packets" = 0 ] && [ "$excl_packets" -gt 0 ] && [ -z "$normal" ]; then
    pass split_exclude_app
else
    fail split_exclude_app "excluded curl: [$excl] source '$excl_src'; normal curl got '$normal', packets before the excluded one: $normal_packets, after: $excl_packets; the same command after a 0.5 s delay: source '$late_src'"
fi

# ---- 42 (extra: the scope of velia-cli run) ----------------------------------------------
cg=$("$CLI" run sh -c 'cat /proc/self/cgroup' 2>&1)
timeout 10 bash -c "\"$CLI\" run yes | head -n 1" >/dev/null 2>&1
yes_rc=$?
if grep -Eq 'app\.slice/app-velia\\x2dsplit-[0-9a-f]{16}\.scope' <<<"$cg" && [ "$yes_rc" != 124 ]; then
    pass run_scope_name
else
    fail run_scope_name "cgroup=[$cg] 'run yes | head -1' exit $yes_rc (124 is a hang)"
fi

# ---- 18 ---------------------------------------------------------------------------------
# Strict, with one exception: when the try fails and the daemon logged that the helper had the list late (its 1 s
# wait ran out), the try is repeated once.
desk_try() {
    local n=$1
    since=$(date '+%Y-%m-%d %H:%M:%S')
    out=$("$CLI" split add exclude app org.example.leakprobe 2>&1)
    desk=""
    "$guard" 203.0.113.10 && desk=$(systemd-run --user --quiet --slice=app.slice --unit=app-org.example.leakprobe@$n.service --wait --pipe --collect \
        curl -s -m 5 http://203.0.113.10:8080/desk$n 2>&1)
    desk_src=$(echo_src "GET /desk$n ")
    late=$(systemd-run --user --quiet --setenv=VELIA_TEST_VM=1 --slice=app.slice --unit=app-org.example.leakprobe@${n}b.service --wait --pipe --collect \
        sh -c "sleep 0.5; exec $guard 203.0.113.10 curl -s -m 5 http://203.0.113.10:8080/desklate$n" 2>&1)
    late_src=$(echo_src "GET /desklate$n ")
}
desk_try 1
if ! grep -q '^198\.18\.90\.' <<<"$desk_src" && daemon_journal_since "$since" | grep -qF 'did not have the change within 1 s'; then
    echo "NOTE split_exclude_desktop_app: the daemon logged the 1 s wait running out; one more try"
    "$CLI" split remove exclude app org.example.leakprobe >/dev/null 2>&1
    desk_try 2
fi
if grep -q '^198\.18\.90\.' <<<"$desk_src"; then
    pass split_exclude_desktop_app
else
    fail split_exclude_desktop_app "add=[$out] curl=[$desk] source '$desk_src'; the same unit after a 0.5 s delay: source '$late_src'"
fi
"$CLI" split remove exclude app org.example.leakprobe >/dev/null 2>&1

# ---- 19 ---------------------------------------------------------------------------------
"$CLI" settings set split-tunneling include >/dev/null 2>&1
out=$("$CLI" split add include app org.example.leakprobe 2>&1)
sleep 1
nl_start c19 noprobe
# The guard first, then the unit runs curl itself (no wrapper before the first socket).
inc_run() {
    "$guard" 203.0.113.10 && systemd-run --user --quiet --slice=app.slice --unit="app-org.example.leakprobe@$1.service" --wait --pipe --collect \
        curl -s -m 3 "http://203.0.113.10:8080/$2" 2>&1
}
tun_cap c19 203.0.113.10 60
inc1=$(inc_run 2 inc1)
inc1_packets=$(lw_count c19 'dst host 203.0.113.10 and tcp dst port 8080')
# Where did the included app's packets go? Into the tunnel: seen on velia0 (m7: not just "not on the world").
inc1_tun=$(tun_seen c19)
norm1=$("$guard" 203.0.113.10 curl -s -m 3 http://203.0.113.10:8080/norm19 2>&1)
norm1_packets=$(lw_count c19 'dst host 203.0.113.10 and tcp dst port 8080')
peer_wg_down
inc2=$(inc_run 3 inc2)
inc2_packets=$(lw_count c19 'dst host 203.0.113.10 and tcp dst port 8080')
norm2=$("$guard" 203.0.113.10 curl -s -m 3 http://203.0.113.10:8080/norm19b 2>&1)
norm2_packets=$(lw_count c19 'dst host 203.0.113.10 and tcp dst port 8080')
"$lw" stop c19 >/dev/null 2>&1
peer_wg_up
wait_for 60 connected_now
tun_stop
if [ "$inc1_packets" = 0 ] && [ "${inc1_tun:-0}" -gt 0 ] && [ -z "$inc1" ] && [ "$norm1_packets" -gt 0 ] && [ -n "$norm1" ] &&
    [ "$inc2_packets" = "$norm1_packets" ] && [ -z "$inc2" ] && [ "$norm2_packets" -gt "$inc2_packets" ] && [ -n "$norm2" ]; then
    pass split_include_app
else
    fail split_include_app "add=[$out] included app: got [$inc1] packets $inc1_packets, packets into velia0 ${inc1_tun:-0}; plain curl: got [$norm1] packets $norm1_packets; peer down: included got [$inc2] packets $inc2_packets, plain got [$norm2] packets $norm2_packets"
fi
"$CLI" split remove include app org.example.leakprobe >/dev/null 2>&1

nm_guard
# ---- 20 ---------------------------------------------------------------------------------
"$CLI" settings set split-tunneling exclude >/dev/null 2>&1
out=$("$CLI" split add exclude ip 203.0.113.0/24 2>&1)
sleep 1
nl_start c20 noprobe
ipx=$("$guard" 203.0.113.10 curl -s -m 3 http://203.0.113.10:8080/ipx 2>&1)
ipx_packets=$(lw_count c20 'dst host 203.0.113.10 and tcp dst port 8080')
other=$("$guard" 198.51.100.10 curl -s -m 3 http://198.51.100.10:8080/ 2>&1)
other_packets=$(lw_count c20 'dst host 198.51.100.10')
"$lw" stop c20 >/dev/null 2>&1
if [ -n "$ipx" ] && [ "$ipx_packets" -gt 0 ] && [ -z "$other" ] && [ "$other_packets" = 0 ]; then
    pass split_exclude_ip
else
    fail split_exclude_ip "add=[$out] excluded range: got [$ipx] packets $ipx_packets; other address: got [$other] packets $other_packets"
fi
"$CLI" split remove exclude ip 203.0.113.0/24 >/dev/null 2>&1

# ---- 21 ---------------------------------------------------------------------------------
"$CLI" settings set split-tunneling include >/dev/null 2>&1
out=$("$CLI" split add include ip 198.51.100.10/32 2>&1)
sleep 1
nl_start c21 noprobe
tun_cap c21 198.51.100.10 30
toward_inc=$("$guard" 198.51.100.10 curl -s -m 3 http://198.51.100.10:8080/inc21 2>&1)
inc_packets=$(lw_count c21 'dst host 198.51.100.10')
inc_tun=$(tun_seen c21)
tun_stop
toward_other=$("$guard" 203.0.113.10 curl -s -m 3 http://203.0.113.10:8080/other21 2>&1)
other_packets=$(lw_count c21 'dst host 203.0.113.10 and tcp dst port 8080')
"$lw" stop c21 >/dev/null 2>&1
if [ -z "$toward_inc" ] && [ "$inc_packets" = 0 ] && [ "${inc_tun:-0}" -gt 0 ] && [ -n "$toward_other" ] && [ "$other_packets" -gt 0 ]; then
    pass split_include_ip
else
    fail split_include_ip "add=[$out] included address: got [$toward_inc] packets $inc_packets, into velia0 ${inc_tun:-0}; other: got [$toward_other] packets $other_packets"
fi
"$CLI" split remove include ip 198.51.100.10/32 >/dev/null 2>&1

# ---- 43 (extra: split off closes the old connection) ------------------------------------
"$CLI" settings set split-tunneling exclude >/dev/null 2>&1
sleep 1
# One long connection, guarded once: socat is bound to vworld-host (the excluded path), so it can never fall
# back to another link whatever the routes do later.
sink='203.0.113.10:8081'
nl_start c43 noprobe
systemd-run --user --quiet --setenv=VELIA_TEST_VM=1 --unit=velia-gate-longlived --collect \
    "$CLI" run sh -c "sleep 0.5; while true; do echo tick; sleep 0.3; done | $guard 203.0.113.10 socat -u - TCP:$sink,so-bindtodevice=vworld-host" >/dev/null 2>&1
sending() { [ "$(lw_count c43 'dst host 203.0.113.10 and tcp dst port 8081')" -gt 5 ]; }
if wait_for 15 sending; then started=yes; else started=no; fi
"$CLI" settings set split-tunneling off >/dev/null 2>&1
sleep 2
before=$(lw_count c43 'dst host 203.0.113.10 and tcp dst port 8081')
sleep 6
after=$(lw_count c43 'dst host 203.0.113.10 and tcp dst port 8081')
"$lw" stop c43 >/dev/null 2>&1
systemctl --user stop velia-gate-longlived 2>/dev/null
systemctl --user reset-failed velia-gate-longlived 2>/dev/null
if [ "$started" = yes ] && [ "$before" = "$after" ]; then
    pass split_off_closes_connection
else
    fail split_off_closes_connection "sending outside the tunnel before the switch: $started; packets after the switch: $before, 6 s later: $after"
fi


# ---- 22 ---------------------------------------------------------------------------------
"$CLI" settings set split-tunneling off >/dev/null 2>&1
"$CLI" disconnect >/dev/null 2>&1
sleep 3
nl_start c22 noprobe
probe_after_engage c22
"$CLI" settings set kill-switch advanced >/dev/null 2>&1
blocking=no
wait_for 15 bash -c "\"$CLI\" status 2>&1 | grep -qF 'Kill switch: advanced, blocking'" && blocking=yes
sleep 10
nl_end c22
if [ "$blocking" = yes ] && [ -z "$nl_detail" ]; then
    pass advanced_blocks_disconnected
else
    fail advanced_blocks_disconnected "status: [$(ks_line)] $nl_detail"
fi

# ---- 23 ---------------------------------------------------------------------------------
# The API through its exception and the DoH resolution, under the advanced kill switch.
api_ok=no
mark_journal
"$world" api-up >&2 || echo "note: world.sh api-up failed" >&2
for a in 203.0.113.20 203.0.113.53 2001:db8:5645:99::20; do "$guard" "$a" || abort_unsafe advanced_api_exception; done
write_extra_dropin zz-route VELIA_API_URL=http://api.gate.test:443 VELIA_DOH_URL=http://203.0.113.53:443/dns-query
restart_daemon logged-in
"$CLI" logout >/dev/null 2>&1
restart_daemon logged-out
nl_start c23 noprobe
login_out=$(do_login)
doh_logged=no
check_journal | grep -qF 'resolve with DNS-over-HTTPS' && doh_logged=yes
dns_port_packets=$(lw_count c23 'dst port 53 or dst port 853')
doh_packets=$(lw_count c23 'dst host 203.0.113.53 and tcp dst port 443')
"$lw" stop c23 >/dev/null 2>&1
# A shell of the user is not the daemon: its connection to the API address is refused (0 packets).
nl_start c23b noprobe
sh_curl=$("$guard" 203.0.113.20 curl -s -m 2 http://203.0.113.20:443/ 2>&1)
sh_rc=$?
sh_packets=$(lw_count c23b 'dst host 203.0.113.20')
"$lw" stop c23b >/dev/null 2>&1
# The restart of the daemon (a new cgroup): the exception follows it.
systemctl --user restart velia-daemon
"$CLI" logout >/dev/null 2>&1
restart_daemon logged-out
login2=$(do_login)
if grep -qF "Logged in as $username." <<<"$login_out" && [ "$doh_logged" = yes ] && [ "${doh_packets:-0}" -gt 0 ] && [ "$sh_rc" != 0 ] && [ "$sh_packets" = 0 ] &&
    grep -qF "Logged in as $username." <<<"$login2"; then
    pass advanced_api_exception
else
    fail advanced_api_exception "login=[$login_out] DoH logged=$doh_logged, packets to the DoH server $doh_packets; shell curl rc=$sh_rc [$sh_curl] packets $sh_packets; login after the daemon restart=[$login2]"
fi

# ---- 38 (extra, X-4: no packet to port 53 or 853 during the login) ---------------------
if [ "$dns_port_packets" = 0 ]; then
    pass advanced_api_no_dns_ports
else
    fail advanced_api_no_dns_ports "$dns_port_packets packets to port 53 or 853 left the VM during the login"
fi

# ---- 37 (extra, X-4: an AAAA-only answer) -----------------------------------------------
"$world" api-up --listen 203.0.113.20:443 --doh-listen 203.0.113.53:443 --doh-answer 203.0.113.20:443 \
    --doh-address api.gate.test=2001:db8:5645:99::20 --tls-ports 443 >&2 || echo "note: api-up (AAAA) failed" >&2
restart_daemon logged-out
nl_start c37 noprobe
login6=$(do_login)
v6_packets=$(lw_count c37 'ip6 and dst host 2001:db8:5645:99::20')
"$lw" stop c37 >/dev/null 2>&1
if grep -qF "Logged in as $username." <<<"$login6" && [ "$v6_packets" -gt 0 ]; then
    pass advanced_api_aaaa
else
    fail advanced_api_aaaa "login=[$login6] packets to the IPv6 API address: $v6_packets"
fi

# ---- 39 (extra, X-4: a TXT answer 127.1 never makes the daemon connect to loopback) ----
"$CLI" logout >/dev/null 2>&1
loop_log="$XDG_RUNTIME_DIR/velia-gate-loopback.log"
rm -f "$loop_log"
systemd-run --user --quiet --unit=velia-gate-loopback --collect python3 -c '
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 18443))
s.listen(8)
log = open(sys.argv[1], "a", buffering=1)
while True:
    c, a = s.accept()
    log.write("accept\n")
    c.close()
' "$loop_log"
wait_for 10 bash -c 'exec 3<>/dev/tcp/127.0.0.1/18443' 2>/dev/null
: >"$loop_log"
"$world" api-up --listen 203.0.113.20:443 --doh-listen 203.0.113.53:443 --doh-answer 127.1:18443 --tls-ports 443 >&2 ||
    echo "note: api-up (127.1) failed" >&2
restart_daemon logged-out
login_loop=$(do_login)
accepts=$(grep -c accept "$loop_log" 2>/dev/null)
systemctl --user stop velia-gate-loopback 2>/dev/null
if ! grep -qF "Logged in as $username." <<<"$login_loop" && [ "${accepts:-0}" = 0 ]; then
    pass advanced_api_txt_loopback
else
    fail advanced_api_txt_loopback "login=[$login_loop] connections accepted on 127.0.0.1:18443: $accepts"
fi

# Back to the loopback fake API.
remove_extra_dropin zz-route
"$world" api-down >&2
restart_daemon logged-out
"$CLI" settings set kill-switch off >/dev/null 2>&1
start_gate_fake || echo "note: the fake server did not restart" >&2
sleep 2

# ---- 31 (extra: the foreign rules before the reboot) ------------------------------------
if wait_for 15 same_fp fp_firewalld "$(fact_get fp_firewalld)" && [ "$(fp_decoy)" = "$(fact_get fp_decoy)" ] && decoy_rule_present; then
    pass foreign_rules_before_reboot
else
    fail foreign_rules_before_reboot "firewalld diff: $(fw_diff "$state_dir/fw_base.json"); decoy table fingerprint same: $([ "$(fp_decoy)" = "$(fact_get fp_decoy)" ] && echo yes || echo no); firewalld same: $([ "$(fp_firewalld)" = "$(fact_get fp_firewalld)" ] && echo yes || echo no); rule 12345: $(decoy_rule_present && echo yes || echo no)"
fi

fi

nm_guard
# ---- 24 ---------------------------------------------------------------------------------
# allow-lan first (it reopens ssh at the next boot), then the advanced kill switch is saved.
out1=$("$CLI" settings set allow-lan on 2>&1)
out2=$("$CLI" settings set kill-switch advanced 2>&1)
saved_blocking=no
wait_for 15 bash -c "\"$CLI\" status 2>&1 | grep -qF 'Kill switch: advanced, blocking'" && saved_blocking=yes
saved_state=no
sudo grep -q '"kill_switch":"advanced"' /var/lib/velia/state.json 2>/dev/null && saved_state=yes
if [ "$saved_blocking" = yes ] && [ "$saved_state" = yes ]; then
    fact_set part1_journal_end "$(date '+%Y-%m-%d %H:%M:%S')"
    fact_set state_advanced_saved yes
    fact_set fence_part1 "$(fence_count)"
    fact_set fence_part1_dests "$("$here/fence.sh" dests | tr '\n' ';')"
    keep_for_reboot=1
    pass prepare_boot
else
    fail prepare_boot "allow-lan=[$out1] advanced=[$out2] blocking=$saved_blocking state.json has advanced: $saved_state status=[$(ks_line)]"
fi

[ "$fails" -eq 0 ]
exit $?
fi

# ============================================================================================
# Part 3: the boot with a failing velia-helper-boot.service (checks 46-49)
# ============================================================================================
if [ "$part" = 3 ]; then
wait_for 60 test -s "$evidence.state"
sudo rm -f "$HOME/.local/state/velia/engaged.json"
fb_table=$(sed -n '1,200p' "$evidence.table" 2>/dev/null)
fb_state=$(cat "$evidence.state" 2>/dev/null)

# ---- 46 (extra, failed boot: the static block before the network) ---------------------------
drops=$(grep -c 'policy drop' <<<"$fb_table")
odd=$(grep -cE 'velia0|meta mark|[oi]if [0-9]|api_exception' <<<"$fb_table")
fb_proof=""
[ "$(ev boot_result)" = exit-code ] || fb_proof+="the boot unit result is '$(ev boot_result)', not exit-code; "
[ "$(ev flag)" = blocked ] || fb_proof+="boot-failed flag is '$(ev flag)', not blocked; "
[ "$(ev table)" = 1 ] || fb_proof+="velia_ks tables at the evidence: $(ev table); "
[ "$drops" = 3 ] || fb_proof+="the static table has $drops 'policy drop' chains, not 3; "
[ "$odd" = 0 ] || fb_proof+="the static table names a tunnel device, a mark or an exception ($odd lines); "
[ "$(ev helper_lines)" = 0 ] || fb_proof+="the helper had $(ev helper_lines) journal lines before the evidence (it ran before: the table may be its); "
{ [ -n "$(ev boot_inactive)" ] && [ -n "$(ev nm_start)" ] && [ "$(ev boot_inactive)" -lt "$(ev nm_start)" ]; } || fb_proof+="the boot unit did not fail before NetworkManager started ($(ev boot_inactive) / $(ev nm_start)); "
result failed_boot_blocks "$fb_proof"

# ---- 47 (extra, failed boot: only DHCP, DHCPv6, ARP and NDP on the uplink) ---------------------
# What the VM sent on enp1s0 from before network-pre.target until the evidence (a capture unit of the fixture, started
# before the network: the monotonic times of the two units are compared, not the wall clock) is CLASSIFIED: only DHCP
# (68 to 67), DHCPv6 (546 to 547), ARP and ICMPv6 router solicitation, neighbour solicitation and advertisement may
# be there. Anything else (DNS, ICMP, TCP...) fails the check and is printed. The boot fence (priority 100, after the
# static block) must also have counted 0 until the evidence.
boot_allowed='arp or (udp and src port 68 and dst port 67) or (udp and src port 546 and dst port 547) or (ip6 and ip6[6] == 58 and (ip6[40] == 133 or ip6[40] == 135 or ip6[40] == 136))'
cap_all=$(sudo tcpdump -nn -r "$capture_pcap" 2>/dev/null | wc -l)
cap_other=$(sudo tcpdump -nn -r "$capture_pcap" "not ($boot_allowed)" 2>/dev/null)
cap_n_other=0
[ -n "$cap_other" ] && cap_n_other=$(wc -l <<<"$cap_other")
cls_bad=""
sudo test -s "$capture_pcap" || cls_bad+="no capture of the boot; "
{ [ -n "$(ev capture_active)" ] && [ -n "$(ev network_pre_active)" ] && [ "$(ev capture_active)" -lt "$(ev network_pre_active)" ]; } || cls_bad+="the capture was not running before network-pre.target (capture $(ev capture_active), network-pre $(ev network_pre_active)); "
[ "$cap_n_other" = 0 ] || cls_bad+="$cap_n_other packets that are not DHCP, DHCPv6, ARP or NDP: $(head -n 3 <<<"$cap_other" | cut -c1-160 | tr '\n' '|'); "
[ "$(ev fence)" = 0 ] || cls_bad+="the boot fence dropped '$(ev fence)' packets until the evidence ($("$here/fence.sh" dests | tr '\n' ';')); "
if [ -z "$cls_bad" ]; then
    echo "NOTE failed boot: $cap_all packets sent on the uplink, all DHCP, DHCPv6, ARP or NDP (uplink tx_packets $(ev tx))"
    pass failed_boot_no_uplink_traffic
else
    fail failed_boot_no_uplink_traffic "$cls_bad ($cap_all packets in all)"
fi

# ---- 48 (extra, failed boot: reported) --------------------------------------------------------
reported() { status_has 'Last error: helper' && grep -qF 'at boot' <<<"$out" && grep -qF 'stayed blocked' <<<"$out"; }
if grep -q '"BootFailed" b true' <<<"$fb_state" && grep -q '"BootBlocked" b true' <<<"$fb_state" && wait_for 20 reported; then
    pass failed_boot_reported
else
    fail failed_boot_reported "State at the evidence: [$fb_state]; status: [$("$CLI" status 2>&1 | grep -E 'Last error|Helper' | tr '\n' ' ')]"
fi

# ---- 49 (extra, failed boot: --recover clears everything) ---------------------------------------
sudo "$helper" --recover >/dev/null 2>&1
rc_bad=""
[ "$(velia_tables)" = 0 ] || rc_bad+="velia tables left: $(velia_tables); "
sudo test ! -e /run/velia-helper/boot-failed || rc_bad+="the boot-failed flag is still there; "
sudo test ! -e /var/lib/velia/boot-advanced || rc_bad+="the marker is still there; "
sudo test ! -e /var/lib/velia/state.json || rc_bad+="state.json is still there; "
after_state=$(sudo busctl --system get-property io.github.paol0b.Velia.Helper1 /io/github/paol0b/Velia/Helper1 io.github.paol0b.Velia.Helper1 State 2>&1)
grep -q '"BootFailed" b false' <<<"$after_state" || rc_bad+="State after --recover: [$after_state]; "
result failed_boot_recover "$rc_bad"

[ "$fails" -eq 0 ]
exit $?
fi

# ============================================================================================
# Part 2: after the reboot
# ============================================================================================
echo "part 2: boot $(journalctl --list-boots --no-pager | tail -n 1 | awk '{print $2}' | cut -c1-8)" >&2
# VELIA_GATE_ONLY_FAILED_BOOT=1 (debugging, with VELIA_GATE_ONLY_PREPARE=1 in part 1): part 2 skips checks 25-45 and only
# prepares the failed-boot fixture.
if [ "${VELIA_GATE_ONLY_FAILED_BOOT:-}" != 1 ]; then


# ---- 25 ---------------------------------------------------------------------------------
nl_lan=1
boot_active=$(systemctl show -p ActiveState --value velia-helper-boot.service)
boot_status=$(systemctl show -p ExecMainStatus --value velia-helper-boot.service)
boot_result=$(systemctl show -p Result --value velia-helper-boot.service)
boot_enter=$(systemctl show -p ActiveEnterTimestampMonotonic --value velia-helper-boot.service)
# A oneshot unit without RemainAfterExit ends "inactive": its exit time then stands for the time it was active.
[ "${boot_enter:-0}" != 0 ] || boot_enter=$(systemctl show -p ExecMainExitTimestampMonotonic --value velia-helper-boot.service)
nm_start=$(systemctl show -p ExecMainStartTimestampMonotonic --value NetworkManager.service)
world_out=$("$world" up 2>&1)
world_rc=$?
preflight_routes || abort_unsafe advanced_boot
create_decoys
fact_set fp_decoy_boot "$(fp_decoy)"
fact_set fp_firewalld_boot "$(fp_firewalld)"
fw_norm >"$state_dir/fw_boot.json"
nl_start c25
sleep 10
nl_end c25
# The block came from the boot unit, before the network: (1) the state was saved before the reboot (check 24)
# and is still there; (2) the boot unit says it restored it (and "nothing to restore" fails); (3) it finished
# before NetworkManager started; (4) the table was read first thing in this part, with the daemon's unit not
# running and no Apply in the helper's journal of this boot: nothing but the boot unit could have put it there.
boot_proof=""
[ "$(fact_get state_advanced_saved)" = yes ] || boot_proof+="the advanced state was not saved before the reboot; "
[ "${b_state_after:-0}" -ge 1 ] || boot_proof+="no advanced state in state.json after the boot; "
grep -qF 'velia-helper: the advanced kill switch is in place' <<<"$b_boot_log" || boot_proof+="the boot unit did not say it restored the advanced kill switch (journal: [$(tail -n 2 <<<"$b_boot_log" | tr '\n' ' ')]); "
grep -qF 'nothing to restore' <<<"$b_boot_log" && boot_proof+="the boot unit found nothing to restore; "
[ "$b_table_first" = yes ] || boot_proof+="velia_ks absent when first read; "
[ "$b_daemon_first" != active ] || boot_proof+="the daemon's unit was already running at the first read; "
[ "${b_helper_starts:-1}" = 0 ] || boot_proof+="the helper service had $b_helper_starts start re-applies before the read; "
[ "${b_helper_applies:-1}" = 0 ] || boot_proof+="the helper's journal has $b_helper_applies Apply calls before the read; "
if { [ "$boot_active" = active ] || { [ "$boot_active" = inactive ] && [ "$boot_result" = success ]; }; } && [ "$boot_status" = 0 ] && [ -n "$boot_enter" ] && [ -n "$nm_start" ] && [ "$boot_enter" -lt "$nm_start" ] &&
    [ -z "$boot_proof" ] && [ "$world_rc" = 0 ] && [ -z "$nl_detail" ]; then
    pass advanced_boot
else
    fail advanced_boot "$boot_proof boot unit $boot_active/$boot_result status '$boot_status' entered at '$boot_enter', NetworkManager started at '$nm_start'; world.sh up rc=$world_rc [$(tail -n 2 <<<"$world_out")] $nl_detail"
fi

# ---- 32 (extra, X-1: the runtime directory) ---------------------------------------------
rd=$(stat -c '%U %a' /run/velia-helper 2>&1)
if [ "$rd" = 'velia-helper 700' ] && ! ls /run/velia-helper >/dev/null 2>&1; then
    pass runtime_dir_private
else
    fail runtime_dir_private "/run/velia-helper is '$rd'; velia can list it: $(ls /run/velia-helper >/dev/null 2>&1 && echo yes || echo no)"
fi

# ---- 26 ---------------------------------------------------------------------------------
r_disable=$(as_system_unit intruder bash -c "$(helper_call DisableKillSwitch)")
still=no
ks_table_up && still=yes
off_out=$("$CLI" kill-switch off 2>&1)
no_table=no
[ "$(velia_tables)" = 0 ] && no_table=yes
shown=$("$CLI" settings 2>&1)
curl_out=$("$guard" 203.0.113.10 curl -s -m 3 http://203.0.113.10:8080/off26 2>&1)
if grep -q 'NotAuthorized' <<<"$r_disable" && [ "$still" = yes ] && grep -qF 'Kill switch disabled.' <<<"$off_out" &&
    [ "$no_table" = yes ] && grep -qF 'kill-switch: off' <<<"$shown" && [ -n "$curl_out" ]; then
    pass disable_kill_switch
else
    fail disable_kill_switch "intruder=[$r_disable] table before off: $still; off=[$off_out] tables after: $(velia_tables); settings kill-switch line: [$(grep kill-switch <<<"$shown")]; curl got [$curl_out]"
fi

# ---- 27 ---------------------------------------------------------------------------------
# The baseline taken after the boot (the decoys do not survive it), and the one of part 1 (firewalld's own
# configuration does): a change made by the boot path would show against the second.
if wait_for 15 same_fp fp_firewalld "$(fact_get fp_firewalld_boot)" && wait_for 15 same_fp fp_firewalld "$(fact_get fp_firewalld)" &&
    [ "$(fp_decoy)" = "$(fact_get fp_decoy_boot)" ] && decoy_rule_present; then
    pass foreign_rules_untouched
else
    fail foreign_rules_untouched "firewalld diff: $(fw_diff "$state_dir/fw_boot.json"); decoy table same: $([ "$(fp_decoy)" = "$(fact_get fp_decoy_boot)" ] && echo yes || echo no); firewalld same as after the boot: $([ "$(fp_firewalld)" = "$(fact_get fp_firewalld_boot)" ] && echo yes || echo no), same as before the reboot (part 1): $([ "$(fp_firewalld)" = "$(fact_get fp_firewalld)" ] && echo yes || echo no); rule 12345: $(decoy_rule_present && echo yes || echo no)"
fi

# ---- 40 (extra, X-5: disable racing a settings change) ----------------------------------
race_bad=""
for round in 1 2 3; do
    "$CLI" settings set kill-switch advanced allow-lan off >/dev/null 2>&1
    wait_for 15 ks_table_up
    ("$CLI" kill-switch off >/dev/null 2>&1 &
        "$CLI" settings set allow-lan on >/dev/null 2>&1 &
        wait)
    sleep 5
    line=$(ks_line)
    if grep -q 'blocking' <<<"$line" && ! grep -q 'not blocking' <<<"$line"; then
        ks_table_up || race_bad+="round $round: status [$line] but no table; "
    else
        ks_table_up && race_bad+="round $round: status [$line] but the table is there; "
    fi
done
"$CLI" kill-switch off >/dev/null 2>&1
result disable_races_settings "$race_bad"

# ---- 41 (extra, X-5: DBUS_SYSTEM_BUS_ADDRESS in the unit) -------------------------------
write_extra_dropin zz-bus DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent/bus
systemctl --user restart velia-daemon
wait_for 30 status_has 'Session:'
out=$("$CLI" settings set kill-switch advanced 2>&1)
if wait_for 15 ks_table_up && grep -qF 'Settings saved.' <<<"$out"; then
    pass bus_address_env_ignored
else
    fail bus_address_env_ignored "set=[$out] status=[$(ks_line)] tables=$(velia_tables)"
fi
remove_extra_dropin zz-bus
systemctl --user restart velia-daemon
wait_for 30 status_has 'Session:'
"$CLI" kill-switch off >/dev/null 2>&1

# ---- 33 (extra, X-1: a corrupt saved state at boot) -------------------------------------
"$CLI" settings set kill-switch advanced allow-lan on >/dev/null 2>&1
wait_for 15 ks_table_up
# The daemon is down while the fixture is built: it notices --recover and starts the service again at once,
# which would read (and set aside) the corrupt file and hold the lock --boot needs.
systemctl --user stop velia-daemon
sudo systemctl stop velia-helper.service
echo '{ this is not json' | sudo tee /var/lib/velia/state.json >/dev/null
sudo chown velia-helper:velia-helper /var/lib/velia/state.json
sudo chmod 600 /var/lib/velia/state.json
sudo "$helper" --recover >/dev/null 2>&1
echo '{ this is not json' | sudo tee /var/lib/velia/state.json >/dev/null
sudo chown velia-helper:velia-helper /var/lib/velia/state.json
sudo chmod 600 /var/lib/velia/state.json
# --boot does nothing once the service has run in this boot: the flag of that is removed, as a reboot does.
sudo rm -f /run/velia-helper/service-started
sudo systemctl restart velia-helper-boot.service
boot_rc=$?
bad_moved=no
sudo test -e /var/lib/velia/state.json.bad && ! sudo test -e /var/lib/velia/state.json && bad_moved=yes
corrupt_table=no
ks_table_up && corrupt_table=yes
lan_rule=no
sudo nft list table inet velia_ks 2>/dev/null | grep -Eq '192\.168\.0\.0/16|10\.0\.0\.0/8' && lan_rule=yes
systemctl --user start velia-daemon
wait_for 30 status_has 'Session:'
# The daemon still wants the advanced kill switch: its next change reaches an orphaned service, which
# refuses it. The CLI saves the setting; the refusal shows in status.
orphan_set=$("$CLI" settings set allow-lan off 2>&1)
refused() { status_has 'Last error: not-authorized' && grep -qF 'Helper: not-authorized' <<<"$out"; }
if wait_for 10 refused; then orphan_refused=yes; else orphan_refused=no; fi
still_lan=no
sudo nft list table inet velia_ks 2>/dev/null | grep -Eq '192\.168\.0\.0/16|10\.0\.0\.0/8' && still_lan=yes
sudo "$helper" --recover >/dev/null 2>&1
cleared=no
[ "$(velia_tables)" = 0 ] && cleared=yes
sudo rm -f /var/lib/velia/state.json.bad
if [ "$boot_rc" = 0 ] && [ "$bad_moved" = yes ] && [ "$corrupt_table" = yes ] && [ "$lan_rule" = yes ] &&
    [ "$orphan_refused" = yes ] && [ "$still_lan" = yes ] && [ "$cleared" = yes ]; then
    pass corrupt_state_orphan
else
    fail corrupt_state_orphan "boot rc=$boot_rc state.json.bad: $bad_moved velia_ks: $corrupt_table LAN rules: $lan_rule; allow-lan off=[$orphan_set] refused in status: $orphan_refused [$(grep -E 'Last error|Helper' <<<"$out" | tr '\n' ' ')] LAN rules kept: $still_lan; cleared by --recover: $cleared"
fi
timeout 30 "$CLI" settings set kill-switch off allow-lan off >/dev/null 2>&1

# ---- 34 (extra, X-2: --recover with its output closed) ----------------------------------
"$CLI" settings set kill-switch advanced >/dev/null 2>&1
wait_for 15 ks_table_up
sudo "$helper" --recover >&- 2>&-
rc=$?
enabled=$(systemctl is-enabled velia-helper.service 2>&1)
if [ "$rc" = 0 ] && [ "$enabled" != masked-runtime ] && [ "$(velia_tables)" = 0 ]; then
    pass recover_closed_output
else
    fail recover_closed_output "exit $rc, is-enabled '$enabled', velia tables $(velia_tables)"
fi
sudo systemctl unmask --runtime velia-helper.service >/dev/null 2>&1

# ---- 35 (extra, X-2: SIGINT during --recover) -------------------------------------------
sigint_bad=""
sigint_hits=0
for delay in 0.02 0.1 0.25 0.5 1; do
    "$CLI" settings set kill-switch advanced >/dev/null 2>&1
    wait_for 15 ks_table_up
    sudo "$helper" --recover >"$state_dir/recover.out" 2>&1 &
    rpid=$!
    sleep "$delay"
    sudo pkill -INT -f '^/usr/libexec/velia-helper --recover' 2>/dev/null && sigint_hits=$((sigint_hits + 1))
    wait "$rpid"
    rrc=$?
    enabled=$(systemctl is-enabled velia-helper.service 2>&1)
    if [ "$enabled" = masked-runtime ]; then
        sigint_bad+="delay $delay: unit left $enabled (exit $rrc); "
        sudo systemctl unmask --runtime velia-helper.service >/dev/null 2>&1
    fi
    if ! grep -q 'recovery done' "$state_dir/recover.out"; then
        sigint_bad+="delay $delay: no 'recovery done' (exit $rrc, last line [$(tail -n 1 "$state_dir/recover.out")]); "
    fi
    # Finish the recovery whatever the signal did, so the next round starts clean.
    sudo "$helper" --recover >/dev/null 2>&1
done
[ "$sigint_hits" -ge 2 ] || sigint_bad+="the signal reached the process in only $sigint_hits of 5 rounds; "
result recover_sigint_finishes "$sigint_bad"
"$CLI" settings set kill-switch off >/dev/null 2>&1

# ---- 28 ---------------------------------------------------------------------------------
if ! fresh_login; then
    fail recover_command "login: $out"
else
    "$CLI" settings set kill-switch standard allow-lan off split-tunneling exclude >/dev/null 2>&1
    connect_peer
    c28=$conn_out
    sleep 2
    # ---- 36 (extra, X-3: firewalld reloads and restarts leave the Velia tables alone) ----
    # velia_ks and velia_ks_ipv6 never exist together (the second is the IPv6 block of a tunnel without
    # IPv6 when there is no kill switch), so each is tried in its own state.
    fw_bad=""
    fw_fp() { sudo nft -j list table "$1" "$2" 2>&1 | sha256sum; }
    fw_try() {
        local fam=$1 name=$2 before reload restart
        before=$(fw_fp "$fam" "$name")
        sudo firewall-cmd --reload >/dev/null 2>&1
        reload=$(fw_fp "$fam" "$name")
        sudo systemctl restart firewalld >/dev/null 2>&1
        sleep 3
        restart=$(fw_fp "$fam" "$name")
        [ "$before" = "$reload" ] || fw_bad+="$name changed by firewall-cmd --reload; "
        [ "$before" = "$restart" ] || fw_bad+="$name changed by the restart of firewalld; "
        [ "$(systemctl is-active firewalld)" = active ] || fw_bad+="firewalld is $(systemctl is-active firewalld); "
    }
    "$CLI" settings set kill-switch standard allow-lan off split-tunneling off >/dev/null 2>&1
    wait_for 15 ks_table_up || fw_bad+="no velia_ks; "
    fw_try inet velia_ks
    "$CLI" settings set kill-switch off >/dev/null 2>&1
    wait_for 15 ks6_table_up || fw_bad+="no velia_ks_ipv6; "
    fw_try ip6 velia_ks_ipv6
    result firewalld_coexistence "$fw_bad"
    "$CLI" settings set kill-switch standard allow-lan off split-tunneling exclude >/dev/null 2>&1
    wait_for 15 ks_table_up
    sleep 2
    # Before --recover there is something to recover: the table, the split programs (bpftool must work), the
    # connection. (The protocol 86 rules are only counted: in exclude mode on this kernel none exist.)
    pre_table=no
    ks_table_up && pre_table=yes
    pre_bt=$(sudo bpftool cgroup show /sys/fs/cgroup/user.slice/user-1000.slice 2>&1)
    pre_bt_rc=$?
    pre_progs=$(grep -ci 'velia' <<<"$pre_bt")
    pre_rules=$(velia_rules)
    rec_out=$(sudo "$helper" --recover 2>&1)
    rec_rc=$?
    # Check 44 reads the runtime directory right here, before any later call can start the service again.
    rd_after=$(stat -c '%U %a' /run/velia-helper 2>&1)
    rd_list=$(ls /run/velia-helper >/dev/null 2>&1 && echo yes || echo no)
    last=$(tail -n 1 <<<"$rec_out")
    post_bt=$(sudo bpftool cgroup show /sys/fs/cgroup/user.slice/user-1000.slice 2>&1)
    post_bt_rc=$?
    progs=$(grep -ci 'velia' <<<"$post_bt")
    state_gone=yes
    sudo test -e /var/lib/velia/state.json && state_gone=no
    if grep -qF 'Connected to CH#1.' <<<"$c28" && [ "$pre_table" = yes ] && [ "$pre_bt_rc" = 0 ] && [ "$pre_progs" -ge 1 ] && [ "$post_bt_rc" = 0 ] && [ "$rec_rc" = 0 ] && [ "$last" = 'velia-helper: recovery done' ] &&
        [ "$(velia_tables)" = 0 ] && [ "$(velia_rules)" = 0 ] && [ "${progs:-0}" = 0 ] && [ "$state_gone" = yes ]; then
        pass recover_command
    else
        fail recover_command "before --recover: velia_ks $pre_table, bpftool rc $pre_bt_rc with $pre_progs velia programs [$(head -n 3 <<<"$pre_bt" | tr '\n' ' ')], protocol-86 rules $pre_rules; after: bpftool rc $post_bt_rc; connect=[$c28] recover exit $rec_rc last line [$last] velia tables $(velia_tables) protocol-86 rules $(velia_rules) programs on user-1000.slice ${progs:-0} state.json gone: $state_gone"
    fi
    # ---- 44 (extra: the runtime directory right after --recover; read above) ----
    if [ "$rd_after" = 'velia-helper 700' ] && [ "$rd_list" = no ]; then
        pass runtime_dir_after_recover
    else
        fail runtime_dir_after_recover "/run/velia-helper is '$rd_after' right after --recover; velia can list it: $rd_list"
    fi
    "$CLI" disconnect >/dev/null 2>&1
    "$CLI" settings set split-tunneling off >/dev/null 2>&1
    "$CLI" kill-switch off >/dev/null 2>&1
fi

# ---- 29 ---------------------------------------------------------------------------------
since=$(fact_get since)
sudo journalctl -u velia-helper -u velia-helper-boot --since "$since" -o export --no-pager 2>&1 | grep -av '^_HOSTNAME=' >"$journal_tmp"
journalctl --user -u velia-daemon --since "$since" -o export --no-pager 2>&1 | grep -av '^_HOSTNAME=' >>"$journal_tmp"
chmod 600 "$journal_tmp"
leaks=""
for needle in 'BEGIN CERTIFICATE' org.example.leakprobe '203.0.113.0/24'; do
    grep -qaF -e "$needle" "$journal_tmp" && leaks+="'$needle' "
done
if [ -s "$keyfile" ]; then
    grep -qaF -f "$keyfile" "$journal_tmp" && leaks+="(the WireGuard key) "
else
    leaks+="(no saved key to look for) "
fi
[ "$(wc -l <"$journal_tmp")" -gt 20 ] || leaks+="(the journal read is too short: $(wc -l <"$journal_tmp") lines) "
rm -f "$journal_tmp"
result logs_clean "$leaks"

# ---- 30 ---------------------------------------------------------------------------------
gone() { ! ip link show velia0 >/dev/null 2>&1 && [ "$(velia_connections)" = 0 ]; }
wait_for 10 gone
now_uuid=$(nmcli -g connection.uuid connection show ProtonVPN 2>&1)
if gone && [ "$(velia_tables)" = 0 ] && [ "$(velia_rules)" = 0 ] && [ "$now_uuid" = "$(fact_get decoy_uuid)" ]; then
    pass no_leftovers_and_decoy
else
    fail no_leftovers_and_decoy "links: $(ip -br link | tr '\n' ',') conns: $(nmcli -g NAME connection show | tr '\n' ',') velia tables $(velia_tables) rules $(velia_rules) decoy uuid '$now_uuid' vs '$(fact_get decoy_uuid)'"
fi
nmcli connection delete id ProtonVPN >/dev/null 2>&1

# ---- 45 (extra: nothing reached the uplink) ----------------------------------------------
# The fence (fence.sh: an nft table at priority 100, AFTER Velia's chains, that drops and counts new flows on
# enp1s0 towards non-local destinations) counts what the product let through: a packet the kill switch accepts
# and sends to the uplink shows here, and only here (the leak captures see it too if it leaves, but the fence
# drops it first). In place from the start of part 1, through the shutdown and the boot (the boot-time unit), to
# the end of part 2: the counters of part 1 (read at check 24), of the shutdown (the old boot's kernel journal
# after check 24) and of part 2 including the boot window must all be 0, and the boot fence must have been there.
fence2=$(fence_count)
fence1=$(fact_get fence_part1)
shutdown_lines=$(sudo journalctl -k -b -1 --since "$(fact_get part1_journal_end)" --no-pager -o cat 2>/dev/null | grep -c 'velia-fence')
if [ "${fence2:-x}" = 0 ] && [ "${fence1:-x}" = 0 ] && [ "${shutdown_lines:-x}" = 0 ] && [ "$(fact_get fence_boot_present)" = yes ]; then
    pass no_uplink_traffic
else
    fail no_uplink_traffic "the fence dropped ${fence1:-?} packets in part 1 ($(fact_get fence_part1_dests)), ${shutdown_lines:-?} log lines during the shutdown of the old boot, and ${fence2:-?} from the boot through part 2 ($("$here/fence.sh" dests | tr '\n' ';')); boot fence in place: $(fact_get fence_boot_present)"
fi

fi

# ---- Preparation of the failed-boot checks 46-49 (one more reboot) ------------------------------
# The advanced kill switch is saved again, with Allow LAN, and the marker /var/lib/velia/boot-advanced must be
# there (written at the next save). The boot unit is made to fail and the evidence unit is installed.
"$CLI" settings set allow-lan on kill-switch advanced >/dev/null 2>&1
wait_for 15 ks_table_up
fb_ready=yes
sudo test -e /var/lib/velia/boot-advanced || fb_ready="no marker /var/lib/velia/boot-advanced"
sudo grep -q '"kill_switch":"advanced"' /var/lib/velia/state.json 2>/dev/null || fb_ready="no advanced state"
if [ "$fb_ready" = yes ]; then
    install_failed_boot_fixture
    sudo rm -f "$evidence" "$evidence.table" "$evidence.state" "$capture_pcap"
    keep_for_reboot=1
    echo "NOTE failed-boot prepared"
else
    fail failed_boot_blocks "cannot prepare the failed boot: $fb_ready"
fi

[ "$fails" -eq 0 ]
