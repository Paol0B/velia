#!/usr/bin/env bash
# The connection gate: 16 checks of velia-daemon and velia-cli against a fake Proton API,
# a local WireGuard peer and the real NetworkManager. Runs inside the VM, as velia,
# started by vm/run.sh. Each check prints "PASS <name>" or "FAIL <name>: <detail>".
# Needs peer.sh up (done by vm/gate-connection.sh) and vm/install-velia.sh --test-transport.
set -u

# This script deletes and creates NetworkManager profiles: never outside the test VM.
if [ ! -f /var/lib/velia-provisioned ] || [ "${VELIA_TEST_VM:-}" != 1 ]; then
    echo "refusing to run: this is not the test VM (needs /var/lib/velia-provisioned and VELIA_TEST_VM=1)" >&2
    exit 1
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=fake-env.sh
. "$here/fake-env.sh"
# Every connect goes through the route guard (the peer must be behind a test link): $CLI is cli-guard.sh (fake-env.sh).
# The uplink fence is in place before the first command and removed (with a report) at the end.
fence_up || { echo "FAIL preparation: the uplink fence could not be installed"; exit 1; }
# Pings to the tunnel address are bound to velia0 (ping -I): a tunnel that drops makes them fail, they never fall
# back to another link (passt).
unit_file="$HOME/.config/systemd/user/velia-daemon.service"
gate_dir="$XDG_RUNTIME_DIR/velia-gate"
keyfile="$gate_dir/wg.key"
journal="$gate_dir/journal.txt"
cursor=""
fails=0
decoy_uuid=""

# The detail of a failure: one line, at most 300 characters.
oneline() { tr '\n' ' ' <<<"$1" | cut -c1-300; }
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1: $(oneline "$2")"; fails=$((fails + 1)); }

# The journal of this run only: the VM is reused, so older runs and older binaries are skipped.
daemon_journal() { journalctl --user -u velia-daemon -o cat --no-pager --after-cursor="$cursor" 2>&1; }
# Every field, to catch secrets in structured fields too (the host name holds "velia-test").
daemon_journal_export() {
    journalctl --user -u velia-daemon -o export --no-pager --after-cursor="$cursor" 2>&1 | grep -av '^_HOSTNAME='
}
connections() { nmcli -g NAME connection show; }

cleanup() {
    "$CLI" disconnect >/dev/null 2>&1
    "$CLI" logout >/dev/null 2>&1
    systemctl --user stop velia-daemon 2>/dev/null
    rm -rf "$gate_dir"
    fake_env_cleanup
    nmcli connection delete id ProtonVPN >/dev/null 2>&1
    fence_down
}
trap cleanup EXIT

# ---- Preparation ------------------------------------------------------------------------
systemctl --user stop velia-daemon 2>/dev/null
secret-tool clear application io.github.paol0b.Velia 2>/dev/null
rm -rf "$HOME/.cache/velia"
(umask 077 && mkdir -p "$gate_dir")
chmod 700 "$gate_dir"
cursor=$(journalctl --user -n 0 --show-cursor --no-pager 2>/dev/null | sed -n 's/^-- cursor: //p')
[ -n "$cursor" ] || { echo "FAIL preparation: no journal cursor"; exit 1; }
install_dropin
start_fake || { echo "FAIL preparation: the fake server did not start"; exit 1; }
nmcli connection delete id ProtonVPN >/dev/null 2>&1
nmcli connection add type wireguard con-name ProtonVPN ifname proton0 \
    connection.autoconnect no save no >/dev/null
decoy_uuid=$(nmcli -g connection.uuid connection show ProtonVPN)
[ -n "$decoy_uuid" ] || { echo "FAIL preparation: no decoy profile"; exit 1; }

# ---- 1 ----------------------------------------------------------------------------------
out=$(systemd-analyze --user verify "$unit_file" 2>&1)
if [ -z "$out" ]; then pass unit_verifies; else fail unit_verifies "$out"; fi

# ---- 2 ----------------------------------------------------------------------------------
# The session can be "restoring" for a moment after D-Bus activation.
status_has() { out=$("$CLI" status 2>&1); grep -qF "$1" <<<"$out"; }
if wait_for 30 status_has 'Session: logged-out'; then pass activation; else fail activation "$out"; fi

# ---- 3 ----------------------------------------------------------------------------------
out=$(printf '%s\n%s\n' "$password" "$totp" | "$CLI" login --username "$username" --password-stdin 2>&1)
if grep -qF "Logged in as $username." <<<"$out"; then pass login; else fail login "$out"; fi

# ---- 4 ----------------------------------------------------------------------------------
# Counts only: nothing of the item is printed (secret-tool writes the attributes to stderr).
item_stored() { [ "$(secret-tool search application io.github.paol0b.Velia 2>&1 | grep -c '^attribute.type = session')" -ge 1 ]; }
if wait_for 30 status_has 'Session saved: yes' && wait_for 10 item_stored; then
    pass session_saved
else
    fail session_saved "status: $out; item in the Secret Service: $(item_stored && echo yes || echo no)"
fi

# ---- 5 ----------------------------------------------------------------------------------
countries_ok() {
    out=$("$CLI" servers 2>&1) || return 1
    grep -q '^CH ' <<<"$out" && [ "$(wc -l <<<"$out")" -ge 40 ]
}
cache_filled() { [ -d "$HOME/.cache/velia" ] && [ -n "$(ls -A "$HOME/.cache/velia")" ]; }
if wait_for 30 countries_ok && wait_for 10 cache_filled; then
    pass servers
else
    fail servers "lines=$(wc -l <<<"$out") cache=$(cache_filled && echo filled || echo empty) $out"
fi

# ---- 6 ----------------------------------------------------------------------------------
daemon_journal >"$journal"
# This run's parse of the API answer (the cache path says "from the cache").
# The fake server has 15000 synthetic servers plus one fixed one.
line=$(grep -E 'server list: 1500[0-9] servers, parsed in [0-9]+ ms' "$journal" | head -1)
ms=$(sed -n 's/.*parsed in \([0-9]*\) ms.*/\1/p' <<<"$line")
if [ -n "$ms" ] && [ "$ms" -le 100 ]; then
    pass parse_time
    echo "parse_time_ms=$ms" >&2
else
    fail parse_time "parsed in '${ms:-none}' ms"
fi

# ---- 7 ----------------------------------------------------------------------------------
# Smart tries the tunnel first: the peer must know this login's key.
add_peer_client 60 &
out=$("$CLI" connect 2>&1)
wait
if grep -qF 'Connected to CH#1.' <<<"$out"; then pass connect; else fail connect "$out"; fi

# ---- 8 ----------------------------------------------------------------------------------
if wait_for 20 read_client_key; then
    "$peer" add-client "$client_key" 2>&1
    if wait_for 20 ping -I velia0 -c 3 -W 2 10.2.0.1 >/dev/null 2>&1; then
        hs=$(sudo wg show velia0 latest-handshakes | awk '{print $2}')
        if [ -n "$hs" ] && [ "$hs" != 0 ]; then
            pass traffic
        else
            fail traffic "no handshake: '$hs'"
        fi
    else
        fail traffic "ping 10.2.0.1 failed"
    fi
else
    fail traffic "no client key file"
fi

# ---- 9 ----------------------------------------------------------------------------------
route=$(ip route get 1.1.1.1 2>&1)
dns=$(resolvectl dns velia0 2>&1)
domain=$(resolvectl domain velia0 2>&1)
if grep -qF 'dev velia0' <<<"$route" && grep -qF 10.2.0.1 <<<"$dns" && grep -qF '~.' <<<"$domain"; then
    pass routing_and_dns
else
    fail routing_and_dns "route=[$route] dns=[$dns] domain=[$domain]"
fi

# ---- 10 ---------------------------------------------------------------------------------
# The key goes through a pipe (never argv) and is kept on tmpfs for check 15.
found=$(sudo wg show velia0 private-key | (umask 077 && tee "$keyfile") | sudo grep -rlF -f - /etc/NetworkManager /var/lib/NetworkManager 2>&1)
chmod 600 "$keyfile"
if ! { [ -s "$keyfile" ] && [ "$(wc -c <"$keyfile")" -ge 44 ]; }; then
    fail not_on_disk "private key not read from velia0"
elif [ -z "$found" ]; then
    pass not_on_disk
else
    fail not_on_disk "found in: $found"
fi

# ---- 11 ---------------------------------------------------------------------------------
uuid_before=$(nmcli -g connection.uuid connection show 'Velia CH#1' 2>&1)
systemctl --user restart velia-daemon
adopted() {
    out=$("$CLI" status 2>&1)
    grep -qF 'Session: logged-in' <<<"$out" && grep -qF 'Connection: connected' <<<"$out" \
        && grep -qF 'Server: CH#1 (CH)' <<<"$out"
}
if wait_for 30 adopted; then
    names=$(connections | grep -c '^Velia ')
    if ! ping -I velia0 -c 3 -W 2 10.2.0.1 >/dev/null 2>&1; then
        fail restart_adopts "ping failed after restart"
    elif [ "$names" != 1 ] || ! connections | grep -qx 'Velia CH#1'; then
        fail restart_adopts "connections: $(connections | tr '\n' ',')"
    elif [ "$(nmcli -g connection.uuid connection show 'Velia CH#1' 2>&1)" != "$uuid_before" ] || [ -z "$uuid_before" ]; then
        fail restart_adopts "the connection was re-created: uuid '$uuid_before' before"
    else
        pass restart_adopts
    fi
else
    fail restart_adopts "$out"
fi

# ---- 12 ---------------------------------------------------------------------------------
out=$("$CLI" disconnect 2>&1)
gone() { ! ip link show velia0 >/dev/null 2>&1 && ! connections | grep -q '^Velia '; }
if grep -qF 'Disconnected.' <<<"$out" && wait_for 10 gone; then
    pass disconnect
else
    fail disconnect "$out; links: $(ip -br link | tr '\n' ',') conns: $(connections | tr '\n' ',')"
fi

# ---- 13 ---------------------------------------------------------------------------------
"$CLI" logout >/dev/null 2>&1
start_fake --certificate-lifetime 90 --refuse-certificates-after 1
out=$(printf '%s\n%s\n' "$password" "$totp" | "$CLI" login --username "$username" --password-stdin 2>&1)
if ! grep -qF "Logged in as $username." <<<"$out"; then
    fail certificate_expiry "login: $out"
else
    # The new login has a new key: let the peer know, in the background, once it is written.
    add_peer_client 60 &
    out=$("$CLI" connect 2>&1)
    if ! grep -qF 'Connected to CH#1.' <<<"$out"; then
        fail certificate_expiry "connect: $out"
    else
        sleep 100
        out=$("$CLI" status 2>&1)
        if grep -qF 'Connection: disconnected' <<<"$out" && grep -qF 'Last error: certificate-expired: ' <<<"$out"; then
            pass certificate_expiry
        else
            fail certificate_expiry "$out"
        fi
    fi
    wait
fi

# ---- 14 ---------------------------------------------------------------------------------
out=$("$CLI" logout 2>&1)
secrets=$(secret-tool search application io.github.paol0b.Velia 2>&1)
cache=""
[ -d "$HOME/.cache/velia" ] && cache=$(ls -A "$HOME/.cache/velia")
if grep -qF 'Logged out.' <<<"$out" && [ -z "$secrets" ] && [ -z "$cache" ]; then
    pass logout
else
    fail logout "out=[$out] secrets=[$(echo "$secrets" | grep -c .) lines] cache=[$cache]"
fi

# ---- 15 ---------------------------------------------------------------------------------
daemon_journal_export >"$journal"
leaks=""
for needle in fake-access- fake-refresh- fake-uid- "$password" "$totp" "$username"; do
    if grep -qF -e "$needle" "$journal"; then
        case "$needle" in fake-*) leaks+="$needle " ;; *) leaks+="(a credential) " ;; esac
    fi
done
[ -s "$keyfile" ] && grep -qF -f "$keyfile" "$journal" && leaks+="(the WireGuard key) "
if [ ! -s "$keyfile" ]; then
    fail logs_clean "no saved key to look for"
elif [ -z "$leaks" ]; then
    pass logs_clean
else
    fail logs_clean "found: $leaks"
fi

# ---- 16 ---------------------------------------------------------------------------------
now_uuid=$(nmcli -g connection.uuid connection show ProtonVPN 2>&1)
if [ "$now_uuid" = "$decoy_uuid" ]; then
    pass decoy_untouched
else
    fail decoy_untouched "uuid '$now_uuid' instead of '$decoy_uuid'"
fi
nmcli connection delete id ProtonVPN >/dev/null 2>&1

[ "$fails" -eq 0 ]
