#!/usr/bin/env bash
# The features gate: 26 checks of velia-daemon and velia-cli against a fake Proton API, a fake
# local agent with NAT-PMP, a fake DoH provider, a local WireGuard peer, Proton's protun plugin
# and the real NetworkManager. Runs inside the VM, as velia, started by vm/run.sh.
# Each check prints "PASS <name>" or "FAIL <name>: <detail>".
# Needs peer.sh up and peer.sh agent-up (done by vm/gate-features.sh) and
# vm/install-velia.sh --test-transport.
set -u

# This script deletes and creates NetworkManager profiles, turns networking off and loads a
# firewall table: never outside the test VM.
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
gate_dir="$XDG_RUNTIME_DIR/velia-gate"
keyfile="$gate_dir/wg.key"
journal="$gate_dir/journal.txt"
agent_log=/run/velia-peer/agent.log
cursor=""
check_cursor=""
fails=0
decoy_uuid=""
ifindex0=""
conn='Velia CH#1'
# Flags of every fake server of this gate.
fake_flags=(--tls-ports 443)

oneline() { tr '\n' ' ' <<<"$1" | cut -c1-300; }
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1: $(oneline "$2")"; fails=$((fails + 1)); }

# The journal of this run only (cursor), or of the current check only (check_cursor).
daemon_journal() { journalctl --user -u velia-daemon -o cat --no-pager --after-cursor="$cursor" 2>&1; }
daemon_journal_export() {
    journalctl --user -u velia-daemon -o export --no-pager --after-cursor="$cursor" 2>&1 | grep -av '^_HOSTNAME='
}
check_journal() { journalctl --user -u velia-daemon -o cat --no-pager --after-cursor="$check_cursor" 2>&1; }
current_cursor() { journalctl --user -n 0 --show-cursor --no-pager 2>/dev/null | sed -n 's/^-- cursor: //p'; }
mark_journal() { check_cursor=$(current_cursor); }
connections() { nmcli -g NAME connection show; }
velia_connections() { connections | grep -c '^Velia '; }
ifindex() { cat /sys/class/net/velia0/ifindex 2>/dev/null; }
peer_ping() { ping -I velia0 -c 3 -W 2 10.2.0.1 >/dev/null 2>&1; }

# The agent log: lines already there when a check starts are skipped.
agent_mark() { wc -l <"$agent_log"; }
agent_events() { tail -n "+$(($1 + 1))" "$agent_log"; }
# The features-set bodies of the log after line $1, one JSON object per line.
features_after() { agent_events "$1" | jq -c 'select(.event == "request") | .body["features-set"]? // empty'; }
features_match() { features_after "$1" | jq -e "select($2)" >/dev/null 2>&1; }
last_features_match() { features_after "$1" | tail -n 1 | jq -e "select($2)" >/dev/null 2>&1; }

nft_table_up=0
url_recorder_up=0
handlers_up=0
cleanup() {
    [ "$handlers_up" -eq 1 ] && restore_handlers
    "$CLI" disconnect >/dev/null 2>&1
    "$CLI" logout >/dev/null 2>&1
    systemctl --user stop velia-daemon 2>/dev/null
    [ "$nft_table_up" -eq 1 ] && sudo nft delete table inet velia_gate >/dev/null 2>&1
    [ "$url_recorder_up" -eq 1 ] && sudo rm -f /usr/local/bin/xdg-open
    sudo nmcli networking on >/dev/null 2>&1
    rm -rf "$gate_dir" "$HOME/.config/velia"
    [ -n "${opened_pid:-}" ] && kill "$opened_pid" 2>/dev/null
    rm -rf "$HOME/.local/share/velia-gate-open" "$HOME/.local/share/applications/io.github.paol0b.VeliaGate.desktop" \
        "$XDG_RUNTIME_DIR/velia-gate-opened.txt" "$XDG_RUNTIME_DIR/velia-gate-url.txt"
    fake_env_cleanup
    nmcli connection delete id ProtonVPN >/dev/null 2>&1
    fence_down
}
trap cleanup EXIT

status_has() { out=$("$CLI" status 2>&1); grep -qF "$1" <<<"$out"; }
do_login() { printf '%s\n%s\n' "$password" "$totp" | "$CLI" login --username "$username" --password-stdin 2>&1; }
# Restarts the daemon and waits until it has a session or knows it has none.
restart_daemon() {
    systemctl --user restart velia-daemon
    wait_for 30 status_has "Session: $1"
}
# start_gate_fake [flags]: the fake server with the gate's flags, then the flags given.
start_gate_fake() { start_fake "${fake_flags[@]}" "$@"; }
# connected_to <text>: status shows a connected tunnel.
connected_now() { status_has 'Connection: connected'; }
# The certificate expiry in user.data of the connection, Unix seconds.
# nmcli has no field for the "user" setting: ask NetworkManager's settings over D-Bus.
cert_expires() {
    local uuid path
    uuid=$(nmcli -g connection.uuid connection show "$conn" 2>/dev/null) || return 1
    [ -n "$uuid" ] || return 1
    path=$(busctl --system --json=short call org.freedesktop.NetworkManager \
        /org/freedesktop/NetworkManager/Settings org.freedesktop.NetworkManager.Settings \
        GetConnectionByUuid s "$uuid" 2>/dev/null | jq -r '.data[0]') || return 1
    busctl --system --json=short call org.freedesktop.NetworkManager "$path" \
        org.freedesktop.NetworkManager.Settings.Connection GetSettings 2>/dev/null |
        jq -r '.data[0].user.data.data["velia.certificate-expires"] // empty'
}

# ---- Preparation ------------------------------------------------------------------------
systemctl --user stop velia-daemon 2>/dev/null
secret-tool clear application io.github.paol0b.Velia 2>/dev/null
rm -rf "$HOME/.cache/velia" "$HOME/.config/velia"
(umask 077 && mkdir -p "$gate_dir/no-plugins")
chmod 700 "$gate_dir"
[ -s /run/velia-peer/agent-ca.pem ] || { echo "FAIL preparation: no agent CA (peer.sh agent-up)"; exit 1; }
cursor=$(current_cursor)
[ -n "$cursor" ] || { echo "FAIL preparation: no journal cursor"; exit 1; }
install_dropin
write_extra_dropin zz-agent VELIA_API_URL=http://127.0.0.1:18080 VELIA_AGENT_CA=/run/velia-peer/agent-ca.pem
start_gate_fake --change-server-limits 2,5,20 || { echo "FAIL preparation: the fake server did not start"; exit 1; }
nmcli connection delete id ProtonVPN >/dev/null 2>&1
nmcli connection add type wireguard con-name ProtonVPN ifname proton0 \
    connection.autoconnect no save no >/dev/null
decoy_uuid=$(nmcli -g connection.uuid connection show ProtonVPN)
[ -n "$decoy_uuid" ] || { echo "FAIL preparation: no decoy profile"; exit 1; }
wait_for 30 status_has 'Session: logged-out' || { echo "FAIL preparation: the daemon did not start: $out"; exit 1; }

# ---- 1 ----------------------------------------------------------------------------------
out=$(do_login)
if grep -qF "Logged in as $username." <<<"$out"; then pass login; else fail login "$out"; fi

# ---- 2 ----------------------------------------------------------------------------------
out=$("$CLI" settings set netshield 1 port-forwarding on 2>&1)
mode=$(stat -c %a "$HOME/.config/velia/settings.toml" 2>&1)
shown=$("$CLI" settings 2>&1)
if grep -qF 'Settings saved.' <<<"$out" && [ "$mode" = 600 ] &&
    grep -q '^netshield = 1$' "$HOME/.config/velia/settings.toml" &&
    grep -q '^port_forwarding = true$' "$HOME/.config/velia/settings.toml" &&
    grep -qF 'netshield: 1' <<<"$shown"; then
    pass settings
else
    fail settings "out=[$out] mode=$mode shown=[$shown] file=[$(grep -E 'netshield|port_forwarding' "$HOME/.config/velia/settings.toml" 2>&1)]"
fi

# ---- 3 ----------------------------------------------------------------------------------
mark3=$(agent_mark)
add_peer_client 60 &
out=$("$CLI" connect 2>&1)
wait
st=$("$CLI" status 2>&1)
# The key goes through a pipe (never argv) and is kept on tmpfs for check 24.
sudo wg show velia0 private-key | (umask 077 && cat >"$keyfile")
chmod 600 "$keyfile" 2>/dev/null
ifindex0=$(ifindex)
if grep -qF 'Connected to CH#1.' <<<"$out" && grep -qF 'Protocol: wireguard (Smart)' <<<"$st" &&
    [ "$(wc -c <"$keyfile")" -ge 44 ] && [ -n "$ifindex0" ]; then
    pass connect_smart
else
    fail connect_smart "out=[$out] status=[$st] key bytes=$(wc -c <"$keyfile" 2>&1) ifindex=$ifindex0"
fi

# ---- 4 ----------------------------------------------------------------------------------
all_features='.["netshield-level"] == 1 and .["port-forwarding"] == true and .["split-tcp"] == true and .["randomized-nat"] == true'
agent_ok() { status_has 'Agent: connected' && features_match "$mark3" "$all_features"; }
if wait_for 30 agent_ok; then
    pass agent
else
    fail agent "status=[$out] features=[$(features_after "$mark3" | tr '\n' ' ')]"
fi

# ---- 5 ----------------------------------------------------------------------------------
forwarded() {
    status_has 'Forwarded port: 51234' &&
        agent_events "$mark3" | jq -e 'select(.event == "nat-pmp" and .op == 2 and .lifetime == 60)' >/dev/null 2>&1
}
if wait_for 30 forwarded; then
    pass port_forwarding
else
    fail port_forwarding "status=[$out] nat-pmp=[$(agent_events "$mark3" | grep -c nat-pmp)]"
fi

# ---- 6 ----------------------------------------------------------------------------------
# The agent's connection leaves through velia0 only (SO_BINDTODEVICE, unprivileged): another
# route to 10.2.0.1 never carries it. ss shows the bound interface after the local address.
bound() { ss -tnH state established dst 10.2.0.1:65432 2>/dev/null | grep -qF '%velia0:'; }
if wait_for 10 bound; then
    pass agent_bound_to_tunnel
else
    fail agent_bound_to_tunnel "sockets: $(ss -tnH dst 10.2.0.1 2>&1)"
fi

# ---- 7 ----------------------------------------------------------------------------------
mark7=$(agent_mark)
out=$("$CLI" settings set netshield 2 2>&1)
level2() { features_match "$mark7" '.["netshield-level"] == 2'; }
if wait_for 10 level2 && [ "$(ifindex)" = "$ifindex0" ]; then
    pass live_feature
else
    fail live_feature "out=[$out] ifindex '$(ifindex)' vs '$ifindex0' features=[$(features_after "$mark7" | tr '\n' ' ')]"
fi

# ---- 8 ----------------------------------------------------------------------------------
out=$("$CLI" netshield 2>&1)
if grep -qF 'Malware blocked: 3' <<<"$out" && grep -qF 'Ads blocked: 7' <<<"$out" &&
    grep -qF 'Trackers blocked: 5' <<<"$out"; then
    pass netshield_stats
else
    fail netshield_stats "$out"
fi

# ---- 9 ----------------------------------------------------------------------------------
mark9=$(agent_mark)
since=$(date +%s)
"$peer" agent-down
"$peer" agent-up --jail-certificates-before "$since" >/dev/null 2>&1
renewed() {
    agent_events "$mark9" | jq -se --argjson t "$since" '
        (map(.event == "jail" and .code == 86101) | index(true)) as $j
        | $j != null and (.[$j:] | any(.event == "session" and .not_before >= $t))' >/dev/null 2>&1 &&
        status_has 'Agent: connected'
}
if wait_for 30 renewed && [ "$(ifindex)" = "$ifindex0" ]; then
    pass agent_expired_renews
else
    fail agent_expired_renews "status=[$out] ifindex '$(ifindex)' vs '$ifindex0' log=[$(agent_events "$mark9" | grep -v '"request"' | tr '\n' ' ')]"
fi

# ---- 10 ---------------------------------------------------------------------------------
mark_journal
out=$(nmcli connection down id "$conn" 2>&1)
back() { connected_now && check_journal | grep -qF reconnecting; }
if wait_for 30 back && wait_for 10 peer_ping; then
    pass reconnect_after_loss
else
    fail reconnect_after_loss "down: $out; status: $("$CLI" status 2>&1)"
fi

# ---- 11 ---------------------------------------------------------------------------------
sudo nmcli networking off >/dev/null 2>&1
sleep 5
sudo nmcli networking on >/dev/null 2>&1
back_online() { connected_now && peer_ping; }
if wait_for 60 back_online; then
    pass network_down_up
else
    fail network_down_up "status: $("$CLI" status 2>&1)"
fi

# ---- 12 ---------------------------------------------------------------------------------
"$CLI" logout >/dev/null 2>&1
start_gate_fake --change-server-limits 2,5,20 --certificate-lifetime 120
out=$(do_login)
if ! grep -qF "Logged in as $username." <<<"$out"; then
    fail renewal_keeps_tunnel "login: $out"
else
    add_peer_client 60 &
    out=$("$CLI" connect 2>&1)
    wait
    expires0=$(cert_expires)
    index12=$(ifindex)
    ping_out=$(ping -I velia0 -i 0.5 -c 160 -W 1 10.2.0.1 2>&1)
    loss=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' <<<"$ping_out")
    grew() { [ -n "$(cert_expires)" ] && [ "$(cert_expires)" -gt "$expires0" ] && [ "$(cert_expires)" -gt "$(date +%s)" ]; }
    if ! grep -qF 'Connected to CH#1.' <<<"$out" || [ -z "$expires0" ]; then
        fail renewal_keeps_tunnel "connect: [$out] expires '$expires0' settings=[$(cert_expires)]"
    elif [ -z "$loss" ] || ! awk -v l="$loss" 'BEGIN { exit !(l <= 2) }'; then
        fail renewal_keeps_tunnel "loss '$loss'%: $(tail -n 2 <<<"$ping_out")"
    elif ! wait_for 30 grew; then
        fail renewal_keeps_tunnel "user.data did not grow: '$expires0' then '$(cert_expires)', now $(date +%s)"
    elif [ "$(ifindex)" != "$index12" ] || [ -z "$index12" ]; then
        fail renewal_keeps_tunnel "ifindex '$(ifindex)' vs '$index12'"
    else
        pass renewal_keeps_tunnel
    fi
fi

# ---- 13 ---------------------------------------------------------------------------------
"$CLI" logout >/dev/null 2>&1
start_gate_fake --change-server-limits 2,5,20 --certificate-lifetime 40
out=$(do_login)
if ! grep -qF "Logged in as $username." <<<"$out"; then
    fail adopt_expired_renews "login: $out"
else
    add_peer_client 60 &
    out=$("$CLI" connect 2>&1)
    wait
    expires=$(cert_expires)
    if ! grep -qF 'Connected to CH#1.' <<<"$out" || [ -z "$expires" ]; then
        fail adopt_expired_renews "connect: [$out] expires '$expires'"
    else
        systemctl --user stop velia-daemon
        expired_long_ago() { [ "$(date +%s)" -gt $(($(cert_expires) + 5)) ]; }
        wait_for 120 expired_long_ago
        mark_journal
        systemctl --user start velia-daemon
        adopted_renewed() { connected_now && [ "$(cert_expires)" -gt "$(date +%s)" ]; }
        if wait_for 30 adopted_renewed && ! check_journal | grep -qF certificate-expired; then
            pass adopt_expired_renews
        else
            fail adopt_expired_renews "status=[$("$CLI" status 2>&1)] expires=$(cert_expires) now=$(date +%s) journal=[$(check_journal | grep -F certificate-expired | head -n 2)]"
        fi
    fi
fi

# ---- 14 ---------------------------------------------------------------------------------
"$CLI" disconnect >/dev/null 2>&1
write_extra_dropin zz-no-plugins "VELIA_NM_VPN_DIRS=$gate_dir/no-plugins"
restart_daemon logged-in
connect_out=$("$CLI" connect --protocol stealth 2>&1)
rc=$?
remove_extra_dropin zz-no-plugins
restart_daemon logged-in
if [ "$rc" -eq 1 ] && grep -qF 'Stealth is not available' <<<"$connect_out"; then
    pass stealth_unavailable
else
    fail stealth_unavailable "rc=$rc out=[$connect_out]"
fi

# ---- 15 ---------------------------------------------------------------------------------
mark15=$(agent_mark)
out=$("$CLI" connect --protocol stealth 2>&1)
rc=$?
sink_seen() { agent_events "$mark15" | jq -e 'select(.event == "tls-sink" and .first_byte == 22)' >/dev/null 2>&1; }
if [ "$rc" -eq 1 ] && grep -qF 'Connection failed: stealth:' <<<"$out" && wait_for 10 sink_seen &&
    [ "$(velia_connections)" = 0 ]; then
    pass stealth_attempt
else
    fail stealth_attempt "rc=$rc out=[$out] sink=[$(agent_events "$mark15" | grep -c tls-sink)] conns=[$(connections | tr '\n' ',')]"
fi

# ---- 16 ---------------------------------------------------------------------------------
mark16=$(agent_mark)
mark_journal
sudo nft -f - <<'RULES'
table inet velia_gate {
    chain out {
        type filter hook output priority 0; policy accept;
        ip daddr 198.18.77.2 udp dport 51820 drop
    }
}
RULES
nft_table_up=1
out=$("$CLI" connect 2>&1)
rc=$?
sudo nft delete table inet velia_gate
nft_table_up=0
probe_line=$(check_journal | grep -nF 'smart probe failed' | head -n 1 | cut -d: -f1)
stealth_line=$(check_journal | grep -nF 'stealth attempt' | head -n 1 | cut -d: -f1)
sink_count=$(agent_events "$mark16" | jq -c 'select(.event == "tls-sink")' | wc -l)
if [ "$rc" -eq 1 ] && grep -qF 'Connection failed: stealth:' <<<"$out" &&
    [ -n "$probe_line" ] && [ -n "$stealth_line" ] && [ "$probe_line" -lt "$stealth_line" ] &&
    [ "$sink_count" -ge 1 ] && [ "$(velia_connections)" = 0 ]; then
    pass smart_fallback
else
    fail smart_fallback "rc=$rc out=[$out] probe line '$probe_line' stealth line '$stealth_line' sinks=$sink_count conns=[$(connections | tr '\n' ',')]"
fi

# ---- 17 ---------------------------------------------------------------------------------
"$CLI" settings exclude CH >/dev/null 2>&1
out=$("$CLI" connect CH 2>&1)
rc=$?
"$CLI" settings include CH >/dev/null 2>&1
if [ "$rc" -eq 1 ] && grep -qF excluded <<<"$out"; then
    pass excluded
else
    fail excluded "rc=$rc out=[$out]"
fi

# ---- 18 ---------------------------------------------------------------------------------
mark18=$(agent_mark)
out=$("$CLI" profile add --name Gate --server 'CH#1' --protocol wireguard --netshield 0 2>&1)
profile_id=$(sed -n 's/^Profile \([^ ]*\) saved\.$/\1/p' <<<"$out")
if [ -z "$profile_id" ]; then
    fail profile "profile add: $out"
else
    out=$("$CLI" connect --profile "$profile_id" 2>&1)
    st=$("$CLI" status 2>&1)
    level0() { last_features_match "$mark18" '.["netshield-level"] == 0'; }
    if grep -qF 'Connected to CH#1.' <<<"$out" && grep -qF 'Profile: Gate' <<<"$st" && wait_for 20 level0; then
        pass profile
    else
        fail profile "out=[$out] status=[$st] features=[$(features_after "$mark18" | tr '\n' ' ')]"
    fi
    "$CLI" disconnect >/dev/null 2>&1
fi

# ---- 19 ---------------------------------------------------------------------------------
# Connect and go: the user service manager starts the opener in a unit of its own, outside
# velia-daemon.service and its limits, and the app survives a restart of the daemon. A website's
# address reaches the opener byte for byte: no `$` expansion from the manager's environment.
open_dir="$HOME/.local/share/velia-gate-open"
open_report="$XDG_RUNTIME_DIR/velia-gate-opened.txt"
mkdir -p "$open_dir" "$HOME/.local/share/applications"
rm -f "$open_report"
cat >"$open_dir/opened.sh" <<'EOF'
#!/bin/sh
{ grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status; cat /proc/self/cgroup; echo "pid $$"; } >"$XDG_RUNTIME_DIR/velia-gate-opened.txt"
exec sleep 300
EOF
chmod 700 "$open_dir/opened.sh"
printf '[Desktop Entry]\nType=Application\nName=Velia gate\nExec=%s\n' "$open_dir/opened.sh" \
    >"$HOME/.local/share/applications/io.github.paol0b.VeliaGate.desktop"
out=$("$CLI" profile add --name Opener --server 'CH#1' --protocol wireguard \
    --open-app io.github.paol0b.VeliaGate.desktop 2>&1)
open_id=$(sed -n 's/^Profile \([^ ]*\) saved\.$/\1/p' <<<"$out")
opened_pid=""
app_ok=no
if [ -z "$open_id" ]; then
    app_detail="profile add: $out"
else
    mark_journal
    open_out=$("$CLI" connect --profile "$open_id" 2>&1)
    reported() { [ -s "$open_report" ] && grep -q '^pid ' "$open_report"; }
    wait_for 20 reported
    report=$(cat "$open_report" 2>&1)
    opened_pid=$(sed -n 's/^pid //p' "$open_report" 2>/dev/null)
    logged() { check_journal | grep -qF 'opened the application io.github.paol0b.VeliaGate.desktop of the profile'; }
    opened_logged=no
    wait_for 20 logged && opened_logged=yes
    restart_daemon logged-in
    alive=no
    [ -n "$opened_pid" ] && kill -0 "$opened_pid" 2>/dev/null && alive=yes
    if grep -qF 'Connected to CH#1.' <<<"$open_out" && grep -qx $'NoNewPrivs:\t0' <<<"$report" &&
        grep -qx $'Seccomp:\t0' <<<"$report" && grep -qF '/app.slice/app-velia-io.github.paol0b.VeliaGate@' <<<"$report" &&
        ! grep -qF velia-daemon.service <<<"$report" && [ "$opened_logged" = yes ] && [ "$alive" = yes ]; then
        app_ok=yes
    fi
    app_detail="logged=$opened_logged alive=$alive connect=[$open_out] report=[$report] journal=[$(check_journal | grep -F 'of the profile')]"
    "$CLI" profile remove "$open_id" >/dev/null 2>&1
    "$CLI" disconnect >/dev/null 2>&1
fi
[ -n "$opened_pid" ] && kill "$opened_pid" 2>/dev/null
rm -rf "$open_dir" "$open_report" "$HOME/.local/share/applications/io.github.paol0b.VeliaGate.desktop"
# The website goes through the desktop portal, which hands an http/https address to the user's
# default handler of the scheme. The gate registers a recorder as that handler (a .desktop file
# and the mimeapps.list defaults, restored at the end) and keeps the same recorder in place of
# xdg-open (/usr/local/bin comes before /usr/bin in systemd's search path) for the fallback.
# The recorder writes the arguments it got, one per line, and whether the tunnel interface was
# up at that moment.
url_ok=no
url_target='https://gate.invalid/open?home=${HOME}&v=$HOME&q=a%20b&p=$$&h=%25h%25%25'
url_report="$XDG_RUNTIME_DIR/velia-gate-url.txt"
url_state="$XDG_RUNTIME_DIR/velia-gate-url-state.txt"
handler_desktop="$HOME/.local/share/applications/io.github.paol0b.VeliaGateUrl.desktop"
mimeapps="$HOME/.config/mimeapps.list"
mimeapps_saved="$gate_dir/mimeapps.list.saved"
restore_handlers() {
    if [ -e "$mimeapps_saved" ]; then cp -f "$mimeapps_saved" "$mimeapps"; else rm -f "$mimeapps"; fi
    rm -f "$handler_desktop"
    update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1
}
rm -f "$url_report" "$url_state"
if [ -e /usr/local/bin/xdg-open ]; then
    url_detail="/usr/local/bin/xdg-open already exists"
else
    printf '#!/bin/sh\n[ -d /sys/class/net/velia0 ] && up=up || up=down\nprintf "%%s\\n" "$up" >"$XDG_RUNTIME_DIR/velia-gate-url-state.txt"\nprintf "%%s\\n" "$#" "$@" >"$XDG_RUNTIME_DIR/velia-gate-url.txt"\n' |
        sudo tee /usr/local/bin/xdg-open >/dev/null
    sudo chmod 755 /usr/local/bin/xdg-open
    url_recorder_up=1
    mkdir -p "$gate_dir" "$HOME/.config" "$HOME/.local/share/applications"
    if [ -e "$mimeapps" ]; then cp -f "$mimeapps" "$mimeapps_saved"; else rm -f "$mimeapps_saved"; fi
    printf '[Desktop Entry]\nType=Application\nName=Velia gate URL\nExec=/usr/local/bin/xdg-open %%u\nMimeType=x-scheme-handler/http;x-scheme-handler/https;\nNoDisplay=true\n' \
        >"$handler_desktop"
    update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1
    handlers_up=1
    xdg-mime default io.github.paol0b.VeliaGateUrl.desktop x-scheme-handler/http x-scheme-handler/https >/dev/null 2>&1
    handler_http=$(xdg-mime query default x-scheme-handler/http 2>&1)
    handler_https=$(xdg-mime query default x-scheme-handler/https 2>&1)
    out=$("$CLI" profile add --name Website --server 'CH#1' --protocol wireguard --open-url "$url_target" 2>&1)
    url_id=$(sed -n 's/^Profile \([^ ]*\) saved\.$/\1/p' <<<"$out")
    if [ -z "$url_id" ]; then
        url_detail="profile add: $out"
    elif [ "$handler_http" != io.github.paol0b.VeliaGateUrl.desktop ] || [ "$handler_https" != io.github.paol0b.VeliaGateUrl.desktop ]; then
        url_detail="default handlers not registered: http=[$handler_http] https=[$handler_https]"
    else
        mark_journal
        url_out=$("$CLI" connect --profile "$url_id" 2>&1)
        url_logged() { check_journal | grep -qF 'opened the website of the profile'; }
        wait_for 20 url_logged
        recorded() { [ -s "$url_report" ] && [ -s "$url_state" ]; }
        wait_for 20 recorded
        url_got=$(cat "$url_report" 2>&1)
        url_up=$(cat "$url_state" 2>&1)
        if grep -qF 'Connected to CH#1.' <<<"$url_out" && [ "$url_got" = "$(printf '1\n%s' "$url_target")" ] &&
            [ "$url_up" = up ]; then
            url_ok=yes
        fi
        url_detail="got=[$url_got] tunnel_when_opened=[$url_up] connect=[$url_out] journal=[$(check_journal | grep -F 'of the profile')]"
        "$CLI" profile remove "$url_id" >/dev/null 2>&1
        "$CLI" disconnect >/dev/null 2>&1
    fi
    restore_handlers
    handlers_up=0
    sudo rm -f /usr/local/bin/xdg-open
    url_recorder_up=0
fi
rm -f "$url_state"
rm -f "$url_report"
if [ "$app_ok" = yes ] && [ "$url_ok" = yes ]; then
    pass connect_and_go
else
    fail connect_and_go "website=$url_ok [$url_detail] app=$app_ok [$app_detail]"
fi

# ---- 20 ---------------------------------------------------------------------------------
"$CLI" settings set custom-dns 10.2.0.53 >/dev/null 2>&1
out=$("$CLI" connect 2>&1)
dns=$(resolvectl dns velia0 2>&1)
if grep -qF 10.2.0.53 <<<"$dns" && ! grep -qF 10.2.0.1 <<<"$dns"; then
    pass custom_dns
else
    fail custom_dns "connect=[$out] dns=[$dns]"
fi
"$CLI" settings set custom-dns none >/dev/null 2>&1
"$CLI" disconnect >/dev/null 2>&1

# ---- 21 ---------------------------------------------------------------------------------
"$CLI" logout >/dev/null 2>&1
start_fake --tls-ports 443 --synthetic-servers 0 --max-tier 0 --extra-server 'CH#2:0:0.5' --change-server-limits 2,5,20
out=$(do_login)
if ! grep -qF "Logged in as $username." <<<"$out"; then
    fail free_plan "login: $out"
else
    mark21=$(agent_mark)
    add_peer_client 60 &
    out=$("$CLI" connect 2>&1)
    wait
    out1=$("$CLI" change-server 2>&1)
    out2=$("$CLI" change-server 2>&1)
    rc2=$?
    sleep 6
    out3=$("$CLI" change-server 2>&1)
    rc3=$?
    st=$("$CLI" status 2>&1)
    wait_s=$(sed -n 's/^Change server: in \([0-9]*\)s$/\1/p' <<<"$st")
    nfeat=$(features_after "$mark21" | wc -l)
    if grep -qF 'Connected to CH#1.' <<<"$out" && [ "$nfeat" -eq 0 ] &&
        grep -qF 'Connected to CH#2.' <<<"$out1" && [ "$rc2" -eq 1 ] && grep -qF 'available in' <<<"$out2" &&
        [ "$rc3" -eq 0 ] && [ -n "$wait_s" ] && [ "$wait_s" -ge 15 ] && [ "$wait_s" -le 20 ]; then
        pass free_plan
    else
        fail free_plan "connect=[$out] features=$nfeat c1=[$out1] c2=[$rc2 $out2] c3=[$rc3 $out3] status=[$st]"
    fi
    "$CLI" disconnect >/dev/null 2>&1
fi

# ---- 22 ---------------------------------------------------------------------------------
"$peer" agent-down
"$peer" agent-up --jail-code 86112 >/dev/null 2>&1
"$CLI" connect >/dev/null 2>&1
jailed() { status_has 'Connection: disconnected' && grep -qF 'Last error: max-sessions:' <<<"$out"; }
if wait_for 30 jailed; then
    seen=""
    end=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$end" ]; do
        [ "$(velia_connections)" != 0 ] && seen="yes"
        sleep 1
    done
    if [ -z "$seen" ]; then pass max_sessions; else fail max_sessions "a Velia connection came back"; fi
else
    fail max_sessions "$out"
fi
"$peer" agent-down
"$peer" agent-up >/dev/null 2>&1

# ---- 23 ---------------------------------------------------------------------------------
"$CLI" logout >/dev/null 2>&1
write_extra_dropin zz-route VELIA_API_URL=http://127.0.0.1:18089 VELIA_DOH_URL=http://127.0.0.1:18053/dns-query
start_gate_fake --change-server-limits 2,5,20 --doh-listen 127.0.0.1:18053 --doh-answer 127.0.0.1:18080
restart_daemon logged-out
mark_journal
out=$(do_login)
logged_in=0
grep -qF "Logged in as $username." <<<"$out" && logged_in=1
routed=0
check_journal | grep -qF 'alternative route selected' && routed=1
"$CLI" settings set alternative-routing off >/dev/null 2>&1
"$CLI" logout >/dev/null 2>&1
restart_daemon logged-out
out_off=$(do_login)
rc_off=$?
"$CLI" settings set alternative-routing on >/dev/null 2>&1
remove_extra_dropin zz-route
start_gate_fake --change-server-limits 2,5,20
restart_daemon logged-out
if [ "$logged_in" -eq 1 ] && [ "$routed" -eq 1 ] && [ "$rc_off" -eq 1 ]; then
    pass alternative_routing
else
    fail alternative_routing "login=[$out] routed=$routed off: rc=$rc_off [$out_off]"
fi

# ---- 24 ---------------------------------------------------------------------------------
daemon_journal_export >"$journal"
leaks=""
for needle in fake-access- fake-refresh- fake-uid- "$password" "$totp" "$username" 'BEGIN CERTIFICATE'; do
    if grep -qF -e "$needle" "$journal"; then
        case "$needle" in
            fake-* | BEGIN*) leaks+="$needle " ;;
            *) leaks+="(a credential) " ;;
        esac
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

# ---- 25 ---------------------------------------------------------------------------------
gone() { ! ip link show velia0 >/dev/null 2>&1 && [ "$(velia_connections)" = 0 ]; }
if wait_for 10 gone; then
    pass no_leftovers
else
    fail no_leftovers "links: $(ip -br link | tr '\n' ',') conns: $(connections | tr '\n' ',')"
fi

# ---- 26 ---------------------------------------------------------------------------------
now_uuid=$(nmcli -g connection.uuid connection show ProtonVPN 2>&1)
if [ "$now_uuid" = "$decoy_uuid" ]; then
    pass decoy_untouched
else
    fail decoy_untouched "uuid '$now_uuid' instead of '$decoy_uuid'"
fi
nmcli connection delete id ProtonVPN >/dev/null 2>&1

[ "$fails" -eq 0 ]
