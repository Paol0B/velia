# Shared by gate-connection.sh and measure-daemon.sh: the fake Proton server, the test-API drop-in
# of velia-daemon and the WireGuard peer. Sourced, not run. Runs inside the VM, as velia.
# The caller has already refused to run outside the test VM.

bin="$HOME/.local/bin"
fake_env_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# velia-cli through the route guard: connect, reconnect and change-server send nothing when the route to the
# peer is not a test link (cli-guard.sh).
CLI="$fake_env_dir/cli-guard.sh"
peer="$fake_env_dir/peer.sh"
dropin_dir="$HOME/.config/systemd/user/velia-daemon.service.d"
fake_dir="$XDG_RUNTIME_DIR/velia-fake"
password='correct horse battery staple'
username=velia-test
totp=918273
client_key=""

# wait_for <seconds> <command...>: run the command every second until it succeeds.
wait_for() {
    local end=$((SECONDS + $1))
    shift
    while true; do
        "$@" && return 0
        [ "$SECONDS" -lt "$end" ] || return 1
        sleep 1
    done
}

# Points velia-daemon at the fake server (the daemon must be built with insecure-test-transport).
install_dropin() {
    mkdir -p "$dropin_dir"
    cat >"$dropin_dir/test-api.conf" <<'CONF'
[Service]
Environment=VELIA_API_URL=http://127.0.0.1:18080
CONF
    systemctl --user daemon-reload
}

stop_fake() {
    systemctl --user stop velia-fake-proton 2>/dev/null
    systemctl --user reset-failed velia-fake-proton 2>/dev/null
}

# start_fake [extra velia-fake-proton flags]: 15000 servers on 127.0.0.1:18080.
start_fake() {
    stop_fake
    rm -f "$fake_dir/client.pub"
    mkdir -p "$fake_dir"
    systemd-run --user --quiet --unit=velia-fake-proton "$bin/velia-fake-proton" \
        --listen 127.0.0.1:18080 --wg-endpoint 198.18.77.2:51820 \
        --wg-public-key-file /run/velia-peer/server.pub --synthetic-servers 15000 \
        --client-key-out "$fake_dir/client.pub" "$@"
    # Ready when the handler answers: the fake listens before its handler is mounted (it builds the server list in
    # between) and answers a bare 404 to everything until then.
    wait_for 30 bash -c '[ "$(curl -s -m 2 -o /dev/null -w "%{http_code}" http://127.0.0.1:18080/tests/ping)" = 200 ]' 2>/dev/null
}

# write_extra_dropin <name> <VAR=value>...: a second drop-in, read after test-api.conf, so its
# values win. Takes effect at the next start of velia-daemon.
write_extra_dropin() {
    local name=$1 v
    shift
    mkdir -p "$dropin_dir"
    {
        echo '[Service]'
        for v in "$@"; do echo "Environment=\"$v\""; done
    } >"$dropin_dir/$name.conf"
    systemctl --user daemon-reload
}

remove_extra_dropin() {
    rm -f "$dropin_dir/$1.conf"
    systemctl --user daemon-reload
}

# Removes what the fake setup added: the drop-in, the fake server and its files.
fake_env_cleanup() {
    stop_fake
    rm -rf "$dropin_dir" "$fake_dir"
    systemctl --user daemon-reload
}

read_client_key() { [ -s "$fake_dir/client.pub" ] && client_key=$(cat "$fake_dir/client.pub"); }

# Waits for the client key the fake server writes, then lets the peer accept it.
add_peer_client() {
    wait_for "${1:-20}" read_client_key && "$peer" add-client "$client_key" >/dev/null 2>&1
}

# The uplink fence (fence.sh): installed before the first product or probe command of a script, removed in its
# cleanup, which also prints how many packets it dropped. Sourced scripts only.
fence_up() { "$fake_env_dir/fence.sh" reset; }
fence_count() { "$fake_env_dir/fence.sh" count; }
fence_report() {
    local n
    n=$("$fake_env_dir/fence.sh" count)
    echo "NOTE uplink fence: $n packets dropped"
    if [ "${n:-0}" != 0 ]; then
        "$fake_env_dir/fence.sh" dests | sed 's/^/NOTE   uplink fence dropped (count address): /'
    fi
}
fence_down() {
    fence_report
    "$fake_env_dir/fence.sh" down
}
