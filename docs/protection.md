# Kill switch, split tunneling and recovery

## velia-helper

`velia-helper` is the privileged part of Velia. It is a system service on the system bus
(`io.github.paol0b.Velia.Helper1`), running as the system user `velia-helper` with only
`CAP_NET_ADMIN` and `CAP_BPF`. It does two things for `velia-daemon`:

- the kill switch: the nftables tables `inet velia_ks` and `ip6 velia_ks_ipv6`, loaded as one
  JSON document through `/usr/sbin/nft`;
- split tunneling: an eBPF program (`cgroup/sock_create`, written in C and built with `clang`)
  that marks the sockets of the listed apps, and `ip rule` entries (protocol 86) for
  address ranges.

It exits after 30 seconds without work. A second unit, `velia-helper-boot.service`, loads the
advanced kill switch before the network comes up. Polkit decides who may call the service. The
binary takes `--boot` (for that unit), `--recover` (see Recovery) and `--version`.

The local install (`tools/install/install.sh`, see [install.md](install.md)) puts the
binary in `/usr/local/libexec/velia-helper`. The test VM gets it from `vm/install-velia.sh`, in
`/usr/libexec/velia-helper`. There is no package yet.

### Kill switch

`velia-cli settings set kill-switch standard` (or `advanced`) turns it on. `velia-cli status`
then shows `Kill switch: standard, blocking` while it blocks.

- Standard blocks from `connect` until you disconnect, also while Velia reconnects. When the
  reconnection stops (the session expired, Proton refused the client, the plan does not
  include the target, or the API is blocked with alternative routing off), the block ends. When
  the tunnel ends because its certificate expired or Proton's server refused it, the block stays
  until you disconnect or connect again.
- Advanced blocks whenever Velia is not connected, also after a reboot, before you log in.
- To log in and to fetch certificates while the kill switch blocks, Velia reaches the API through
  alternative routing (DNS-over-HTTPS, on port 443). Turn it on with
  `velia-cli settings set alternative-routing on`. With it off, connects fail with a clear
  message and `status` shows a `Notice: settings:` line. Velia never uses DNS-over-HTTPS against
  the setting.
- While the kill switch blocks, an IPv6-only network needs CLAT or a real AAAA record for the API:
  answers inside a NAT64 prefix are refused.
- Without `velia-helper`, a connect that needs the IPv6 block (the server has no IPv6, or the
  IPv6 setting is off) fails with the error `helper`. It fails closed.
- Outbound flows opened before the kill switch engaged are cut. Inbound connections established
  before it engaged can stay open outside the tunnel (the conntrack entry of an established TCP
  connection lives up to 5 days). Restart those connections to cut them.
- With the kill switch off, a hostile local network can pull traffic out of the tunnel (the
  TunnelVision class: DHCP option 121, or a network that uses the tunnel's prefix). Velia
  promises nothing against it then. With the kill switch on, nftables stops it.
- Any process of the same user can use the API exception (TCP port 443 while blocked). The kill
  switch protects against leaks, not against a hostile program of your own user, which can
  also turn it off.
- Advanced mode and a failed boot unit: a static block is loaded. It ignores "Allow LAN", so on
  a machine without a screen use the console. `status` shows the failure. Leave it with
  `sudo /usr/libexec/velia-helper --recover`. If `nft` itself is broken at boot, the network
  is open, and the daemon says so in `Last error`.
- `velia-cli kill-switch off` may ask for the administrator password and waits for it, up to
  150 seconds.

### Split tunneling

`velia-cli settings set split-tunneling exclude` (or `include`) turns it on. It works only while
Velia is connected. Velia knows an app by the name of its systemd unit
(`app-<id>@<x>.service`, `app-<id>-<x>.scope`, `app-flatpak-<id>-<x>.scope`).

- In exclude mode the listed apps go outside the tunnel. In include mode only the listed apps
  go through it. Address ranges (`split add exclude ip 10.0.0.0/8`) go by `ip rule`.
- Changing the lists or the mode closes the open connections of the affected apps.
- In include mode, apps whose unit name is not recognised, and apps moved into a new group late,
  stay outside the tunnel, as part of "everything not included".
- `velia-cli run -- command args` starts the command in its own scope,
  `app-velia\x2dsplit-<random>.scope`. Split tunneling counts that scope as listed in both modes:
  the command goes outside the tunnel in exclude mode and through it in include mode. It waits up
  to 2 seconds for split tunneling to cover the new scope. It exits with 127 when the command is
  not found and 126 when it cannot run. Split tunneling need not be on.
- When more than eight new apps start within about 50 ms, an excluded app after the eighth can
  send its first connection through the tunnel. That is the safe direction.
- A connection already bound to the tunnel address stays in the tunnel after an exclude. Reply
  packets of excluded apps that have no full socket (the reset after a close) are dropped.
- Two `split add` or `split remove` commands at the same time can lose one update: each reads the
  list, changes it and writes it back.
- When the system is under heavy load and the privileged service takes more than 1 s to receive a
  list change, `velia-cli split add` returns before the change is active, and an app started in
  that instant sends its first connection through the tunnel. The daemon's log says so.
- Velia does not watch processes by path. Use `velia-cli run`.

## Recovery

If the network is blocked and you want it back, in this order. With the local install, the helper
is `/usr/local/libexec/velia-helper` instead of `/usr/libexec/velia-helper`, here and below.

```sh
velia-cli kill-switch off                       # as the user that owns the rules
sudo /usr/libexec/velia-helper --recover        # in a terminal, without D-Bus
```

`--recover` removes everything Velia put in the system: the tables `inet velia_ks` and
`ip6 velia_ks_ipv6`, the `ip rule` entries with protocol 86, the eBPF pins of split tunneling,
the saved state and the boot fallback flag. A corrupt `state.json.bad` stays, for you to read.
It masks `velia-helper.service` for the runtime while it works and unmasks it at the end. The
last line is `velia-helper: recovery done`. If it was killed in the middle, run
`systemctl unmask --runtime velia-helper.service`. When it is done it sends one hint on the
system bus (only root and `velia-helper` may send it), and the daemon reads the state of
`velia-helper` again: `velia-cli status` then shows what the kernel has, not `blocking`. The
recovery does not depend on the bus: if the hint cannot be sent, it says so, and `status` stays
stale until the daemon restarts.

`--recover` does not change your settings. With the kill switch still `standard` or `advanced`,
the daemon puts it back at its next change (a connection, a settings change), and at the next
login or reboot. To keep it off afterwards, run `velia-cli settings set kill-switch off`.

If the boot unit blocks the network at start and you cannot log in, add
`systemd.mask=velia-helper-boot.service` to the kernel command line for one boot.

### Known issues

- NetworkManager 1.58.1 can crash during a Stealth activation (an upstream bug). Velia removes the
  `velia0` that is left over. Proton's plugin can leave its own IPv4 block until the next reboot.
  To look at what is left, run `ip rule` and `ip route show table all`; Proton's fwmark is
  `0xea13b2c`. Velia does not remove these entries, because they belong to another program.
  A reboot clears them.
- With firewalld, IPv6 replies on `velia0` are dropped by firewalld's reverse-path check. Velia
  works around it with a routing rule for the tunnel's IPv6 address.
- Four hostile local users can fill the places for the administrator question of
  `kill-switch off`. This can only deny that action. `--recover` does not depend on the bus.
- While the kill switch blocks, a sign-in that needs human verification (CAPTCHA) needs the kill
  switch turned off first: only the daemon may reach Proton, not the verification window.

