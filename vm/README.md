# Test VM

A Fedora 45 KDE virtual machine for all network, connection and kill switch tests. These tests change routes, firewall and boot behaviour, so they run only in the VM, never on the host's network.

The VM is `velia-test-f45` in `qemu:///session`. It does not use `qemu:///system`, libvirt's `default` network or the host's NetworkManager. The network is `passt` (user mode), with port 2222 on the host forwarded to port 22 of the VM.

- 4 vCPUs, 6 GB of RAM (not shared with the host), 40 GB qcow2 disk.
- User `velia`, passwordless `sudo`, SSH key access only.
- Dedicated SSH key `~/.local/share/velia-vm/id_ed25519`, never the host user's keys.
- Images in `~/.local/share/libvirt/images/velia/`. None of this goes into the repository.
- SPICE display on `127.0.0.1:5930`. SDDM logs in to the Plasma session automatically; cloud-init disables Plasma Login Manager and the first-boot setup.

**Only one person or process may use the VM at a time.** Gates, measures and the fence change its network and firewall and may reboot it.

## Create, use, stop, delete

```
vm/create.sh                               # create or start; waits for SSH and cloud-init (first run: 10-30 min)
vm/ssh.sh 'systemctl is-active sddm'       # run a command as velia; with no arguments, open a shell
tools/build-env.sh remote-viewer spice://127.0.0.1:5930    # see the screen
virsh -c qemu:///session start velia-test-f45
virsh -c qemu:///session shutdown velia-test-f45
vm/destroy.sh [--yes]                      # delete the VM and its two files; keeps the base image and the SSH key
```

With a Plasma session open, `virsh shutdown` may not power the VM off, because PowerDevil handles the power button. Use `vm/ssh.sh 'sudo systemctl poweroff'`.

For a second VM, set `VM_NAME`, `VM_SSH_PORT` and `VM_SPICE_PORT` (`create.sh`, `destroy.sh`; `ssh.sh` reads only the SSH port). `ssh.sh` does not remember host keys, because the VM is rebuilt often.

## Running tests

Guest scripts that change networking refuse to run outside the VM: they need `VELIA_TEST_VM=1` and the provisioning marker of the VM. The first lines of each script give its usage.

- `install-velia.sh [--test-transport]`: builds Velia and installs it in the VM, including `velia-helper` in the system paths. `--test-transport` adds the fake Proton server, agent and echo service and a daemon that reads `VELIA_API_URL`. Never use the fake server with a real account.
- `run.sh [--env K=V]... <file> [args]`: runs a program in the VM as a transient systemd user unit, so a tunnel that cuts SSH does not stop it, and exits with its exit code. `VELIA_RUN_MAX` (default 900 s) limits the run; `VELIA_RUN_POLL` (default 2 s) sets the polling.
- `copy.sh <file> <path-in-vm>`: copies a file over SSH and keeps the execute bit.
- `cargo-test.sh [--root] <cargo test args>`: builds the tests and runs the `#[ignore]` ones in the VM, behind the uplink fence; `--root` runs them as root. The NetworkManager tests need the peer: `vm/run.sh --env VELIA_TEST_VM=1 vm/guest/peer.sh up`, then `vm/cargo-test.sh -p velia-net --test nm_wireguard`.

The three gates run from the host. Each prepares the VM, installs Velia with the test transport, runs its checks, stops what it started in the VM and exits 0 only on PASS.

| Gate | Checks | Last line |
|---|---|---|
| `gate-connection.sh` | 16 | `GATE PASS (16 checks)` or `GATE FAIL (<k> of 16)` |
| `gate-features.sh` | 26 | `GATE PASS (26 checks)` or `GATE FAIL (<k> of 26)` |
| `gate-protection.sh` | 49 | `GATE PASS (<n> checks, reboot: clean\|RESET)` or `GATE FAIL (<k> of <n>, reboot: ...)`, plus `nm crashes: N` if any |

`gate-protection.sh` first runs `guest/route-guard-selftest.sh`, then reboots the VM between its parts. `RESET` means a clean shutdown hung and the VM was reset.

`guest/prepare.sh` (run by the gates) installs the test packages, creates the user `intruder` (the "other user", who never logs in) and runs `guest/secret-service-fixture.sh`, which replaces KWallet with a gnome-keyring unlocked with an empty password, so that no password dialog blocks the tests. `guest/protun-plugin.sh` installs Proton's `protun` plugin for Stealth tests.

## Fake world and peer

All of this runs inside the VM.

- `guest/peer.sh up|down|add-client <public-key>`: a WireGuard peer in a namespace, in place of a Proton server. `agent-up [options]` and `agent-down` control `velia-fake-agent` (`10.2.0.1:65432`, NAT-PMP on `10.2.0.1:5351`), after `up`.
- `guest/world.sh up|down|status|api-up [options]|api-down`: the `velia-world` namespace in place of the Internet, with DHCP, IPv6 advertisements, DNS and an echo service. Logs: `/run/velia-world/dns.log` and `echo.log`. `up` moves the default route into the world and keeps `enp1s0` for SSH over IPv4; `down` restores it. `api-up` starts the fake Proton server there; write `--listen ADDR` and `--doh-listen ADDR` as two words.
- Test names are `gate.test` and `api.gate.test`. The `.invalid` variants work only with `dig @server`: systemd-resolved never sends them.

## Leak checks and the uplink fence

- `guest/leakwatch.sh start NAME [--peer] | stop NAME | count NAME 'FILTER'`: `tcpdump` on every way out of the VM except `lo` and `velia0`. `stop` prints `leaks=<n>`; if it cannot guarantee the count, it exits 1 with no `leaks=` line. Run `peer.sh up` before `start NAME --peer`.
- `count` reads outgoing packets on `vworld-host` only: filter with `dst`, not `host`.
- `guest/probe.sh NAME SECONDS`: sends HTTP, UDP and DNS probes. A leak shows in `leaks=`, in `echo.log` and in `dns.log`. Search for `NAME-<digit>`, not `NAME-`: the VM name `velia-test-f45` contains `t-`.
- Read `dns.log` and `echo.log` before removing a block: systemd-resolved resends pending queries as soon as the table goes away.
- `guest/route-guard.sh ADDRESS [COMMAND...]`: runs the command only if the route to `ADDRESS` is a test link, otherwise exits 97 and records the refusal. `guest/cli-guard.sh` applies the same guard to `velia-cli`.
- `guest/fence.sh up|reset|down|count|dests|status|boot-install|boot-remove`: an nft table that drops and counts test traffic leaving `enp1s0`, even if a guard fails. `count` must stay 0.

Example, as a script started with `vm/run.sh --env VELIA_TEST_VM=1` after `install-velia.sh --test-transport` and `prepare.sh` (it runs in `~/velia-run`):

```
./world.sh up && ./leakwatch.sh start demo && ./probe.sh demo 3; ./leakwatch.sh stop demo; ./world.sh down
```

## Measures

- `measure-official.sh [seconds]`: PSS of Proton's official app at the login screen. To measure it connected, log in through the SPICE screen and run it again.
- `measure-velia-gui.sh [seconds]`: builds and installs `velia`, prints the median PSS of three runs on the login page. Informative, no limit. Compare with the official app in the same session, after a reboot.
- `guest/measure-daemon.sh --fake|--real`: PSS and CPU of `velia-daemon` at rest, limits 30720 KB and 6 ticks in 60 s. `--fake` runs five phases and cleans up; `--real` measures only the current phase of a real installation and never logs out.
- `guest/measure-gui.sh startup|idle`: startup median (limit 1000 ms) and idle CPU (limit 6 ticks). Needs `velia` in `~/.local/bin` and not running.
- `guest/measure-helper.sh`: idle exit, split tunneling footprint, `Apply` time and kill switch cost. Needs the peer and the agent. Run with `VELIA_RUN_POLL=45`.

Run guest measures with `vm/run.sh --env VELIA_TEST_VM=1 vm/guest/<script> [argument]`. They exit 1 when a value is over its limit.

## Cases to test by hand

The gates do not cover these; they need a different VM setup.

- Boot with `nftables.service` enabled (it flushes and loads its ruleset before Velia's boot unit).
- `velia-helper --recover` from a real SSH tty, with the connection dropping halfway.
- Upgrade of `velia-helper` with a changed eBPF map.
