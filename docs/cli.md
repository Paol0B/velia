# velia-cli

`velia-cli` is the terminal client of `velia-daemon`.

Build it with `tools/build-env.sh cargo build --release -p velia-cli`. The binary is
`target/release/velia-cli`. It talks to `velia-daemon` on the session bus.

```sh
velia-cli login --username alice                  # asks for the password without echo
velia-cli status                                  # session, account and connection
velia-cli servers                                 # countries, with server counts
velia-cli servers CH                              # servers of Switzerland
velia-cli connect                                 # fastest server
velia-cli connect CH                              # a server of Switzerland
velia-cli connect CH#1                            # one server, by name
velia-cli connect CH --city Zurich                # a server in one city of the country
velia-cli connect --p2p                           # fastest P2P server (also --secure-core, --tor)
velia-cli connect --random                        # a server at random
velia-cli connect --protocol stealth              # this connection only (smart, wireguard, stealth)
velia-cli connect --profile p-1                   # the target and settings of a saved profile
velia-cli reconnect                               # connect again, with the saved settings
velia-cli change-server                           # another free server (free plan only)
velia-cli disconnect                              # tear the tunnel down
velia-cli logout                                  # log out and delete the saved session
velia-cli netshield                               # what NetShield blocked
velia-cli settings                                # all the settings
velia-cli settings set netshield 2 port-forwarding on   # KEY VALUE pairs
velia-cli settings exclude CH                     # never choose this country (or US/Miami)
velia-cli settings include CH                     # allow it again
velia-cli profiles                                # the connection profiles
velia-cli profile add --name Work --country US --city Miami --feature p2p
velia-cli profile show p-1                        # one profile
velia-cli profile remove p-1                      # delete it
velia-cli settings set kill-switch standard       # off, standard or advanced
velia-cli kill-switch off                         # turn the kill switch off (see Recovery in protection.md)
velia-cli settings set split-tunneling exclude    # off, exclude or include
velia-cli split add exclude app org.kde.konsole   # an app, by desktop id (or: ip 10.0.0.0/8)
velia-cli split remove exclude app org.kde.konsole
velia-cli split list                              # the four lists
velia-cli run -- curl https://ipinfo.io/ip        # a command that split tunneling recognises
```

`login` reads the password from the terminal, or from the first line of stdin with
`--password-stdin`. Velia saves the session only in the Secret Service.

Stealth needs Proton's `protun` plugin, from the `python3-proton-vpn-api-core` package.
Velia does not install it: without the plugin, `velia-cli connect --protocol stealth`
fails with `Stealth is not available`, and Smart does not try Stealth.

"Connect and open" (`profile add --open-url` or `--open-app`) needs systemd 250 or later.

