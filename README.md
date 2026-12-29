<div align="center">

<img src="crates/velia/data/icons/hicolor/scalable/apps/io.github.paol0b.Velia.svg" width="88" alt="">

# Velia

An unofficial Proton VPN client for Linux, in Rust.<br>
One daemon, two native apps: Kirigami for KDE Plasma, GTK 4 for GNOME.

[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](LICENSE)
![Rust 1.99](https://img.shields.io/badge/rust-1.99-orange)
![KDE Plasma 6](https://img.shields.io/badge/KDE%20Plasma-6-1d99f3)
![libadwaita 1.10](https://img.shields.io/badge/libadwaita-1.10-3584e4)

</div>

| KDE Plasma | GNOME |
| :---: | :---: |
| <img src="docs/screenshots/main-connected.png" width="430" alt="The KDE app, connected to a server in Zurich"> | <img src="docs/screenshots/gnome-connected.png" width="430" alt="The GNOME app, connected to a server in Zurich"> |
| <img src="docs/screenshots/countries.png" width="430" alt="The KDE app, with the cities of Switzerland open in the sidebar"> | <img src="docs/screenshots/gnome-countries.png" width="430" alt="The GNOME app in light mode, on the list of countries"> |

> [!NOTE]
> Velia is not made by Proton AG, and Proton AG does not endorse it. You need a Proton VPN account.

## Features

- **Protocols**: Smart, WireGuard and Stealth (Stealth needs Proton's `protun` plugin).
- **Servers**: the fastest, a country, a city or one server. Secure Core, P2P and Tor. Profiles and a world map.
- **Kill switch**: standard, or advanced, which blocks traffic from boot whenever Velia is not connected.
- **Split tunneling**: by app or by address range.
- **NetShield**, port forwarding, VPN Accelerator, LAN access and IPv6.
- **Auto-connect** at login and on Wi-Fi networks you do not trust.
- **Tray icon** with a compact window, and `velia-cli` for the terminal.
- English and Italian. The GNOME app is light or dark; the KDE app is dark only.

## Install

There is no package yet. You need Linux with NetworkManager, nftables, Polkit, systemd and a Secret
Service such as KWallet. To build: Rust 1.99, clang, and the development files of Qt 6,
KDE Frameworks 6, GTK 4.24, libadwaita 1.10 and WebKitGTK 6.0.

```sh
tools/install/build.sh                # the kit goes to target/velia-local
cd target/velia-local
./install.sh --check                  # read-only checks
./install.sh                          # asks for sudo; run it again to upgrade
```

Then open **Velia** or **Velia (GNOME)** from the menu. Use one VPN at a time: disconnect Proton's own
app first. [More about installing and removing](docs/install.md).

From a terminal ([all the commands](docs/cli.md)):

```sh
velia-cli login --username alice      # asks for the password
velia-cli connect CH                  # a server in Switzerland
velia-cli disconnect
```

## If the network stays blocked

```sh
velia-cli kill-switch off
sudo /usr/local/libexec/velia-helper --recover    # if that was not enough: removes every rule Velia added
```

If it is blocked from boot, see [recovery](docs/protection.md#recovery).

## How it works

```mermaid
flowchart LR
    apps["velia, velia-gtk, velia-cli"] -- "session bus" --> daemon["velia-daemon<br>user service"]
    daemon -- "pinned TLS" --> api["Proton VPN API"]
    daemon --> nm["NetworkManager<br>WireGuard tunnel"]
    daemon -- "system bus, Polkit" --> helper["velia-helper<br>kill switch, split tunneling"]
```

Only `velia-helper` has privileges: `CAP_NET_ADMIN` and `CAP_BPF`, as its own system user. The session is
saved only in the Secret Service. TLS to Proton is pinned and prefers a post-quantum key exchange.

## More

[Install](docs/install.md) · [Commands](docs/cli.md) ·
[Kill switch, split tunneling and recovery](docs/protection.md) · [Development](docs/development.md)

[GPL-3.0-or-later](LICENSE). The Italian translation reuses strings from Proton's GPL-licensed
Windows app; see [po/README.md](po/README.md).
