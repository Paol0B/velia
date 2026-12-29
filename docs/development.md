# Development

## Development environment

Builds need Rust 1.99 or later, Qt 6 and KDE Frameworks 6 development files, and clang. The
commands below go through `tools/build-env.sh`. It runs them as they are, or through the command
prefix written in an untracked `.build-env` file at the repository root (to build in a container,
for example).

```sh
tools/build-env.sh cargo build
```

## Crates

| Crate | What it does |
| --- | --- |
| `velia` | The desktop app for KDE Plasma: Kirigami (QML, Qt 6) with Rust through CXX-Qt. |
| `velia-gtk` | The desktop app for GNOME: GTK 4 and libadwaita. |
| `velia-client` | What the two apps share: the client of `velia-daemon`, the lists, the state of the settings, the map. |
| `velia-daemon` | User service that keeps the session and the state behind D-Bus. |
| `velia-cli` | Terminal client of `velia-daemon`. |
| `velia-helper` | Privileged system service: kill switch and split tunneling. |
| `velia-dbus` | The `Daemon1` D-Bus contract, with its client proxy. |
| `velia-api` | Proton VPN API client, with pinned TLS, identity and errors. |
| `velia-net` | WireGuard tunnel over NetworkManager. |
| `velia-agent` | Client of Proton's local agent inside the tunnel, and of its NAT-PMP gateway. |
| `velia-core` | App id, server model and server selection. |
| `velia-captcha` | CAPTCHA window (QtWebEngine in a child QML process). |
| `velia-probe` | Checks that Proton accepts Velia's client identity. |
| `velia-mapgen` | Development tool: turns the world map GeoJSON into the path the apps draw. |
| `velia-testkit` | Fake Proton API and private D-Bus bus, for tests only. |

## velia (the GUI)

`velia` is the desktop client: a Kirigami (QML, Qt 6) window that talks to `velia-daemon` over
D-Bus. It never talks to Proton itself and holds no VPN logic. It shows:

- the login (email and password, a code from an authenticator app as the second factor, a wait
  page, and a button to turn off a blocking kill switch before signing in);
- the main window: a sidebar with search, recent connections, the countries (filters All, Secure Core,
  P2P, Tor) and profiles; a world map; the status header, the connection card, errors and notices,
  and the details with a speed chart;
- a compact window, an About page and a page that shows every component (`--gallery`).

It follows the Plasma theme and accent. The daemon, not the app, owns the tray icon and the
notifications: clicking the icon opens the compact window.

Run it (against the real daemon on your session bus):

```sh
tools/build-env.sh cargo run -p velia                     # main window
tools/build-env.sh cargo run -p velia -- --compact        # compact window
tools/build-env.sh cargo run -p velia -- --gallery        # every component in every state
```

Preview it without a network, an account, the real daemon or KWallet. The script
starts a private D-Bus bus and the fake daemon, and gives `velia` temporary XDG folders (only the
Plasma color scheme is copied in):

```sh
tools/build-env.sh tools/gui-preview.sh disconnected      # also: connected, connected-free,
                                                           # reconnecting, logged-out-blocking, ...
tools/build-env.sh tools/gui-preview.sh connected --compact
tools/build-env.sh tools/gui-preview.sh disconnected --servers 2600   # more servers per country
```

The scenarios are the names of `velia-fake-daemon` (`tools/gui-preview.sh` without arguments lists
them). With `logged-out`, the password `good` signs in.

### GUI tests

The QML tests run without a user session: a private Xvfb, the `xcb` platform with OpenGL on Mesa's
software rasterizer, a private D-Bus bus and the fake daemon.

```sh
tools/build-env.sh cargo test -p velia --features qml-tests --test qml                       # ends with "Totals: N passed, 0 failed"
tools/build-env.sh env VELIA_TEST_THEME=dark cargo test -p velia --features qml-tests --test qml
tools/build-env.sh env VELIA_TEST_SCALE=2 cargo test -p velia --features qml-tests --test qml -- tst_main
tools/build-env.sh tools/qml/lint.sh                                                         # qmllint on every QML file, zero warnings
tools/build-env.sh tools/qml/render.sh <page.qml> out.png --theme dark --scale 2             # one page to a PNG
```

The screenshot matrix writes one PNG per screen, in the light and the dark theme, at scales 100%,
125%, 150% and 200%, at 566x609, 1016x659 and 1920x1080 logical pixels (the compact window at
360x520). Every screen also goes through a layout check: cut-off text, overlapping controls,
controls outside the window and controls without an accessible name fail the run. English only.

```sh
tools/build-env.sh tools/screenshots/matrix.sh            # PNGs in target/screenshots/matrix/
```

The speed measures without a screen (release build; the list of 13 000 servers, the map, the search):

```sh
tools/build-env.sh env VELIA_PERF=1 cargo test --release -p velia --features qml-tests --test qml -- tst_perf
tools/build-env.sh cargo test --release -p velia-core -- --ignored query_speed
```

`VELIA_TRACE_STARTUP=1 velia` prints `velia: first frame after <n> ms` on stderr. The measures in the
VM (memory next to the official app, start-up, idle CPU) are in `vm/README.md`.

## velia-gtk (the GNOME app)

`velia-gtk` is a second desktop client, in GTK 4.24 and libadwaita 1.10, that follows the GNOME Human
Interface Guidelines. It talks to the same daemon and shares its logic with `velia` through
`velia-client`: `src/core.rs` holds the state on the main thread, and every widget follows it with
`core().watch`. The interface is Rust code, without `.ui` files.

It needs the development files of GTK 4, libadwaita and WebKitGTK 6.0, so it is not in the default
members of the workspace: name it with `-p`.

```sh
tools/build-env.sh cargo build -p velia-gtk               # both programs: `cargo run` alone leaves the CAPTCHA one out
tools/build-env.sh cargo run -p velia-gtk                 # against the real daemon on your session bus
tools/build-env.sh tools/gui-preview.sh connected --gtk   # against the fake daemon, on a private bus
tools/build-env.sh tools/gui-preview.sh connected --world --gtk   # with 60 countries and their cities
tools/build-env.sh cargo test -p velia-gtk                # every scenario on a private Xvfb
```

- It has the id `io.github.paol0b.Velia.Gtk` for its desktop file and icon, and also owns `io.github.paol0b.Velia`
  to answer the daemon (`App1`). While `velia` runs that name is taken, and `velia-gtk` goes on without it.
- The CAPTCHA window is a program of its own, `velia-gtk-captcha`, looked for next to `velia-gtk`. It
  refuses to show the page when WebKit's sandbox cannot start.
- The tests need Xvfb, and `xdotool` for the one that closes the CAPTCHA window.
- It always uses GNOME's icon theme and header bar buttons without the app's icon (`src/desktop.rs`):
  another desktop's icon theme may lack those icons. Look at changes also with another theme set in
  `gtk-4.0/settings.ini`.
- Texts use `t!` and `tn!`; the Italian ones are in `po/it/velia-gtk.po`, compiled into the program.
- To see it dark or in high contrast: `ADW_DEBUG_COLOR_SCHEME=prefer-dark`, `ADW_DEBUG_HIGH_CONTRAST=1`.

## Tests

Tests (the fake Proton servers need plain HTTP, enabled only by this feature). `--workspace` takes in
`velia-gtk` too, and with it the development files of GTK, libadwaita and WebKitGTK; add
`--exclude velia-gtk` without them:

```sh
tools/build-env.sh cargo test --workspace --features velia-api/insecure-test-transport
tools/build-env.sh cargo test --release -p velia-core --test parse_speed
```

The NetworkManager tests change the network: they run only in the test VM (see `vm/README.md`):

```sh
vm/run.sh --env VELIA_TEST_VM=1 vm/guest/peer.sh up   # the WireGuard peer the tests connect to
vm/cargo-test.sh -p velia-net --test nm_wireguard
vm/cargo-test.sh -p velia-net                     # all the NetworkManager tests of velia-net
vm/gate-connection.sh                             # login, connection and reconnection
vm/gate-features.sh                               # settings, protocols, NetShield, port forwarding
vm/gate-protection.sh                             # kill switch and split tunneling, with real reboots
```

## Login probe

`velia-probe` checks whether Proton accepts Velia's client identity
(`x-pm-appversion: external-vpn-velia@<version>-stable`). Run it from the
repository root, in a graphical session:

```sh
tools/build-env.sh cargo run --release -p velia-probe -- login
```

- Prompts, on the terminal: Proton username, password (not shown), and the
  two-factor code if the account uses an authenticator app. An account whose
  only second factor is a security key ends UNDECIDED.
- If Proton asks for a CAPTCHA, a window opens on Proton's CAPTCHA page
  (`vpn-api.proton.me/core/v4/captcha`). Solve it: the window closes by itself
  and the login goes on. It waits at most 10 minutes.
- Then the probe reads the plan (`/vpn/v2`), asks for a WireGuard certificate
  and logs out (`DELETE /auth`). The logout is tried whenever a login succeeded.
- Nothing is written to disk: no report file, token, key or log. The report is
  printed on stdout. The CAPTCHA page URL reaches the window through a 0600 file
  in `$XDG_RUNTIME_DIR`, deleted as soon as the window reads it; the window
  keeps cache and cookies in memory only.
- The window is `crates/velia-captcha/qml/captcha.qml`, found through
  `VELIA_CAPTCHA_QML`, then `<exe dir>/../share/velia/captcha.qml`, then the
  source tree path fixed at compile time: do not move the checkout after
  building without setting `VELIA_CAPTCHA_QML`.

The last line of the report is the verdict. Exit codes:

| Exit | Verdict | Meaning |
| --- | --- | --- |
| 0 | `ACCEPTED` | Login and certificate worked with Velia's identity. |
| 2 | `REJECTED` | Proton refused the client identity or version. |
| 3 | `UNDECIDED` | Nothing proven: wrong password, CAPTCHA not solved, network, rate limit. Fix the cause and retry, unless the reason says "do not retry". Also the exit code of a usage error. |

`velia-probe ping` only checks that the API answers through the pinned TLS
connection.

