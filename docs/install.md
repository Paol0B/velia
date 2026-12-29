# Install from source

`tools/install/build.sh` builds Velia and collects a kit in `target/velia-local/`. The kit installs in
`/usr/local`, `/etc` and your home folder, and one command removes it.

You need Rust 1.99, clang and mold, and the development files of Qt 6, KDE Frameworks 6, GTK 4.24,
libadwaita 1.10 and WebKitGTK 6.0. The kit runs on the distribution it was built on, or on one with the
same or newer libraries.

## Install

```sh
tools/install/build.sh
cd target/velia-local
./install.sh --check      # read-only: D-Bus and polkit paths, SELinux labels, libraries of both apps
./install.sh --dry-run    # every step it would take; writes nothing and never calls sudo
./install.sh              # as your normal user; it asks for sudo for the system part
```

If `--check` prints a `FAIL` line, do not install. A `WARN` line about a library names the app that will not
start; the other app, the daemon and `velia-cli` still work.

The installer never turns on the kill switch, never connects, and never touches your NetworkManager
connections.

To upgrade, build again and run `./install.sh` again. It restarts the daemon, and an open tunnel stays up.
Close the app and open it again.

## First use

1. Disconnect any other VPN. Use one at a time.
2. Open **Velia** or **Velia (GNOME)** from the menu, sign in and connect with the kill switch off, as it is
   after a first install. Keep one of the two apps open at a time: they share the daemon.
3. When the connection works, turn on the standard kill switch if you want it. Read about the
   [advanced one](protection.md#kill-switch) first: it also blocks the network at boot.

If Proton asks for a human verification (CAPTCHA) and the KDE app cannot show it, sign in once with
`velia-cli login`. That window needs Qt's `qml` program; `--check` warns when it is missing.

## Remove

```sh
velia-cli disconnect
velia-cli logout                                   # optional: also deletes the saved session
~/.local/share/velia-local/uninstall.sh            # keeps your settings
~/.local/share/velia-local/uninstall.sh --purge    # also removes settings, cache and state
```

The uninstaller runs `velia-helper --recover` first, so no kill switch rule stays behind.

## What goes where

| File | Place |
| --- | --- |
| `velia-helper`, the privileged service | `/usr/local/libexec/velia-helper` |
| `velia-helper.service`, `velia-helper-boot.service` (enabled), `run-velia-bpf.mount` | `/etc/systemd/system/` |
| System bus rules | `/etc/dbus-1/system.d/io.github.paol0b.Velia.Helper1.conf` |
| D-Bus activation file | `/usr/local/share/dbus-1/system-services/io.github.paol0b.Velia.Helper1.service` |
| Polkit actions | `/etc/polkit-1/actions/io.github.paol0b.Velia.policy` |
| System user `velia-helper` | `/etc/sysusers.d/velia-helper.conf` |
| List of the system files | `/etc/velia-local/manifest` |
| `velia-daemon`, `velia-cli`, `velia`, `velia-gtk`, `velia-gtk-captcha` | `~/.local/bin/` |
| `velia-daemon.service` (enabled: starts at login) | `~/.config/systemd/user/` |
| Menu entries, icons and the session D-Bus file | `~/.local/share/` |
| List of the user files and `uninstall.sh` | `~/.local/share/velia-local/` |
