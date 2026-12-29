//! The `Daemon1` D-Bus contract between `velia-daemon` and its clients
//! (`velia-cli`, the graphical app, KRunner).
//!
//! The daemon owns the name `io.github.paol0b.Velia.Daemon1` on the **session**
//! bus and serves the object `/io/github/paol0b/Velia/Daemon1` with the interface
//! `io.github.paol0b.Velia.Daemon1`. The names derive from the application id in
//! `velia_core::app_id!` (`DAEMON_BUS_NAME`, `DAEMON_OBJECT_PATH`,
//! `DAEMON_INTERFACE`, `DAEMON_ERROR_PREFIX`); tests keep them in step.
//! [`CONTRACT_XML`] is the introspection data of the interface, and
//! [`Daemon1Proxy`] is the client side.
//!
//! The [`app`] module holds the third contract, `App1`, served by the graphical
//! app to the daemon.
//!
//! The [`helper`] module holds the second contract, `Helper1`, between
//! `velia-daemon` and the privileged service `velia-helper`.
//!
//! # Compatibility rule
//!
//! Inside `Daemon1` changes only **add**: methods, properties, dictionary
//! keys, string values and error names. Nothing is removed, renamed or
//! retyped, and no meaning changes. Clients treat any value they do not know
//! (a state, a result, a key, an error code or error name) as unknown and
//! carry on, without failing. A change that breaks compatibility becomes a new
//! interface, `Daemon2`, on a new bus name.
//!
//! # Properties
//!
//! All properties are read-only and emit
//! `org.freedesktop.DBus.Properties.PropertiesChanged` with their new value.
//! One state change emits one signal carrying exactly the properties whose
//! value changed.
//!
//! | Property | Type | Meaning |
//! | --- | --- | --- |
//! | `Version` | `s` | Version of `velia-daemon`. |
//! | `SessionState` | `s` | Account session, one of [`session_state`]. |
//! | `AccountName` | `s` | Name of the account; empty unless `logged-in`. |
//! | `SessionPersistent` | `b` | The session is saved in the Secret Service and survives a restart. |
//! | `ConnectionState` | `s` | VPN tunnel, one of [`connection_state`]. |
//! | `Connection` | `a{sv}` | The tunnel; empty while `disconnected`. Keys below. |
//! | `LastError` | `(ss)` | Last failure of background work: a code of [`last_error`] and a message for people. `("", "")` if none. |
//! | `Settings` | `a{sv}` | The user's settings, as saved in `settings.toml`. Keys below. |
//! | `StealthAvailable` | `b` | Proton's `protun` NetworkManager plugin is installed, so Stealth can be used. Checked at start and when a connection may use Stealth. |
//! | `MaxTier` | `i` | Highest server tier of the account's plan: 0 free, 2 Plus, 3 Proton (PM). -1 while no plan is read: logged out, restoring, and logged in until the plan arrives. Rules for the free plan apply only to a known 0. |
//! | `ChangeServerAt` | `t` | Unix time in seconds from which `ChangeServer` is allowed. A time at or before now means allowed now: it stays at the last value once the wait is over. 0 when the plan is not free or not known yet, and on the free plan before any change. Clients compare with now first and subtract only when it is ahead, never `at - now` in unsigned arithmetic. |
//! | `KillSwitchActive` | `b` | The rules of the kill switch are in the kernel and block the traffic outside the tunnel: `Blocking` of the last `Apply` of `velia-helper` that worked. It may be true while `disconnected`: with `KillSwitch` `advanced`, and with `standard` after the tunnel went down without a `Disconnect`. |
//! | `HelperState` | `s` | The privileged service `velia-helper`, one of [`helper_state`]. |
//! | `Location` | `a{sv}` | Where the API sees the user (`GET /vpn/v1/location`). Keys below. Empty while not known, and while `logged-out`. |
//! | `Recents` | `aa{sv}` | The recent connections, the pinned ones first, then from the most recent. Keys below. |
//! | `ProtectionApplied` | `a{sv}` | What `velia-helper` holds: the keys [`KillSwitch`](keys::KILL_SWITCH), [`AllowLan`](keys::ALLOW_LAN), [`SplitTunneling`](keys::SPLIT_TUNNELING), [`SplitExcludeApps`](keys::SPLIT_EXCLUDE_APPS), [`SplitExcludeIps`](keys::SPLIT_EXCLUDE_IPS), [`SplitIncludeApps`](keys::SPLIT_INCLUDE_APPS) and [`SplitIncludeIps`](keys::SPLIT_INCLUDE_IPS), with the values of `Settings` from which the last policy that `velia-helper` accepted was worked out. See below. |
//! | `PendingSettings` | `as` | The keys among `Protocol`, `Ipv6` and `CustomDns` whose saved value differs from the one the tunnel uses: they apply from the next connection. See below. |
//! | `Wifi` | `a{sv}` | The Wi-Fi network of NetworkManager's primary connection. Keys below. |
//!
//! `ProtectionApplied` never shows a protection before
//! `velia-helper` has it: a client shows a key of the protection as in
//! effect only when it has the same value here and in `Settings`. When no
//! setting needs the service (the kill switch and split tunneling off, no
//! block of IPv6 in place) and the kernel holds no rules of Velia, it equals
//! those keys of `Settings`. A refusal or a failure of the service leaves it
//! as it was; until the first policy is accepted it holds the defaults of
//! those keys (the kill switch and split tunneling off). It changes in the
//! same `PropertiesChanged` as `KillSwitchActive` and `HelperState` when they
//! change together.
//!
//! `PendingSettings` compares the saved settings in effect
//! (on the free plan, as a connection uses them) with those the tunnel came
//! up with; a `Protocol` that the `Connect` target or the profile of the
//! connection sets wins over the setting, as for `pending`, so a change of
//! the setting `Protocol` is never pending then. It is empty without a
//! tunnel, while `connecting` and `reconnecting` (an attempt uses the saved
//! settings), and for a tunnel taken over at start, whose settings are not
//! known. It empties when an attempt uses the saved settings: `Reconnect`, a
//! reconnection, `Connect` with `Switch`.
//!
//! `Wifi` holds, while the primary connection of
//! NetworkManager is a Wi-Fi connection:
//!
//! | Key | Type | Meaning |
//! | --- | --- | --- |
//! | [`Ssid`](keys::SSID) | `s` | The name of the network, UTF-8, invalid bytes replaced by U+FFFD. |
//! | [`Secure`](keys::SECURE) | `b` | The access point asks for a key: one of its `Flags`, `WpaFlags` and `RsnFlags` is not 0. |
//! | [`Trusted`](keys::TRUSTED) | `b` | `Ssid` is in `TrustedNetworks`. |
//!
//! It is empty when the primary connection is not Wi-Fi, and while
//! NetworkManager does not answer. It follows NetworkManager's signals
//! (`PrimaryConnection`, `ActiveAccessPoint`), never a periodic check. The
//! name of the network never goes into the daemon's log.
//!
//! `Connection` holds only the keys whose value is known:
//!
//! | Key | Type | Meaning |
//! | --- | --- | --- |
//! | [`Server`](keys::SERVER) | `s` | Name of the logical server, such as `CH#1`. |
//! | [`Country`](keys::COUNTRY) | `s` | Exit country, ISO 3166-1 alpha-2 code. |
//! | [`EntryIp`](keys::ENTRY_IP) | `s` | IP address of the server the tunnel goes to. |
//! | [`Interface`](keys::INTERFACE) | `s` | Network interface of the tunnel, such as `velia0`. |
//! | [`Protocol`](keys::PROTOCOL) | `s` | VPN protocol carrying the tunnel: `wireguard`, or `stealth` (see [`protocol`]). |
//! | [`Since`](keys::SINCE) | `t` | When the tunnel came up, Unix time in seconds. |
//! | [`CertificateExpires`](keys::CERTIFICATE_EXPIRES) | `t` | When the VPN certificate expires, Unix time in seconds. |
//! | [`Smart`](keys::SMART) | `b` | Whether Smart chose the protocol: WireGuard first, Stealth when WireGuard carries no traffic. Missing when not known, as for a tunnel taken over at start. |
//! | [`Profile`](keys::PROFILE) | `s` | Id of the profile the connection came from. |
//! | [`ProfileName`](keys::PROFILE_NAME) | `s` | Name of that profile. |
//! | [`AgentState`](keys::AGENT_STATE) | `s` | The server's local agent, one of [`agent_state`]. |
//! | [`ForwardedPort`](keys::FORWARDED_PORT) | `u` | Port the server forwards to this computer, while port forwarding works. |
//! | [`NetShield`](keys::NET_SHIELD) | `u` | NetShield level in effect: 0 off, 1 malware, 2 malware, ads and trackers. |
//! | [`NextAttempt`](keys::NEXT_ATTEMPT) | `t` | While `reconnecting`: when the next attempt starts, Unix time in seconds. |
//! | [`Attempt`](keys::ATTEMPT) | `u` | While `reconnecting`: how many attempts failed so far, from 0. |
//! | [`Ipv6Blocked`](keys::IPV6_BLOCKED) | `b` | IPv6 outside the tunnel is blocked, as the last `Apply` of `velia-helper` that worked says. Missing while not known. |
//! | [`ExitIp`](keys::EXIT_IP) | `s` | IP address the traffic leaves from: the one of the physical server in use. |
//! | [`EntryCountry`](keys::ENTRY_COUNTRY) | `s` | Country the tunnel enters, only when it differs from the exit country: Secure Core. |
//! | [`City`](keys::CITY) | `s` | City of the server, when known. |
//! | [`Features`](keys::FEATURES) | `u` | Feature bits of the server, as in `ListServers`. |
//! | [`Load`](keys::LOAD) | `u` | Load of the server in percent; it follows the refresh of the loads. |
//! | [`State`](keys::STATE) | `s` | State (or region) of the server's city, only when the server has one, as in the United States. |
//! | [`CityName`](keys::CITY_NAME) | `s` | Name of `City` in the daemon's language, only when it is known and differs from `City`. |
//!
//! `Country` and `EntryIp` are missing while they are not known, for example
//! after a daemon restart has taken over a running tunnel and the server list
//! is not ready yet, or when the server is no longer in the list. `Since` and
//! `CertificateExpires` may be missing while they are not known, for example
//! for a tunnel taken over at start. `ExitIp`, `EntryCountry`,
//! `City`, `Features` and `Load` are missing while they are not known, as
//! `Country`; `ExitIp` and `EntryIp` of a tunnel taken over are known only
//! when its logical server has one physical server in service.
//!
//! While `reconnecting`, `Connection` holds the keys of the
//! tunnel being replaced, without `Since`, `CertificateExpires`,
//! `AgentState`, `ForwardedPort` and `NetShield`, and with `NextAttempt` and
//! `Attempt`. While an attempt is in flight, `NextAttempt` is when it
//! started. The next tunnel may go to another server.
//!
//! `Location` holds, from the last reading of the location:
//!
//! | Key | Type | Meaning |
//! | --- | --- | --- |
//! | [`Ip`](keys::LOCATION_IP) | `s` | The user's public IP address. |
//! | [`Country`](keys::COUNTRY) | `s` | ISO 3166-1 alpha-2 code. |
//! | [`Isp`](keys::ISP) | `s` | The internet provider, only when known. |
//! | [`Latitude`](keys::LATITUDE) | `d` | Only when known. |
//! | [`Longitude`](keys::LONGITUDE) | `d` | Only when known. |
//!
//! The daemon reads the location only while no tunnel runs: after every
//! disconnection, and again once the last reading is 15 minutes old.
//! `Location` changes when a reading gives another value, keeps the
//! last value while connected, and is emptied at every login and logout.
//!
//! Each dictionary of `Recents` holds
//! [`Target`](keys::TARGET) `a{sv}`, the keys of the `Connect` target that
//! reached `connected` but `Protocol` and `Switch`, and
//! [`Pinned`](keys::PINNED) `b`. A `Connect` that reaches `connected` puts
//! its target first among the recents of its kind, without a copy; the
//! fastest server (`{}`) and `Random` are never recorded. At most 6 recents
//! are not pinned (the oldest goes) and at most 20 are pinned. `Logout`
//! empties the list, `DeleteProfile` drops the recents of that profile. The
//! list is saved in `$XDG_STATE_HOME/velia/recents.json`, mode 0600, and
//! survives a restart.
//!
//! A recent's `Target` is in canonical form: `Country` in
//! upper case and `Feature` in lower case, so that `{Country: "ch"}` and
//! `{Country: "CH"}` are one recent; a file of an earlier version is read
//! the same way, without copies. The list is also emptied when the session
//! expires (`session-expired`). A target is recorded as resolved: a
//! `Connect` with `Default` records the target of `DefaultConnection` it
//! went to, never `Default`. The file also keeps the target of the last
//! connection that reached `connected`, the fastest server and `Random`
//! included, for `DefaultConnection` `{Last: true}`.
//!
//! `LastError` keeps its value until the next background failure replaces
//! it, or until an action such as a new `Connect` or a `Reconnect` clears
//! it. A reconnection that succeeds leaves it as it is: the cause of the
//! reconnection, or the failure of its last attempt.
//!
//! `Settings` holds every key, with its saved value:
//!
//! | Key | Type | Meaning | Default |
//! | --- | --- | --- | --- |
//! | [`Protocol`](keys::PROTOCOL) | `s` | VPN protocol, one of [`protocol`]. | `smart` |
//! | [`NetShield`](keys::NET_SHIELD) | `u` | 0 off, 1 blocks malware, 2 blocks malware, ads and trackers. | 2 |
//! | [`VpnAccelerator`](keys::VPN_ACCELERATOR) | `b` | VPN Accelerator. | true |
//! | [`ModerateNat`](keys::MODERATE_NAT) | `b` | Moderate NAT instead of strict NAT. | false |
//! | [`PortForwarding`](keys::PORT_FORWARDING) | `b` | Port forwarding. | false |
//! | [`Ipv6`](keys::IPV6) | `b` | IPv6 through the tunnel, on servers that have it. | true |
//! | [`CustomDns`](keys::CUSTOM_DNS) | `as` | At most 3 IP addresses of DNS servers for the tunnel. Not empty, it turns NetShield off. | empty |
//! | [`AlternativeRouting`](keys::ALTERNATIVE_ROUTING) | `b` | When the API cannot be reached, look for another route to it through DNS-over-HTTPS at Google and Quad9. | true |
//! | [`ExcludedLocations`](keys::EXCLUDED_LOCATIONS) | `as` | At most 100 countries (`CH`) or cities of a country (`US/Miami`) that the fastest server, a random server, `ChangeServer` and a reconnection never choose. | empty |
//! | [`KillSwitch`](keys::KILL_SWITCH) | `s` | One of [`kill_switch`]. | `off` |
//! | [`AllowLan`](keys::ALLOW_LAN) | `b` | While the kill switch blocks, the local networks stay reachable; DNS towards them does not. | true |
//! | [`SplitTunneling`](keys::SPLIT_TUNNELING) | `s` | One of [`split_tunneling`]. | `off` |
//! | [`SplitExcludeApps`](keys::SPLIT_EXCLUDE_APPS) | `as` | Apps whose traffic goes outside the tunnel with `SplitTunneling` `exclude`. | empty |
//! | [`SplitExcludeIps`](keys::SPLIT_EXCLUDE_IPS) | `as` | Networks reached outside the tunnel with `SplitTunneling` `exclude`. | empty |
//! | [`SplitIncludeApps`](keys::SPLIT_INCLUDE_APPS) | `as` | With `SplitTunneling` `include`, the only apps whose traffic goes through the tunnel. | empty |
//! | [`SplitIncludeIps`](keys::SPLIT_INCLUDE_IPS) | `as` | With `SplitTunneling` `include`, the only networks reached through the tunnel. | empty |
//! | [`DefaultConnection`](keys::DEFAULT_CONNECTION) | `a{sv}` | Where `Connect` with `Default` goes: `{}` the fastest server, `{Random: true}` a server at random, `{Last: true}` the target of the last connection that reached `connected` (the fastest server while there is none), or a target with the keys of a `Connect` target but `Protocol`, `Switch` and `Default`, by the same rules. | `{}` |
//! | [`AutoConnect`](keys::AUTO_CONNECT) | `b` | Connect to `DefaultConnection` once the session is restored at login. | false |
//! | [`OpenWindowAtLogin`](keys::OPEN_WINDOW_AT_LOGIN) | `b` | Open the app's window when the graphical session starts. | false |
//! | [`Notifications`](keys::NOTIFICATIONS) | `b` | Desktop notifications of the connection state and of errors. | true |
//! | [`PortNotifications`](keys::PORT_NOTIFICATIONS) | `b` | A notification when the forwarded port changes. | true |
//! | [`OpenWifiWarning`](keys::OPEN_WIFI_WARNING) | `b` | Warn on a Wi-Fi network without a key. | true |
//! | [`ConnectOnUntrustedWifi`](keys::CONNECT_ON_UNTRUSTED_WIFI) | `b` | Connect to `DefaultConnection` on a Wi-Fi network outside `TrustedNetworks`. | false |
//! | [`TrustedNetworks`](keys::TRUSTED_NETWORKS) | `as` | At most 100 Wi-Fi network names (SSID), each 1 to 32 bytes of UTF-8 without control characters, without repeats. | empty |
//!
//! On the free plan `DefaultConnection` is `{}` whatever is saved (as
//! win-app, `UserSettings.cs:347`); the saved value stays, and `Settings`
//! shows it. `DefaultConnection` and the keys after it in this table are
//! never in `pending`: they apply at once.
//!
//! On the free plan (`MaxTier` 0) a connection uses `NetShield` 0,
//! `VpnAccelerator` true, `ModerateNat` false, `PortForwarding` false and an
//! empty `CustomDns`, whatever is saved; the saved values stay. `Protocol`
//! and `Ipv6` apply on every plan. Split tunneling is off on
//! the free plan whatever is saved; `KillSwitch` and `AllowLan` apply on
//! every plan.
//!
//! The four split lists hold at most 100 entries each. An
//! app is a desktop id such as `org.kde.konsole`: 1 to 255 characters among
//! `A-Z`, `a-z`, `0-9`, `.`, `_` and `-`, starting with a letter or a digit,
//! without `..`. `SetSettings` also takes the desktop file name,
//! `firefox.desktop`, and saves `firefox`. An app is recognised by the name
//! of its systemd unit (`app-<id>@….service`, `app-<id>-….scope`,
//! `app-flatpak-<id>-….scope`), so with `include` an app whose unit name
//! is not recognised stays outside the tunnel. A network is a CIDR in
//! canonical form, IPv4 or IPv6, with the host bits at zero and a prefix of
//! at least 1, such as `10.0.0.0/8` or `2001:db8::/32`; a bare address, `/0`
//! and IPv4-mapped IPv6 networks are refused. Only the lists of the mode in
//! use apply; the same app or network may be in both. `SetSettings` drops
//! repeated entries of one list, after the `.desktop` is gone, and keeps
//! the order of the rest.
//!
//! # Methods
//!
//! ## `Login(s username, h password, a{sv} options) → (s result, a{sv} details)`
//!
//! Starts a login. `password` is the read end of a pipe holding the password
//! as UTF-8, closed by the client after writing: the password never travels
//! in a D-Bus message. Allowed while `SessionState` is `logged-out`,
//! `restoring` or `two-factor-required`: from `two-factor-required` the login
//! starts over, and the pending second factor is dropped once the arguments
//! and the password are found valid. `options` may hold, together,
//! [`HumanVerificationToken`](keys::HUMAN_VERIFICATION_TOKEN) `s` and
//! [`HumanVerificationType`](keys::HUMAN_VERIFICATION_TYPE) `s` (`captcha`),
//! to repeat a login after a human verification.
//!
//! `result` is one of [`login_result`]:
//!
//! - `logged-in`: done, `details` is empty.
//! - `two-factor-required`: `details` has [`Methods`](keys::METHODS) `as`
//!   with the second factors the account accepts (`totp`, `fido2`). Send the
//!   code with `SubmitTotp`.
//! - `human-verification-required`: `details` has [`Token`](keys::TOKEN) `s`
//!   and [`Methods`](keys::METHODS) `as` (`captcha`). The client solves the
//!   challenge and calls `Login` again with the two options above.
//!
//! Errors: `InvalidArguments` (bad name, password or options),
//! `InvalidState` (already logged in, or a login is running),
//! `WrongCredentials`, `ClientRejected`, `Network`, `Api`, `Protocol`.
//!
//! ## `SubmitTotp(s code) → (s result, a{sv} details)`
//!
//! Sends the TOTP code while `SessionState` is `two-factor-required`.
//! `result` and `details` are as for `Login`. A wrong code gives
//! `WrongTwoFactorCode` and the session goes back to `logged-out`. Other
//! errors: `InvalidArguments` (an empty or malformed code, which leaves the
//! second factor pending), `InvalidState`, `ClientRejected`, `Network`, `Api`,
//! `Protocol`.
//!
//! ## `Logout()`
//!
//! Disconnects the tunnel if needed, ends the session and deletes it locally,
//! also when the API cannot be reached. Idempotent. The reply comes after the
//! local logout, once the Secret Service deleted the saved session, which it
//! waits for 2 s at most: a delete still pending then is done by the next
//! start. Ending the session on the server goes on in the background, and a
//! new `Login` waits for it.
//!
//! The logout completes even when the tunnel cannot be taken down: it waits
//! for the tunnel at most 30 s, then goes on while the teardown continues.
//! A tunnel that NetworkManager still lists stays `connected`, with
//! `LastError` `network-manager`.
//!
//! ## `ListCountries() → aa{sv}`
//!
//! One dictionary per exit country: [`Code`](keys::CODE) `s` (ISO 3166-1
//! alpha-2), [`Servers`](keys::SERVERS) `u` (number of servers) and
//! [`Available`](keys::AVAILABLE) `u` (how many of them the account can use
//! now). Also [`Features`](keys::FEATURES) `u`, the bitwise OR
//! of the feature bits of every server that exits in the country, Secure
//! Core and Tor included, and [`Latitude`](keys::LATITUDE) `d` and
//! [`Longitude`](keys::LONGITUDE) `d`, the mean of the coordinates of the
//! country's servers that have them, missing when none has. Errors: `InvalidState` when logged out or when the server list is not
//! ready in time.
//!
//! ## `ListServers(a{sv} filter) → aa{sv}`
//!
//! The servers of one exit country. `filter` must hold
//! [`Country`](keys::COUNTRY) `s`. One dictionary per server:
//!
//! | Key | Type | Meaning |
//! | --- | --- | --- |
//! | [`Name`](keys::NAME) | `s` | Server name, such as `CH#1`. |
//! | [`ExitCountry`](keys::EXIT_COUNTRY) | `s` | Country the traffic leaves from. |
//! | [`EntryCountry`](keys::ENTRY_COUNTRY) | `s` | Country the tunnel enters; differs from the exit country for Secure Core. |
//! | [`City`](keys::CITY) | `s` | City, only when known. |
//! | [`Tier`](keys::TIER) | `u` | Lowest plan tier that may use the server: 0 free, 2 Plus. |
//! | [`Features`](keys::FEATURES) | `u` | Bit mask: 1 Secure Core, 2 Tor, 4 P2P, 8 streaming, 16 IPv6. |
//! | [`Load`](keys::LOAD) | `u` | Load in percent. |
//! | [`Score`](keys::SCORE) | `d` | Ranking, lower is better. |
//! | [`Enabled`](keys::ENABLED) | `b` | The server is in service. |
//! | [`Available`](keys::AVAILABLE) | `b` | Enabled and allowed by the account's plan. |
//! | [`State`](keys::STATE) | `s` | State (or region) of the city, only when the server has one. |
//! | [`CityName`](keys::CITY_NAME) | `s` | Name of `City` in the daemon's language, only when it is known and differs from `City`. |
//!
//! The names of the cities come from `GET
//! /vpn/v1/cities/names` in the daemon's language (`LANGUAGE`, `LC_ALL`,
//! `LC_MESSAGES`, `LANG`), at login and then every 7 days, kept in
//! `$XDG_CACHE_HOME/velia/cities-<language>.json`. In English there is no
//! such call and no `CityName`. `City` stays the API's name, which targets
//! and `ExcludedLocations` use.
//!
//! The filter may hold [`Query`](keys::QUERY) `s`, 1 to 64
//! characters: only the servers whose name or city holds the text, without
//! regard to case (as `str::to_lowercase` folds it), and also
//! those whose `State` or `CityName` holds it. With `Country` the
//! search stays in that country; without it, it covers every country and
//! gives at most 200 servers, by country code and then in the order above.
//! The filter must hold `Country`, `Query` or both.
//!
//! Errors: `InvalidArguments` without `Country` and `Query`, and for an empty
//! `Query` or one longer than 64 characters; `InvalidState` as for
//! `ListCountries`.
//!
//! ## `Connect(a{sv} target) → s`
//!
//! `target` is `{}` for the fastest server, or holds one of
//! [`Country`](keys::COUNTRY) `s` and [`Server`](keys::SERVER) `s`. Returns
//! the name of the chosen server once the choice is made; the connection then
//! goes on in the background. Follow `ConnectionState` (`connecting`, then
//! `connected` or back to `disconnected`) and `LastError`. Errors:
//! `InvalidArguments` (both keys, or a choice the plan does not allow),
//! `InvalidState`, `NoServer`. `InvalidState` covers: logged out, already
//! connecting, already connected (without `Switch`: disconnect first, or use
//! `Reconnect` and `ChangeServer`), a disconnection in progress, a
//! reconnection in progress (without `Switch`), and the start
//! of the daemon while it still looks for a running tunnel to take over
//! (`Connect` waits for it up to 30 s).
//!
//! `target` may also hold:
//!
//! | Key | Type | Meaning |
//! | --- | --- | --- |
//! | [`Profile`](keys::PROFILE) | `s` | Id of a profile: its target and its settings. Alone, or with `Protocol` only. Refused on the free plan. |
//! | [`Protocol`](keys::PROTOCOL) | `s` | One of [`protocol`], for this connection only. |
//! | [`Feature`](keys::FEATURE) | `s` | Only servers with this feature: `secure-core`, `p2p` or `tor`. Not with `Server`. |
//! | [`City`](keys::CITY) | `s` | With `Country`: a server in this city. |
//! | [`Random`](keys::RANDOM) | `b` | `true`: a server at random. Not with `Country`, `City` or `Server`. |
//! | [`Switch`](keys::SWITCH) | `b` | `true`: also from `connected` and `reconnecting`, the connection goes to the new target. |
//! | [`Default`](keys::DEFAULT) | `b` | `true`: the target is the one of the setting `DefaultConnection`. Alone, or with `Switch` only. |
//! | [`State`](keys::STATE) | `s` | With `Country`: a server in this state; with `City` too, the city must be in the state. A state the country does not have gives `NoServer`. |
//!
//! With `Default` `true` the daemon resolves the target
//! first: `{}` for the fastest server, `Random`, the target of the last
//! connection for `{Last: true}`, or the saved target; on the free plan
//! always the fastest server. The recents record the resolved target, never
//! `Default`. `Default` `false` is as if it were missing.
//!
//! With `Switch` `true`, `Connect` from `connected` or
//! `reconnecting` changes the target as `ChangeServer` changes the server:
//! the daemon reconnects to the new target (`reconnecting`, then
//! `connected`), the reply comes once `ConnectionState` is `reconnecting`,
//! and the target is what every later attempt asks for. There is no
//! `Disconnect` in between: with the kill switch on, the protection stays
//! engaged for the whole change, and the new server is given to
//! `velia-helper` before the new tunnel comes up. The returned server is the
//! one of the first attempt. From `disconnected`, `Switch` changes nothing;
//! from `connecting` and `disconnecting` the error stays `InvalidState`.
//! `Switch` `false` is as if it were missing.
//!
//! `Country` and `Server` still exclude each other. The protocol comes from
//! the target's `Protocol`, then from the profile's, then from `Settings`: a
//! target or a profile that sets `Protocol` wins over the setting. A connection that
//! needs Stealth while `StealthAvailable` is false fails with `NotSupported`.
//! A `Country`, `City` or `Server` inside an excluded location gives
//! `NoServer`, and so does a choice where every server is excluded.
//!
//! When the daemon could not tell whether a Velia tunnel runs (NetworkManager
//! did not answer), the background part asks NetworkManager first, and takes
//! over a Velia tunnel it lists instead of bringing up a second one. Then
//! `ConnectionState` becomes `connected`, `Connection`'s `Server` may differ
//! from the name `Connect` returned, and `LastError` is `network-manager`.
//! That tunnel must carry traffic: one that does not is taken
//! down, and the connection goes on. When NetworkManager did not answer in
//! time while bringing the tunnel up, it is asked once more 30 s later: a
//! Velia tunnel it lists then, that carries traffic, is taken over the same
//! way.
//!
//! ## `Disconnect()`
//!
//! Takes the tunnel down, and also cancels a connection in progress.
//! Idempotent. The reply comes once the tunnel is down, that is once
//! NetworkManager no longer lists a Velia tunnel. When the daemon could not
//! tell whether a Velia tunnel runs, `Disconnect` (and `Logout`) asks
//! NetworkManager and takes down the one it lists.
//!
//! Errors: `NetworkManager` when NetworkManager did not take the tunnel down
//! or cannot say whether it did. If it still lists the tunnel,
//! `ConnectionState` stays `connected`, with `LastError` `network-manager`,
//! and `Disconnect` may be called again.
//!
//! `Disconnect` also stops a `reconnecting` tunnel, and takes
//! down what its attempt in flight brought up; it leaves `LastError` as it
//! is, except a `network-manager` error it resolves.
//!
//! ## Reconnection
//!
//! The daemon reconnects by itself (`reconnecting`) when the
//! tunnel goes down without a `Disconnect`, and when after a resume from
//! suspend, a change of the network or its return NetworkManager no longer
//! lists the tunnel or it carries no traffic; `LastError` is then
//! `tunnel-lost`. A tunnel found running at start that carries no traffic
//! is never `connected`: the daemon reconnects too. Each attempt connects
//! again to the same target with the saved settings: the fastest server is
//! chosen again, a `Server` stays that server. After a failed attempt the
//! next one waits 2^n seconds, n from 0 and at most 8, by a random factor
//! between 0.9 and 1.1; the return of the network makes an attempt at once,
//! from n 0. A failed attempt sets `LastError`. When the tunnel carries no
//! traffic while NetworkManager has no network, as just after a resume, the
//! daemon waits up to 30 s for the network and checks again before it
//! reconnects; and while the network is down, an attempt with `smart` does
//! not try Stealth (`LastError` `network`).
//!
//! The reconnection ends `disconnected` with `Disconnect` and `Logout`, when
//! the session expires (`session-expired`) or there is none, when Proton
//! refuses this client (`account`), and when the target asks for what the
//! plan does not include, as a profile edited to a server of a higher plan,
//! where `Connect` would give `InvalidArguments` (`no-server`, with the
//! reason). When it ends without a session while
//! NetworkManager could not take the old tunnel down, the next `Disconnect`,
//! `Connect` or `Logout` takes it down first. An expired certificate
//! (`certificate-expired`) and a refusal of the server's local agent
//! (`max-sessions`, `agent`) end `disconnected` without a reconnection.
//!
//! ## `SetSettings(a{sv} changes) → as pending`
//!
//! Changes the keys of `Settings` that `changes` holds, all of
//! them or none: an unknown key, a value of another type or a value outside
//! the rules of the `Settings` table gives `InvalidArguments` and changes
//! none of them (a version of `settings.toml` changed by hand may still be
//! taken in, see below). The settings are saved in `settings.toml` before
//! the reply, and `Settings` shows them in the same change.
//!
//! `pending` lists the keys that apply only from the next connection:
//! `Protocol`, `Ipv6` and `CustomDns`, when their value changes while
//! `ConnectionState` is `connecting` (the attempt in flight already chose its
//! settings), `connected` or `reconnecting`. `Reconnect` applies them: it
//! connects with the saved settings, but a `Protocol` that the `Connect`
//! target or the profile sets still wins over the setting. The changes of
//! `NetShield`, `VpnAccelerator`, `ModerateNat` and `PortForwarding` reach a
//! running tunnel through the server's local agent.
//!
//! `KillSwitch`, `AllowLan`, `SplitTunneling` and the four
//! split lists are never pending: they apply at once, also while connected,
//! through `velia-helper`. A change of the split settings closes the open
//! connections of the apps that leave the set going outside the tunnel:
//! `velia-helper` destroys their sockets.
//!
//! The daemon reads `settings.toml` again before each write, also for
//! `SaveProfile` and `DeleteProfile`. When someone changed it by hand, the
//! change goes on top of that version, unknown keys included. When the change
//! does not fit that version, such as the delete of a profile removed by
//! hand, the daemon takes the version in as it is, `Settings` and the
//! profiles show it, and the call fails. When that version is not valid, or
//! its `profiles` value is not accepted and the change would replace it or
//! fails only because of it, the version is kept aside as for `LastError`
//! `settings` and the change goes on top of the daemon's last valid
//! version.
//!
//! Errors: `InvalidArguments`, and `Internal` when the file cannot be
//! written. After an error no key of `changes` applies, but a version
//! changed by hand may have been taken in, as above. When that version was
//! kept aside and the write then failed, `settings.toml` is missing until
//! the next change that is written, and `LastError` `settings` says so.
//!
//! ## `ListProfiles() → aa{sv}`
//!
//! The connection profiles, in their saved order, one
//! dictionary each:
//!
//! | Key | Type | Meaning |
//! | --- | --- | --- |
//! | [`Id`](keys::ID) | `s` | Id of the profile: 1 to 40 characters among `a-z`, `0-9` and `-`. |
//! | [`Name`](keys::NAME) | `s` | Name: 1 to 60 characters, no control characters. |
//! | [`Category`](keys::CATEGORY) | `s` | Icon: `speed`, `streaming`, `protection`, `privacy`, `anonymous`, `terminal`, `gaming`, `download`, `business`, `shopping`, `security` or `browsing`. |
//! | [`Color`](keys::COLOR) | `s` | `blue`, `purple`, `green`, `red`, `orange` or `yellow`. |
//! | [`Target`](keys::TARGET) | `a{sv}` | Where the profile connects: the keys of a `Connect` target but `Profile` and `Protocol`, with the same rules. Empty is the fastest server. |
//! | [`Settings`](keys::SETTINGS) | `a{sv}` | The settings the profile replaces, only those it sets, among `Protocol`, `NetShield`, `VpnAccelerator`, `ModerateNat` and `PortForwarding` of the `Settings` table. |
//! | [`ConnectAndGo`](keys::CONNECT_AND_GO) | `a{sv}` | What opens once connected: [`Website`](keys::WEBSITE) `s`, an `http` or `https` URL of at most 2048 characters, or [`Application`](keys::APPLICATION) `s`, a desktop file id such as `org.example.App.desktop`. Empty opens nothing. |
//!
//! Until the first change of the profiles, the list holds the six default
//! profiles of Proton's Windows app.
//!
//! ## `SaveProfile(a{sv} profile) → s id`
//!
//! `profile` holds the keys of `ListProfiles`. Without `Id`
//! the profile is new and gets an id, `p-` and 16 hexadecimal digits. With
//! the `Id` of a profile it replaces that profile, in its place. `Name` is
//! needed. Without `Category` the profile has `speed`, without `Color`
//! `purple`, without `Target` the fastest server, and without `Settings` or
//! `ConnectAndGo` none. Returns the id. The profiles are saved in
//! `settings.toml` before the reply.
//!
//! Errors: `InvalidArguments` (an unknown `Id`, an unknown key, or a value of
//! another type or outside the rules), `InvalidState` when a valid new
//! profile would make more than 100, and `Internal` when the file cannot be
//! written. A version of `settings.toml` changed by hand is handled as for
//! `SetSettings`, errors included. Every save and delete that works emits
//! `ProfilesChanged`.
//!
//! ## `DeleteProfile(s id)`
//!
//! Deletes the profile, and emits `ProfilesChanged`. Deleting
//! every profile leaves an empty list. Errors: `InvalidArguments` for an
//! unknown id, `Internal` when the file cannot be written. A version changed
//! by hand is handled as for `SetSettings`.
//!
//! ## `Reconnect()`
//!
//! From `connected` or `reconnecting`: connects again at once
//! to the same target, with the saved settings, so that the keys `SetSettings`
//! reported as pending apply. A `Protocol` that the target or the profile of
//! the connection sets still wins over the setting. The reply comes after
//! `ConnectionState` turned `reconnecting`, in the same change of state.
//! From `reconnecting`, the next attempt starts at once, from attempt 0.
//! Clears `LastError`.
//!
//! A connection from a profile uses the profile as it is saved now, also
//! after an edit while connected. Once the profile is deleted, it uses the
//! target and the settings the profile had at the last connection. A tunnel
//! taken over at start, whose target is not known, connects first to its
//! server, then to the fastest server.
//!
//! Errors: `InvalidState` in any other state, and from `connected` when
//! logged out, as the tunnel would go down with no session to bring up
//! another.
//!
//! ## `ChangeServer() → s`
//!
//! On the free plan (`MaxTier` 0) and `connected`: connects to
//! another free server chosen at random, never the current one and never in
//! an excluded location, and returns its name. The reply comes after
//! `ConnectionState` turned `reconnecting`, in the same change of state.
//! Errors: `InvalidState` before `ChangeServerAt`, with the seconds left in
//! the message, on a paid plan, when the plan is not known yet (`MaxTier`
//! is -1: the call does not wait for it), while the last change is not
//! counted yet (a moment after `connected`), and when not `connected`;
//! `NoServer` when every other free server is excluded or missing. Only a
//! change that brought the new server up counts: if the first attempt fails,
//! the reconnection goes on as usual and the count and `ChangeServerAt` stay
//! as they were.
//!
//! ## `NetShieldStats() → a{su}`
//!
//! What NetShield blocked, as the server's local agent counts
//! it: [`Malware`](keys::MALWARE), [`Ads`](keys::ADS) and
//! [`Trackers`](keys::TRACKERS). Errors: `InvalidState` unless `AgentState`
//! is `connected`. The reply comes within 10 s.
//!
//! ## `DisableKillSwitch()`
//!
//! Takes every rule of the kill switch away, also those that
//! another user of the computer put in place, and sets `KillSwitch` to
//! `off`. The rules of another user need the administrator password, which
//! polkit asks for. Who owns the rules is the `Owner` of the `State` of
//! `velia-helper` ([`helper`]): it is missing while rules are in place that
//! no user owns any more, and may be there while no rules are in place.
//! The service is asked first; only once it removed the rules is
//! `KillSwitch` set to `off`. The call may wait up to 120 s for the
//! administrator password, and the daemon answers other calls meanwhile.
//! Errors: `NotAuthorized` when polkit refuses (or another user holds the
//! rules and no administrator allowed it), `Internal` when `velia-helper`
//! fails or cannot be reached; either way nothing changes.
//!
//! ## `PinRecent(a{sv} target, b pinned)`
//!
//! Pins (`true`) or unpins (`false`) the recent whose
//! `Target` is `target`; `Protocol` and `Switch` in `target` are ignored. A
//! pinned recent goes first among the pinned ones, an unpinned one first
//! among the others. The list is saved before the reply. Errors:
//! `InvalidArguments` when no recent has that target, `InvalidState` for a
//! 21st pinned recent, `Internal` when the file cannot be written; after an
//! error nothing changed.
//!
//! ## `RemoveRecent(a{sv} target)`
//!
//! Removes the recent whose `Target` is `target`, pinned or
//! not, and saves the list before the reply. Errors: `InvalidArguments` when
//! no recent has that target, `Internal` when the file cannot be written.
//!
//! ## `ResetSettings() → as pending`
//!
//! Every key of `Settings` goes back to its default, in one
//! change, as a `SetSettings` with every key: the same rules of writing, of
//! `pending` and of the keys that apply at once (the kill switch goes `off`
//! through `velia-helper` before the reply, at most 1 s, as for
//! `SetSettings`). The profiles and the recents do not change. Errors as
//! for `SetSettings`.
//!
//! # Signals
//!
//! ## `ProfilesChanged()`
//!
//! The profiles changed: a client that shows them calls
//! `ListProfiles` again, and gets the new list. Emitted after every
//! `SaveProfile` and `DeleteProfile` that works, and when a hand edit of
//! `settings.toml` that the daemon took in changed them.
//!
//! ## `ServersChanged()`
//!
//! The server list or the loads changed: a client that shows
//! them calls `ListCountries` or `ListServers` again. Emitted after a refresh
//! of the list or of the loads that changed something, and at every change
//! of `SessionState` from or to `logged-in`, after the `PropertiesChanged`
//! of that change.
//!
//! # Errors
//!
//! Method errors are named `io.github.paol0b.Velia.Daemon1.Error.<Name>`, see
//! [`DaemonError`]. Their message is for people; clients decide on the name.
//! A client that meets an error name it does not know treats it as a failure
//! of unknown kind.
//!
//! # Values of `LastError`
//!
//! The codes in [`last_error`]: `no-server`, `certificate`,
//! `certificate-expired`, `network-manager`, `tunnel-lost`, `api`, `network`,
//! `session-expired`, `stealth`, `vpn-blocked`,
//! `max-sessions`, `agent`, `port-forwarding`, `settings`, `account`,
//! `helper`, `not-authorized`.

pub mod app;
pub mod client;
mod error;
pub mod helper;
mod proxy;

pub use error::DaemonError;
pub use proxy::Daemon1Proxy;

/// Introspection data of the `Daemon1` interface: the contract itself.
pub const CONTRACT_XML: &str = include_str!("../data/io.github.paol0b.Velia.Daemon1.xml");

/// Values of the `SessionState` property.
pub mod session_state {
    /// No account session.
    pub const LOGGED_OUT: &str = "logged-out";
    /// A saved session is being restored at start.
    pub const RESTORING: &str = "restoring";
    /// The password was accepted and a second factor is due (`SubmitTotp`).
    pub const TWO_FACTOR_REQUIRED: &str = "two-factor-required";
    /// The session is ready.
    pub const LOGGED_IN: &str = "logged-in";
}

/// Values of the `ConnectionState` property.
pub mod connection_state {
    /// No tunnel.
    pub const DISCONNECTED: &str = "disconnected";
    /// A `Connect` is bringing the tunnel up.
    pub const CONNECTING: &str = "connecting";
    /// The tunnel is up.
    pub const CONNECTED: &str = "connected";
    /// The tunnel is being taken down.
    pub const DISCONNECTING: &str = "disconnecting";
    /// The tunnel went down or carries no traffic, and the daemon tries again
    /// by itself; `Disconnect` stops it.
    pub const RECONNECTING: &str = "reconnecting";
}

/// Values of `result` from `Login` and `SubmitTotp`.
pub mod login_result {
    /// The session is ready.
    pub const LOGGED_IN: &str = "logged-in";
    /// A second factor is due; `Methods` lists the accepted ones.
    pub const TWO_FACTOR_REQUIRED: &str = "two-factor-required";
    /// The API wants a human verification; `Token` and `Methods` describe it.
    pub const HUMAN_VERIFICATION_REQUIRED: &str = "human-verification-required";
}

/// Codes in the first field of the `LastError` property.
pub mod last_error {
    /// No server fits the request any more.
    pub const NO_SERVER: &str = "no-server";
    /// The VPN certificate could not be obtained.
    pub const CERTIFICATE: &str = "certificate";
    /// The VPN certificate expired and the tunnel was taken down.
    pub const CERTIFICATE_EXPIRED: &str = "certificate-expired";
    /// NetworkManager is missing or refused the tunnel.
    pub const NETWORK_MANAGER: &str = "network-manager";
    /// The tunnel went down without a `Disconnect`, or it
    /// carries no traffic after a resume or a change of the network. The
    /// daemon reconnects.
    pub const TUNNEL_LOST: &str = "tunnel-lost";
    /// The API answered with an error.
    pub const API: &str = "api";
    /// The API could not be reached, or an attempt of a
    /// reconnection met no network.
    pub const NETWORK: &str = "network";
    /// The API ended the session; log in again.
    pub const SESSION_EXPIRED: &str = "session-expired";
    /// Stealth failed.
    pub const STEALTH: &str = "stealth";
    /// WireGuard carries no traffic and Stealth is not available.
    pub const VPN_BLOCKED: &str = "vpn-blocked";
    /// The account has reached its number of VPN connections.
    pub const MAX_SESSIONS: &str = "max-sessions";
    /// The server's local agent refused the tunnel or a feature.
    pub const AGENT: &str = "agent";
    /// Port forwarding failed.
    pub const PORT_FORWARDING: &str = "port-forwarding";
    /// `settings.toml` is not valid, or a hand edit could not be taken in: it
    /// was kept aside as `settings.toml.bad`, or as
    /// `settings.toml.bad.<Unix time>` (with `.<n>` added if needed) when an
    /// earlier copy is there, which is never replaced. The message names the
    /// copy. At start the defaults apply; at a write, the daemon's last valid
    /// settings with the change. If that write fails, the message says so,
    /// and `settings.toml` may be missing until the next write that works.
    ///
    pub const SETTINGS: &str = "settings";
    /// Proton refused the account during a reconnection.
    pub const ACCOUNT: &str = "account";
    /// `velia-helper` is missing or failed, while the settings need it: the
    /// kill switch or split tunneling is on, or the tunnel carries no IPv6.
    ///
    pub const HELPER: &str = "helper";
    /// polkit refused what the settings need from `velia-helper`, or the
    /// rules belong to another user of the computer.
    pub const NOT_AUTHORIZED: &str = "not-authorized";
}

/// Values of the `HelperState` property.
pub mod helper_state {
    /// The daemon has not needed `velia-helper` yet.
    pub const UNKNOWN: &str = "unknown";
    /// The last call to `velia-helper` worked.
    pub const READY: &str = "ready";
    /// `velia-helper` is not installed or does not answer.
    pub const UNAVAILABLE: &str = "unavailable";
    /// polkit refused the call, or another user of the computer owns the
    /// rules of the kill switch.
    pub const NOT_AUTHORIZED: &str = "not-authorized";
    /// `velia-helper` answered with an error.
    pub const FAILED: &str = "failed";
}

/// Values of the `KillSwitch` key of `Settings`.
pub mod kill_switch {
    /// No kill switch.
    pub const OFF: &str = "off";
    /// Blocks the traffic outside the tunnel from `Connect` to `Disconnect`,
    /// `Logout` or a failure that ends without a reconnection, also while
    /// `connecting` and `reconnecting`.
    pub const STANDARD: &str = "standard";
    /// Blocks the traffic outside the tunnel always, also while
    /// `disconnected` and from the start of the computer.
    pub const ADVANCED: &str = "advanced";
}

/// Values of the `SplitTunneling` key of `Settings`.
pub mod split_tunneling {
    /// Everything goes through the tunnel.
    pub const OFF: &str = "off";
    /// The apps of `SplitExcludeApps` and the networks of `SplitExcludeIps`
    /// go outside the tunnel.
    pub const EXCLUDE: &str = "exclude";
    /// Only the apps of `SplitIncludeApps` and the networks of
    /// `SplitIncludeIps` go through the tunnel.
    pub const INCLUDE: &str = "include";
}

/// Values of the `AgentState` key of `Connection`.
pub mod agent_state {
    /// The daemon is reaching the server's local agent.
    pub const CONNECTING: &str = "connecting";
    /// The agent accepted the tunnel and its features.
    pub const CONNECTED: &str = "connected";
    /// The agent holds the tunnel back until the daemon fixes the cause,
    /// such as an expired certificate.
    pub const JAILED: &str = "jailed";
    /// The agent does not answer. The tunnel carries traffic all the same,
    /// without the features the agent sets.
    pub const UNREACHABLE: &str = "unreachable";
}

/// VPN protocols: the `Protocol` key of `Settings`, of a profile's
/// `Settings`, of a `Connect` target and of `Connection`.
pub mod protocol {
    /// WireGuard first, Stealth when WireGuard carries no traffic. A
    /// setting, never the value of `Connection`, which names the protocol in
    /// use and has `Smart`.
    pub const SMART: &str = "smart";
    /// WireGuard over UDP.
    pub const WIREGUARD: &str = "wireguard";
    /// WireGuard over TLS, through Proton's `protun` plugin.
    pub const STEALTH: &str = "stealth";
}

/// Dictionary keys of properties, method arguments and method results.
pub mod keys {
    /// `s`: logical server name. In `Connection`, a `Connect` target, and
    /// a profile's `Target`.
    pub const SERVER: &str = "Server";
    /// `s`: exit country code. In `Connection`, the `ListServers` filter, a
    /// `Connect` target, a profile's `Target`
    /// and `Location`.
    pub const COUNTRY: &str = "Country";
    /// `s`: IP address the tunnel goes to. In `Connection`.
    pub const ENTRY_IP: &str = "EntryIp";
    /// `s`: network interface of the tunnel. In `Connection`.
    pub const INTERFACE: &str = "Interface";
    /// `s`: VPN protocol, one of [`crate::protocol`]. In `Connection`, and
    /// in `Settings`, a profile's `Settings` and a `Connect`
    /// target.
    pub const PROTOCOL: &str = "Protocol";
    /// `t`: Unix time in seconds the tunnel came up. In `Connection`.
    pub const SINCE: &str = "Since";
    /// `t`: Unix time in seconds the VPN certificate expires. In `Connection`.
    pub const CERTIFICATE_EXPIRES: &str = "CertificateExpires";

    /// `s`: solved human verification token. A `Login` option.
    pub const HUMAN_VERIFICATION_TOKEN: &str = "HumanVerificationToken";
    /// `s`: kind of human verification, `captcha`. A `Login` option.
    pub const HUMAN_VERIFICATION_TYPE: &str = "HumanVerificationType";
    /// `as`: accepted second factors or human verification methods. In the
    /// `Login` and `SubmitTotp` details.
    pub const METHODS: &str = "Methods";
    /// `s`: human verification challenge token. In the `Login` details.
    pub const TOKEN: &str = "Token";

    /// `s`: country code. In `ListCountries`.
    pub const CODE: &str = "Code";
    /// `u`: number of servers. In `ListCountries`.
    pub const SERVERS: &str = "Servers";
    /// `u` in `ListCountries`: servers the account can use now. `b` in
    /// `ListServers`: the account can use this server now.
    pub const AVAILABLE: &str = "Available";

    /// `s`: server name. In `ListServers`. Also the profile
    /// name in `ListProfiles` and `SaveProfile`.
    pub const NAME: &str = "Name";
    /// `s`: country the traffic leaves from. In `ListServers`.
    pub const EXIT_COUNTRY: &str = "ExitCountry";
    /// `s`: country the tunnel enters. In `ListServers`, and
    /// in `Connection` for Secure Core.
    pub const ENTRY_COUNTRY: &str = "EntryCountry";
    /// `s`: city, when known. In `ListServers`. Also in a
    /// `Connect` target and a profile's `Target`, with `Country`, and
    /// in `Connection`.
    pub const CITY: &str = "City";
    /// `u`: lowest plan tier allowed on the server. In `ListServers`.
    pub const TIER: &str = "Tier";
    /// `u`: feature bit mask. In `ListServers`,
    /// `Connection` and `ListCountries`.
    pub const FEATURES: &str = "Features";
    /// `u`: load in percent. In `ListServers` and
    /// `Connection`.
    pub const LOAD: &str = "Load";
    /// `d`: ranking, lower is better. In `ListServers`.
    pub const SCORE: &str = "Score";
    /// `b`: the server is in service. In `ListServers`.
    pub const ENABLED: &str = "Enabled";

    //

    /// `u`: NetShield level, 0 to 2. In `Settings`, a profile's `Settings`,
    /// and `Connection` (the level in effect).
    pub const NET_SHIELD: &str = "NetShield";
    /// `b`: VPN Accelerator. In `Settings` and a profile's `Settings`.
    pub const VPN_ACCELERATOR: &str = "VpnAccelerator";
    /// `b`: moderate NAT. In `Settings` and a profile's `Settings`.
    pub const MODERATE_NAT: &str = "ModerateNat";
    /// `b`: port forwarding. In `Settings` and a profile's `Settings`.
    pub const PORT_FORWARDING: &str = "PortForwarding";
    /// `b`: IPv6 through the tunnel. In `Settings`.
    pub const IPV6: &str = "Ipv6";
    /// `as`: DNS servers of the tunnel. In `Settings`.
    pub const CUSTOM_DNS: &str = "CustomDns";
    /// `b`: the alternative route to the API. In `Settings`.
    pub const ALTERNATIVE_ROUTING: &str = "AlternativeRouting";
    /// `as`: excluded countries and cities. In `Settings`.
    pub const EXCLUDED_LOCATIONS: &str = "ExcludedLocations";

    /// `b`: Smart chose the protocol. In `Connection`.
    pub const SMART: &str = "Smart";
    /// `s`: profile id. In `Connection` and a `Connect` target.
    pub const PROFILE: &str = "Profile";
    /// `s`: profile name. In `Connection`.
    pub const PROFILE_NAME: &str = "ProfileName";
    /// `s`: the server's local agent, one of [`crate::agent_state`]. In
    /// `Connection`.
    pub const AGENT_STATE: &str = "AgentState";
    /// `u`: forwarded port. In `Connection`.
    pub const FORWARDED_PORT: &str = "ForwardedPort";
    /// `t`: Unix time in seconds of the next attempt. In `Connection`.
    pub const NEXT_ATTEMPT: &str = "NextAttempt";
    /// `u`: failed attempts so far. In `Connection`.
    pub const ATTEMPT: &str = "Attempt";

    /// `s`: server feature, `secure-core`, `p2p` or `tor`. In a `Connect`
    /// target and a profile's `Target`.
    pub const FEATURE: &str = "Feature";
    /// `b`: a server at random. In a `Connect` target and a profile's
    /// `Target`.
    pub const RANDOM: &str = "Random";

    /// `s`: profile id. In `ListProfiles` and `SaveProfile`.
    pub const ID: &str = "Id";
    /// `s`: profile icon. In `ListProfiles` and `SaveProfile`.
    pub const CATEGORY: &str = "Category";
    /// `s`: profile color. In `ListProfiles` and `SaveProfile`.
    pub const COLOR: &str = "Color";
    /// `a{sv}`: where a profile connects. In `ListProfiles` and
    /// `SaveProfile`, and a recent's target in `Recents`.
    pub const TARGET: &str = "Target";
    /// `a{sv}`: the settings a profile replaces. In `ListProfiles` and
    /// `SaveProfile`.
    pub const SETTINGS: &str = "Settings";
    /// `a{sv}`: what opens once connected. In `ListProfiles` and
    /// `SaveProfile`.
    pub const CONNECT_AND_GO: &str = "ConnectAndGo";
    /// `s`: an `http` or `https` URL. In a profile's `ConnectAndGo`.
    pub const WEBSITE: &str = "Website";
    /// `s`: a desktop file id. In a profile's `ConnectAndGo`.
    pub const APPLICATION: &str = "Application";

    /// `u`: blocked malware. In `NetShieldStats`.
    pub const MALWARE: &str = "Malware";
    /// `u`: blocked ads. In `NetShieldStats`.
    pub const ADS: &str = "Ads";
    /// `u`: blocked trackers. In `NetShieldStats`.
    pub const TRACKERS: &str = "Trackers";

    //

    /// `s`: kill switch, one of [`crate::kill_switch`]. In `Settings`.
    pub const KILL_SWITCH: &str = "KillSwitch";
    /// `b`: local networks reachable while the kill switch blocks. In
    /// `Settings`.
    pub const ALLOW_LAN: &str = "AllowLan";
    /// `s`: split tunneling, one of [`crate::split_tunneling`]. In
    /// `Settings`.
    pub const SPLIT_TUNNELING: &str = "SplitTunneling";
    /// `as`: desktop ids of the apps outside the tunnel. In `Settings`.
    pub const SPLIT_EXCLUDE_APPS: &str = "SplitExcludeApps";
    /// `as`: networks outside the tunnel. In `Settings`.
    pub const SPLIT_EXCLUDE_IPS: &str = "SplitExcludeIps";
    /// `as`: desktop ids of the only apps in the tunnel. In `Settings`.
    pub const SPLIT_INCLUDE_APPS: &str = "SplitIncludeApps";
    /// `as`: the only networks in the tunnel. In `Settings`.
    pub const SPLIT_INCLUDE_IPS: &str = "SplitIncludeIps";
    /// `b`: IPv6 outside the tunnel is blocked. In `Connection`.
    pub const IPV6_BLOCKED: &str = "Ipv6Blocked";

    //

    /// `s`: the user's public IP address. In `Location`.
    pub const LOCATION_IP: &str = "Ip";
    /// `s`: the user's internet provider. In `Location`.
    pub const ISP: &str = "Isp";
    /// `d`: latitude in degrees. In `Location` and `ListCountries`.
    pub const LATITUDE: &str = "Latitude";
    /// `d`: longitude in degrees. In `Location` and `ListCountries`.
    pub const LONGITUDE: &str = "Longitude";
    /// `s`: IP address the traffic leaves from. In `Connection`.
    pub const EXIT_IP: &str = "ExitIp";
    /// `s`: text to look for in server names and cities. In the
    /// `ListServers` filter.
    pub const QUERY: &str = "Query";
    /// `b`: the recent is pinned. In `Recents`.
    pub const PINNED: &str = "Pinned";
    /// `b`: `Connect` from `connected` or `reconnecting` changes the target.
    /// In a `Connect` target.
    pub const SWITCH: &str = "Switch";

    //

    /// `a{sv}`: where `Connect` with `Default` goes. In `Settings`.
    pub const DEFAULT_CONNECTION: &str = "DefaultConnection";
    /// `b`: connect once the session is restored at login. In `Settings`.
    pub const AUTO_CONNECT: &str = "AutoConnect";
    /// `b`: open the app's window at login. In `Settings`.
    pub const OPEN_WINDOW_AT_LOGIN: &str = "OpenWindowAtLogin";
    /// `b`: notifications of state and errors. In `Settings`.
    pub const NOTIFICATIONS: &str = "Notifications";
    /// `b`: a notification when the forwarded port changes. In `Settings`.
    pub const PORT_NOTIFICATIONS: &str = "PortNotifications";
    /// `b`: warn on a Wi-Fi network without a key. In `Settings`.
    pub const OPEN_WIFI_WARNING: &str = "OpenWifiWarning";
    /// `b`: connect on a Wi-Fi network outside `TrustedNetworks`. In
    /// `Settings`.
    pub const CONNECT_ON_UNTRUSTED_WIFI: &str = "ConnectOnUntrustedWifi";
    /// `as`: the trusted Wi-Fi networks. In `Settings`.
    pub const TRUSTED_NETWORKS: &str = "TrustedNetworks";
    /// `b`: the target of `DefaultConnection`. In a `Connect` target.
    pub const DEFAULT: &str = "Default";
    /// `b`: the target of the last connection. In `DefaultConnection`.
    pub const LAST: &str = "Last";
    /// `s`: state of a server's city. In `ListServers`, `Connection` and a
    /// `Connect` target.
    pub const STATE: &str = "State";
    /// `s`: the city's name in the daemon's language. In `ListServers` and
    /// `Connection`.
    pub const CITY_NAME: &str = "CityName";
    /// `s`: name of a Wi-Fi network. In `Wifi`.
    pub const SSID: &str = "Ssid";
    /// `b`: the Wi-Fi network asks for a key. In `Wifi`.
    pub const SECURE: &str = "Secure";
    /// `b`: the Wi-Fi network is trusted. In `Wifi`.
    pub const TRUSTED: &str = "Trusted";
}
