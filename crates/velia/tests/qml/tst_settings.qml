pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

// The settings page: its shell, navigation and every section, in the main
// window (the behaviours used have parity scripts in
// crates/velia-daemon/tests/fake_parity.rs).
Item {
    id: root

    width: 1016
    height: 659

    Component {
        id: viewComponent

        Controls.Pane {
            id: pane

            required property real fontPixels
            required property real viewWidth
            required property real viewHeight

            width: viewWidth
            height: viewHeight
            padding: 0
            font.pixelSize: fontPixels

            AppView {
                objectName: "appView"
                width: pane.width
                height: pane.height
                mapEnabled: false
            }
        }
    }

    TestCase {
        id: test

        name: "Settings"
        when: windowShown

        property var view: null
        property var app: null

        // The sections, in the order of the list; the ones a later step adds
        // are listed with it.
        readonly property var sections: ["protocol", "netshield", "kill-switch", "port-forwarding", "split-tunneling",
                                         "vpn-accelerator", "connection", "advanced", "startup", "general", "support", "about"]
        readonly property var built: sections

        function start(scenario, width, height, font) {
            FakeControl.setHelper("ready", 0);
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            tryVerify(() => Daemon.settings.KillSwitch !== undefined, 3000);
            const wanted = scenario.indexOf("connected") === 0 ? "connected" : "disconnected";
            tryCompare(Daemon, "connectionState", wanted, 3000);
            tryVerify(() => Daemon.busy.length === 0, 5000);
            Window.window.requestActivate();
            view = createTemporaryObject(viewComponent, root, {viewWidth: width ?? 1016, viewHeight: height ?? 659,
                                                               fontPixels: font ?? 13});
            verify(view);
            app = Tree.find(view, "appView");
            tryVerify(() => Tree.shown(app, "mainPage"), 5000);
            frame = Tree.find(app, "rightFrame");
            home = Tree.find(app, "home");
            verify(frame);
            verify(home);
        }

        function cleanupTestCase() {
            Navigation.back();
            wait(300);
        }

        function cleanup() {
            Navigation.back();
            // The frame is made asynchronously: let a started creation end.
            tryVerify(() => frame === null || frame.status !== Loader.Loading, 3000);
            FakeControl.delay("SetSettings", 0);
            FakeControl.delay("DisableKillSwitch", 0);
            FakeControl.delay("ResetSettings", 0);
            FakeControl.setHelper("ready", 0);
            tryVerify(() => Daemon.busy.length === 0, 8000);
        }

        // The right frame, found once: a walk of the whole main page is slow.
        property var frame: null
        property var home: null

        // An item of the page in the frame (the settings), or of the app.
        function item(name) {
            return frame.item ? Tree.find(frame.item, name) : null;
        }

        function shows(name) {
            const found = item(name);
            return found !== null && found.visible === true;
        }

        function open(section) {
            Navigation.open("settings", section);
            tryVerify(() => shows("settingsView"), 3000);
            if (section !== "") {
                tryVerify(() => shows("section-" + section), 3000);
                wait(50);
            }
        }

        readonly property string shotsDir: FakeControl.environment("VELIA_SETTINGS_SHOTS")

        // With VELIA_SETTINGS_SHOTS set, writes the window as a PNG there.
        function shot(name) {
            if (shotsDir === "")
                return;
            const scale = FakeControl.environment("VELIA_TEST_SCALE") || "1";
            const theme = FakeControl.environment("VELIA_TEST_THEME") || "light";
            waitForRendering(view);
            wait(200);
            view.grabToImage(result => result.saveToFile(shotsDir + "/" + name + "-" + theme + "-s" + scale + ".png"));
            wait(400);
        }

        // The widest an item under `root` gets past the right edge of `limit`.
        function overflow(top, limit) {
            const items = [];
            LayoutCheck.walk(top, items);
            const edge = limit.mapToItem(null, 0, 0).x + limit.width;
            let worst = 0;
            for (const it of items) {
                if (it.width <= 0 || !LayoutCheck.visibleRectOf(it))
                    continue;
                const right = it.mapToItem(null, 0, 0).x + it.width;
                worst = Math.max(worst, right - edge);
            }
            return worst;
        }

        function test_menu_and_bar_open_the_settings() {
            start("disconnected");
            compare(shows("settingsView"), false);
            const action = Tree.find(app, "settingsAction");
            verify(action);
            action.trigger();
            tryVerify(() => shows("settingsView"), 3000);
            Navigation.back();
            tryVerify(() => !shows("settingsView"), 3000);
            const bar = Tree.find(app, "featureBar");
            verify(bar);
            const settingsButton = Tree.find(bar, "featureSettings");
            verify(settingsButton);
            compare(settingsButton.Accessible.name, "Settings");
            mouseClick(settingsButton);
            tryVerify(() => shows("settingsView"), 3000);
            compare(item("settingsHeading").text, "Settings");
            // Esc goes back to the home.
            keyClick(Qt.Key_Escape);
            tryVerify(() => !shows("settingsView"), 3000);
        }

        function test_navigation_follows_the_section() {
            start("disconnected");
            open("about");
            verify(item("nav-about"));
            verify(item("nav-about").highlighted);
            for (const id of built) {
                Navigation.open("settings", id);
                tryVerify(() => shows("section-" + id), 3000);
                verify(item("nav-" + id).highlighted);
            }
            // A section that does not exist falls back to the first one.
            Navigation.open("settings", "no-such-section");
            tryVerify(() => shows("section-" + test.built[0]), 3000);
        }

        function test_every_section_loads_data() {
            return [{tag: "wide", w: 1016, h: 659, font: 13}, {tag: "narrow", w: 566, h: 609, font: 13},
                    {tag: "wide-big-font", w: 1016, h: 659, font: 17}, {tag: "narrow-big-font", w: 566, h: 609, font: 17}];
        }

        function test_every_section_loads(data) {
            start("connected", data.w, data.h, data.font);
            for (const id of built) {
                open(id);
                const section = item("section-" + id);
                verify(section, id);
                const frame = item("settingsView");
                compare(LayoutCheck.check(frame).join("\n"), "", id + " " + data.tag);
                verify(overflow(section, frame) <= 1, id + " " + data.tag + " overflows by " + overflow(section, frame));
                shot(id + "-" + data.tag);
            }
        }

        // Every section in the smallest window with the larger font and long
        // values in every list (run it also with VELIA_TEST_SCALE=1.5).
        function test_every_section_with_long_values() {
            start("connected", 566, 609, 17);
            const wifi = JSON.parse(JSON.stringify(Daemon.wifi));
            wifi.Ssid = "Coffee shop guests 5G extra long";
            FakeControl.setDaemonMap("Wifi", wifi);
            setSettings({
                TrustedNetworks: ["A very long home network name 32", "Office Wi-Fi of the second floor"],
                CustomDns: ["2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff", "192.168.100.200"],
                ExcludedLocations: ["CH/Zurich", "SE"],
                SplitTunneling: "exclude",
                SplitExcludeApps: ["some.very.long.application.name.with.a.long.tail.desktop", "calc"],
                SplitExcludeIps: ["2001:db8:aaaa:bbbb:cccc:dddd:eeee:0/112"]
            });
            tryVerify(() => (Daemon.settings.TrustedNetworks ?? []).length === 2, 3000);
            for (const id of built) {
                open(id);
                const section = item("section-" + id);
                verify(section, id);
                const frame = item("settingsView");
                compare(LayoutCheck.check(frame).join("\n"), "", id);
                verify(overflow(section, frame) <= 1, id + " overflows by " + overflow(section, frame));
                shot(id + "-long-values");
            }
        }

        function lastSent() {
            const sent = FakeControl.callArgs("SetSettings");
            return sent.length > 0 ? sent[sent.length - 1] : "";
        }

        function test_protocol_choice_is_pending_until_reconnect() {
            start("connected");
            open("protocol");
            verify(item("protocol-smart").checked);
            const stealth = item("protocol-stealth");
            verify(stealth);
            mouseClick(item("protocol-wireguard"));
            tryVerify(() => Daemon.settings.Protocol === "wireguard", 4000);
            verify(/Protocol\W+wireguard/.test(lastSent()), lastSent());
            tryVerify(() => item("protocol-wireguard").checked, 2000);
            tryVerify(() => SettingsState.statuses.Protocol === "pending", 4000);
            const line = Tree.find(item("section-protocol"), "statusLine");
            tryVerify(() => line.text === "Reconnect to apply.", 2000);
            verify(Tree.find(home, "reconnectBanner").visible);
        }

        function test_stealth_off_when_not_installed() {
            start("disconnected");
            open("protocol");
            const stealth = item("protocol-stealth");
            verify(stealth);
            compare(stealth.enabled, Daemon.stealthAvailable);
            if (!Daemon.stealthAvailable) {
                verify(Tree.texts(item("section-protocol")).join("|").indexOf("Stealth is not installed on this computer.") >= 0);
                const before = FakeControl.callArgs("SetSettings").length;
                mouseClick(stealth);
                compare(FakeControl.callArgs("SetSettings").length, before);
            }
        }

        function test_stealth_install_hint_follows_the_plugin() {
            start("disconnected");
            open("protocol");
            const hint = item("stealthInstallHint");
            verify(hint);
            FakeControl.setDaemonProperty("StealthAvailable", false);
            tryVerify(() => hint.visible, 2000);
            const family = Platform.distroFamily();
            verify(["fedora-atomic", "fedora", "debian", "arch", "other"].indexOf(family) >= 0, family);
            const command = Platform.stealthInstallCommand();
            compare(command === "", family === "other");
            if (command !== "") {
                compare(item("stealthInstallCommand").text, command);
                verify(item("copyStealthCommand").visible);
            }
            verify(item("stealthGuide").visible);
            verify(Platform.protonGuideUrl().indexOf("https://protonvpn.com/support/") === 0);
            FakeControl.setDaemonProperty("StealthAvailable", true);
            tryVerify(() => !hint.visible, 2000);
        }

        function test_netshield_levels_and_custom_dns_note() {
            start("disconnected");
            open("netshield");
            compare(Daemon.settings.NetShield, 2);
            verify(item("netShield-2").checked);
            compare(item("netShieldDnsNote").visible, false);
            mouseClick(item("netShield-1"));
            tryVerify(() => Daemon.settings.NetShield === 1, 4000);
            verify(/NetShield.*uint32 1/.test(lastSent()), lastSent());
            tryVerify(() => item("netShield-1").checked, 2000);
            const settings = JSON.parse(JSON.stringify(Daemon.settings));
            settings.CustomDns = ["1.1.1.1"];
            FakeControl.setDaemonMap("Settings", settings);
            tryVerify(() => item("netShieldDnsNote").visible, 3000);
            compare(item("netShieldDnsNote").text, "NetShield is off while custom DNS servers are set.");
        }

        function test_free_plan_netshield_is_locked() {
            start("connected-free");
            open("netshield");
            tryVerify(() => SettingsState.statuses.NetShield === "locked", 3000);
            verify(item("netShieldUpsell").visible);
            verify(!item("netShield-1").enabled);
            compare(item("netShieldStatus").text, "Requires a paid plan");
        }

        // Scrolls the page so that `target` shows.
        function reveal(target) {
            const flick = item("settingsContent");
            const y = target.mapToItem(flick.contentItem, 0, 0).y;
            flick.contentY = Math.max(0, Math.min(flick.contentHeight - flick.height, y - flick.height / 2));
            wait(50);
        }

        function setSettings(changes) {
            const settings = JSON.parse(JSON.stringify(Daemon.settings));
            Object.assign(settings, changes);
            FakeControl.setDaemonMap("Settings", settings);
        }

        function test_toggles_send_their_key_data() {
            return [
                {tag: "AllowLan", section: "advanced", name: "allowLanSwitch", key: "AllowLan"},
                {tag: "Ipv6", section: "advanced", name: "ipv6Switch", key: "Ipv6"},
                {tag: "AlternativeRouting", section: "advanced", name: "alternativeRoutingSwitch", key: "AlternativeRouting"},
                {tag: "VpnAccelerator", section: "vpn-accelerator", name: "vpnAcceleratorSwitch", key: "VpnAccelerator"},
                {tag: "PortForwarding", section: "port-forwarding", name: "portForwardingSwitch", key: "PortForwarding"},
                {tag: "PortNotifications", section: "port-forwarding", name: "portNotificationsSwitch", key: "PortNotifications"},
                {tag: "OpenWindowAtLogin", section: "startup", name: "openWindowAtLoginSwitch", key: "OpenWindowAtLogin"},
                {tag: "AutoConnect", section: "startup", name: "autoConnectSwitch", key: "AutoConnect"},
                {tag: "Notifications", section: "general", name: "notificationsSwitch", key: "Notifications"},
                {tag: "OpenWifiWarning", section: "general", name: "openWifiWarningSwitch", key: "OpenWifiWarning"},
                {tag: "ConnectOnUntrustedWifi", section: "connection", name: "connectOnUntrustedWifiSwitch", key: "ConnectOnUntrustedWifi"}
            ];
        }

        function test_toggles_send_their_key(data) {
            start("disconnected");
            open(data.section);
            const toggle = Tree.find(item(data.name), "toggle");
            verify(toggle, data.name);
            const was = Daemon.settings[data.key];
            compare(toggle.checked, was === true);
            const before = FakeControl.callArgs("SetSettings").length;
            mouseClick(toggle);
            tryVerify(() => Daemon.settings[data.key] === !was, 5000);
            const sent = FakeControl.callArgs("SetSettings");
            compare(sent.length, before + 1);
            verify(sent[before].indexOf(data.key) >= 0 && sent[before].indexOf(was ? "false" : "true") >= 0, sent[before]);
            tryVerify(() => toggle.checked === !was, 2000);
        }

        // The reset dialog, open from the general section.
        function openReset() {
            open("general");
            mouseClick(item("restoreDefaults"));
            const dialog = item("resetDialog");
            verify(dialog);
            tryVerify(() => dialog.opened, 2000);
            compare(dialog.title, "Restore defaults?");
            return dialog;
        }

        function resetCalls() {
            return FakeControl.calls().filter(m => m === "ResetSettings").length;
        }

        function test_reset_dialog_disconnected_and_connected() {
            start("disconnected");
            const reconnects = FakeControl.calls().filter(m => m === "Reconnect").length;
            Daemon.setSettings({Ipv6: false});
            tryVerify(() => Daemon.settings.Ipv6 === false, 4000);
            const dialog = openReset();
            verify(Tree.find(dialog.contentItem, "resetIpv6").visible);
            compare(Tree.find(dialog.contentItem, "resetKillSwitch"), null);
            compare(Tree.find(dialog.contentItem, "resetReconnect").visible, false);
            const confirm = Tree.find(dialog.contentItem, "resetConfirm");
            compare(confirm.text, "Restore defaults");
            // Cancel is the default button.
            const cancel = Tree.find(dialog.contentItem, "resetCancel");
            verify(cancel.highlighted);
            verify(!confirm.highlighted);
            tryVerify(() => cancel.activeFocus, 1000);
            mouseClick(confirm);
            tryVerify(() => Daemon.settings.Ipv6 === true, 5000);
            tryVerify(() => !dialog.opened, 3000);
            compare(FakeControl.calls().filter(m => m === "Reconnect").length, reconnects);
        }

        // Connected with IPv6 off from the start: back on, the connection
        // needs a new one, and the dialog says so before.
        function test_reset_reconnects_when_the_connection_needs_it() {
            start("disconnected");
            Daemon.setSettings({Ipv6: false});
            tryVerify(() => Daemon.settings.Ipv6 === false, 4000);
            Daemon.connectTo({});
            tryCompare(Daemon, "connectionState", "connected", 5000);
            tryVerify(() => Daemon.busy.length === 0, 5000);
            compare(Daemon.pendingSettings.length, 0);
            const reconnects = FakeControl.calls().filter(m => m === "Reconnect").length;
            const dialog = openReset();
            const line = Tree.find(dialog.contentItem, "resetReconnect");
            verify(line.visible);
            compare(line.text, "Velia then reconnects to apply the new IPv6 or DNS settings: the VPN stops for a moment.");
            mouseClick(Tree.find(dialog.contentItem, "resetConfirm"));
            tryVerify(() => Daemon.settings.Ipv6 === true, 5000);
            tryVerify(() => FakeControl.calls().filter(m => m === "Reconnect").length > reconnects, 5000);
            tryVerify(() => !dialog.opened, 3000);
        }

        // Corrected: this test used to expect a reconnection here. IPv6 turned
        // off and back on by the reset is the value the connection started
        // with: nothing waits for a new connection (parity script
        // reset_settings), so the dialog says the VPN stays up and it does.
        function test_reset_back_to_the_connection_value_stays_up() {
            start("connected");
            Daemon.setSettings({Ipv6: false});
            tryVerify(() => Daemon.pendingSettings.indexOf("Ipv6") >= 0, 4000);
            const reconnects = FakeControl.calls().filter(m => m === "Reconnect").length;
            const dialog = openReset();
            compare(Tree.find(dialog.contentItem, "resetReconnect").text, "The VPN connection stays up.");
            mouseClick(Tree.find(dialog.contentItem, "resetConfirm"));
            tryVerify(() => Daemon.settings.Ipv6 === true, 5000);
            tryVerify(() => !dialog.opened, 3000);
            wait(300);
            compare(Daemon.pendingSettings.length, 0);
            compare(FakeControl.calls().filter(m => m === "Reconnect").length, reconnects);
        }

        function test_reset_says_the_kill_switch_goes_off() {
            start("disconnected");
            Daemon.setSettings({KillSwitch: "standard", AllowLan: false});
            tryVerify(() => Daemon.settings.KillSwitch === "standard" && Daemon.settings.AllowLan === false, 4000);
            tryVerify(() => Daemon.busy.length === 0, 5000);
            const before = resetCalls();
            const dialog = openReset();
            const line = Tree.find(dialog.contentItem, "resetKillSwitch");
            verify(line);
            verify(line.visible);
            compare(line.text, "• The kill switch will be turned off.");
            compare(line.color, Theme.dangerText);
            verify(Tree.find(dialog.contentItem, "resetAllowLan").visible);
            compare(Tree.find(dialog.contentItem, "resetIpv6"), null);
            const confirm = Tree.find(dialog.contentItem, "resetConfirm");
            compare(confirm.text, "Restore defaults and turn off the kill switch");
            compare(confirm.Accessible.name, "Restore defaults and turn off the kill switch");
            compare(LayoutCheck.check(dialog.contentItem).join("\n"), "");
            mouseClick(confirm);
            tryVerify(() => Daemon.settings.KillSwitch === "off", 5000);
            tryVerify(() => !dialog.opened, 3000);
            compare(resetCalls() - before, 1);
        }

        // Every line, with every value away from the daemon's defaults; and
        // the free plan, where NetShield promises nothing.
        function test_reset_lists_every_protection_change() {
            start("disconnected");
            setSettings({KillSwitch: "advanced", AllowLan: false, SplitTunneling: "include", SplitIncludeApps: ["calc"],
                         Ipv6: false, CustomDns: ["9.9.9.9"], NetShield: 0, Protocol: "wireguard",
                         AlternativeRouting: false, AutoConnect: true, ConnectOnUntrustedWifi: true,
                         TrustedNetworks: ["Home", "Office", "Cafe"], OpenWindowAtLogin: true});
            tryVerify(() => Daemon.settings.OpenWindowAtLogin === true, 3000);
            const dialog = openReset();
            const expected = [
                ["resetKillSwitch", "The kill switch will be turned off."],
                ["resetAdvanced", "The internet will no longer be blocked while the VPN is disconnected."],
                ["resetAllowLan", "Devices on your local network will be reachable again (Allow LAN turns on)."],
                ["resetSplit", "Split tunneling will be turned off: every app and address will use the VPN."],
                ["resetSplitLists", "The split tunneling lists of apps and addresses will be emptied."],
                ["resetIpv6", "IPv6 will be turned on."],
                ["resetCustomDns", "Your custom DNS servers will be removed."],
                ["resetNetShield", "NetShield will block ads, trackers and malware."],
                ["resetProtocol", "The protocol will go back to Smart."],
                ["resetAlternativeRouting", "Alternative routing will be turned on: Velia may reach Proton through third-party servers when the usual routes are blocked."],
                ["resetAutoConnect", "Velia will no longer connect when you log in."],
                ["resetUntrustedWifi", "Velia will no longer connect by itself on untrusted Wi-Fi."],
                ["resetTrustedNetworks", "3 trusted Wi-Fi networks will be removed."],
                ["resetOpenAtLogin", "The window will no longer open when you log in."]
            ];
            for (const [name, text] of expected) {
                const line = Tree.find(dialog.contentItem, name);
                verify(line, name);
                verify(line.visible, name);
                compare(line.text, "• " + text);
            }
            for (const name of ["resetKillSwitch", "resetAdvanced", "resetAutoConnect", "resetUntrustedWifi"])
                verify(Qt.colorEqual(Tree.find(dialog.contentItem, name).color, Theme.dangerText), name);
            compare(Tree.find(dialog.contentItem, "resetConfirm").text, "Restore defaults and turn off the kill switch");
            compare(LayoutCheck.check(dialog.contentItem).join("\n"), "");
            mouseClick(Tree.find(dialog.contentItem, "resetCancel"));
            tryVerify(() => !dialog.opened, 2000);
            // One trusted network, said in the singular.
            setSettings({TrustedNetworks: ["Home"]});
            tryVerify(() => Daemon.settings.TrustedNetworks.length === 1, 3000);
            mouseClick(item("restoreDefaults"));
            tryVerify(() => dialog.opened, 2000);
            compare(Tree.find(dialog.contentItem, "resetTrustedNetworks").text, "• 1 trusted Wi-Fi network will be removed.");
            mouseClick(Tree.find(dialog.contentItem, "resetCancel"));
            tryVerify(() => !dialog.opened, 2000);
        }

        function test_reset_on_the_free_plan_promises_no_netshield() {
            start("connected-free");
            setSettings({NetShield: 0});
            tryVerify(() => Daemon.settings.NetShield === 0, 3000);
            const dialog = openReset();
            compare(Tree.find(dialog.contentItem, "resetNetShield"), null);
            mouseClick(Tree.find(dialog.contentItem, "resetCancel"));
            tryVerify(() => !dialog.opened, 2000);
        }

        // The service refuses: the reset saves "off" but the kernel still
        // blocks (parity script refused_disable_and_reset_while_connected).
        // The dialog does not close silently.
        function test_reset_refused_by_the_service_says_the_block_stays() {
            start("connected-kill-switch");
            FakeControl.setHelper("refuse-not-authorized", 0);
            const dialog = openReset();
            mouseClick(Tree.find(dialog.contentItem, "resetConfirm"));
            tryVerify(() => Daemon.settings.KillSwitch === "off", 5000);
            const held = Tree.find(dialog.contentItem, "resetKillSwitchHeld");
            verify(held);
            tryVerify(() => held.visible, 5000);
            verify(dialog.opened);
            compare(held.text, "The defaults are restored, but the kill switch may still be blocking your internet: the change was not authorized. Choose \"Try again\" in the kill switch settings.");
            compare(Tree.find(dialog.contentItem, "resetConfirm").visible, false);
            const close = Tree.find(dialog.contentItem, "resetCancel");
            compare(close.text, "Close");
            mouseClick(close);
            tryVerify(() => !dialog.opened, 2000);
        }

        function test_reset_with_everything_at_defaults() {
            start("disconnected");
            Daemon.resetSettings();
            tryVerify(() => Daemon.busy.length === 0, 5000);
            const dialog = openReset();
            compare(Tree.find(dialog.contentItem, "resetProtectionHeading").text, "Nothing changes for your protection.");
            for (const name of ["resetKillSwitch", "resetAdvanced", "resetAllowLan", "resetSplit", "resetSplitLists", "resetIpv6",
                                "resetCustomDns", "resetNetShield", "resetProtocol", "resetAlternativeRouting", "resetAutoConnect",
                                "resetUntrustedWifi", "resetTrustedNetworks", "resetOpenAtLogin"])
                compare(Tree.find(dialog.contentItem, name), null, name);
            compare(Tree.find(dialog.contentItem, "resetConfirm").text, "Restore defaults");
            mouseClick(Tree.find(dialog.contentItem, "resetCancel"));
            tryVerify(() => !dialog.opened, 2000);
        }

        // "Off" waits for a password: Restore defaults and every other
        // change wait too, and say why.
        function test_settings_wait_for_the_kill_switch_call() {
            start("connected-kill-switch");
            open("general");
            const restore = item("restoreDefaults");
            const toggle = Tree.find(item("notificationsSwitch"), "toggle");
            verify(restore.enabled);
            verify(toggle.enabled);
            FakeControl.delay("DisableKillSwitch", 2500);
            Daemon.disableKillSwitch();
            tryVerify(() => SettingsState.busy, 1000);
            compare(SettingsState.busyCall, "DisableKillSwitch");
            verify(!restore.enabled);
            verify(!toggle.enabled);
            compare(Tree.find(item("notificationsSwitch"), "statusLine").text, "Waiting for the kill switch to be turned off…");
            tryVerify(() => !SettingsState.busy, 6000);
            tryVerify(() => restore.enabled && toggle.enabled, 2000);
            compare(Tree.find(item("notificationsSwitch"), "statusLine").visible, false);
        }

        // While a reset runs no list sends a change of its own.
        function test_lists_wait_for_a_reset() {
            start("disconnected-open-wifi");
            tryVerify(() => (Daemon.wifi.Ssid ?? "") !== "", 3000);
            open("connection");
            const addCurrent = item("addCurrentNetwork");
            const trustedField = Tree.find(item("trustedNetworks"), "addField");
            const excludedAdd = Tree.find(item("excludedLocations"), "addButton");
            tryVerify(() => addCurrent.enabled && trustedField.enabled && excludedAdd.enabled, 2000);
            FakeControl.delay("ResetSettings", 2500);
            Daemon.resetSettings();
            tryVerify(() => SettingsState.busy, 1000);
            compare(SettingsState.busyCall, "ResetSettings");
            verify(!addCurrent.enabled);
            verify(!trustedField.enabled);
            verify(!excludedAdd.enabled);
            tryVerify(() => !SettingsState.busy, 6000);
            tryVerify(() => addCurrent.enabled && trustedField.enabled && excludedAdd.enabled, 3000);
            // The custom DNS list of the advanced section.
            open("advanced");
            const dnsField = Tree.find(item("section-advanced"), "addField");
            verify(dnsField);
            tryVerify(() => dnsField.enabled, 2000);
            FakeControl.delay("ResetSettings", 2500);
            Daemon.resetSettings();
            tryVerify(() => !dnsField.enabled, 1000);
            tryVerify(() => dnsField.enabled, 6000);
        }

        function test_add_current_wifi() {
            start("disconnected-open-wifi");
            tryVerify(() => (Daemon.wifi.Ssid ?? "") !== "", 3000);
            const ssid = Daemon.wifi.Ssid;
            open("connection");
            const button = item("addCurrentNetwork");
            verify(button);
            tryVerify(() => button.visible && button.enabled, 2000);
            compare(button.text, "Add current network");
            compare(button.Accessible.name, "Add current network (" + ssid + ")");
            compare(item("currentNetworkName").text, "Current network: " + ssid);
            reveal(button);
            mouseClick(button);
            tryVerify(() => Daemon.settings.TrustedNetworks.indexOf(ssid) >= 0, 5000);
            tryVerify(() => !button.enabled, 2000);
        }

        // A 32-character network name with spaces, in the smallest window
        // with the larger font: the button wraps inside the column.
        function test_add_current_wifi_long_name() {
            start("disconnected-open-wifi", 566, 609, 17);
            tryVerify(() => (Daemon.wifi.Ssid ?? "") !== "", 3000);
            const wifi = JSON.parse(JSON.stringify(Daemon.wifi));
            wifi.Ssid = "Coffee shop guests 5G extra long";
            compare(wifi.Ssid.length, 32);
            FakeControl.setDaemonMap("Wifi", wifi);
            tryCompare(Daemon.wifi, "Ssid", "Coffee shop guests 5G extra long", 3000);
            open("connection");
            const button = item("addCurrentNetwork");
            verify(button);
            tryVerify(() => button.visible && button.Accessible.name === "Add current network (Coffee shop guests 5G extra long)", 2000);
            reveal(button);
            const section = item("section-connection");
            const left = button.mapToItem(section, 0, 0).x;
            verify(left >= -1 && left + button.width <= section.width + 1,
                   "button " + left + "+" + button.width + " in " + section.width);
            const view = item("settingsView");
            verify(overflow(section, view) <= 1, "overflows by " + overflow(section, view));
            const right = button.mapToItem(view, 0, 0).x + button.width;
            verify(right <= item("settingsContent").width + 1, right + " > " + item("settingsContent").width);
            const label = item("currentNetworkName");
            verify(label);
            compare(label.text, "Current network: Coffee shop guests 5G extra long");
            verify(!label.truncated);
            const labelRight = label.mapToItem(section, 0, 0).x + label.width;
            verify(labelRight <= section.width + 1);
            verify(label.contentWidth <= label.width + 1, label.contentWidth + " > " + label.width);
            // The button's own text fits it.
            verify(button.implicitWidth <= button.width + 1);
            compare(LayoutCheck.check(item("settingsView")).join("\n"), "");
            shot("connection-long-ssid");
        }

        // The network name is the access point's choice: the tooltips of the
        // add and remove buttons show it as written, never as markup.
        function test_wifi_name_tooltips_are_plain_text() {
            start("disconnected-open-wifi");
            tryVerify(() => (Daemon.wifi.Ssid ?? "") !== "", 3000);
            const hostile = "<b>x</b><img src=\"http://x/a\">";
            const wifi = JSON.parse(JSON.stringify(Daemon.wifi));
            wifi.Ssid = hostile;
            FakeControl.setDaemonMap("Wifi", wifi);
            tryCompare(Daemon.wifi, "Ssid", hostile, 3000);
            open("connection");
            const button = item("addCurrentNetwork");
            verify(button);
            tryVerify(() => button.visible && button.enabled, 2000);
            const tip = Tree.find(button, "tip");
            verify(tip);
            compare(tip.text, "Add current network (" + hostile + ")");
            compare(tip.contentItem.textFormat, Text.PlainText);
            reveal(button);
            mouseClick(button);
            tryVerify(() => Daemon.settings.TrustedNetworks.indexOf(hostile) >= 0, 5000);
            tryVerify(() => Tree.find(item("trustedNetworks"), "remove") !== null, 2000);
            const removeTip = Tree.find(Tree.find(item("trustedNetworks"), "remove"), "tip");
            verify(removeTip);
            compare(removeTip.text, "Remove " + hostile);
            compare(removeTip.contentItem.textFormat, Text.PlainText);
        }

        // Minor 9: the daemon keeps 100 trusted networks; the list says so.
        function test_trusted_networks_stop_at_the_daemon_limit() {
            start("disconnected");
            const names = [];
            for (let i = 0; i < 100; ++i)
                names.push("Net %1".arg(i));
            setSettings({TrustedNetworks: names});
            tryVerify(() => Daemon.settings.TrustedNetworks.length === 100, 3000);
            open("connection");
            const list = item("trustedNetworks");
            const note = Tree.find(list, "limitNote");
            verify(note);
            tryVerify(() => note.visible, 2000);
            compare(note.text, "The list is full: it holds at most 100 entries.");
            verify(!Tree.find(list, "addField").enabled);
            setSettings({TrustedNetworks: names.slice(0, 99)});
            tryVerify(() => !note.visible, 3000);
            verify(Tree.find(list, "addField").enabled);
        }

        function test_trusted_networks_validate_and_scroll() {
            start("disconnected");
            const names = [];
            for (let i = 0; i < 50; ++i)
                names.push("Network number %1 with a rather long name".arg(i));
            setSettings({TrustedNetworks: names});
            open("connection");
            const trusted = item("trustedNetworks");
            tryVerify(() => Tree.find(trusted, "valueList").count === 50, 3000);
            verify(Tree.find(trusted, "valueList").height < 300);
            const field = Tree.find(trusted, "addField");
            const add = Tree.find(trusted, "addButton");
            field.forceActiveFocus();
            for (const c of "Cafe")
                keyClick(c);
            tryVerify(() => add.enabled, 1000);
            field.clear();
            verify(!add.enabled);
            const frame = item("settingsView");
            compare(LayoutCheck.check(frame).join("\n"), "");
        }

        function test_excluded_locations() {
            start("disconnected");
            setSettings({ExcludedLocations: ["CH", "US/Miami"]});
            open("connection");
            const list = Tree.find(item("excludedLocations"), "valueList");
            tryVerify(() => list.count === 2, 3000);
            wait(100);
            const names = Tree.findAll(list.contentItem, "entryName").map(l => l.text);
            verify(names.indexOf("Switzerland") >= 0, names.join("|"));
            verify(names.some(n => n.indexOf("Miami") === 0), names.join("|"));
            // Remove one.
            mouseClick(Tree.find(list.contentItem, "remove"));
            tryVerify(() => Daemon.settings.ExcludedLocations.length === 1, 5000);
            // Add one from the picker.
            mouseClick(Tree.find(item("excludedLocations"), "addButton"));
            const loader = item("locationPickerLoader");
            tryVerify(() => loader.item !== null && loader.item.opened, 3000);
            const dialog = loader.item;
            const places = Tree.find(dialog.contentItem, "locationList");
            tryVerify(() => places.count > 2, 3000);
            tryVerify(() => Tree.find(places.contentItem, "place-IT") !== null, 3000);
            const before = FakeControl.callArgs("SetSettings").length;
            mouseClick(Tree.find(places.contentItem, "place-IT"));
            compare(FakeControl.callArgs("SetSettings").length, before, "nothing is sent while choosing");
            mouseClick(Tree.find(dialog.contentItem, "locationApply"));
            tryVerify(() => Daemon.settings.ExcludedLocations.length === 2, 5000);
            verify(Daemon.settings.ExcludedLocations.indexOf("IT") >= 0);
            tryVerify(() => !dialog.opened, 3000);
        }

        function test_default_connection_choice() {
            start("disconnected");
            open("connection");
            verify(item("default-fastest").checked);
            mouseClick(item("default-random"));
            tryVerify(() => Daemon.settings.DefaultConnection.Random === true, 5000);
            tryVerify(() => item("default-random").checked, 2000);
            mouseClick(item("default-last"));
            tryVerify(() => Daemon.settings.DefaultConnection.Last === true, 5000);
            mouseClick(item("default-fastest"));
            tryVerify(() => Object.keys(Daemon.settings.DefaultConnection).length === 0, 5000);
        }

        function test_default_connection_offers_the_recents() {
            start("disconnected");
            Daemon.connectTo({Country: "CH"});
            tryCompare(Daemon, "connectionState", "connected", 5000);
            Daemon.disconnectVpn();
            tryCompare(Daemon, "connectionState", "disconnected", 5000);
            open("connection");
            const group = item("defaultChoices");
            tryVerify(() => group.model.length >= 4, 3000);
            verify(group.model[3].value.indexOf("target:") === 0, JSON.stringify(group.model));
            verify(group.model[3].text !== "");
            // Choosing it sends its target.
            const value = group.model[3].value;
            mouseClick(item("default-" + value));
            tryVerify(() => Object.keys(Daemon.settings.DefaultConnection).length > 0, 5000);
            compare(JSON.stringify(Daemon.settings.DefaultConnection), value.substring(7));
        }

        function test_custom_dns_limits_and_validates() {
            start("disconnected");
            open("advanced");
            const dns = item("customDns");
            const field = Tree.find(dns, "addField");
            const add = Tree.find(dns, "addButton");
            field.forceActiveFocus();
            for (const c of "not an ip")
                keyClick(c);
            verify(!add.enabled);
            field.clear();
            for (const c of "1.1.1.1")
                keyClick(c);
            tryVerify(() => add.enabled, 1000);
            mouseClick(add);
            tryVerify(() => Daemon.settings.CustomDns.length === 1, 5000);
            setSettings({CustomDns: ["1.1.1.1", "8.8.8.8", "9.9.9.9"]});
            tryVerify(() => !field.enabled, 3000);
            verify(!add.enabled);
        }

        function test_alternative_routing_confirm_with_kill_switch() {
            start("disconnected-advanced");
            open("advanced");
            const toggle = Tree.find(item("alternativeRoutingSwitch"), "toggle");
            verify(toggle.checked);
            const before = FakeControl.callArgs("SetSettings").length;
            mouseClick(toggle);
            const dialog = item("alternativeRoutingDialog");
            tryVerify(() => dialog.opened, 2000);
            verify(Tree.texts(dialog.contentItem).join("|").indexOf("With the kill switch on, Velia reaches the VPN service only through alternative routing. Sign-in and new certificates will fail.") >= 0);
            compare(FakeControl.callArgs("SetSettings").length, before);
            verify(toggle.checked, "still the saved value");
            mouseClick(Tree.find(dialog.contentItem, "routingCancel"));
            tryVerify(() => !dialog.opened, 2000);
            compare(FakeControl.callArgs("SetSettings").length, before);
            mouseClick(toggle);
            tryVerify(() => dialog.opened, 2000);
            mouseClick(Tree.find(dialog.contentItem, "routingConfirm"));
            tryVerify(() => Daemon.settings.AlternativeRouting === false, 5000);
        }

        function test_nat_choice() {
            start("disconnected");
            open("advanced");
            verify(item("nat-strict").checked);
            mouseClick(item("nat-moderate"));
            tryVerify(() => Daemon.settings.ModerateNat === true, 5000);
        }

        function test_export_logs() {
            start("disconnected");
            open("support");
            const support = item("section-support");
            const out = FakeControl.environment("XDG_CACHE_HOME") + "/logs-out.txt";
            support.exportTo("file://" + out);
            const result = item("exportResult");
            tryVerify(() => result.visible && result.text !== "", 5000);
            compare(result.text, "Logs saved.");
            const saved = FakeControl.readFile(out);
            verify(saved.indexOf("<ip>") >= 0, saved);
            verify(saved.indexOf("203.0.113.9") < 0 && saved.indexOf("198.51.100.77") < 0, saved);
            // A folder that does not exist.
            support.exportTo("file:///no/such/folder/logs.txt");
            tryVerify(() => result.text.indexOf("Could not save the logs: ") === 0, 5000);
        }

        function test_error_action_opens_settings() {
            start("disconnected");
            FakeControl.setDaemonProperty("LastError", ["port-forwarding", "no port"]);
            const panel = Tree.find(home, "errorPanel");
            verify(panel);
            tryVerify(() => panel.visible && panel.parent.visible, 3000);
            mouseClick(Tree.find(panel, "action"));
            tryVerify(() => shows("section-port-forwarding"), 3000);
            FakeControl.setDaemonProperty("LastError", ["", ""]);
        }

        function test_narrow_window_uses_a_menu() {
            start("disconnected", 566, 609);
            open("about");
            verify(item("settingsNavMenu").visible);
            verify(!item("settingsNav").visible);
        }

        function test_pending_banner_and_reconnect() {
            start("connected-pending");
            tryVerify(() => Daemon.pendingSettings.length > 0, 3000);
            const homeBanner = Tree.find(home, "reconnectBanner");
            verify(homeBanner);
            tryVerify(() => homeBanner.visible, 3000);
            open("about");
            verify(shows("reconnectBanner"), "in the settings");
            compare(homeBanner.text, "Reconnect to apply the new settings.");
            const before = FakeControl.calls().filter(m => m === "Reconnect").length;
            mouseClick(Tree.find(item("reconnectBanner"), "action"));
            tryVerify(() => FakeControl.calls().filter(m => m === "Reconnect").length > before, 3000);
            tryVerify(() => Daemon.pendingSettings.length === 0, 5000);
            tryVerify(() => !shows("reconnectBanner"), 3000);
            verify(!homeBanner.visible);
        }

        function test_no_banner_when_disconnected() {
            start("disconnected");
            const homeBanner = Tree.find(home, "reconnectBanner");
            verify(homeBanner);
            compare(homeBanner.visible, false);
        }
    }
}
