pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

// The bar at the right of the main window and its quick panels.
Item {
    id: root

    width: 1016
    height: 659

    Component {
        id: appComponent

        AppView {
            width: root.width
            height: root.height
            mapEnabled: false
        }
    }

    Component {
        id: pasteComponent

        TextEdit {
        }
    }

    TestCase {
        id: test

        name: "FeatureBar"
        when: windowShown

        property var app: null
        property var bar: null

        function start(scenario, width, height) {
            FakeControl.setHelper("ready", 0);
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            tryVerify(() => Daemon.settings.KillSwitch !== undefined, 3000);
            tryCompare(Daemon, "connectionState", scenario.indexOf("connected") === 0 ? "connected" : "disconnected", 3000);
            tryVerify(() => Daemon.busy.length === 0, 5000);
            Window.window.requestActivate();
            root.width = width ?? 1016;
            root.height = height ?? 659;
            app = createTemporaryObject(appComponent, root);
            verify(app);
            tryVerify(() => Tree.shown(app, "mainPage"), 5000);
            bar = Tree.find(app, "featureBar");
            verify(bar);
        }

        function cleanup() {
            root.width = 1016;
            root.height = 659;
            FakeControl.delay("SetSettings", 0);
            FakeControl.setHelper("ready", 0);
            tryVerify(() => Daemon.busy.length === 0, 8000);
        }

        function shot(name, target) {
            const dir = FakeControl.environment("VELIA_SETTINGS_SHOTS");
            if (dir === "")
                return;
            const scale = FakeControl.environment("VELIA_TEST_SCALE") || "1";
            const theme = FakeControl.environment("VELIA_TEST_THEME") || "light";
            waitForRendering(target);
            wait(200);
            target.grabToImage(result => result.saveToFile(dir + "/" + name + "-" + theme + "-s" + scale + ".png"));
            wait(400);
        }

        function button(name) {
            const found = Tree.find(bar, name);
            verify(found, name);
            return found;
        }

        // A panel is made at its first opening: this makes it, closed.
        function panel(name) {
            const loader = Tree.find(bar, name + "Loader");
            verify(loader, name);
            loader.active = true;
            verify(loader.item, name);
            return loader.item;
        }

        function test_buttons_and_names() {
            start("disconnected");
            compare(bar.width, Theme.railWidth);
            compare(button("featureNetShield").Accessible.name, "NetShield: on");
            compare(button("featureKillSwitch").Accessible.name, "Kill switch: off");
            compare(button("featurePortForwarding").Accessible.name, "Port forwarding: off");
            compare(button("featureSplitTunneling").Accessible.name, "Split tunneling: off");
            compare(button("featureSettings").Accessible.name, "Settings");
            Daemon.setSettings({KillSwitch: "advanced"});
            tryVerify(() => button("featureKillSwitch").Accessible.name === "Kill switch: advanced", 6000);
            Daemon.setSettings({SplitTunneling: "include"});
            tryVerify(() => button("featureSplitTunneling").Accessible.name === "Split tunneling: include", 6000);
            Daemon.setSettings({NetShield: 0});
            tryVerify(() => button("featureNetShield").Accessible.name === "NetShield: off", 6000);
            compare(LayoutCheck.check(bar).join("\n"), "");
        }

        // With custom DNS the daemon turns NetShield off: the bar says so,
        // never in the "on" tone, and the quick panel says why.
        function test_custom_dns_turns_netshield_off_everywhere() {
            start("connected");
            const shield = button("featureNetShield");
            compare(shield.Accessible.name, "NetShield: on");
            verify(shield.active);
            Daemon.setSettings({CustomDns: ["9.9.9.9"]});
            tryVerify(() => shield.Accessible.name === "NetShield: off (custom DNS)", 6000);
            verify(!shield.active, "never the on tone");
            const p = panel("netShieldPanel");
            mouseClick(shield);
            tryVerify(() => p.opened, 2000);
            const note = Tree.find(p.contentItem, "netShieldPanelDnsNote");
            verify(note);
            tryVerify(() => note.visible, 2000);
            compare(note.text, "NetShield is off while custom DNS servers are set.");
            compare(LayoutCheck.check(p.contentItem).join("\n"), "");
            p.close();
            tryVerify(() => !p.visible, 2000);
            Daemon.setSettings({CustomDns: []});
            tryVerify(() => shield.Accessible.name === "NetShield: on", 6000);
            verify(shield.active);
            verify(!note.visible);
        }

        // Minor 1: while a change is on its way, never the "on" tone. The
        // calls wait; the saved values show meanwhile (as from another client).
        function test_applying_is_not_shown_as_on() {
            start("disconnected");
            const lock = button("featureKillSwitch");
            const split = button("featureSplitTunneling");
            FakeControl.delay("SetSettings", 1500);
            Daemon.setSettings({KillSwitch: "standard", SplitTunneling: "exclude"});
            tryVerify(() => SettingsState.statuses.KillSwitch === "applying", 1000);
            const settings = JSON.parse(JSON.stringify(Daemon.settings));
            settings.KillSwitch = "standard";
            settings.SplitTunneling = "exclude";
            FakeControl.setDaemonMap("Settings", settings);
            tryVerify(() => Daemon.settings.KillSwitch === "standard" && Daemon.settings.SplitTunneling === "exclude", 1000);
            compare(SettingsState.statuses.KillSwitch, "applying");
            compare(SettingsState.statuses.SplitTunneling, "applying");
            verify(!lock.active);
            verify(!split.active);
            tryVerify(() => Daemon.busy.length === 0, 4000);
        }

        function test_panels_open_and_close() {
            start("disconnected");
            for (const [buttonName, panelName] of [["featureNetShield", "netShieldPanel"], ["featureKillSwitch", "killSwitchPanel"],
                                                    ["featurePortForwarding", "portForwardingPanel"], ["featureSplitTunneling", "splitTunnelingPanel"]]) {
                const opener = button(buttonName);
                const p = panel(panelName);
                mouseClick(opener);
                tryVerify(() => p.opened, 2000);
                wait(150);
                shot(panelName, p.contentItem);
                // The panel is whole in the window.
                const at = p.contentItem.mapToItem(null, 0, 0);
                verify(at.x >= 0 && at.y >= 0 && at.x + p.width <= root.width, JSON.stringify(at));
                keyClick(Qt.Key_Escape);
                tryVerify(() => !p.opened, 2000);
                tryVerify(() => opener.activeFocus, 2000);
                // A second click on the button closes it as well.
                mouseClick(opener);
                tryVerify(() => p.opened, 2000);
                mouseClick(opener);
                tryVerify(() => !p.opened, 2000);
                // And a click outside.
                mouseClick(opener);
                tryVerify(() => p.opened, 2000);
                mouseClick(Tree.find(app, "statusHeader"), 5, 5);
                tryVerify(() => !p.opened, 2000);
            }
        }

        function test_panel_shows_its_control_and_opens_settings() {
            start("disconnected");
            mouseClick(button("featureKillSwitch"));
            const p = panel("killSwitchPanel");
            tryVerify(() => p.opened, 2000);
            verify(Tree.find(p.contentItem, "killSwitch-standard"));
            mouseClick(Tree.find(p.contentItem, "openSettings"));
            tryVerify(() => !p.opened, 2000);
            compare(Navigation.view, "settings");
            compare(Navigation.section, "kill-switch");
            Navigation.back();
        }

        function test_netshield_stats_timer_only_while_open() {
            start("disconnected");
            // Closed, disconnected: nothing runs.
            compare(LayoutCheck.check(bar, {timers: true}).filter(v => v.indexOf("timer:") === 0).join("\n"), "");
            const p = panel("netShieldPanel");
            mouseClick(button("featureNetShield"));
            tryVerify(() => p.opened, 2000);
            compare(LayoutCheck.check(bar, {timers: true}).filter(v => v.indexOf("timer:") === 0).join("\n"), "");
            keyClick(Qt.Key_Escape);
            tryVerify(() => !p.opened, 2000);
            // Connected: it runs only while the panel is open.
            start("connected");
            const q = panel("netShieldPanel");
            const timer = Tree.find(q, "netShieldStatsTimer");
            verify(timer);
            compare(timer.running, false);
            const before = FakeControl.calls().filter(m => m === "NetShieldStats").length;
            mouseClick(button("featureNetShield"));
            tryVerify(() => q.opened, 2000);
            tryVerify(() => timer.running, 2000);
            tryVerify(() => FakeControl.calls().filter(m => m === "NetShieldStats").length > before, 3000);
            tryVerify(() => Tree.find(q, "netShieldStats").visible, 3000);
            for (const name of ["Ads blocked", "Trackers blocked", "Malware blocked"])
                verify(Tree.texts(q.contentItem).join("|").indexOf(name) >= 0, name);
            keyClick(Qt.Key_Escape);
            tryVerify(() => !q.opened, 2000);
            compare(timer.running, false);
        }

        function test_copy_port() {
            start("connected");
            const connection = JSON.parse(JSON.stringify(Daemon.connection));
            connection.ForwardedPort = 51820;
            FakeControl.setDaemonMap("Connection", connection);
            Daemon.setSettings({PortForwarding: true});
            tryVerify(() => Daemon.settings.PortForwarding === true && Daemon.connection.ForwardedPort === 51820, 5000);
            mouseClick(button("featurePortForwarding"));
            const p = panel("portForwardingPanel");
            tryVerify(() => p.opened, 2000);
            compare(Tree.find(p.contentItem, "activePort").text, "Active port: 51820");
            const copy = Tree.find(p.contentItem, "copyPort");
            compare(copy.text, "Copy port number");
            mouseClick(copy);
            const paste = createTemporaryObject(pasteComponent, root);
            paste.paste();
            compare(paste.text, "51820");
        }

        function test_free_plan_upsell() {
            start("connected-free");
            for (const [buttonName, panelName] of [["featureNetShield", "netShieldPanel"], ["featurePortForwarding", "portForwardingPanel"],
                                                    ["featureSplitTunneling", "splitTunnelingPanel"]]) {
                const p = panel(panelName);
                mouseClick(button(buttonName));
                tryVerify(() => p.opened, 2000);
                const note = Tree.find(p.contentItem, "panelUpsell");
                verify(note, panelName);
                tryVerify(() => note.visible, 2000);
                keyClick(Qt.Key_Escape);
                tryVerify(() => !p.opened, 2000);
            }
            const kill = panel("killSwitchPanel");
            mouseClick(button("featureKillSwitch"));
            tryVerify(() => kill.opened, 2000);
            verify(!Tree.find(kill.contentItem, "panelUpsell"));
            verify(Tree.find(kill.contentItem, "killSwitchChoices").enabled);
        }

        function test_bar_stays_in_a_narrow_window() {
            start("disconnected", 566, 609);
            compare(bar.width, Theme.railWidth);
            verify(bar.mapToItem(null, 0, 0).x + bar.width <= 566 + 1);
            compare(LayoutCheck.check(bar).join("\n"), "");
            const home = Tree.find(app, "home");
            verify(home.width > 0);
            verify(bar.mapToItem(null, 0, 0).x + bar.width <= home.mapToItem(null, 0, 0).x + home.width - 11);
        }
    }
}
