import QtQuick
import QtTest
import Velia

// Daemon.settings, SettingsState and the per-key calls against the fake
// daemon (the behaviours used here have parity scripts in
// crates/velia-daemon/tests/fake_parity.rs).
Item {
    id: root

    width: 400
    height: 300

    TestCase {
        id: test

        name: "SettingsBridge"
        when: windowShown

        property var seen: []

        Connections {
            target: SettingsState

            function onChanged(): void {
                const status = SettingsState.statuses.KillSwitch;
                if (status !== undefined && test.seen[test.seen.length - 1] !== status)
                    test.seen.push(status);
            }
        }

        function start(scenario) {
            FakeControl.setHelper("ready", 0);
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            tryVerify(() => Daemon.settings.KillSwitch !== undefined, 3000);
            tryVerify(() => Daemon.busy.length === 0, 5000);
            seen = [];
        }

        function cleanup() {
            FakeControl.delay("SetSettings", 0);
            FakeControl.setHelper("ready", 0);
            tryVerify(() => Daemon.busy.length === 0, 8000);
            FakeControl.startDaemon("logged-out");
        }

        function count(method) {
            return FakeControl.calls().filter(m => m === method).length;
        }

        function test_settings_follow_fake() {
            start("disconnected");
            compare(Daemon.settings.KillSwitch, "off");
            compare(Daemon.settings.NetShield, 2);
            verify(Array.isArray(Daemon.settings.TrustedNetworks) || Daemon.settings.TrustedNetworks.length === 0);
            const settings = JSON.parse(JSON.stringify(Daemon.settings));
            settings.KillSwitch = "advanced";
            FakeControl.setDaemonMap("Settings", settings);
            tryVerify(() => Daemon.settings.KillSwitch === "advanced", 3000);
            compare(Object.keys(Daemon.settings).length, 24);
            verify(Daemon.protectionApplied.KillSwitch !== undefined);
        }

        function test_change_waits_for_the_helper() {
            start("disconnected");
            FakeControl.setHelper("slow", 1500);
            Daemon.setSettings({KillSwitch: "standard"});
            tryVerify(() => SettingsState.statuses.KillSwitch === "applying", 2000);
            // The control's value is the saved one only once the daemon says so.
            tryVerify(() => Daemon.settings.KillSwitch === "standard", 3000);
            tryVerify(() => SettingsState.statuses.KillSwitch === "in-effect", 5000);
            compare(Daemon.protectionApplied.KillSwitch, "standard");
            // Never shown as not in effect while it was on its way.
            compare(seen.indexOf("not-in-effect"), -1, JSON.stringify(seen));
        }

        function test_refusal_is_not_in_effect() {
            start("disconnected");
            FakeControl.setHelper("refuse-not-authorized", 0);
            Daemon.setSettings({KillSwitch: "standard"});
            tryVerify(() => SettingsState.statuses.KillSwitch === "not-in-effect", 5000);
            compare(SettingsState.reasons.KillSwitch, "not-authorized");
            compare(Daemon.settings.KillSwitch, "standard");
            compare(Daemon.protectionApplied.KillSwitch, "off");
            compare(Daemon.helperState, "not-authorized");
        }

        function test_busy_names_per_key() {
            start("disconnected");
            const before = count("SetSettings");
            FakeControl.delay("SetSettings", 1500);
            Daemon.setSettings({AllowLan: false});
            verify(Daemon.busy.indexOf("SetSettings:AllowLan") >= 0, Daemon.busy);
            tryVerify(() => SettingsState.statuses.AllowLan === "applying", 1000);
            // A change that holds a key in flight is not sent; another key is.
            Daemon.setSettings({AllowLan: true, Ipv6: false});
            Daemon.setSettings({Ipv6: false});
            verify(Daemon.busy.indexOf("SetSettings:Ipv6") >= 0, Daemon.busy);
            tryVerify(() => Daemon.busy.length === 0, 8000);
            compare(count("SetSettings") - before, 2);
            compare(Daemon.settings.AllowLan, false);
            compare(Daemon.settings.Ipv6, false);
        }

        function test_refused_call_keeps_the_error_per_key() {
            start("disconnected");
            FakeControl.failNext("SetSettings", "InvalidArguments", "bad <b>value</b>");
            Daemon.setSettings({CustomDns: ["not an address"]});
            tryVerify(() => SettingsState.errors.CustomDns !== undefined, 5000);
            compare(SettingsState.errors.CustomDns.error, "InvalidArguments");
            compare(SettingsState.errors.CustomDns.message, "bad <b>value</b>");
            compare(Daemon.settings.CustomDns.length, 0);
            // The next change of the key clears it.
            Daemon.setSettings({CustomDns: []});
            tryVerify(() => SettingsState.errors.CustomDns === undefined, 5000);
        }

        function test_pending_after_change_while_connected() {
            start("connected");
            const saved = createTemporaryQmlObject("import QtTest; SignalSpy {}", root);
            saved.target = Daemon;
            saved.signalName = "settingsSaved";
            Daemon.setSettings({Ipv6: false});
            tryCompare(saved, "count", 1, 5000);
            compare(saved.signalArguments[0][0], ["Ipv6"]);
            compare(saved.signalArguments[0][1], ["Ipv6"]);
            tryVerify(() => Daemon.pendingSettings.indexOf("Ipv6") >= 0, 3000);
            tryVerify(() => SettingsState.statuses.Ipv6 === "pending", 3000);
        }

        function test_free_plan_locks() {
            start("connected-free");
            tryVerify(() => SettingsState.statuses.NetShield === "locked", 3000);
            compare(SettingsState.statuses.KillSwitch, "in-effect");
        }
    }
}
