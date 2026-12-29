import QtQuick
import QtQml.Models
import QtTest
import org.kde.ki18n
import Velia

TestCase {
    id: root

    name: "Bridge"

    function countOf(list, item) {
        let n = 0;
        for (let i = 0; i < list.length; ++i) {
            if (list[i] === item)
                ++n;
        }
        return n;
    }

    function init() {
        FakeControl.startDaemon("logged-out");
        tryCompare(Daemon, "present", true, 2000);
        tryCompare(Daemon, "sessionState", "logged-out", 2000);
    }

    SignalSpy {
        id: failedSpy

        target: Daemon
        signalName: "callFailed"
    }

    SignalSpy {
        id: loginSpy

        target: Daemon
        signalName: "loginFinished"
    }

    SignalSpy {
        id: activateSpy

        target: AppController
        signalName: "activateRequested"
    }

    Component {
        id: listComponent

        Instantiator {
            model: ConnectionListModel {}

            delegate: QtObject {
                required property string kind
                required property string title
                required property string code
                required property var target
            }
        }
    }

    function test_daemon_follows_fake() {
        FakeControl.setScenario("connected");
        tryCompare(Daemon, "connectionState", "connected", 1000);
        compare(Daemon.connection.Server, "CH#1");
        compare(Daemon.connection.ExitIp, "198.51.100.2");
        compare(Daemon.sessionState, "logged-in");
        compare(Daemon.accountName, "velia-test");
        compare(Daemon.maxTier, 2);
        compare(Daemon.location.Country, "IT");
        compare(Daemon.versionMismatch, false);
        FakeControl.setDaemonProperty("ConnectionState", "teleporting");
        tryCompare(Daemon, "connectionState", "teleporting", 1000);
    }

    function test_absent_daemon_clears_state() {
        FakeControl.setScenario("connected");
        tryCompare(Daemon, "connectionState", "connected", 1000);
        FakeControl.stopDaemon();
        tryCompare(Daemon, "present", false, 2000);
        compare(Daemon.connectionState, "");
        compare(Daemon.sessionState, "");
        compare(Object.keys(Daemon.connection).length, 0);
        FakeControl.startDaemon("connected");
        tryCompare(Daemon, "present", true, 2000);
        compare(Daemon.connectionState, "connected");
    }

    function test_busy_and_second_click() {
        FakeControl.setScenario("disconnected");
        tryCompare(Daemon, "sessionState", "logged-in", 1000);
        const before = countOf(FakeControl.calls(), "Connect");
        FakeControl.delay("Connect", 1000);
        Daemon.connectTo({});
        verify(Daemon.busy.indexOf("Connect") >= 0);
        Daemon.connectTo({});
        tryVerify(() => Daemon.busy.indexOf("Connect") < 0, 3000);
        compare(countOf(FakeControl.calls(), "Connect"), before + 1);
    }

    function test_call_failed_signal() {
        FakeControl.setScenario("disconnected");
        tryCompare(Daemon, "sessionState", "logged-in", 1000);
        failedSpy.clear();
        FakeControl.failNext("Connect", "NoServer", "no server");
        Daemon.connectTo({"Country": "CH"});
        failedSpy.wait(2000);
        compare(failedSpy.count, 1);
        compare(failedSpy.signalArguments[0][0], "Connect");
        compare(failedSpy.signalArguments[0][1], "NoServer");
        compare(failedSpy.signalArguments[0][2], "no server");
    }

    function test_login_finished_signal() {
        loginSpy.clear();
        Daemon.login("someone", "totp");
        loginSpy.wait(2000);
        compare(loginSpy.signalArguments[0][0], "two-factor-required");
        compare(loginSpy.signalArguments[0][1], ["totp"]);
        loginSpy.clear();
        Daemon.submitTotp("123456");
        loginSpy.wait(2000);
        compare(loginSpy.signalArguments[0][0], "logged-in");
        tryCompare(Daemon, "sessionState", "logged-in", 1000);
    }

    function test_models_fill() {
        FakeControl.setScenario("disconnected");
        tryCompare(Daemon, "sessionState", "logged-in", 1000);
        const list = createTemporaryObject(listComponent, root);
        verify(list);
        compare(list.model.tab, "all");
        tryVerify(() => list.count > 1, 2000);
        compare(list.objectAt(0).kind, "fastest");
        compare(Object.keys(list.objectAt(0).target).length, 0);
        let countries = 0;
        for (let i = 0; i < list.count; ++i) {
            if (list.objectAt(i).kind === "country")
                ++countries;
        }
        compare(countries, 5);
        list.model.tab = "secure-core";
        tryVerify(() => list.count === 1, 2000);
        compare(list.objectAt(0).code, "CH");
        compare(list.objectAt(0).target.Feature, "secure-core");
    }

    // KI18n.i18n is the i18n() of the root context that qmllint can check.
    function test_i18n_is_available() {
        compare(KI18n.i18n("Connect"), "Connect");
        compare(KI18n.i18np("%1 server", "%1 servers", 2), "2 servers");
    }

    function test_theme_singleton() {
        compare(Theme.radius, 8);
    }

    function test_activate_compact() {
        activateSpy.clear();
        FakeControl.activateApp("compact");
        activateSpy.wait(2000);
        compare(activateSpy.signalArguments[0][0], "compact");
    }

    function test_app_info_report_url() {
        compare(AppInfo.reportIssueUrl, "https://github.com/Paol0B/velia/issues/new");
    }

    function test_about_fields() {
        compare(AppInfo.about("displayName"), "Velia");
        compare(AppInfo.about("version"), "0.1.0");
        compare(AppInfo.about("shortDescription"), "Unofficial client for Proton VPN");
        compare(AppInfo.about("otherText"), "Velia is an unofficial client and is not affiliated with Proton AG.");
        verify(AppInfo.about("license").length > 0);
        compare(AppInfo.about("nothing"), "");
    }

    function test_country_name() {
        compare(AppInfo.countryName("CH"), "Switzerland");
        compare(AppInfo.countryName("ZZ"), "ZZ");
    }

    function test_call_args() {
        FakeControl.setScenario("disconnected");
        tryCompare(Daemon, "sessionState", "logged-in", 1000);
        const before = FakeControl.callArgs("Connect").length;
        Daemon.connectTo({"Country": "CH"});
        tryVerify(() => FakeControl.callArgs("Connect").length > before, 2000);
        const args = FakeControl.callArgs("Connect");
        verify(args[args.length - 1].indexOf("CH") >= 0, args[args.length - 1]);
    }

    function test_open_country_refresh_and_loading() {
        FakeControl.setScenario("disconnected");
        tryCompare(Daemon, "sessionState", "logged-in", 1000);
        const list = createTemporaryObject(listComponent, root);
        verify(list);
        const model = list.model;
        tryVerify(() => list.count > 1 && !model.loading, 2000);
        const closed = list.count;
        model.tab = "p2p";
        const row = model.openCountry("IT");
        verify(row >= 0);
        compare(model.tab, "all");
        // Its cities show under it (the servers show under a city).
        tryVerify(() => list.count > closed + 1, 2000);
        compare(list.objectAt(row).code, "IT");
        compare(model.openCountry("XX"), -1);
        FakeControl.setScenario("empty");
        model.refresh();
        tryVerify(() => list.count === 1 && !model.loading, 2000);
    }
}
