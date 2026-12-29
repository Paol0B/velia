pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

Item {
    id: root

    width: 360
    height: 520

    Component {
        id: viewComponent

        CompactView {
            width: root.width
            height: root.height
        }
    }

    SignalSpy {
        id: openSpy

        signalName: "openMainRequested"
    }

    SignalSpy {
        id: closeSpy

        signalName: "closeRequested"
    }

    TestCase {
        id: test

        name: "Compact"
        when: windowShown

        property var view: null

        function start(scenario) {
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            if (scenario.indexOf("connected") === 0)
                tryCompare(Daemon, "connectionState", "connected", 3000);
            view = createTemporaryObject(viewComponent, root);
            verify(view);
            openSpy.target = view;
            openSpy.clear();
            closeSpy.target = view;
            closeSpy.clear();
        }

        function cleanup() {
            tryVerify(() => Daemon.busy.length === 0, 8000);
        }

        function item(name) {
            return Tree.find(view, name);
        }

        function shows(name) {
            return Tree.shown(view, name);
        }

        function visibleRows() {
            let n = 0;
            for (const d of Tree.findAll(view, "title")) {
                if (d.visible && d.parent && d.parent.parent && d.parent.parent.parent
                        && d.parent.parent.parent.kind === "recent")
                    ++n;
            }
            return n;
        }

        function test_out_of_the_account() {
            start("logged-out");
            tryVerify(() => shows("signInHint"), 3000);
            compare(item("signInHint").text, "Open the app to sign in");
            compare(item("openButton").text, "Open Velia");
            verify(!shows("statusHeader"));
            verify(!shows("connectionCard"));
            compare(LayoutCheck.check(view, {timers: true}), []);
            mouseClick(item("openButton"));
            compare(openSpy.count, 1);
        }

        function test_connected() {
            start("connected");
            tryVerify(() => shows("statusHeader"), 3000);
            compare(item("statusHeader").header.title, "Protected");
            verify(shows("connectionCard"));
            verify(Tree.find(item("connectionCard"), "disconnect").visible);
            verify(!shows("signInHint"));
            tryVerify(() => shows("recentsView"), 3000);
            wait(200);
            compare(LayoutCheck.check(view).filter(e => e.indexOf("timer") < 0 && e.indexOf("animation") < 0), []);
            compare(item("openButton").text, "Open Velia");
            compare(item("closeButton").text, "Close");
            mouseClick(item("closeButton"));
            compare(closeSpy.count, 1);
        }

        function test_no_map_and_nothing_at_rest() {
            start("disconnected");
            tryVerify(() => shows("statusHeader"), 3000);
            verify(Tree.find(view, "worldMap") === null);
            verify(Tree.find(view, "mapLoader") === null);
            wait(200);
            compare(LayoutCheck.check(view, {timers: true}), []);
        }

        function test_refused_connect_shows_a_dismissible_line() {
            start("disconnected");
            verify(Tree.find(view, "actionFailure") !== null);
            verify(!shows("actionFailure"));
            FakeControl.failNext("Connect", "NotSupported", "no plugin");
            Daemon.connectTo({});
            tryVerify(() => shows("actionFailure"), 3000);
            compare(Tree.find(item("actionFailure"), "title").text, "This option is not available");
            compare(Tree.find(item("actionFailure"), "message").text, "no plugin");
            mouseClick(Tree.find(item("actionFailure"), "dismiss"));
            tryVerify(() => !shows("actionFailure"), 2000);
        }

        function test_at_most_six_recents() {
            start("disconnected");
            tryVerify(() => shows("statusHeader"), 3000);
            for (const target of [{Country: "CH"}, {Country: "IT"}, {Country: "US"}, {Country: "IS"}, {Server: "CH#2"}, {Server: "IT#2"}]) {
                tryCompare(Daemon, "connectionState", "disconnected", 3000);
                Daemon.connectTo(target);
                tryCompare(Daemon, "connectionState", "connected", 3000);
                Daemon.disconnectVpn();
            }
            tryCompare(Daemon, "connectionState", "disconnected", 3000);
            const model = Tree.find(view, "recentsView");
            verify(model);
            tryVerify(() => visibleRows() === 6, 3000, "rows: " + visibleRows());
            wait(300);
            compare(visibleRows(), 6);
        }

        function test_signed_out_with_the_kill_switch_blocking() {
            start("logged-out-blocking");
            tryVerify(() => shows("killSwitchBanner"), 3000);
            compare(item("killSwitchBanner").text, "The kill switch is blocking your internet connection.");
            verify(shows("signInHint"));
            compare(LayoutCheck.check(view, {timers: true}), []);
        }

        function test_connected_kill_switch_banner_absent() {
            start("connected-kill-switch");
            tryVerify(() => shows("statusHeader"), 3000);
            verify(!shows("killSwitchBanner"));
        }

        function test_note_when_blocked_in_the_account() {
            start("reconnecting");
            FakeControl.setDaemonProperty("KillSwitchActive", true);
            tryVerify(() => shows("note"), 3000);
            compare(item("note").text, "Your internet connection is blocked until the VPN is back.");
        }

        function test_escape_closes() {
            start("disconnected");
            tryVerify(() => shows("statusHeader"), 3000);
            view.forceActiveFocus();
            keyClick(Qt.Key_Escape);
            compare(closeSpy.count, 1);
        }
    }
}
