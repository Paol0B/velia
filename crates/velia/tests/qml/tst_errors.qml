pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "../../qml/logic/ErrorCatalog.js" as ErrorCatalog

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

    TestCase {
        id: test

        name: "Errors"
        when: windowShown

        property var app: null

        readonly property var codes: ["no-server", "certificate", "certificate-expired", "network-manager", "tunnel-lost", "api",
            "network", "session-expired", "stealth", "vpn-blocked", "max-sessions", "agent", "port-forwarding", "account",
            "helper", "not-authorized", "settings", "teleport"]

        function start(scenario) {
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            app = createTemporaryObject(appComponent, root);
            verify(app);
        }

        function cleanup() {
            tryVerify(() => Daemon.busy.length === 0, 8000);
            ActionFailure.dismiss();
            AppController.saveWindowState({sidebarCollapsed: false, sidebarWidth: 280});
        }

        function item(name) {
            return Tree.find(app, name);
        }

        function shows(name) {
            return Tree.shown(app, name);
        }

        function setError(code, message) {
            FakeControl.setDaemonProperty("LastError", [code, message]);
            tryCompare(Daemon, "lastErrorCode", code, 2000);
        }

        function test_every_code_in_the_right_place() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            for (const code of codes) {
                const info = ErrorCatalog.describe(code, "msg");
                setError(code, "msg <b>x</b>");
                if (info.kind === "notice") {
                    tryVerify(() => shows("noticeBanner"), 2000, code);
                    verify(!shows("errorPanel"), code);
                    verify(item("noticeBanner").text.indexOf(info.title) === 0, code);
                } else {
                    tryVerify(() => shows("errorPanel"), 2000, code);
                    verify(!shows("noticeBanner"), code);
                    compare(item("errorPanel").info.title, info.title, code);
                    compare(item("errorPanel").info.action, info.action, code);
                    const action = Tree.find(item("errorPanel"), "action");
                    compare(action.visible, info.action !== "none", code);
                    compare(Tree.find(item("errorPanel"), "message").text, "msg <b>x</b>", code);
                    compare(Tree.find(item("errorPanel"), "message").textFormat, Text.PlainText);
                }
            }
            setError("", "");
            tryVerify(() => !shows("errorPanel") && !shows("noticeBanner"), 2000);
        }

        function test_dismiss_hides_until_the_error_changes() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            setError("no-server", "first");
            tryVerify(() => shows("errorPanel"), 2000);
            mouseClick(Tree.find(item("errorPanel"), "dismiss"));
            tryVerify(() => !shows("errorPanel"), 2000);
            setError("no-server", "first");
            FakeControl.setDaemonProperty("ConnectionState", "disconnected");
            wait(150);
            verify(!shows("errorPanel"));
            setError("no-server", "second");
            tryVerify(() => shows("errorPanel"), 2000);
            mouseClick(Tree.find(item("errorPanel"), "dismiss"));
            tryVerify(() => !shows("errorPanel"), 2000);
            setError("api", "second");
            tryVerify(() => shows("errorPanel"), 2000);
        }

        function test_notice_can_be_dismissed() {
            start("notice-settings");
            tryVerify(() => shows("noticeBanner"), 5000);
            verify(!shows("errorPanel"));
            mouseClick(Tree.find(item("noticeBanner"), "action"));
            tryVerify(() => !shows("noticeBanner"), 2000);
        }

        function test_dismissed_error_stays_dismissed_when_the_page_is_rebuilt() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            setError("no-server", "first");
            tryVerify(() => shows("errorPanel"), 2000);
            mouseClick(Tree.find(item("errorPanel"), "dismiss"));
            tryVerify(() => !shows("errorPanel"), 2000);
            app.destroy();
            app = createTemporaryObject(appComponent, root);
            tryVerify(() => shows("mainPage"), 5000);
            wait(200);
            verify(!shows("errorPanel"));
            setError("no-server", "second");
            tryVerify(() => shows("errorPanel"), 2000);
        }

        function test_old_error_at_app_start_is_not_shown_while_connected() {
            start("connected");
            setError("tunnel-lost", "old");
            app.destroy();
            ErrorMemory.reset();
            app = createTemporaryObject(appComponent, root);
            tryVerify(() => shows("mainPage"), 5000);
            wait(200);
            verify(!shows("errorPanel"));
            // A new error is shown.
            setError("api", "new");
            tryVerify(() => shows("errorPanel"), 2000);
        }

        function test_tunnel_lost_goes_away_when_the_reconnection_succeeds() {
            start("reconnecting");
            tryVerify(() => shows("mainPage"), 5000);
            tryVerify(() => shows("errorPanel"), 3000);
            compare(item("statusHeader").header.title, "Reconnecting");
            FakeControl.finishReconnect();
            tryCompare(Daemon, "connectionState", "connected", 3000);
            compare(Daemon.lastErrorCode, "tunnel-lost");
            tryVerify(() => !shows("errorPanel"), 3000);
            tryVerify(() => item("statusHeader").header.title === "Protected", 3000);
            // The next loss shows again.
            FakeControl.setDaemonProperty("ConnectionState", "reconnecting");
            tryVerify(() => shows("errorPanel"), 3000);
        }

        function test_refused_action_data() {
            return [
                {tag: "Connect NoServer", scenario: "disconnected", method: "Connect", error: "NoServer", title: "No server available",
                 run: () => Daemon.connectTo({})},
                {tag: "Connect NotSupported", scenario: "disconnected", method: "Connect", error: "NotSupported",
                 title: "This option is not available", run: () => Daemon.connectTo({})},
                {tag: "Connect InvalidState", scenario: "disconnected", method: "Connect", error: "InvalidState",
                 title: "That is not possible right now", run: () => Daemon.connectTo({})},
                {tag: "Connect Network", scenario: "disconnected", method: "Connect", error: "Network",
                 title: "Cannot reach the VPN service", run: () => Daemon.connectTo({})},
                {tag: "Disconnect unknown", scenario: "connected", method: "Disconnect", error: "Teleport",
                 title: "Something went wrong", run: () => Daemon.disconnectVpn()},
                {tag: "Reconnect unknown", scenario: "connected", method: "Reconnect", error: "Teleport",
                 title: "Something went wrong", run: () => Daemon.reconnect()},
                {tag: "ChangeServer unknown", scenario: "connected-free", method: "ChangeServer", error: "Teleport",
                 title: "Something went wrong", run: () => Daemon.changeServer()}
            ];
        }

        function test_refused_action(data) {
            start(data.scenario);
            tryVerify(() => shows("mainPage"), 5000);
            tryVerify(() => !shows("errorPanel"), 2000);
            FakeControl.failNext(data.method, data.error, "plain <b>text</b>");
            data.run();
            tryVerify(() => shows("errorPanel"), 3000);
            const panel = item("errorPanel");
            compare(Tree.find(panel, "title").text, data.title);
            compare(Tree.find(panel, "message").text, "plain <b>text</b>");
            compare(Tree.find(panel, "message").textFormat, Text.PlainText);
            // The daemon recorded no error: the panel is the action's.
            compare(Daemon.lastErrorCode, "");
            mouseClick(Tree.find(panel, "dismiss"));
            tryVerify(() => !shows("errorPanel"), 2000);
        }

        function test_refused_action_goes_away_on_a_new_try() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            FakeControl.failNext("Connect", "NoServer", "none");
            Daemon.connectTo({});
            tryVerify(() => shows("errorPanel"), 3000);
            Daemon.connectTo({});
            tryVerify(() => !shows("errorPanel"), 3000);
        }

        function test_refused_pin_and_remove_say_so() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            const list = () => item("connectionList");
            tryVerify(() => list().count > 1 && list().itemAtIndex(list().count - 1) !== null, 3000);
            mouseClick(item("recentsTab"));
            tryVerify(() => list().count === 2 && list().itemAtIndex(1) !== null, 3000);
            for (const [method, button] of [["PinRecent", "pin-button"], ["RemoveRecent", "remove-button"]]) {
                const d = list().itemAtIndex(1);
                mouseMove(d, 20, 10);
                tryVerify(() => Tree.find(d, button) !== null && Tree.find(d, button).mapToItem(d, 0, 0).x > 20, 2000);
                FakeControl.failNext(method, "Internal", "disk full");
                mouseClick(Tree.find(d, button));
                tryVerify(() => shows("errorPanel"), 3000);
                compare(Tree.find(item("errorPanel"), "title").text, "Could not change your recents");
                compare(Tree.find(item("errorPanel"), "message").text, "disk full");
                mouseClick(Tree.find(item("errorPanel"), "dismiss"));
                tryVerify(() => !shows("errorPanel"), 2000);
            }
            compare(list().count, 2);
        }

        function test_helper_error_stays_when_the_state_reaches_connected() {
            start("error-helper");
            tryVerify(() => shows("errorPanel"), 5000);
            FakeControl.setDaemonProperty("ConnectionState", "connected");
            tryCompare(Daemon, "connectionState", "connected", 3000);
            wait(200);
            verify(shows("errorPanel"));
            compare(Daemon.lastErrorCode, "helper");
        }

        function test_helper_error_at_app_start_is_shown_while_connected() {
            start("error-helper");
            tryCompare(Daemon, "lastErrorCode", "helper", 3000);
            FakeControl.setDaemonProperty("ConnectionState", "connected");
            tryCompare(Daemon, "connectionState", "connected", 3000);
            app.destroy();
            ErrorMemory.reset();
            app = createTemporaryObject(appComponent, root);
            tryVerify(() => shows("mainPage"), 5000);
            tryVerify(() => shows("errorPanel"), 3000);
        }

        function test_dismissed_error_shows_again_after_a_new_attempt() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            setError("tunnel-lost", "same");
            tryVerify(() => shows("errorPanel"), 2000);
            mouseClick(Tree.find(item("errorPanel"), "dismiss"));
            tryVerify(() => !shows("errorPanel"), 2000);
            FakeControl.setDaemonProperty("ConnectionState", "reconnecting");
            tryCompare(Daemon, "connectionState", "reconnecting", 2000);
            FakeControl.setDaemonProperty("ConnectionState", "disconnected");
            tryCompare(Daemon, "connectionState", "disconnected", 2000);
            setError("tunnel-lost", "same");
            tryVerify(() => shows("errorPanel"), 2000);
        }

        function test_error_at_app_start_is_shown_when_not_connected() {
            start("disconnected");
            setError("no-server", "x");
            app.destroy();
            ErrorMemory.reset();
            app = createTemporaryObject(appComponent, root);
            tryVerify(() => shows("errorPanel"), 5000);
        }

        function test_double_try_again_sends_one_connect() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            setError("no-server", "none");
            tryVerify(() => shows("errorPanel"), 2000);
            const before = FakeControl.callArgs("Connect").length;
            const button = Tree.find(item("errorPanel"), "action");
            FakeControl.delay("Connect", 500);
            mouseClick(button);
            mouseClick(button);
            tryVerify(() => FakeControl.callArgs("Connect").length > before, 3000);
            wait(200);
            compare(FakeControl.callArgs("Connect").length, before + 1);
        }

        function test_try_again_connects_when_disconnected() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            setError("no-server", "none");
            tryVerify(() => shows("errorPanel"), 2000);
            const before = FakeControl.callArgs("Connect").length;
            mouseClick(Tree.find(item("errorPanel"), "action"));
            tryVerify(() => FakeControl.callArgs("Connect").length > before, 3000);
        }

        function test_try_again_repeats_the_last_target() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            tryVerify(() => item("connectionList").itemAtIndex(4) !== null, 3000);
            // The row of Sweden: open it, then connect to the country row.
            const list = item("connectionList");
            let sweden = null;
            for (let i = 0; i < list.count; ++i) {
                if (list.itemAtIndex(i) && list.itemAtIndex(i).code === "SE")
                    sweden = list.itemAtIndex(i);
            }
            verify(sweden);
            mouseMove(sweden, 20, 10);
            tryVerify(() => Tree.find(sweden, "connect-button") !== null && Tree.find(sweden, "connect-button").mapToItem(sweden, 0, 0).x > 20, 2000);
            mouseClick(Tree.find(sweden, "connect-button"));
            tryCompare(Daemon, "connectionState", "connected", 3000);
            Daemon.disconnectVpn();
            tryCompare(Daemon, "connectionState", "disconnected", 3000);
            setError("no-server", "none");
            tryVerify(() => shows("errorPanel"), 2000);
            const before = FakeControl.callArgs("Connect").length;
            mouseClick(Tree.find(item("errorPanel"), "action"));
            tryVerify(() => FakeControl.callArgs("Connect").length > before, 3000);
            const args = FakeControl.callArgs("Connect");
            verify(args[args.length - 1].indexOf("SE") >= 0, args[args.length - 1]);
        }

        function test_try_again_reconnects_when_connected() {
            start("connected");
            tryVerify(() => shows("mainPage"), 5000);
            setError("api", "boom");
            tryVerify(() => shows("errorPanel"), 2000);
            mouseClick(Tree.find(item("errorPanel"), "action"));
            tryVerify(() => FakeControl.calls().indexOf("Reconnect") >= 0, 3000);
        }

        function test_sign_in_action_signs_out() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            setError("session-expired", "gone");
            tryVerify(() => shows("errorPanel"), 2000);
            compare(Tree.find(item("errorPanel"), "action").text, "Sign in");
            mouseClick(Tree.find(item("errorPanel"), "action"));
            tryVerify(() => FakeControl.calls().indexOf("Logout") >= 0, 3000);
            tryVerify(() => shows("loginPage"), 3000);
        }

        function test_error_panel_never_on_the_login_page() {
            start("logged-out");
            tryVerify(() => shows("loginPage"), 5000);
            setError("no-server", "x");
            wait(200);
            verify(shows("loginPage"));
            verify(Tree.find(app, "errorPanel") === null);
        }
    }
}
