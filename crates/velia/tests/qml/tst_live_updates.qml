pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree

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

        name: "LiveUpdates"
        when: windowShown

        property var app: null

        function start(scenario) {
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            app = createTemporaryObject(appComponent, root);
            verify(app);
            tryVerify(() => shows("mainPage"), 5000);
            tryVerify(() => list().count > 1 && list().itemAtIndex(list().count - 1) !== null, 3000);
        }

        function cleanup() {
            tryVerify(() => Daemon.busy.length === 0, 8000);
        }

        function item(name) {
            return Tree.find(app, name);
        }

        function shows(name) {
            return Tree.shown(app, name);
        }

        function list() {
            return item("connectionList");
        }

        function row(kind, key) {
            for (let i = 0; i < list().count; ++i) {
                const d = list().itemAtIndex(i);
                if (d && d.kind === kind && (d.code === key || d.title === key))
                    return d;
            }
            return null;
        }

        function shape() {
            const found = [];
            for (let i = 0; i < list().count; ++i) {
                const d = list().itemAtIndex(i);
                found.push(d ? d.kind + ":" + (d.code || d.title) + ":" + d.expanded : "?");
            }
            return found.join(",");
        }

        // Rows of the kind `kind`, by their position in the model, from the last up.
        function modelRows(kind) {
            const found = [];
            for (let i = list().count - 1; i >= 1; --i) {
                if (list().model.data(list().model.index(i, 0), 256) === kind)
                    found.push(i);
            }
            return found;
        }

        // Every country and city opened (the servers show under the cities) and the list scrolled a little.
        function openAndScroll() {
            const countries = modelRows("country");
            for (const i of countries)
                list().model.toggle(i);
            tryVerify(() => modelRows("city").length > 0, 3000);
            const closed = list().count;
            for (const i of modelRows("city"))
                list().model.toggle(i);
            tryVerify(() => list().count > closed, 3000);
            list().contentY = 60;
            compare(list().contentY, 60);
        }

        function title() {
            return item("statusHeader").header.title;
        }

        function test_tunnel_lost_keeps_the_list() {
            start("connected");
            openAndScroll();
            const before = shape();
            FakeControl.setScenario("reconnecting");
            tryVerify(() => item("statusHeader").header.title === "Reconnecting", 3000);
            wait(300);
            compare(shape(), before);
            compare(list().contentY, 60);
            verify(shows("errorPanel"));
        }

        function test_session_expired_goes_to_login() {
            start("disconnected");
            FakeControl.setDaemonProperty("LastError", ["session-expired", "gone"]);
            FakeControl.setDaemonProperty("SessionState", "logged-out");
            tryVerify(() => shows("loginPage"), 3000);
            verify(!shows("mainPage"));
            tryVerify(() => shows("noticeBanner"), 3000);
            compare(item("noticeBanner").text, "Your session expired. Sign in again.");
            verify(app.visible);
        }

        function test_profiles_changed_refreshes() {
            start("disconnected");
            mouseClick(item("profilesTab"));
            tryVerify(() => shows("emptyState"), 3000);
            FakeControl.setProfiles([{Id: "a", Name: "Alpha", Category: "speed", Color: "blue", Target: {Country: "CH"}}]);
            tryVerify(() => list().count === 1 && row("profile", "Alpha") !== null, 3000);
            FakeControl.setProfiles([{Id: "a", Name: "Alpha", Category: "speed", Color: "blue", Target: {Country: "CH"}},
                                     {Id: "b", Name: "Beta", Category: "gaming", Color: "red", Target: {Country: "SE"}}]);
            tryVerify(() => list().count === 2 && row("profile", "Beta") !== null, 3000);
        }

        function test_servers_changed_keeps_scroll() {
            start("disconnected");
            openAndScroll();
            const before = shape();
            FakeControl.emitServersChanged();
            wait(500);
            compare(shape(), before);
            compare(list().contentY, 60);
        }

        function test_kill_switch_state_follows() {
            start("disconnected");
            verify(!shows("killSwitchBanner"));
            FakeControl.setDaemonProperty("KillSwitchActive", true);
            tryVerify(() => shows("killSwitchBanner"), 3000);
            FakeControl.setDaemonProperty("KillSwitchActive", false);
            tryVerify(() => !shows("killSwitchBanner"), 3000);
        }

        function test_connection_state_follows() {
            start("disconnected");
            compare(title(), "Unprotected");
            FakeControl.setDaemonProperty("ConnectionState", "connecting");
            tryVerify(() => item("statusHeader").header.title === "Connecting", 3000);
            verify(Tree.find(item("connectionCard"), "cancel").visible);
            FakeControl.setScenario("connected");
            tryVerify(() => item("statusHeader").header.title === "Protected", 3000);
            verify(Tree.find(item("connectionCard"), "disconnect").visible);
        }
    }
}
