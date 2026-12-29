pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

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
            slowAfter: 200
        }
    }

    TestCase {
        id: test

        name: "Service"
        when: windowShown

        property var app: null

        function start(scenario) {
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            app = createTemporaryObject(appComponent, root);
            verify(app);
        }

        function cleanup() {
            FakeControl.startDaemon("logged-out");
            tryCompare(Daemon, "present", true, 3000);
        }

        function item(name) {
            return Tree.find(app, name);
        }

        function shows(name) {
            return Tree.shown(app, name);
        }

        function test_absent_then_back() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            compare(item("statusHeader").header.title, "Unprotected");
            FakeControl.stopDaemon();
            tryVerify(() => shows("serviceMissingPage"), 3000);
            verify(!shows("mainPage"));
            // The old state is gone: nothing says connected or protected.
            verify(Tree.texts(app).join("|").indexOf("Protected") < 0);
            FakeControl.startDaemon("connected");
            tryVerify(() => shows("mainPage"), 5000);
            verify(!shows("serviceMissingPage"));
            tryVerify(() => item("statusHeader").header.title === "Protected", 3000);
        }

        function test_absent_at_start_and_late() {
            FakeControl.stopDaemon();
            tryCompare(Daemon, "present", false, 3000);
            app = createTemporaryObject(appComponent, root);
            tryVerify(() => shows("serviceMissingPage"), 3000);
            compare(Tree.texts(app).indexOf("The Velia service is not running") >= 0, true);
            FakeControl.startDaemon("logged-out");
            tryVerify(() => shows("loginPage"), 5000);
            verify(!shows("serviceMissingPage"));
        }

        function test_restart_while_connected_never_shows_stale_state() {
            start("connected");
            tryVerify(() => shows("mainPage"), 5000);
            FakeControl.stopDaemon();
            tryVerify(() => shows("serviceMissingPage"), 3000);
            const all = Tree.texts(app).join("|");
            verify(all.indexOf("Protected") < 0);
            verify(all.indexOf("Disconnect") < 0);
        }

        function test_start_service_error() {
            start("logged-out");
            FakeControl.stopDaemon();
            tryVerify(() => shows("serviceMissingPage"), 3000);
            verify(!shows("startError"));
            const button = item("startServiceButton");
            verify(button);
            tryVerify(() => button.visible && button.width > 0, 2000);
            mouseClick(button);
            tryVerify(() => shows("startError"), 5000);
            compare(item("startError").text, "Could not start the service. Check it with \"systemctl --user status velia-daemon\".");
            verify(button.enabled);
            verify(shows("serviceMissingPage"));
        }

        function test_version_mismatch_banner() {
            start("logged-out");
            tryVerify(() => shows("loginPage"), 3000);
            verify(!shows("versionBanner"));
            FakeControl.setDaemonProperty("Version", "9.9.9");
            tryVerify(() => shows("versionBanner"), 3000);
            compare(item("versionBanner").text, "The Velia service (9.9.9) and this app (0.1.0) have different versions. Restart the service.");
            verify(shows("loginPage"));
        }

        function test_version_banner_over_the_main_page() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            FakeControl.setDaemonProperty("Version", "9.9.9");
            tryVerify(() => shows("versionBanner"), 3000);
            verify(shows("mainPage"));
        }

        function test_no_timer_or_animation_at_rest_on_the_service_page() {
            FakeControl.stopDaemon();
            tryCompare(Daemon, "present", false, 3000);
            app = createTemporaryObject(appComponent, root);
            tryVerify(() => shows("serviceMissingPage"), 3000);
            tryVerify(() => item("serviceMissingPage").opacity === 1, 3000);
            compare(LayoutCheck.check(app, {timers: true}), []);
        }
    }
}
