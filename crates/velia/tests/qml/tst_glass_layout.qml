import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

// The glass main page: nothing is reported by the layout check, the floating panels
// do not meet, and the toolbar of the old page is gone.
Item {
    id: root

    width: 1280
    height: 800

    Component {
        id: appComponent

        AppView {
            width: root.width
            height: root.height
            property bool withMap: false
            mapEnabled: withMap
        }
    }

    TestCase {
        id: test

        name: "GlassLayout"
        when: windowShown

        property var app: null

        function cleanup() {
            if (app) {
                app.destroy();
                app = null;
            }
            root.width = 1280;
            root.height = 800;
            AppController.saveWindowState({sidebarCollapsed: false, sidebarWidth: 320});
        }

        function rect(item) {
            const p = item.mapToItem(null, 0, 0);
            return Qt.rect(p.x, p.y, item.width, item.height);
        }

        function meet(a, b) {
            return a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height;
        }

        function start(scenario, width, height, saved, withMap) {
            FakeControl.setHelper("ready", 0);
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            tryVerify(() => Daemon.settings.KillSwitch !== undefined, 3000);
            tryCompare(Daemon, "connectionState", scenario === "connected" ? "connected" : "disconnected", 3000);
            tryVerify(() => Daemon.busy.length === 0, 5000);
            Window.window.requestActivate();
            AppController.saveWindowState(saved ?? {sidebarCollapsed: false, sidebarWidth: 320});
            root.width = width;
            root.height = height;
            app = createTemporaryObject(appComponent, root, {withMap: withMap === true});
            verify(app);
            tryVerify(() => Tree.shown(app, "mainPage"), 5000);
            tryVerify(() => Tree.shown(app, "connectionCard"), 5000);
            wait(200);
        }

        function test_layout_data() {
            return [
                {scenario: "disconnected", width: 1280, height: 800},
                {scenario: "connected", width: 1280, height: 800},
                {scenario: "disconnected", width: 566, height: 609},
                {scenario: "connected", width: 566, height: 609},
            ];
        }

        function test_layout(data) {
            start(data.scenario, data.width, data.height);
            compare(LayoutCheck.check(app).join("\n"), "");
            compare(Tree.find(app, "mainToolBar"), null);
            const bar = Tree.find(app, "featureBar");
            const card = Tree.find(app, "connectionPanel");
            verify(bar && card && card.visible);
            verify(!meet(rect(bar), rect(card)), "bar and connection panel");
            const sidebar = Tree.find(app, "sidebar");
            if (sidebar.visible) {
                verify(!meet(rect(sidebar), rect(card)), "sidebar and connection panel");
                verify(!meet(rect(sidebar), rect(bar)), "sidebar and bar");
            }
            const status = Tree.find(app, "statusHeader");
            if (status && status.visible)
                verify(!meet(rect(status), rect(card)), "status header and connection panel");
            verify(Tree.find(app, data.width < 760 ? "railMenuButton" : "menuButton").visible);
        }

        function test_popover_beside_a_wide_sidebar() {
            start("disconnected", 761, 609, {sidebarCollapsed: false, sidebarWidth: 480}, true);
            const sidebar = Tree.find(app, "sidebar");
            const card = Tree.find(app, "connectionPanel");
            const bar = Tree.find(app, "featureBar");
            verify(sidebar.width < 480, "the sidebar is clamped: " + sidebar.width);
            verify(rect(card).width >= 280, "the connection panel keeps its width: " + rect(card).width);
            const home = Tree.find(app, "home");
            tryVerify(() => home.mapItem !== null, 8000);
            Tree.find(app, "worldMap").countryClicked("CH");
            const popover = Tree.find(app, "countryPopover");
            tryVerify(() => popover !== null && popover.visible, 3000);
            wait(100);
            verify(!meet(rect(popover), rect(sidebar)), "popover and sidebar");
            verify(!meet(rect(popover), rect(bar)), "popover and bar");
            verify(!meet(rect(popover), rect(card)), "popover and connection panel");
            verify(!meet(rect(sidebar), rect(card)), "sidebar and connection panel");
        }

        function test_home_fills_the_page() {
            start("disconnected", 1280, 800);
            const home = Tree.find(app, "home");
            const page = Tree.find(app, "mainPage");
            compare(home.width, page.width);
            compare(home.height, page.height);
        }
    }
}
