import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

// The panel of a country that opens from the map: next to the country, with its cities and the button
// that connects to it.
Item {
    id: root

    width: 1280
    height: 800

    Component {
        id: appComponent

        AppView {
            width: root.width
            height: root.height
            mapEnabled: true
        }
    }

    TestCase {
        id: test

        name: "CountryPopover"
        when: windowShown

        property var app: null
        property int connectCalls: 0

        function start(scenario) {
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            tryCompare(Daemon, "connectionState", scenario.indexOf("connected") === 0 ? "connected" : "disconnected", 3000);
            tryVerify(() => Daemon.busy.length === 0, 5000);
            Window.window.requestActivate();
            AppController.saveWindowState({sidebarCollapsed: false, sidebarWidth: 280});
            connectCalls = FakeControl.callArgs("Connect").length;
            app = createTemporaryObject(appComponent, root);
            verify(app);
            tryVerify(() => Tree.shown(app, "mainPage"), 5000);
            tryVerify(() => item("home") !== null && item("home").mapItem !== null, 8000);
        }

        function cleanup() {
            if (app) {
                app.destroy();
                app = null;
            }
            FakeControl.delay("Connect", 0);
            tryVerify(() => Daemon.busy.length === 0, 8000);
            if (FakeControl.callArgs("Connect").length > connectCalls)
                wait(500);
        }

        function item(name) {
            return Tree.find(app, name);
        }

        function popover() {
            return item("countryPopover");
        }

        function openFromMap(code) {
            item("worldMap").countryClicked(code);
            tryVerify(() => popover() !== null && popover().visible, 3000);
            wait(100);
        }

        function cityTitles() {
            return Tree.findAll(popover(), "popoverCity").map(c => c.title);
        }

        function test_open_from_map() {
            start("disconnected");
            verify(popover() === null || !popover().visible);
            openFromMap("CH");
            compare(popover().code, "CH");
            compare(item("worldMap").selectedCode, "CH");
            // The sidebar was not expanded or scrolled to the country.
            compare(Tree.findAll(popover(), "popoverConnect").length, 1);
        }

        function test_cities_listed() {
            start("disconnected");
            openFromMap("CH");
            tryVerify(() => cityTitles().length === 2, 3000);
            verify(cityTitles().indexOf("Zurich") >= 0 && cityTitles().indexOf("Geneva") >= 0, cityTitles().join());
        }

        function test_retarget() {
            start("disconnected");
            openFromMap("CH");
            tryVerify(() => cityTitles().indexOf("Zurich") >= 0, 3000);
            item("worldMap").countryClicked("IT");
            tryVerify(() => popover().code === "IT" && cityTitles().indexOf("Milan") >= 0, 3000);
            compare(item("worldMap").selectedCode, "IT");
            verify(cityTitles().indexOf("Zurich") < 0, cityTitles().join());
        }

        function test_connect() {
            start("disconnected");
            openFromMap("CH");
            const button = Tree.find(popover(), "popoverConnect");
            compare(button.text, "Connect to Switzerland");
            tryVerify(() => button.enabled, 3000);
            mouseClick(button);
            tryVerify(() => FakeControl.callArgs("Connect").length > connectCalls, 3000);
            const args = FakeControl.callArgs("Connect");
            verify(args[args.length - 1].indexOf("CH") >= 0, args[args.length - 1]);
            tryVerify(() => !popover().visible, 2000);
            compare(item("worldMap").selectedCode, "");
        }

        function test_connect_city() {
            start("disconnected");
            openFromMap("CH");
            tryVerify(() => cityTitles().length === 2, 3000);
            mouseClick(Tree.findAll(popover(), "popoverCity").filter(c => c.title === "Geneva")[0]);
            tryVerify(() => FakeControl.callArgs("Connect").length > connectCalls, 3000);
            const args = FakeControl.callArgs("Connect");
            verify(args[args.length - 1].indexOf("Geneva") >= 0, args[args.length - 1]);
        }

        function test_connect_second_city() {
            start("disconnected");
            openFromMap("CH");
            tryVerify(() => cityTitles().length === 2, 3000);
            const second = cityTitles()[1];
            mouseClick(Tree.findAll(popover(), "popoverCity").filter(c => c.title === second)[0]);
            tryVerify(() => FakeControl.callArgs("Connect").length > connectCalls, 3000);
            const args = FakeControl.callArgs("Connect");
            verify(args[args.length - 1].indexOf(second) >= 0, second + " in " + args[args.length - 1]);
        }

        function test_switch_label() {
            start("connected");
            openFromMap("IT");
            compare(Tree.find(popover(), "popoverConnect").text, "Switch to Italy");
        }

        function test_locked_free_plan() {
            start("connected-free");
            openFromMap("IT");
            const button = Tree.find(popover(), "popoverConnect");
            compare(button.enabled, false);
            compare(button.text, "Requires a paid plan");
        }

        function test_escape_closes() {
            start("disconnected");
            openFromMap("CH");
            keyClick(Qt.Key_Escape);
            tryVerify(() => !popover().visible, 2000);
            compare(item("worldMap").selectedCode, "");
        }

        function test_escape_closes_while_the_search_has_the_focus() {
            start("disconnected");
            openFromMap("CH");
            item("searchField").forceActiveFocus();
            verify(item("searchField").activeFocus);
            keyClick(Qt.Key_Escape);
            tryVerify(() => !popover().visible, 2000);
        }

        function test_overlay_sidebar_closes_the_popover() {
            root.width = 566;
            root.height = 609;
            start("disconnected");
            openFromMap("CH");
            item("railSearch").clicked();
            tryVerify(() => !popover().visible, 2000);
            verify(item("sidebar").visible);
            root.width = 1280;
            root.height = 800;
        }

        function test_close_button() {
            start("disconnected");
            openFromMap("CH");
            mouseClick(Tree.find(popover(), "popoverClose"));
            tryVerify(() => !popover().visible, 2000);
            compare(item("worldMap").selectedCode, "");
        }

        function test_map_click_outside_closes() {
            start("disconnected");
            openFromMap("CH");
            item("worldMap").backgroundClicked();
            tryVerify(() => !popover().visible, 2000);
            compare(item("worldMap").selectedCode, "");
        }

        function test_placement() {
            start("disconnected");
            for (const code of ["CH", "US", "SE"]) {
                openFromMap(code);
                const r = Tree.find(app, "countryPopover");
                const rect = r.mapToItem(null, 0, 0, r.width, r.height);
                for (const name of ["connectionPanel"]) {
                    const o = item(name);
                    const p = o.mapToItem(null, 0, 0, o.width, o.height);
                    verify(!(rect.x < p.x + p.width && p.x < rect.x + rect.width && rect.y < p.y + p.height && p.y < rect.y + rect.height), code + " meets " + name);
                }
                const side = item("sidebar");
                if (side && side.visible) {
                    const s = side.mapToItem(null, 0, 0, side.width, side.height);
                    verify(rect.x >= s.x + s.width, code + " meets the sidebar");
                }
                verify(rect.x >= 0 && rect.y >= 0 && rect.x + rect.width <= root.width && rect.y + rect.height <= root.height, code + " leaves the window");
                const bar = item("featureBar");
                if (bar) {
                    const b = bar.mapToItem(null, 0, 0, bar.width, bar.height);
                    verify(rect.x + rect.width <= b.x, code + " meets the feature bar");
                }
            }
        }
    }
}
