pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

// The sidebar as a real session shows it (defects of the first real use): a
// list long enough to scroll, so the scrollbar exists; the first row hovered
// or holding the keyboard focus, so its buttons exist; the sidebar at its
// minimum, default and maximum widths; and a wider default font than the
// runner's. The run takes its display scale from VELIA_TEST_SCALE (run the file
// at 1 and at 1.5). With VELIA_SIDEBAR_SHOTS set, each case also writes a PNG.
Item {
    id: root

    width: 1016
    height: 659

    Component {
        id: viewComponent

        Controls.Pane {
            id: pane

            required property real fontPixels

            width: root.width
            height: root.height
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

        name: "Sidebar"
        when: windowShown

        property var view: null
        readonly property string shotsDir: FakeControl.environment("VELIA_SIDEBAR_SHOTS")

        function initTestCase() {
            FakeControl.startDaemon("disconnected");
            tryCompare(Daemon, "present", true, 3000);
            FakeControl.setServerCount(12);
        }

        function cleanup() {
            AppController.saveWindowState({sidebarCollapsed: false, sidebarWidth: 280});
        }

        function item(name) {
            return Tree.find(view, name);
        }

        function cases() {
            const found = [];
            for (const width of [240, 280, 360, 480]) {
                for (const font of [13, 16])
                    found.push({tag: width + "px, font " + font, width: width, font: font});
            }
            return found;
        }

        // The window with the sidebar at `width`, every country open so that the list scrolls.
        function open(data) {
            Window.window.requestActivate();
            // The pointer of the test before must not hover this one.
            mouseMove(root, root.width - 2, 2);
            view = createTemporaryObject(viewComponent, root, {fontPixels: data.font});
            verify(view);
            tryVerify(() => Tree.shown(view, "connectionList"), 5000);
            const list = item("connectionList");
            tryVerify(() => list.count >= 4, 5000);
            for (let i = list.count - 1; i >= 1; --i)
                list.model.toggle(i);
            tryVerify(() => list.count > 30, 5000);
            // And every city, so that the servers show under them.
            for (let i = list.count - 1; i >= 1; --i) {
                if (list.model.data(list.model.index(i, 0), 256) === "city")
                    list.model.toggle(i);
            }
            tryVerify(() => list.count > 60, 5000);
            item("sidebar").widthRequested(data.width);
            tryCompare(item("sidebar"), "width", data.width, 2000);
            waitForRendering(view);
            list.positionViewAtBeginning();
            tryVerify(() => list.itemAtIndex(0) !== null, 2000);
        }

        function shot(name, data) {
            if (shotsDir === "")
                return;
            const scale = FakeControl.environment("VELIA_TEST_SCALE") || "1";
            const theme = FakeControl.environment("VELIA_TEST_THEME") || "light";
            const sidebar = item("sidebar");
            waitForRendering(view);
            wait(200);
            sidebar.grabToImage(result => result.saveToFile(shotsDir + "/" + name + "-" + data.width + "-f" + data.font
                                                            + "-" + theme + "-s" + scale + ".png"));
            wait(500);
        }

        function rectIn(target, x, y, w, h, reference) {
            const p = target.mapToItem(reference, x, y);
            return {left: p.x, top: p.y, right: p.x + w, bottom: p.y + h};
        }

        function itemRect(target, reference) {
            return rectIn(target, 0, 0, target.width, target.height, reference);
        }

        function intersects(a, b) {
            return a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
        }

        function scrollbarRect(list, reference) {
            const bar = Tree.find(list, "listScrollBar");
            verify(bar, "the list has a vertical scrollbar");
            verify(bar.size < 1, "the list is long enough to scroll");
            verify(bar.visible, "the scrollbar shows");
            return itemRect(bar, reference);
        }

        function test_tabs_fit_the_sidebar_data() {
            return cases();
        }

        function test_tabs_fit_the_sidebar(data) {
            open(data);
            const sidebar = item("sidebar");
            const tabs = item("tabs");
            verify(tabs.visible);
            const inner = sidebar.width - sidebar.handleWidth;
            verify(itemRect(tabs, sidebar).right <= inner + 0.5, "the tab bar ends at " + itemRect(tabs, sidebar).right
                   + ", the sidebar's content at " + inner);
            for (const name of ["recentsTab", "countriesTab", "profilesTab"]) {
                const tab = item(name);
                if (!tab)
                    continue;
                const rect = itemRect(tab, sidebar);
                verify(rect.left >= -0.5 && rect.right <= inner + 0.5, name + " spans " + rect.left + ".." + rect.right
                       + " in " + inner);
            }
            const countries = item("countriesTab");
            const profiles = item("profilesTab");
            compare(Math.round(countries.width), Math.round(profiles.width), "the tabs share the width equally");
            // The pills replace the style's background, which also drew the text: the label must be our own.
            for (const name of ["countriesTab", "profilesTab", "filterAll", "filterP2p"]) {
                const button = item(name);
                verify(button.contentItem && button.contentItem.text === button.text && button.contentItem.visible,
                       name + " shows no text of its own");
            }
            shot("tabs", data);
        }

        function test_rows_end_before_the_scrollbar_data() {
            return cases();
        }

        function test_rows_end_before_the_scrollbar(data) {
            open(data);
            const sidebar = item("sidebar");
            const list = item("connectionList");
            const bar = scrollbarRect(list, sidebar);
            let seen = 0;
            for (let i = 0; i < list.count; ++i) {
                const d = list.itemAtIndex(i);
                if (!d || !d.visible)
                    continue;
                ++seen;
                const rect = itemRect(d, sidebar);
                if (rect.bottom < bar.top || rect.top > bar.bottom)
                    continue;
                verify(rect.right <= bar.left + 0.5, "row " + i + " ends at " + rect.right + ", the scrollbar starts at "
                       + bar.left);
            }
            verify(seen > 3);
            // The highlight of the focused row is the row: it ends before the bar too.
            list.forceActiveFocus();
            tryVerify(() => list.itemAtIndex(0).focusInside, 2000);
            verify(itemRect(list.itemAtIndex(0), sidebar).right <= bar.left + 0.5);
            shot("scrollbar", data);
        }

        function test_title_keeps_clear_of_the_buttons_hovered_data() {
            return cases();
        }

        function test_title_keeps_clear_of_the_buttons_hovered(data) {
            open(data);
            const sidebar = item("sidebar");
            const first = item("connectionList").itemAtIndex(0);
            compare(first.kind, "fastest");
            const title = Tree.find(first, "title");
            // At rest the title is whole at the default width and above.
            if (data.width >= 280)
                verify(!title.truncated, "the title is cut at rest: " + title.width + " of " + title.implicitWidth);
            mouseMove(first, 20, 10);
            tryVerify(() => first.hovered && Tree.find(first, "connect-button") !== null, 2000);
            const button = Tree.find(first, "connect-button");
            tryVerify(() => itemRect(button, sidebar).left > itemRect(title, sidebar).left, 2000);
            verify(itemRect(title, sidebar).right <= itemRect(button, sidebar).left + 0.5,
                   "the title ends at " + itemRect(title, sidebar).right + ", the button starts at "
                   + itemRect(button, sidebar).left);
            // The title keeps room to be read: at least a few letters.
            verify(title.width >= 40, "the title has " + title.width + " px next to the button");
            // What is drawn of the title (its text) ends before the button as well.
            verify(itemRect(title, sidebar).left + title.contentWidth <= itemRect(button, sidebar).left + 0.5);
            shot("hovered", data);
        }

        function test_title_keeps_clear_of_the_buttons_focused_data() {
            return cases();
        }

        function test_title_keeps_clear_of_the_buttons_focused(data) {
            open(data);
            const sidebar = item("sidebar");
            const list = item("connectionList");
            list.forceActiveFocus();
            const first = list.itemAtIndex(0);
            tryVerify(() => first.focusInside && Tree.find(first, "connect-button") !== null, 2000);
            const title = Tree.find(first, "title");
            const button = Tree.find(first, "connect-button");
            tryVerify(() => itemRect(button, sidebar).left > itemRect(title, sidebar).left, 2000);
            verify(itemRect(title, sidebar).right <= itemRect(button, sidebar).left + 0.5);
            verify(title.width >= 40, "the title has " + title.width + " px next to the button");
            verify(itemRect(title, sidebar).left + title.contentWidth <= itemRect(button, sidebar).left + 0.5);
            shot("focused", data);
        }

        function test_tooltip_covers_no_control_data() {
            return cases();
        }

        function test_tooltip_covers_no_control(data) {
            open(data);
            const sidebar = item("sidebar");
            const first = item("connectionList").itemAtIndex(0);
            const title = Tree.find(first, "title");
            mouseMove(first, 20, 10);
            tryVerify(() => first.hovered, 2000);
            tryVerify(() => Tree.find(first, "connect-button") !== null, 2000);
            // The row has laid the button out beside the title.
            tryVerify(() => itemRect(Tree.find(first, "connect-button"), sidebar).left > itemRect(title, sidebar).left, 2000);
            // Only an elided title has a tooltip.
            const tipLoader = Tree.find(first, "titleTip");
            verify(tipLoader, "the row has its title tooltip loader");
            if (!title.truncated) {
                wait(1000);
                verify(!tipLoader.item || !tipLoader.item.visible, "a whole title has no tooltip");
                return;
            }
            tryVerify(() => tipLoader.item && tipLoader.item.visible, 3000);
            const tip = tipLoader.item;
            tryVerify(() => tip.opened, 2000);
            const rect = rectIn(tip.parent, tip.x, tip.y, tip.width, tip.height, view);
            for (const name of ["filters", "tabs", "searchField"]) {
                const other = item(name);
                verify(other && other.visible, name);
                verify(!intersects(rect, itemRect(other, view)), "the tooltip covers " + name);
            }
            shot("tooltip", data);
        }

        function test_whole_title_has_no_tooltip() {
            open({width: 480, font: 13});
            const first = item("connectionList").itemAtIndex(0);
            const title = Tree.find(first, "title");
            mouseMove(first, 20, 10);
            tryVerify(() => first.hovered, 2000);
            verify(!title.truncated);
            wait(1000);
            const tipLoader = Tree.find(first, "titleTip");
            verify(tipLoader);
            verify(!tipLoader.item || !tipLoader.item.visible);
        }

        function test_layout_is_clean_data() {
            return cases();
        }

        function test_layout_is_clean(data) {
            open(data);
            item("connectionList").forceActiveFocus();
            tryVerify(() => item("connectionList").itemAtIndex(0).focusInside, 2000);
            compare(LayoutCheck.check(item("sidebar")).join("\n"), "");
        }
    }
}
