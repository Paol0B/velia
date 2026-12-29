pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

// The rows of the connection lists at the widths of the sidebar (240 to 480
// minus the margins and the scrollbar) and with a wider font than the runner's:
// load and maintenance are always there, nothing overlaps, the title elides.
Item {
    id: root

    width: 600
    height: 520

    Component {
        id: paneComponent

        Controls.Pane {
            id: pane

            required property real fontPixels
            required property var props
            required property real rowWidth

            width: rowWidth
            height: 64
            padding: 0
            font.pixelSize: fontPixels
            property alias row: delegate

            ConnectionRowDelegate {
                id: delegate

                width: pane.rowWidth
                kind: pane.props.kind ?? "server"
                depth: pane.props.depth ?? 1
                code: "DE"
                entryCode: ""
                title: pane.props.title ?? "DE#53-TOR"
                subtitle: pane.props.subtitle ?? ""
                load: pane.props.load ?? 40
                features: pane.props.features ?? 0
                locked: pane.props.locked ?? false
                maintenance: pane.props.maintenance ?? false
                expanded: false
                current: false
                pinned: false
            }
        }
    }

    // Every kind of row under the other, for the screenshots (VELIA_SIDEBAR_SHOTS).
    Component {
        id: sheetComponent

        Controls.Pane {
            id: sheet

            required property real fontPixels
            required property real rowWidth
            readonly property var samples: [
                {kind: "country", depth: 0, title: "Germany"},
                {kind: "city", depth: 1, title: "Frankfurt", maintenance: true},
                {kind: "server", depth: 2, title: "DE#53-TOR", maintenance: true, features: 2},
                {kind: "city", depth: 1, title: "Berlin"},
                {kind: "server", depth: 2, title: "DE#12", load: 92, features: 4},
                {kind: "server", depth: 2, title: "DE#13", load: 55},
                {kind: "server", depth: 2, title: "DE#14", load: 18, locked: true},
                {kind: "country", depth: 0, title: "Hong Kong", maintenance: true},
                {kind: "country", depth: 0, title: "A country with a very long name indeed"}
            ]

            width: rowWidth
            height: samples.length * 56
            padding: 0
            font.pixelSize: fontPixels
            background: Rectangle {
                color: Theme.backgroundWeak
            }

            Column {
                Repeater {
                    model: sheet.samples

                    delegate: ConnectionRowDelegate {
                        id: sample

                        required property var modelData

                        width: sheet.rowWidth
                        kind: modelData.kind
                        depth: modelData.depth
                        code: "DE"
                        entryCode: ""
                        title: modelData.title
                        subtitle: ""
                        load: modelData.load ?? 40
                        features: modelData.features ?? 0
                        locked: modelData.locked ?? false
                        maintenance: modelData.maintenance ?? false
                        expanded: modelData.kind === "city" && modelData.title === "Berlin"
                        current: false
                        pinned: false
                    }
                }
            }
        }
    }

    TestCase {
        id: test

        name: "Rows"
        when: windowShown

        function cases() {
            const found = [];
            for (const width of [182, 238, 298, 458]) {
                for (const font of [13, 16])
                    found.push({tag: width + "px, font " + font, width: width, font: font});
            }
            return found;
        }

        function make(data, props) {
            mouseMove(root, root.width - 2, root.height - 2);
            const pane = createTemporaryObject(paneComponent, root, {fontPixels: data.font, props: props, rowWidth: data.width});
            verify(pane);
            waitForRendering(pane);
            return pane.row;
        }

        function box(item, reference) {
            const p = item.mapToItem(reference, 0, 0);
            return {left: p.x, right: p.x + item.width};
        }

        // The visible parts of the row's content, from left to right, never overlap and stay inside the row.
        function orderProblem(row) {
            const parts = [];
            for (const child of row.contentItem.children) {
                if (child.visible && child.width > 0)
                    parts.push({name: child.objectName || String(child), rect: box(child, row)});
            }
            parts.sort((a, b) => a.rect.left - b.rect.left);
            if (parts.length <= 2)
                return "only " + parts.length + " parts";
            for (let i = 1; i < parts.length; ++i) {
                if (parts[i - 1].rect.right > parts[i].rect.left + 0.5)
                    return parts[i - 1].name + " ends at " + parts[i - 1].rect.right + ", " + parts[i].name + " starts at " + parts[i].rect.left;
            }
            const last = parts[parts.length - 1];
            if (last.rect.right > row.width - row.rightPadding + 0.5)
                return last.name + " ends at " + last.rect.right + " of " + row.width;
            return "";
        }

        // The row has laid its parts out (a button made on hover takes a turn to get its place).
        function checkOrder(row) {
            let problem = orderProblem(row);
            for (let i = 0; i < 20 && problem !== ""; ++i) {
                wait(50);
                problem = orderProblem(row);
            }
            compare(problem, "");
        }

        function hover(row) {
            mouseMove(row, 20, 10);
            tryVerify(() => row.hovered, 2000);
        }

        function test_load_always_shows_data() { return cases(); }
        function test_load_always_shows(data) {
            const row = make(data, {load: 92});
            const load = Tree.find(row, "load");
            verify(load, "the row has its load");
            verify(load.visible && load.width > 0);
            checkOrder(row);
            hover(row);
            // The load may give way to the Connect button, but never to overlap.
            tryVerify(() => Tree.find(row, "connect-button") !== null, 2000);
            checkOrder(row);
            const title = Tree.find(row, "title");
            verify(title.width >= 40, "the title has " + title.width);
        }

        function test_load_is_compact_when_narrow() {
            const narrow = make({width: 238, font: 13}, {load: 92});
            verify(Tree.find(narrow, "load").compact);
            const wide = make({width: 458, font: 13}, {load: 92});
            verify(!Tree.find(wide, "load").compact);
        }

        function test_maintenance_always_shows_data() { return cases(); }
        function test_maintenance_always_shows(data) {
            for (const kind of ["server", "city", "country"]) {
                const row = make(data, {kind: kind, depth: kind === "country" ? 0 : 1, maintenance: true, load: 50});
                const icon = Tree.find(row, "maintenance-icon");
                verify(icon, kind + " has the maintenance icon");
                verify(icon.visible && icon.width > 0);
                compare(icon.Accessible.name, "Under maintenance");
                checkOrder(row);
                hover(row);
                // A row in maintenance cannot connect.
                verify(Tree.find(row, "connect-button") === null);
                verify(icon.visible);
                checkOrder(row);
            }
        }

        function test_locked_row_keeps_its_icon_data() { return cases(); }
        function test_locked_row_keeps_its_icon(data) {
            const row = make(data, {locked: true});
            const icon = Tree.find(row, "lock-icon");
            verify(icon && icon.visible);
            checkOrder(row);
            hover(row);
            checkOrder(row);
        }

        function test_connect_keeps_its_margin_data() { return cases(); }
        function test_connect_keeps_its_margin(data) {
            const row = make(data, {load: 10});
            hover(row);
            tryVerify(() => Tree.find(row, "connect-button") !== null, 2000);
            const button = Tree.find(row, "connect-button");
            tryVerify(() => box(button, row).left > 20, 2000);
            verify(box(button, row).right <= row.width - Theme.space3 + 0.5, "the button ends at " + box(button, row).right);
        }

        function test_sheets() {
            const dir = FakeControl.environment("VELIA_SIDEBAR_SHOTS");
            if (dir === "")
                skip("VELIA_SIDEBAR_SHOTS is not set");
            const scale = FakeControl.environment("VELIA_TEST_SCALE") || "1";
            const theme = FakeControl.environment("VELIA_TEST_THEME") || "light";
            for (const width of [182, 238, 298, 458]) {
                for (const font of [13, 16]) {
                    const sheet = createTemporaryObject(sheetComponent, root, {fontPixels: font, rowWidth: width});
                    verify(sheet);
                    waitForRendering(sheet);
                    wait(200);
                    sheet.grabToImage(result => result.saveToFile(dir + "/rows-" + width + "-f" + font + "-" + theme + "-s" + scale + ".png"));
                    wait(400);
                }
            }
        }

        function test_greyed_title_is_readable() {
            const row = make({width: 238, font: 13}, {maintenance: true});
            const title = Tree.find(row, "title");
            // Not the 30 % of "disabled": the icon says why, the text stays legible.
            compare(title.color, Theme.glassTextWeak);
        }

        function test_layout_is_clean_data() { return cases(); }
        function test_layout_is_clean(data) {
            const row = make(data, {load: 92, maintenance: false});
            compare(LayoutCheck.check(row).join("\n"), "");
        }
    }
}
