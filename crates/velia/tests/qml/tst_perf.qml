pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree

// The measures without a screen. It runs only with VELIA_PERF=1, and
// should run with a release build (cargo test --release): a debug build says
// nothing about the speed. Time per frame is the time between two
// frameSwapped of the window, which the private Xvfb and Mesa's software
// rasterizer give without a wait for a screen refresh.
//   list-scroll: p95_ms=<n> OK|OVER   13 000 servers, every country open, the
//                                     list scrolled from top to bottom in 240 frames
//   list-scroll-no-map: p95_ms=<n>    (information) the same list without the map
//   baseline-empty-window: p95_ms=<n> (information) a window that changes one color
//   map-pan: p95_ms=<n> OK|OVER       the map at zoom 4, moved in 240 frames
//   search: ms=<n>                    from the query to the full model (information only)
// The fake daemon has five countries: 5 x 2900 servers; the Secure Core ones are
// not in the list of countries, so the open list holds a little more than 13 000 rows.
Item {
    id: root

    width: 1016
    height: 659

    readonly property var win: Window.window
    readonly property real limitMs: 16.6
    readonly property int frames: 240

    Component {
        id: appComponent

        AppView {
            width: root.width
            height: root.height
        }
    }

    Component {
        id: mapComponent

        WorldMap {
            width: root.width
            height: root.height
        }
    }

    // Calls step(i) at the first frame and at each following one, and keeps
    // the time between two swaps.
    QtObject {
        id: meter

        property var step: null
        property var deltas: []
        property int count: 0
        property real last: 0
        property bool running: false

        function begin(action) {
            step = action;
            deltas = [];
            count = 0;
            last = 0;
            running = true;
            root.win.update();
        }
    }

    Connections {
        target: root.win
        enabled: meter.running

        function onFrameSwapped() {
            const now = Date.now();
            if (meter.last > 0)
                meter.deltas.push(now - meter.last);
            meter.last = now;
            if (meter.count >= root.frames) {
                meter.running = false;
                return;
            }
            meter.step(meter.count);
            meter.count += 1;
        }
    }

    TestCase {
        id: test

        name: "Perf"
        when: windowShown

        property var view: null

        function init() {
            if (FakeControl.environment("VELIA_PERF") !== "1")
                skip("VELIA_PERF is not 1");
        }

        function p95(values) {
            const sorted = values.slice().sort((a, b) => a - b);
            return sorted[Math.max(0, Math.ceil(sorted.length * 0.95) - 1)];
        }

        function report(name, deltas) {
            verify(deltas.length >= root.frames - 1, name + ": only " + deltas.length + " frames");
            const p = p95(deltas);
            console.info(name + ": p95_ms=" + p + " " + (p <= root.limitMs ? "OK" : "OVER"));
            return p;
        }

        function measure(action) {
            meter.begin(action);
            tryVerify(() => !meter.running, 120000);
        }

        function scrollTheList(name, withMap) {
            FakeControl.startDaemon("disconnected");
            tryCompare(Daemon, "present", true, 3000);
            FakeControl.setServerCount(2900);
            view = createTemporaryObject(appComponent, root, {mapEnabled: withMap});
            verify(view);
            tryVerify(() => Tree.shown(view, "connectionList"), 5000);
            const list = Tree.find(view, "connectionList");
            tryVerify(() => list.count >= 6, 5000);
            // Every country, from the last one up so that the rows above keep their place.
            const countries = list.count - 1;
            for (let i = countries; i >= 1; --i)
                list.model.toggle(i);
            // Then every city, from the last one up.
            tryVerify(() => list.count > countries * 2, 20000);
            for (let i = list.count - 1; i >= 1; --i) {
                if (list.model.data(list.model.index(i, 0), 256) === "city")
                    list.model.toggle(i);
            }
            tryVerify(() => list.count >= 13000, 20000, "rows: " + list.count);
            waitForRendering(view);
            wait(500);
            list.contentY = 0;
            const travel = list.contentHeight - list.height;
            verify(travel > 0);
            const step = travel / root.frames;
            measure(i => { list.contentY = Math.min(travel, (i + 1) * step); });
            report(name, meter.deltas);
        }

        function test_list_scroll() {
            scrollTheList("list-scroll", true);
        }

        // Information: the same without the map behind the list, to tell what the frames cost.
        function test_list_scroll_without_the_map() {
            scrollTheList("list-scroll-no-map", false);
        }

        // Information: a window with one rectangle that changes at each frame. It is the
        // floor of this harness (software OpenGL on a private Xvfb, 1016 x 659), with
        // none of the app's code in it.
        function test_baseline_empty_window() {
            const rect = createTemporaryQmlObject("import QtQuick; Rectangle { anchors.fill: parent; color: 'white' }", root);
            wait(300);
            // The first frame needs a change to draw.
            rect.color = "gray";
            measure(i => { rect.color = i % 2 === 0 ? "white" : "black"; });
            report("baseline-empty-window", meter.deltas);
            rect.destroy();
        }

        function test_map_pan() {
            FakeControl.startDaemon("disconnected");
            tryCompare(Daemon, "present", true, 3000);
            const map = createTemporaryObject(mapComponent, root);
            verify(map);
            waitForRendering(map);
            map.zoomAt(4, map.width / 2, map.height / 2);
            wait(500);
            // Back and forth so that the map does not stop at its edge.
            measure(i => map.moveBy(Math.sin(i / 20) * 12, Math.cos(i / 20) * 6));
            report("map-pan", meter.deltas);
        }

        function test_search() {
            FakeControl.startDaemon("disconnected");
            tryCompare(Daemon, "present", true, 3000);
            FakeControl.setServerCount(2900);
            view = createTemporaryObject(appComponent, root);
            verify(view);
            tryVerify(() => Tree.shown(view, "searchField"), 5000);
            const field = Tree.find(view, "searchField");
            const list = Tree.find(view, "connectionList");
            wait(500);
            const start = Date.now();
            field.text = "a";
            let ms = -1;
            while (Date.now() - start < 10000) {
                wait(1);
                if (list.model.count > 0 && !list.model.searching) {
                    ms = Date.now() - start;
                    break;
                }
            }
            verify(ms >= 0, "the search never ended");
            console.info("search: ms=" + ms);
        }
    }
}
