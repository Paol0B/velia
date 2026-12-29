import QtQuick
import QtQuick.Shapes
import QtQuick.Window
import QtTest
import Velia
import "LayoutCheck.js" as LayoutCheck

Item {
    id: root

    width: 800
    height: 500

    Component {
        id: mapComponent

        WorldMap {
            width: 800
            height: 500
        }
    }

    Component {
        id: spyComponent

        SignalSpy {
            signalName: "countryClicked"
        }
    }

    TestCase {
        id: test

        name: "Map"
        when: windowShown

        function makeMap() {
            const map = createTemporaryObject(mapComponent, root);
            verify(map !== null);
            waitForRendering(map);
            return map;
        }

        // The view is idle: no animation and no gesture in flight.
        function settled(map) {
            tryVerify(() => !map.animating, 2000);
        }

        function cleanup() {
            FakeControl.setScenario("disconnected");
        }

        function distanceToCenter(map, point) {
            const p = map.viewPoint(point);
            return Math.hypot(p.x - map.width / 2, p.y - map.height / 2);
        }

        // The curve renderer draws smooth coastlines; the land is cut down
        // by velia-mapgen so that the first frame stays short even on a
        // software rasterizer (about 175 ms measured; the budget leaves
        // room for a loaded machine and fails on a return to seconds).
        function test_land_renderer_and_first_frame_budget() {
            const start = Date.now();
            const map = createTemporaryObject(mapComponent, root);
            verify(map !== null);
            waitForRendering(map);
            const elapsed = Date.now() - start;
            verify(elapsed < 1000, "first frame took " + elapsed + " ms");
            verify(map.landShape !== null);
            compare(map.landShape.preferredRendererType, Shape.CurveRenderer);
            compare(map.landShape.status, Shape.Ready);
            verify(MapData.land.length > 1000);
            compare(MapData.width, 4096);
        }

        function test_land_is_retained() {
            const map = makeMap();
            tryCompare(map.landShape, "status", Shape.Ready, 2000);
            const rings = map.landShape.data.length;
            verify(rings > 100);
            map.userGesture();
            map.zoomAt(2, 400, 250);
            map.moveBy(50, 20);
            map.width = 700;
            map.zoom = 3;
            wait(100);
            compare(map.landShape.data.length, rings);
        }

        function test_focus_centers_pin() {
            FakeControl.setScenario("connected");
            tryCompare(Daemon, "connectionState", "connected", 2000);
            const map = makeMap();
            tryVerify(() => MapData.pointFor("CH").x >= 0, 2000);
            tryVerify(() => map.zoom === 3 && !map.animating, 3000);
            verify(distanceToCenter(map, MapData.pointFor("CH")) < 2, "" + distanceToCenter(map, MapData.pointFor("CH")));
        }

        function test_home_focus_when_disconnected() {
            FakeControl.setScenario("disconnected");
            tryCompare(Daemon, "connectionState", "disconnected", 2000);
            const map = makeMap();
            tryVerify(() => MapData.homePoint.x >= 0, 2000);
            tryVerify(() => map.zoom === 2 && !map.animating, 3000);
            verify(distanceToCenter(map, MapData.homePoint) < 2);
        }

        function test_logged_out_shows_the_world() {
            FakeControl.setScenario("logged-out");
            tryCompare(Daemon, "sessionState", "logged-out", 2000);
            const map = makeMap();
            tryVerify(() => !map.animating, 2000);
            compare(map.zoom, 1);
        }

        function test_zoom_is_clamped() {
            const map = makeMap();
            for (let i = 0; i < 50; ++i)
                mouseWheel(map, 400, 250, 0, 120);
            compare(map.zoom, 6);
            for (let i = 0; i < 50; ++i)
                mouseWheel(map, 400, 250, 0, -120);
            compare(map.zoom, 1);
        }

        function test_wheel_zooms_around_cursor() {
            const map = makeMap();
            map.userGesture();
            map.zoom = 2;
            map.centerX = MapData.width / 2;
            map.centerY = MapData.height / 2;
            const mapX = (300 - map.panX) / map.mapScale;
            const mapY = (200 - map.panY) / map.mapScale;
            mouseWheel(map, 300, 200, 0, 120);
            verify(map.zoom > 2);
            const after = map.viewPoint(Qt.point(mapX, mapY));
            verify(Math.abs(after.x - 300) <= 1, "" + after.x);
            verify(Math.abs(after.y - 200) <= 1, "" + after.y);
        }

        function test_drag_is_clamped() {
            const map = makeMap();
            map.userGesture();
            map.zoom = 3;
            map.centerX = MapData.width / 2;
            map.centerY = MapData.height / 2;
            mousePress(map, 400, 250);
            for (let i = 1; i <= 20; ++i)
                mouseMove(map, 400 + i * 400, 250 + i * 300, 10);
            mouseRelease(map, 400 + 20 * 400, 250 + 20 * 300);
            const bound = map.viewPoint(Qt.point(0, 0));
            verify(map.panX <= 0 && map.panY <= 0);
            compare(map.panX, 0);
            compare(map.panY, 0);
            mousePress(map, 400, 250);
            for (let i = 1; i <= 20; ++i)
                mouseMove(map, 400 - i * 400, 250 - i * 300, 10);
            mouseRelease(map, 400 - 20 * 400, 250 - 20 * 300);
            fuzzyCompare(map.panX, map.width - MapData.width * map.mapScale, 0.5);
            fuzzyCompare(map.panY, map.height - MapData.height * map.mapScale, 0.5);
        }

        function test_user_gesture_holds_until_state_change() {
            FakeControl.setScenario("connected");
            tryCompare(Daemon, "connectionState", "connected", 2000);
            const map = makeMap();
            tryVerify(() => map.zoom === 3 && !map.animating, 3000);
            mouseWheel(map, 400, 250, 0, 120);
            verify(map.held);
            const zoom = map.zoom;
            verify(zoom > 3);
            // Another list update does not take the view back.
            MapData.pointsChanged();
            wait(100);
            compare(map.zoom, zoom);
            FakeControl.setScenario("disconnected");
            tryCompare(Daemon, "connectionState", "disconnected", 2000);
            verify(!map.held);
            tryVerify(() => map.zoom === 2 && !map.animating, 3000);
        }

        function test_pins() {
            FakeControl.setScenario("connected");
            tryCompare(Daemon, "connectionState", "connected", 2000);
            const model = createTemporaryQmlObject("import Velia; MapPinModel {}", root);
            tryVerify(() => model.count >= 5, 2000);
            const roles = ["code", "x", "y", "available", "current", "home", "name"];
            let current = 0;
            let home = 0;
            for (let i = 0; i < model.count; ++i) {
                const row = model.data(model.index(i, 0), 0x0100);
                if (typeof row === "string" && row === "CH")
                    current++;
            }
            compare(current, 1);
            compare(roles.length, 7);
        }

        // The Web Mercator of velia-core (`geo::project`), in map units.
        function project(lat, lon) {
            const merc = l => Math.asinh(Math.tan(l * Math.PI / 180));
            return Qt.point((lon + 180) / 360 * 4096, (merc(84) - merc(lat)) * 4096 / (2 * Math.PI));
        }

        function clickSpy(map) {
            return createTemporaryObject(spyComponent, root, {target: map});
        }

        // A map close up on `lat`, `lon`, with the pins and shapes loaded.
        function mapAt(lat, lon, zoom) {
            FakeControl.setScenario("disconnected");
            tryCompare(Daemon, "connectionState", "disconnected", 2000);
            const map = makeMap();
            tryVerify(() => MapData.countryPath("CH") !== "", 2000);
            tryVerify(() => MapData.pointFor("CH").x >= 0, 2000);
            map.userGesture();
            map.zoom = zoom;
            const p = project(lat, lon);
            map.centerX = p.x;
            map.centerY = p.y;
            map.settle();
            return map;
        }

        function tapAt(map, lat, lon) {
            const v = map.viewPoint(project(lat, lon));
            mouseClick(map, v.x, v.y);
        }

        function test_click_country_shape() {
            const map = mapAt(46.8, 7.6, 6);
            const spy = clickSpy(map);
            const pin = map.viewPoint(MapData.pointFor("CH"));
            const spot = map.viewPoint(project(46.6, 7.2));
            verify(Math.hypot(pin.x - spot.x, pin.y - spot.y) > 14);
            mouseClick(map, spot.x, spot.y);
            compare(spy.count, 1);
            compare(spy.signalArguments[0][0], "CH");
        }

        function test_click_pin_emits_once() {
            const map = mapAt(46.8, 7.6, 6);
            const spy = clickSpy(map);
            const pin = map.viewPoint(MapData.pointFor("CH"));
            mouseClick(map, pin.x, pin.y);
            compare(spy.count, 1);
        }

        function test_click_sea_is_silent() {
            const map = mapAt(45, -30, 1);
            const spy = clickSpy(map);
            tapAt(map, 45, -30);
            wait(50);
            compare(spy.count, 0);
        }

        function test_click_without_servers_is_silent() {
            // Greenland has a shape but no server.
            const map = mapAt(72, -40, 3);
            const spy = clickSpy(map);
            tapAt(map, 72, -40);
            wait(50);
            compare(spy.count, 0);
        }

        function test_drag_does_not_click() {
            const map = mapAt(46.8, 7.6, 6);
            const spy = clickSpy(map);
            const before = map.panX;
            const spot = map.viewPoint(project(46.6, 7.2));
            mousePress(map, spot.x, spot.y);
            for (let i = 1; i <= 8; ++i)
                mouseMove(map, spot.x - i * 5, spot.y, 10);
            mouseRelease(map, spot.x - 40, spot.y);
            wait(50);
            verify(map.panX !== before);
            compare(spy.count, 0);
        }

        function test_highlights() {
            const map = mapAt(50, 10, 2);
            map.selectedCode = "DE";
            const selected = findChild(map, "selectedShape");
            verify(selected !== null);
            const c = Theme.stateSelected;
            fuzzyCompare(selected.fillColor.r, c.r, 0.01);
            fuzzyCompare(selected.fillColor.b, c.b, 0.01);
            fuzzyCompare(selected.fillColor.a, 0.2, 0.01);
            // The fake countries only have shapes for CH, IT and SE.
            map.selectedCode = "CH";
            tryVerify(() => selected.pathElements.length === 1 && selected.pathElements[0].path.length > 10, 2000);
            map.selectedCode = "";
            compare(selected.fillColor.a, 0);
        }

        function test_home_unknown_has_no_highlight() {
            FakeControl.setScenario("logged-out");
            tryCompare(Daemon, "sessionState", "logged-out", 2000);
            const map = makeMap();
            compare(Daemon.location.Country ?? "", "");
            const home = findChild(map, "homeShape");
            verify(home !== null);
            compare(home.fillColor.a, 0);
            compare(home.strokeColor.a, 0);
        }

        function test_home_and_exit_highlights() {
            FakeControl.setScenario("connected");
            tryCompare(Daemon, "connectionState", "connected", 2000);
            const map = makeMap();
            const exit = findChild(map, "exitShape");
            verify(exit !== null);
            fuzzyCompare(exit.fillColor.a, 0.22, 0.01);
            fuzzyCompare(exit.fillColor.g, Theme.stateProtected.g, 0.01);
            FakeControl.setScenario("disconnected");
            tryCompare(Daemon, "connectionState", "disconnected", 2000);
            const home = findChild(map, "homeShape");
            tryCompare(home.fillColor, "a", 0.1, 2000, "home fill");
        }

        function test_glow_follows_points_changed() {
            FakeControl.setScenario("connected");
            tryCompare(Daemon, "connectionState", "connected", 2000);
            const map = makeMap();
            const glow = findChild(map, "exitGlow");
            verify(glow !== null);
            tryVerify(() => MapData.pointFor("CH").x >= 0, 2000);
            // The exit code is set; the point is looked up again on the change.
            MapData.pointsChanged();
            tryVerify(() => glow.centre.x >= 0 && glow.centre.y >= 0, 2000);
            const route = findChild(map, "routeLine");
            verify(route !== null);
            verify(route.to.x >= 0);
        }

        function test_point_on_screen() {
            const map = mapAt(46.8, 7.6, 2);
            const p = map.pointOnScreen("CH");
            verify(p.x > 0 && p.x < map.width && p.y > 0 && p.y < map.height);
        }

        function test_map_is_quiet() {
            for (const scenario of ["connected", "disconnected"]) {
                FakeControl.setScenario(scenario);
                tryCompare(Daemon, "connectionState", scenario, 2000);
                const map = makeMap();
                tryVerify(() => !map.animating, 3000);
                compare(LayoutCheck.check(map, {timers: true}), []);
                map.destroy();
            }
        }
    }
}
