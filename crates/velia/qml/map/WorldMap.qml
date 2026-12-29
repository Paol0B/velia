pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Shapes
import org.kde.kirigami as Kirigami
import Velia

// The world: the land is one static Shape (CurveRenderer, built once and
// kept by the scene graph), moved and zoomed only by a Scale and a
// Translate of its container. Decorative for the keyboard and for screen
// readers: the list does the same job, and the map never takes focus.
Item {
    id: root

    // What the automatic focus follows.
    property bool loggedIn: Daemon.sessionState === "logged-in"
    property string connectionState: Daemon.connectionState
    property string exitCountry: Daemon.connection.Country ?? ""
    // Where `Location` says the user is; empty while unknown.
    readonly property string homeCode: Daemon.location.Country ?? ""
    // The country chosen by the user (the country panel).
    property string selectedCode: ""
    readonly property bool connected: connectionState === "connected"
    // Bumped when the shapes or the pins may have changed.
    property int shapesRevision: 0

    // 1 shows the whole width or height (the map always covers the view).
    property real zoom: 1
    readonly property real minZoom: 1
    readonly property real maxZoom: 6
    // The point of the map (map units) at the middle of the view.
    property real centerX: MapData.width / 2
    property real centerY: MapData.height / 2

    // Map units to view pixels.
    readonly property real baseScale: width > 0 && height > 0 ? Math.max(width / MapData.width, height / MapData.height) : 1
    readonly property real mapScale: baseScale * zoom
    readonly property real panX: Math.min(0, Math.max(width - MapData.width * mapScale, width / 2 - centerX * mapScale))
    readonly property real panY: Math.min(0, Math.max(height - MapData.height * mapScale, height / 2 - centerY * mapScale))

    // After a gesture the automatic focus waits for the next change of
    // `connectionState`.
    property bool held: false
    readonly property bool shown: visible && Window.window !== null && Window.window.visible
    readonly property alias landShape: land
    readonly property bool animating: focusAnimation.running

    signal countryClicked(string code)
    // A tap on the map that is neither a pin nor a country with a pin.
    signal backgroundClicked

    // The country whose shape is drawn as the exit, only while connected.
    readonly property string exitCode: connected ? exitCountry : ""
    // The home highlight shows while not connected.
    readonly property string homeShown: connected ? "" : homeCode

    function pathFor(code, revision) {
        return code.length > 0 && revision >= 0 ? MapData.countryPath(code) : "";
    }

    // The point of a country's pin; (-1, -1) for none. Reading `revision`
    // makes a binding follow the pins loading.
    function pointOf(code, revision) {
        return code.length > 0 && revision >= 0 ? MapData.pointFor(code) : Qt.point(-1, -1);
    }

    function hasPin(code) {
        for (let i = 0; i < pins.count; ++i) {
            if (pins.data(pins.index(i, 0), 0x0100) === code)
                return true;
        }
        return false;
    }

    // The country centre in the view: the point of its pin, else of its shape.
    function pointOnScreen(code) {
        return viewPoint(MapData.pointFor(code));
    }

    function clamp(value, low, high) {
        return Math.min(high, Math.max(low, value));
    }

    // The place of a point of the map in the view.
    function viewPoint(point) {
        return Qt.point(panX + point.x * mapScale, panY + point.y * mapScale);
    }

    // Keeps `centerX` and `centerY` where the clamped view really is.
    function settle() {
        const x = (width / 2 - panX) / mapScale;
        const y = (height / 2 - panY) / mapScale;
        centerX = x;
        centerY = y;
    }

    function stopAnimation() {
        focusAnimation.stop();
    }

    function userGesture() {
        stopAnimation();
        held = true;
    }

    // Zooms by `factor` keeping the map point under (x, y) of the view.
    function zoomAt(factor, x, y) {
        const next = clamp(zoom * factor, minZoom, maxZoom);
        const scale = baseScale * next;
        const mapX = (x - panX) / mapScale;
        const mapY = (y - panY) / mapScale;
        zoom = next;
        centerX = mapX - (x - width / 2) / scale;
        centerY = mapY - (y - height / 2) / scale;
        settle();
    }

    function moveBy(dx, dy) {
        centerX -= dx / mapScale;
        centerY -= dy / mapScale;
        settle();
    }

    // Goes to the map point (x, y) at `level`, animated while shown.
    function focusOn(x, y, level) {
        const next = clamp(level, minZoom, maxZoom);
        const scale = baseScale * next;
        // The center that keeps the view inside the map.
        const cx = clamp(x, width / 2 / scale, MapData.width - width / 2 / scale);
        const cy = clamp(y, height / 2 / scale, MapData.height - height / 2 / scale);
        stopAnimation();
        if (!shown || Kirigami.Units.longDuration === 0) {
            zoom = next;
            centerX = cx;
            centerY = cy;
            return;
        }
        zoomStep.to = next;
        centerXStep.to = cx;
        centerYStep.to = cy;
        focusAnimation.start();
    }

    function autoFocus() {
        if (width <= 0 || height <= 0)
            return;
        const exit = MapData.pointFor(root.exitCountry);
        const home = MapData.homePoint;
        if (!loggedIn)
            focusOn(MapData.width / 2, MapData.height / 2, minZoom);
        else if (connectionState === "connected" && exit.x >= 0)
            focusOn(exit.x, exit.y, 3);
        else if (connectionState !== "connected" && home.x >= 0)
            focusOn(home.x, home.y, 2);
        else
            focusOn(MapData.width / 2, MapData.height / 2, minZoom);
    }

    clip: true
    // Not a control: no focus, nothing for the screen reader.
    activeFocusOnTab: false
    Accessible.ignored: true

    onConnectionStateChanged: {
        held = false;
        autoFocus();
    }
    onLoggedInChanged: {
        held = false;
        autoFocus();
    }
    onExitCountryChanged: if (!held) autoFocus()
    onVisibleChanged: if (!visible) stopAnimation()
    Component.onCompleted: autoFocus()

    MapPinModel {
        id: pins

        onModelReset: root.shapesRevision++
        onDataChanged: root.shapesRevision++
        onRowsInserted: root.shapesRevision++
    }

    Connections {
        target: MapData

        function onPointsChanged() {
            root.shapesRevision++;
            if (!root.held)
                root.autoFocus();
        }
    }

    ParallelAnimation {
        id: focusAnimation

        objectName: "map-focus-animation"

        NumberAnimation {
            id: zoomStep

            target: root
            property: "zoom"
            duration: Kirigami.Units.longDuration
            easing.type: Easing.InOutQuad
        }

        NumberAnimation {
            id: centerXStep

            target: root
            property: "centerX"
            duration: Kirigami.Units.longDuration
            easing.type: Easing.InOutQuad
        }

        NumberAnimation {
            id: centerYStep

            target: root
            property: "centerY"
            duration: Kirigami.Units.longDuration
            easing.type: Easing.InOutQuad
        }

        onFinished: root.settle()
    }

    Item {
        id: content

        objectName: "map-content"
        width: MapData.width
        height: MapData.height
        transformOrigin: Item.TopLeft
        transform: [
            Scale {
                xScale: root.mapScale
                yScale: root.mapScale
            },
            Translate {
                x: root.panX
                y: root.panY
            }
        ]

        Shape {
            id: land

            objectName: "map-land"
            anchors.fill: parent
            preferredRendererType: Shape.CurveRenderer

            Instantiator {
                model: MapData.land.split("M").filter(r => r.length > 0)
                delegate: ShapePath {
                    id: ring

                    required property string modelData
                    fillColor: Theme.mapLand
                    fillRule: ShapePath.OddEvenFill
                    strokeColor: Theme.mapBorder
                    strokeWidth: 0.6
                    cosmeticStroke: true
                    PathSvg { path: "M" + ring.modelData }
                }
                onObjectAdded: (index, object) => land.data.push(object)
            }
        }

        // The state of the countries: exit (green), home (coral), chosen
        // (lilac), over the land. The glow and the line from home to exit are
        // the first paths of this Shape, so the country shapes draw over them.
        Shape {
            id: highlights

            objectName: "map-highlights"
            anchors.fill: parent
            preferredRendererType: Shape.CurveRenderer

            ShapePath {
                id: glowPath

                readonly property point centre: root.pointOf(root.exitCode, root.shapesRevision)
                readonly property real reach: 120

                objectName: "exitGlow"
                strokeColor: "transparent"
                fillGradient: RadialGradient {
                    centerX: glowPath.centre.x
                    centerY: glowPath.centre.y
                    centerRadius: glowPath.reach
                    focalX: centerX
                    focalY: centerY
                    GradientStop { position: 0; color: glowPath.centre.x >= 0 ? Qt.alpha(Theme.stateProtected, 0.28) : "transparent" }
                    GradientStop { position: 1; color: "transparent" }
                }
                PathAngleArc {
                    centerX: glowPath.centre.x
                    centerY: glowPath.centre.y
                    radiusX: glowPath.reach
                    radiusY: glowPath.reach
                    startAngle: 0
                    sweepAngle: glowPath.centre.x >= 0 ? 360 : 0
                }
            }

            ShapePath {
                id: routePath

                readonly property point from: root.pointOf(root.homeCode, root.shapesRevision)
                readonly property point to: root.pointOf(root.exitCode, root.shapesRevision)
                readonly property bool drawn: from.x >= 0 && to.x >= 0 && root.homeCode !== root.exitCode

                objectName: "routeLine"
                fillColor: "transparent"
                strokeColor: drawn ? Qt.alpha(Theme.stateProtected, 0.8) : "transparent"
                strokeWidth: 1.5
                strokeStyle: ShapePath.DashLine
                dashPattern: [4, 4]
                cosmeticStroke: true
                startX: from.x
                startY: from.y
                PathLine {
                    x: routePath.drawn ? routePath.to.x : routePath.from.x
                    y: routePath.drawn ? routePath.to.y : routePath.from.y
                }
            }

            ShapePath {
                objectName: "exitShape"
                fillColor: root.exitCode.length > 0 ? Qt.alpha(Theme.stateProtected, 0.22) : "transparent"
                strokeColor: root.exitCode.length > 0 ? Qt.alpha(Theme.stateProtected, 0.8) : "transparent"
                strokeWidth: 1
                cosmeticStroke: true
                fillRule: ShapePath.OddEvenFill
                PathSvg { path: root.pathFor(root.exitCode, root.shapesRevision) }
            }

            ShapePath {
                objectName: "homeShape"
                fillColor: root.homeShown.length > 0 ? Qt.alpha(Theme.stateUnprotected, 0.1) : "transparent"
                strokeColor: root.homeShown.length > 0 ? Qt.alpha(Theme.stateUnprotected, 0.45) : "transparent"
                strokeWidth: 1
                cosmeticStroke: true
                fillRule: ShapePath.OddEvenFill
                PathSvg { path: root.pathFor(root.homeShown, root.shapesRevision) }
            }

            ShapePath {
                objectName: "selectedShape"
                fillColor: root.selectedCode.length > 0 ? Qt.alpha(Theme.stateSelected, 0.2) : "transparent"
                strokeColor: root.selectedCode.length > 0 ? Qt.alpha(Theme.stateSelected, 0.85) : "transparent"
                strokeWidth: 1
                cosmeticStroke: true
                fillRule: ShapePath.OddEvenFill
                PathSvg { path: root.pathFor(root.selectedCode, root.shapesRevision) }
            }
        }

        TapHandler {
            id: shapeTap

            // Pins take their own taps (a 6 px margin around the dot).
            function onPin(position) {
                const reach = (3 + 6) / root.mapScale;
                for (let i = 0; i < pins.count; ++i) {
                    const px = pins.data(pins.index(i, 0), 0x0101);
                    const py = pins.data(pins.index(i, 0), 0x0102);
                    if (Math.hypot(px - position.x, py - position.y) <= reach)
                        return true;
                }
                return false;
            }

            onTapped: (eventPoint, button) => {
                const position = eventPoint.position;
                if (onPin(position))
                    return;
                const code = MapData.countryAt(position.x, position.y);
                if (code.length > 0 && root.hasPin(code))
                    root.countryClicked(code);
                else
                    root.backgroundClicked();
            }
        }

        Repeater {
            model: pins

            delegate: MapPin {
                id: pin

                // The roles x and y are also the names of Item properties.
                required property var model

                code: model.code
                name: model.name
                available: model.available
                current: model.current
                home: model.home
                // Drawn at its own size on the scaled content, centered on the point.
                scale: 1 / root.mapScale
                transformOrigin: Item.Center
                x: model.x - dotSize / 2
                y: model.y - dotSize / 2
                onClicked: code => root.countryClicked(code)
            }
        }
    }

    DragHandler {
        target: null
        // One finger or the mouse; two fingers pinch.
        maximumPointCount: 1
        // The panels over the map (the sidebar's resize handle, its buttons) keep their drag:
        // the map takes over only from handlers, such as a pin's tap.
        grabPermissions: PointerHandler.CanTakeOverFromHandlersOfDifferentType | PointerHandler.ApprovesTakeOverByAnything
        property real lastX: 0
        property real lastY: 0

        onActiveChanged: {
            if (active) {
                root.userGesture();
                lastX = 0;
                lastY = 0;
            }
        }
        onTranslationChanged: {
            if (!active)
                return;
            root.moveBy(translation.x - lastX, translation.y - lastY);
            lastX = translation.x;
            lastY = translation.y;
        }
    }

    WheelHandler {
        acceptedDevices: PointerDevice.Mouse | PointerDevice.TouchPad
        onWheel: event => {
            root.userGesture();
            root.zoomAt(Math.pow(1.15, event.angleDelta.y / 120), point.position.x, point.position.y);
        }
    }

    PinchHandler {
        id: pinch

        target: null
        property real startZoom: 1

        onActiveChanged: {
            if (active) {
                root.userGesture();
                startZoom = root.zoom;
            }
        }
        onActiveScaleChanged: {
            if (active)
                root.zoomAt(startZoom * activeScale / root.zoom, centroid.position.x, centroid.position.y);
        }
    }
}
