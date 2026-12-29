import QtQuick
import QtQuick.Effects
import org.kde.kirigami as Kirigami
import Velia

// A dark glass panel: `glassFill` over the blurred part of `source` (the map) behind it, a 1 px border, a
// highlight line on top and a soft shadow. Without `source` it is only the fill. The colors of Kirigami inside
// are the glass tokens, so the controls stay dark in the light KDE theme too.
Item {
    id: root

    property real radius: 20
    property Item source: null
    default property alias content: contentItem.data

    Kirigami.Theme.inherit: false
    Kirigami.Theme.colorSet: Kirigami.Theme.Window
    Kirigami.Theme.textColor: Theme.glassText
    Kirigami.Theme.disabledTextColor: Theme.glassTextWeak
    Kirigami.Theme.highlightColor: Theme.stateSelected
    Kirigami.Theme.hoverColor: Theme.stateSelected
    Kirigami.Theme.focusColor: Theme.stateSelected
    Kirigami.Theme.backgroundColor: Theme.mainBackground
    Kirigami.Theme.alternateBackgroundColor: Theme.mainBackground

    Rectangle {
        id: shadowShape

        anchors.fill: parent
        radius: root.radius
        color: Theme.mainBackground
        visible: false
        layer.enabled: true
    }

    MultiEffect {
        anchors.fill: shadowShape
        source: shadowShape
        shadowEnabled: true
        shadowBlur: 1.0
        shadowVerticalOffset: 12
        shadowColor: Qt.rgba(0, 0, 0, 0.5)
    }

    // The region of `source` under the panel; kept current when the panel or an ancestor moves.
    function syncRegion() {
        if (!root.source)
            return;
        const r = root.mapToItem(root.source, 0, 0, root.width, root.height);
        if (r.x !== behind.sourceRect.x || r.y !== behind.sourceRect.y || r.width !== behind.sourceRect.width || r.height !== behind.sourceRect.height)
            behind.sourceRect = Qt.rect(r.x, r.y, r.width, r.height);
    }

    onSourceChanged: syncRegion()
    onXChanged: syncRegion()
    onYChanged: syncRegion()
    onWidthChanged: syncRegion()
    onHeightChanged: syncRegion()
    Component.onCompleted: syncRegion()

    Connections {
        target: root.Window.window
        enabled: root.source !== null

        function onAfterAnimating() {
            root.syncRegion();
        }
    }

    ShaderEffectSource {
        id: behind

        objectName: "behind"

        anchors.fill: parent
        visible: false
        live: true
        sourceItem: root.source
        sourceRect: Qt.rect(0, 0, 0, 0)
    }

    MultiEffect {
        objectName: "blur"
        anchors.fill: parent
        source: behind
        visible: root.source !== null
        blurEnabled: true
        blur: 1.0
        blurMax: 48
        saturation: 0.3
        maskEnabled: true
        maskSource: clip
    }

    Rectangle {
        id: clip

        anchors.fill: parent
        radius: root.radius
        visible: false
        layer.enabled: true
    }

    Rectangle {
        anchors.fill: parent
        radius: root.radius
        color: Theme.glassFill
        border.width: 1
        border.color: Theme.glassBorder
    }

    Rectangle {
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.leftMargin: root.radius
        anchors.rightMargin: root.radius
        anchors.topMargin: 1
        height: 1
        color: Theme.glassHighlight
    }

    // The panel takes the mouse: nothing under it (the map) sees a click, a hover or the wheel.
    MouseArea {
        anchors.fill: parent
        acceptedButtons: Qt.AllButtons
        hoverEnabled: true
        onWheel: wheel => wheel.accepted = true
    }

    Item {
        id: contentItem

        anchors.fill: parent
    }
}
