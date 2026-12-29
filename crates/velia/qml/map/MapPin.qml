pragma ComponentBehavior: Bound
import QtQuick
import org.kde.ki18n
import Velia
import "../components"

// The point of a country on the map: 6 px, whatever the zoom. Decorative
// for the keyboard and for screen readers (the list does the same job).
Item {
    id: root

    property string code
    // The localized country name, for the tooltip.
    property string name
    property bool available: true
    // The connection leaves from this country.
    property bool current: false
    // Where `Location` says the user is.
    property bool home: false

    signal clicked(string code)

    readonly property bool marked: current || home
    readonly property color dotColor: current ? Theme.stateProtected : home ? Theme.stateUnprotected : Theme.mapPin

    // The map scales its content: the dot is drawn at its own size.
    property real dotSize: 6
    // Lets the layout checker skip it: pins sit on the land, over each other.
    property bool layoutCheckIgnore: true

    width: dotSize
    height: dotSize
    z: marked ? 2 : 1
    Accessible.ignored: true

    // The exit: two rings around the dot.
    Repeater {
        model: root.current ? 2 : 0

        delegate: Rectangle {
            required property int index

            anchors.centerIn: parent
            width: root.dotSize + (index + 1) * 8
            height: width
            radius: width / 2
            color: "transparent"
            border.width: 1
            border.color: Qt.alpha(Theme.stateProtected, index === 0 ? 0.5 : 0.25)
        }
    }

    Rectangle {
        anchors.fill: parent
        radius: width / 2
        color: root.dotColor
        opacity: root.available || root.marked ? 1 : 0.5
        border.width: 1
        // A ring of the page color separates the dot from the land.
        border.color: Theme.mainBackground
    }

    // Where the user is.
    Rectangle {
        visible: root.home && !root.current
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.bottom: parent.top
        anchors.bottomMargin: 4
        width: youAreHere.implicitWidth + 12
        height: youAreHere.implicitHeight + 6
        radius: height / 2
        color: Theme.glassFill
        border.width: 1
        border.color: Theme.glassBorder

        Text {
            id: youAreHere

            anchors.centerIn: parent
            text: KI18n.i18n("You are here")
            color: Theme.glassText
            font.family: Theme.fontFamily
            font.pixelSize: 11
        }
    }

    HoverHandler {
        id: hover

        cursorShape: Qt.PointingHandCursor
    }

    TapHandler {
        margin: 6
        onTapped: root.clicked(root.code)
    }

    Loader {
        active: hover.hovered && root.name.length > 0
        sourceComponent: PlainToolTip {
            visible: true
            text: root.name
        }
    }
}
