pragma ComponentBehavior: Bound
import QtQuick
import org.kde.kirigami as Kirigami
import Velia

// A profile's category icon on a rounded square in the profile's color.
Item {
    id: root

    // speed, streaming, protection, privacy, anonymous, terminal, gaming,
    // download, business, shopping, security or browsing.
    property string category
    // blue, purple, green, red, orange or yellow.
    property string color: "blue"
    property int size: 36

    readonly property var icons: ({
        "speed": "speedometer",
        "streaming": "media-playback-start",
        "protection": "security-high",
        "privacy": "view-hidden",
        "anonymous": "user-identity",
        "terminal": "utilities-terminal-symbolic",
        "gaming": "input-gaming",
        "download": "download",
        "business": "view-calendar-tasks",
        "shopping": "view-financial-account-cash",
        "security": "object-locked",
        "browsing": "internet-web-browser-symbolic"
    })

    implicitWidth: size
    implicitHeight: size
    readonly property color fill: {
        switch (root.color) {
        case "purple": return Theme.profilePurple;
        case "green": return Theme.profileGreen;
        case "red": return Theme.profileRed;
        case "orange": return Theme.profileOrange;
        case "yellow": return Theme.profileYellow;
        default: return Theme.profileBlue;
        }
    }
    readonly property color glyph: color === "green" || color === "orange" || color === "yellow"
                                   ? (Theme.dark ? Theme.textInvert : Theme.textNorm) : Theme.textOnPrimary
    Accessible.ignored: true

    // The win-app icons (qrc:/velia/profiles) carry their own colors; terminal has none, so it
    // keeps the Breeze icon on a rounded square.
    readonly property bool drawn: root.category !== "terminal" && root.category in root.icons

    Rectangle {
        anchors.fill: parent
        visible: !root.drawn
        radius: Math.min(Theme.radius, root.size / 4)
        color: root.fill
    }

    Kirigami.Icon {
        anchors.centerIn: parent
        visible: !root.drawn
        width: Math.round(root.size * 0.6)
        height: width
        source: root.icons[root.category] ?? "bookmarks"
        isMask: true
        color: root.glyph
    }

    Image {
        anchors.fill: parent
        visible: root.drawn
        source: root.drawn ? "qrc:/velia/profiles/" + root.category + "-" + root.color + ".svg" : ""
        fillMode: Image.PreserveAspectFit
        sourceSize.width: root.size
        sourceSize.height: root.size
    }
}
