pragma ComponentBehavior: Bound
import QtQuick
import org.kde.ki18n
import Velia
import "../logic/Flags.js" as Flags

// The flag of a country (3:2), or two for Secure Core: the exit flag with the
// entry flag in front. An unknown code shows the globe.
Item {
    id: root

    property string code
    property string entryCode
    // The width of the flag; the height is two thirds of it.
    property int size: 54

    readonly property bool known: Flags.has(code)
    readonly property bool secureCore: entryCode !== "" && entryCode.toLowerCase() !== code.toLowerCase()

    implicitWidth: size
    implicitHeight: Math.round(size * 2 / 3)
    Accessible.role: Accessible.Graphic
    Accessible.name: known ? code.toUpperCase() : KI18n.i18n("Unknown country")

    component Flag: Item {
        id: flag

        property string flagCode

        Image {
            anchors.fill: parent
            visible: Flags.has(flag.flagCode)
            source: Flags.has(flag.flagCode) ? "qrc:/velia/flags/" + flag.flagCode.toLowerCase() + ".svg" : ""
            sourceSize.width: flag.width * Screen.devicePixelRatio
            sourceSize.height: flag.height * Screen.devicePixelRatio
            fillMode: Image.PreserveAspectFit
            asynchronous: true
        }

        VeliaIcon {
            anchors.centerIn: parent
            width: Math.min(flag.height, flag.width)
            height: width
            visible: !Flags.has(flag.flagCode)
            name: "globe"
            color: Theme.textWeak
        }

        // A hairline keeps white flags visible on a light page.
        Rectangle {
            anchors.fill: parent
            radius: Math.max(1, Math.round(flag.height / 12))
            color: "transparent"
            border.width: 1
            border.color: Theme.borderNorm
        }
    }

    Flag {
        width: root.secureCore ? Math.round(root.width * 0.72) : root.width
        height: Math.round(width * 2 / 3)
        flagCode: root.code
    }

    Rectangle {
        visible: root.secureCore
        anchors.right: parent.right
        anchors.bottom: parent.bottom
        width: Math.round(root.width * 0.56) + 2 * border.width
        height: Math.round(root.width * 0.56 * 2 / 3) + 2 * border.width
        radius: Math.max(1, Math.round(height / 10))
        color: Theme.backgroundWeak
        border.width: 2
        border.color: Theme.backgroundWeak

        Flag {
            anchors.centerIn: parent
            width: Math.round(root.width * 0.56)
            height: Math.round(width * 2 / 3)
            flagCode: root.entryCode
        }
    }
}
