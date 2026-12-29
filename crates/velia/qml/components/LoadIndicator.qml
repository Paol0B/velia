pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia
import "../logic/Format.js" as Format

// A server's load: a bar and the percentage, green up to 75 %, orange up to 90 %, red above.
RowLayout {
    id: root

    objectName: "load"

    property int load: 0
    // Only the percentage, in the color of the level: for a narrow row.
    property bool compact: false

    readonly property int percent: Math.max(0, Math.min(100, load))
    readonly property string level: Format.loadLevel(percent)
    readonly property color levelColor: level === "low" ? Theme.successText : level === "medium" ? Theme.warningText : Theme.dangerText

    spacing: Theme.space2
    Accessible.role: Accessible.ProgressBar
    Accessible.name: KI18n.i18n("Server load")
    Accessible.description: KI18n.i18n("%1%", percent)

    Rectangle {
        visible: !root.compact
        Layout.preferredWidth: Kirigami.Units.gridUnit * 3
        Layout.preferredHeight: Kirigami.Units.smallSpacing
        radius: height / 2
        color: Theme.backgroundStrong

        Rectangle {
            width: Math.max(parent.height, parent.width * root.percent / 100)
            height: parent.height
            radius: height / 2
            color: root.levelColor
        }
    }

    Controls.Label {
        Layout.minimumWidth: root.compact ? 0 : Kirigami.Units.gridUnit * 2
        horizontalAlignment: Text.AlignRight
        text: KI18n.i18n("%1%", root.percent)
        color: root.levelColor
        font.pixelSize: Theme.fontCaption
        font.weight: Font.DemiBold
    }
}
