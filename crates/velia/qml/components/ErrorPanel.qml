pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia
import "../logic/ErrorCatalog.js" as ErrorCatalog

// A failure of the daemon: the catalog's title, the daemon's message under
// it, the button of the action and "Dismiss".
Rectangle {
    id: root

    // The daemon's LastErrorCode and LastErrorMessage.
    property string code
    property string message

    readonly property var info: ErrorCatalog.describe(code, message)
    // On a dark surface (the glass) the tones of the dark theme, whatever the theme of the desktop.
    readonly property bool darkSurface: Kirigami.Theme.backgroundColor.hslLightness < 0.5
    readonly property color tone: info.kind === "notice" ? (darkSurface ? Theme.glassWarning : Theme.warningText) : (darkSurface ? Theme.glassDanger : Theme.dangerText)

    signal actionClicked(string action)
    signal dismissed

    implicitWidth: Kirigami.Units.gridUnit * 20
    implicitHeight: layout.implicitHeight + Theme.space4 * 2
    radius: Theme.radius
    color: Qt.alpha(tone, Theme.dark ? 0.14 : 0.08)
    border.width: 1
    border.color: Qt.alpha(tone, 0.6)
    Accessible.role: Accessible.AlertMessage
    Accessible.name: info.title
    Accessible.description: info.message

    RowLayout {
        id: layout

        anchors.fill: parent
        anchors.margins: Theme.space4
        spacing: Theme.space3

        VeliaIcon {
            Layout.alignment: Qt.AlignTop
            Layout.preferredWidth: Kirigami.Units.iconSizes.smallMedium
            Layout.preferredHeight: Kirigami.Units.iconSizes.smallMedium
            name: root.info.kind === "notice" ? "info" : "error"
            color: root.tone
        }

        ColumnLayout {
            Layout.fillWidth: true
            spacing: Theme.space2

            Controls.Label {
                objectName: "title"
                Layout.fillWidth: true
                wrapMode: Text.WordWrap
                text: root.info.title
                textFormat: Text.PlainText
                color: Kirigami.Theme.textColor
                font.pixelSize: Theme.fontBodyMedium
                font.weight: Font.DemiBold
            }

            Controls.Label {
                objectName: "message"
                Layout.fillWidth: true
                visible: text !== ""
                wrapMode: Text.Wrap
                text: root.info.message
                textFormat: Text.PlainText
                color: Qt.alpha(Kirigami.Theme.textColor, 0.7)
                font.pixelSize: Theme.fontBody
            }

            Flow {
                Layout.fillWidth: true
                Layout.topMargin: Theme.space1
                spacing: Theme.space2

                Controls.Button {
                    objectName: "action"
                    visible: root.info.action !== "none"
                    highlighted: true
                    text: ErrorCatalog.actionLabel(root.info.action)
                    Accessible.name: text
                    onClicked: root.actionClicked(root.info.action)
                }

                Controls.Button {
                    objectName: "dismiss"
                    flat: true
                    text: KI18n.i18n("Dismiss")
                    Accessible.name: text
                    onClicked: root.dismissed()
                }
            }
        }
    }
}
