pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import Velia

// A notice above a page, with an optional action button. Drawn like
// Kirigami.InlineMessage, but built here because the buttons of an
// InlineMessage have no Accessible.name.
Rectangle {
    id: root

    // "info", "positive", "warning" or "danger".
    property string tone: "info"
    property string text
    property string actionText
    // False while the action runs: the button waits.
    property bool actionEnabled: true

    signal actionClicked

    // On a dark surface (the glass) the tones of the dark theme, whatever the theme of the desktop.
    readonly property bool darkSurface: Kirigami.Theme.backgroundColor.hslLightness < 0.5
    readonly property color toneColor: {
        switch (tone) {
        case "positive": return Theme.successText;
        case "warning": return darkSurface ? Theme.glassWarning : Theme.warningText;
        case "danger": return darkSurface ? Theme.glassDanger : Theme.dangerText;
        default: return Theme.accent;
        }
    }

    implicitWidth: Kirigami.Units.gridUnit * 20
    implicitHeight: layout.implicitHeight + Theme.space3 * 2
    radius: Theme.radius
    color: Qt.alpha(toneColor, darkSurface ? 0.16 : 0.1)
    border.width: 1
    border.color: Qt.alpha(toneColor, 0.6)
    Accessible.role: Accessible.AlertMessage
    Accessible.name: text

    ColumnLayout {
        id: layout

        anchors.fill: parent
        anchors.margins: Theme.space3
        spacing: Theme.space2

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.space3

            VeliaIcon {
                Layout.alignment: Qt.AlignTop
                Layout.preferredWidth: Kirigami.Units.iconSizes.smallMedium
                Layout.preferredHeight: Kirigami.Units.iconSizes.smallMedium
                name: root.tone === "danger" ? "error" : root.tone === "warning" ? "warning" : "info"
                color: root.toneColor
            }

            Controls.Label {
                objectName: "text"
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                text: root.text
                textFormat: Text.PlainText
                color: Kirigami.Theme.textColor
                font.pixelSize: Theme.fontBody
            }
        }

        Controls.Button {
            objectName: "action"
            Layout.alignment: Qt.AlignRight
            visible: root.actionText !== ""
            enabled: root.actionEnabled
            text: root.actionText
            Accessible.name: text
            onClicked: root.actionClicked()
        }
    }
}
