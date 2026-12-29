import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import Velia

// One setting: its title and description on the left, the control (the
// children of the row) on the right, its StatusLine below. Texts wrap; the
// control keeps its own width.
ColumnLayout {
    id: root

    property string title
    property string description
    property string status: "in-effect"
    property string reason
    // The daemon's message for the status line.
    property string message
    // The text of a refused change (the daemon's message in a sentence);
    // it replaces the status while it is set.
    property string error
    readonly property string statusText: statusLine.text
    // The control.
    default property alias content: slot.data

    spacing: Theme.space1

    RowLayout {
        Layout.fillWidth: true
        spacing: Theme.space3

        ColumnLayout {
            Layout.fillWidth: true
            Layout.alignment: Qt.AlignVCenter
            spacing: Theme.space1

            Controls.Label {
                objectName: "settingTitle"
                Layout.fillWidth: true
                text: root.title
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                color: Theme.textNorm
                font.pixelSize: Theme.fontBody
            }

            Controls.Label {
                objectName: "settingDescription"
                Layout.fillWidth: true
                visible: root.description !== ""
                text: root.description
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                color: Theme.textWeak
                font.pixelSize: Theme.fontCaption
            }
        }

        Item {
            id: slot

            Layout.alignment: Qt.AlignVCenter | Qt.AlignRight
            implicitWidth: childrenRect.width
            implicitHeight: childrenRect.height
        }
    }

    StatusLine {
        id: statusLine

        objectName: "statusLine"
        Layout.fillWidth: true
        status: root.error !== "" ? "refused" : root.status
        reason: root.reason
        message: root.error !== "" ? root.error : root.message
    }
}
