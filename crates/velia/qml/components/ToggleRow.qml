import QtQuick
import QtQuick.Controls as Controls
import Velia

// A setting with a switch. The switch shows `checked` (the daemon's value)
// and never flips by itself: a click asks with toggled(wanted) and waits for
// `checked` to change. While `busy`, it is off and a spinner turns.
SettingRow {
    id: root

    property bool checked
    property bool busy: false

    signal toggled(bool wanted)

    Row {
        spacing: Theme.space2

        Controls.BusyIndicator {
            objectName: "busy"
            anchors.verticalCenter: parent.verticalCenter
            width: Theme.space6
            height: width
            visible: root.busy
            running: root.busy
            Accessible.ignored: true
        }

        Controls.Switch {
            id: toggle

            objectName: "toggle"
            anchors.verticalCenter: parent.verticalCenter
            enabled: !root.busy
            checked: root.checked
            Accessible.name: root.title
            Accessible.description: root.statusText === "" ? root.description
                                    : root.description === "" ? root.statusText : root.description + ". " + root.statusText
            onToggled: {
                const wanted = checked;
                checked = Qt.binding(() => root.checked);
                root.toggled(wanted);
            }
        }
    }
}
