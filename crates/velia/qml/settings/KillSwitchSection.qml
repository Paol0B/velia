import QtQuick
import QtQuick.Layouts
import Velia

// The kill switch: the control the quick panel shows too.
ColumnLayout {
    objectName: "section-kill-switch"

    KillSwitchControl {
        Layout.fillWidth: true
    }
}
