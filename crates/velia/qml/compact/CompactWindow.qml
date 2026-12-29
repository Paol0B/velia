import QtQuick
import QtQuick.Controls as Controls
import Velia

// `velia --compact` and the tray icon: a small window that closes with Esc
// and when it loses the focus after it had it.
Controls.ApplicationWindow {
    id: root

    objectName: "compactWindow"

    // The window had the focus once: losing it then closes it.
    property bool hadFocus: false

    signal openMainRequested

    title: "Velia"
    width: 360
    height: 520
    minimumWidth: 360
    maximumWidth: 360
    minimumHeight: 520
    maximumHeight: 520
    color: Theme.backgroundNorm

    onActiveChanged: {
        if (active)
            hadFocus = true;
        else if (hadFocus)
            close();
    }

    CompactView {
        anchors.fill: parent
        onOpenMainRequested: root.openMainRequested()
        onCloseRequested: root.close()
    }
}
