import QtQuick
import org.kde.ki18n
import Velia

// A setting changed while connected needs a new connection to apply (the
// daemon lists its key in PendingSettings): say so and offer "Reconnect".
// Only for those keys; every other change the daemon applies at once.
NoticeBanner {
    id: root

    objectName: "reconnectBanner"

    readonly property bool needed: (Daemon.connectionState === "connected" || Daemon.connectionState === "reconnecting")
                                   && Daemon.pendingSettings.length > 0
    readonly property bool waiting: Daemon.busy.indexOf("Reconnect") >= 0

    visible: needed
    tone: "info"
    text: KI18n.i18n("Reconnect to apply the new settings.")
    actionText: KI18n.i18n("Reconnect")
    actionEnabled: !waiting
    onActionClicked: Daemon.reconnect()
}
