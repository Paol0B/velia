import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia

// Port forwarding: the switch and, while connected with it on, the port the
// server gave (the port to give to a torrent client). One control for the
// quick panel and the settings.
ColumnLayout {
    id: root

    objectName: "portForwardingControl"

    readonly property bool online: Daemon.connectionState === "connected"
    // 0 until the server gave one.
    readonly property int port: online && Daemon.settings.PortForwarding === true ? (Daemon.connection.ForwardedPort ?? 0) : 0

    spacing: Theme.space3

    SettingSwitch {
        objectName: "portForwardingSwitch"
        Layout.fillWidth: true
        key: "PortForwarding"
        title: KI18n.i18n("Port forwarding")
        description: KI18n.i18n("Lets other computers reach a port on this one through the VPN, for peer-to-peer apps.")
    }

    RowLayout {
        objectName: "portRow"
        Layout.fillWidth: true
        visible: root.port > 0
        spacing: Theme.space3

        Controls.Label {
            objectName: "activePort"
            Layout.fillWidth: true
            text: KI18n.i18n("Active port: %1", String(root.port))
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textNorm
        }

        Controls.Button {
            objectName: "copyPort"
            text: KI18n.i18n("Copy port number")
            Accessible.name: text
            onClicked: Platform.copyText(String(root.port))
        }
    }

    Controls.Label {
        objectName: "portWaiting"
        Layout.fillWidth: true
        visible: root.online && Daemon.settings.PortForwarding === true && root.port === 0
        text: KI18n.i18n("This server has not given a port yet.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textWeak
        font.pixelSize: Theme.fontCaption
    }
}
