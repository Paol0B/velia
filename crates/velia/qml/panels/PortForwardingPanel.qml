import QtQuick
import QtQuick.Layouts
import org.kde.ki18n
import Velia

QuickPanel {
    id: root

    objectName: "portForwardingPanel"
    title: KI18n.i18n("Port forwarding")

    UpsellNote {
        objectName: "panelUpsell"
        Layout.fillWidth: true
        visible: Daemon.maxTier === 0
        feature: KI18n.i18n("Port forwarding")
    }

    PortForwardingControl {
        Layout.fillWidth: true
    }

    OpenSettingsLink {
        onClicked: {
            root.close();
            Navigation.open("settings", "port-forwarding");
        }
    }
}
