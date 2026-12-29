import QtQuick
import QtQuick.Layouts
import org.kde.ki18n
import Velia

QuickPanel {
    id: root

    objectName: "splitTunnelingPanel"
    title: KI18n.i18n("Split tunneling")

    UpsellNote {
        objectName: "panelUpsell"
        Layout.fillWidth: true
        visible: Daemon.maxTier === 0
        feature: KI18n.i18n("Split tunneling")
    }

    SplitTunnelingControl {
        Layout.fillWidth: true
    }

    OpenSettingsLink {
        onClicked: {
            root.close();
            Navigation.open("settings", "split-tunneling");
        }
    }
}
