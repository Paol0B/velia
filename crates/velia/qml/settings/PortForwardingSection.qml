import QtQuick
import QtQuick.Layouts
import org.kde.ki18n
import Velia

// Port forwarding: the control of the quick panel and the notification when
// the port changes.
ColumnLayout {
    objectName: "section-port-forwarding"
    spacing: Theme.space4

    UpsellNote {
        objectName: "portForwardingUpsell"
        Layout.fillWidth: true
        visible: Daemon.maxTier === 0
        feature: KI18n.i18n("Port forwarding")
    }

    PortForwardingControl {
        Layout.fillWidth: true
    }

    SettingSwitch {
        objectName: "portNotificationsSwitch"
        Layout.fillWidth: true
        key: "PortNotifications"
        title: KI18n.i18n("Notify me when the port changes")
    }
}
