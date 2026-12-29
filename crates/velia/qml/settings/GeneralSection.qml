import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia

ColumnLayout {
    id: root

    objectName: "section-general"
    spacing: Theme.space4

    SettingSwitch {
        objectName: "notificationsSwitch"
        Layout.fillWidth: true
        key: "Notifications"
        title: KI18n.i18n("Notifications")
        description: KI18n.i18n("Tell me when the connection changes or fails.")
    }

    SettingSwitch {
        objectName: "openWifiWarningSwitch"
        Layout.fillWidth: true
        key: "OpenWifiWarning"
        title: KI18n.i18n("Warn me about unsecured Wi-Fi")
        description: KI18n.i18n("Show a notification when you join a Wi-Fi network that has no password.")
    }

    ColumnLayout {
        Layout.fillWidth: true
        spacing: Theme.space2

        Controls.Button {
            id: restore

            objectName: "restoreDefaults"
            // Not while any change of the settings runs (a kill switch
            // call may wait for a password).
            enabled: Daemon.present && !SettingsState.changing
            text: KI18n.i18n("Restore defaults")
            Accessible.name: text
            onClicked: {
                dialog.returnFocusTo = restore;
                dialog.open();
            }
        }
    }

    ResetDialog {
        id: dialog
    }
}
