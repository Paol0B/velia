import QtQuick
import QtQuick.Layouts
import org.kde.ki18n
import Velia

ColumnLayout {
    objectName: "section-startup"
    spacing: Theme.space4

    SettingSwitch {
        objectName: "openWindowAtLoginSwitch"
        Layout.fillWidth: true
        key: "OpenWindowAtLogin"
        title: KI18n.i18n("Open the window when I log in")
        description: KI18n.i18n("Velia's window opens when your desktop session starts.")
    }

    SettingSwitch {
        objectName: "autoConnectSwitch"
        Layout.fillWidth: true
        key: "AutoConnect"
        title: KI18n.i18n("Connect when I log in")
        description: KI18n.i18n("Velia connects once each time your desktop session starts, if you are signed in.")
    }
}
