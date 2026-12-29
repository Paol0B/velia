import QtQuick
import QtQuick.Layouts
import org.kde.ki18n
import Velia

ColumnLayout {
    objectName: "section-vpn-accelerator"
    spacing: Theme.space4

    UpsellNote {
        objectName: "acceleratorUpsell"
        Layout.fillWidth: true
        visible: Daemon.maxTier === 0
        feature: KI18n.i18n("VPN Accelerator")
    }

    SettingSwitch {
        objectName: "vpnAcceleratorSwitch"
        Layout.fillWidth: true
        key: "VpnAccelerator"
        title: KI18n.i18n("VPN Accelerator")
        description: KI18n.i18n("Increases the speed of the connection with technologies that make the VPN faster.")
    }
}
