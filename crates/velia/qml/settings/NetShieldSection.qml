import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia

// NetShield: the control of the quick panel, and the note about custom DNS.
ColumnLayout {
    objectName: "section-netshield"
    spacing: Theme.space3

    UpsellNote {
        objectName: "netShieldUpsell"
        Layout.fillWidth: true
        visible: Daemon.maxTier === 0
        feature: KI18n.i18n("NetShield")
    }

    NetShieldControl {
        Layout.fillWidth: true
    }

    Controls.Label {
        objectName: "netShieldDnsNote"
        Layout.fillWidth: true
        visible: Effective.netShieldOffByDns
        text: KI18n.i18n("NetShield is off while custom DNS servers are set.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.warningText
    }
}
