import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia

// A feature the free plan does not include, with a way to upgrade.
Rectangle {
    id: root

    // The feature's name, as the page shows it.
    property string feature

    implicitWidth: layout.implicitWidth + Theme.space3 * 2
    implicitHeight: layout.implicitHeight + Theme.space3 * 2
    radius: Theme.radius
    color: Qt.alpha(Theme.accent, Theme.dark ? 0.16 : 0.1)
    border.width: 1
    border.color: Qt.alpha(Theme.accent, 0.6)

    RowLayout {
        id: layout

        anchors.fill: parent
        anchors.margins: Theme.space3
        spacing: Theme.space3

        Controls.Label {
            objectName: "upsellText"
            Layout.fillWidth: true
            text: KI18n.i18n("%1 is included in the paid plans of Proton VPN.", root.feature)
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textNorm
        }

        Controls.Button {
            objectName: "upgradeButton"
            text: KI18n.i18n("Upgrade")
            Accessible.name: text
            Accessible.description: KI18n.i18n("Opens the plans of Proton VPN in the browser")
            onClicked: Qt.openUrlExternally("https://protonvpn.com/pricing")
        }
    }
}
