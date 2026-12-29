import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia

// The VPN protocol. A change applies from the next connection: the page
// says so until then (and the banner offers "Reconnect").
ColumnLayout {
    objectName: "section-protocol"

    SettingChoice {
        Layout.fillWidth: true
        key: "Protocol"
        title: KI18n.i18n("Protocol")
        groupName: "protocolChoices"
        optionPrefix: "protocol-"
        current: Daemon.settings.Protocol ?? "smart"
        model: [
            {value: "smart", text: KI18n.i18n("Smart"),
             description: KI18n.i18n("Picks the protocol that works best on your network.")},
            {value: "wireguard", text: KI18n.i18n("WireGuard (UDP)"),
             description: KI18n.i18n("Fast and modern.")},
            {value: "stealth", text: KI18n.i18n("Stealth"), enabled: Daemon.stealthAvailable,
             description: Daemon.stealthAvailable ? KI18n.i18n("Hides that you use a VPN, for networks that block it.")
                                                  : KI18n.i18n("Stealth is not installed on this computer.")}
        ]
    }

    // How to install Proton's plugin, for the running distribution.
    ColumnLayout {
        id: stealthHint

        readonly property string family: Platform.distroFamily()
        readonly property string command: Platform.stealthInstallCommand()

        objectName: "stealthInstallHint"
        Layout.fillWidth: true
        Layout.topMargin: Theme.space3
        visible: !Daemon.stealthAvailable
        spacing: Theme.space2

        Controls.Label {
            objectName: "stealthInstallText"
            Layout.fillWidth: true
            text: {
                switch (stealthHint.family) {
                case "fedora-atomic":
                    return KI18n.i18n("To use Stealth, add Proton's repository as Proton's guide for Fedora says, with rpm-ostree install in place of dnf install. Then run this command and restart the computer:");
                case "fedora":
                case "debian":
                    return KI18n.i18n("To use Stealth, add Proton's repository as Proton's guide says. Then run this command and restart the computer:");
                case "arch":
                    return KI18n.i18n("To use Stealth, run this command and restart the computer:");
                default:
                    return KI18n.i18n("To use Stealth, install Proton's package python3-proton-vpn-api-core, which contains the protun plugin. Proton's guide explains how. Then restart the computer.");
                }
            }
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textWeak
        }

        RowLayout {
            Layout.fillWidth: true
            visible: stealthHint.command !== ""
            spacing: Theme.space3

            Controls.TextField {
                objectName: "stealthInstallCommand"
                Layout.fillWidth: true
                text: stealthHint.command
                readOnly: true
                selectByMouse: true
                font.family: "monospace"
                Accessible.name: KI18n.i18n("Command that installs Stealth")
            }

            Controls.Button {
                objectName: "copyStealthCommand"
                text: KI18n.i18n("Copy command")
                Accessible.name: text
                onClicked: Platform.copyText(stealthHint.command)
            }
        }

        Controls.Button {
            objectName: "stealthGuide"
            text: KI18n.i18n("Open Proton's guide")
            Accessible.name: text
            Accessible.description: KI18n.i18n("Opens Proton's installation guide in the browser")
            onClicked: Qt.openUrlExternally(Platform.protonGuideUrl())
        }
    }
}
