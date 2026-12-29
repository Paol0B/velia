pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia

// Advanced: alternative routing, local networks, custom DNS, NAT type, IPv6.
ColumnLayout {
    id: root

    objectName: "section-advanced"
    spacing: Theme.space4

    readonly property bool killSwitchOn: (Daemon.settings.KillSwitch ?? "off") !== "off"
    readonly property var dns: Daemon.settings.CustomDns ?? []

    function setDns(list: var): void {
        Daemon.setSettings({CustomDns: list});
    }

    SettingSwitch {
        id: alternativeRouting

        objectName: "alternativeRoutingSwitch"
        Layout.fillWidth: true
        key: "AlternativeRouting"
        title: KI18n.i18n("Alternative routing")
        description: KI18n.i18n("Lets Velia reach Proton's servers through other routes when the usual ones are blocked.")
        confirmOff: root.killSwitchOn
        onConfirmationRequested: routingDialog.open()
    }

    SettingSwitch {
        objectName: "allowLanSwitch"
        Layout.fillWidth: true
        key: "AllowLan"
        title: KI18n.i18n("Allow access to local networks")
        description: KI18n.i18n("Keeps your printers, shared folders and other devices at home reachable while the kill switch is blocking the internet.")
    }

    ColumnLayout {
        Layout.fillWidth: true
        spacing: Theme.space2

        Controls.Label {
            Layout.fillWidth: true
            text: KI18n.i18n("Custom DNS servers")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textNorm
            font.pixelSize: Theme.fontBody
        }

        Controls.Label {
            Layout.fillWidth: true
            text: KI18n.i18n("Up to 3 addresses. While they are set, NetShield is off.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textWeak
            font.pixelSize: Theme.fontCaption
        }

        ValueList {
            objectName: "customDns"
            Layout.fillWidth: true
            key: "CustomDns"
            entries: root.dns
            limit: 3
            placeholder: KI18n.i18n("IP address of a DNS server")
            validator: value => Validate.ip(value)
            locked: (SettingsState.statuses.CustomDns ?? "") === "locked"
            onAdded: value => root.setDns(root.dns.concat([value]))
            onRemoved: value => root.setDns(root.dns.filter(entry => entry !== value))
        }
    }

    Controls.Label {
        Layout.fillWidth: true
        Layout.bottomMargin: -Theme.space3
        text: KI18n.i18n("NAT type")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textNorm
        font.pixelSize: Theme.fontBody
    }

    SettingChoice {
        Layout.fillWidth: true
        key: "ModerateNat"
        title: KI18n.i18n("NAT type")
        groupName: "natChoices"
        optionPrefix: "nat-"
        current: Daemon.settings.ModerateNat === true ? "moderate" : "strict"
        convert: value => value === "moderate"
        model: [
            {value: "strict", text: KI18n.i18n("Strict"),
             description: KI18n.i18n("The default: the most secure.")},
            {value: "moderate", text: KI18n.i18n("Moderate"),
             description: KI18n.i18n("Makes some games and apps work better, with less protection.")}
        ]
    }

    SettingSwitch {
        objectName: "ipv6Switch"
        Layout.fillWidth: true
        key: "Ipv6"
        title: KI18n.i18n("IPv6")
        description: KI18n.i18n("Lets IPv6 traffic go through the VPN.")
    }

    OverlayDialog {
        id: routingDialog

        objectName: "alternativeRoutingDialog"
        title: KI18n.i18n("Turn off alternative routing?")
        returnFocusTo: alternativeRouting
        buttons: [
            Controls.Button {
                objectName: "routingConfirm"
                highlighted: true
                text: KI18n.i18n("Turn off")
                Accessible.name: text
                onClicked: {
                    routingDialog.close();
                    alternativeRouting.send(false);
                }
            },
            Controls.Button {
                objectName: "routingCancel"
                text: KI18n.i18n("Cancel")
                Accessible.name: text
                onClicked: routingDialog.close()
            }
        ]

        Controls.Label {
            Layout.fillWidth: true
            text: KI18n.i18n("With the kill switch on, Velia reaches the VPN service only through alternative routing. Sign-in and new certificates will fail.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textNorm
        }
    }
}
