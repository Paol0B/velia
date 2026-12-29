pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia

// Connection preferences: where "Connect" goes, the locations never chosen
// by the fastest and random connections, and the Wi-Fi networks.
ColumnLayout {
    id: root

    objectName: "section-connection"
    spacing: Theme.space6

    readonly property var saved: Daemon.settings.DefaultConnection ?? ({})
    readonly property var excluded: Daemon.settings.ExcludedLocations ?? []
    readonly property var trusted: Daemon.settings.TrustedNetworks ?? []
    readonly property string ssid: Daemon.wifi.Ssid ?? ""
    // The recents that can be the default: [{value, text}].
    property var recents: []

    function sameTarget(a: var, b: var): bool {
        return JSON.stringify(a) === JSON.stringify(b);
    }

    function rebuildRecents(): void {
        const list = [];
        // The roles of the list models: title is the 5th, target the 15th, from Qt.UserRole.
        for (let i = 0; i < recentModel.count; ++i) {
            const at = recentModel.index(i, 0);
            list.push({value: "target:" + JSON.stringify(recentModel.data(at, 0x100 + 14)), text: recentModel.data(at, 0x100 + 4)});
        }
        recents = list;
    }

    // The saved default as one of the choices.
    readonly property string currentChoice: {
        const keys = Object.keys(saved);
        if (keys.length === 0)
            return "fastest";
        if (saved.Random === true && keys.length === 1)
            return "random";
        if (saved.Last === true && keys.length === 1)
            return "last";
        return "target:" + JSON.stringify(saved);
    }
    readonly property var choices: {
        const list = [
            {value: "fastest", text: KI18n.i18n("Fastest country")},
            {value: "random", text: KI18n.i18n("Random country")},
            {value: "last", text: KI18n.i18n("Last connection")}
        ];
        let found = false;
        for (const recent of recents) {
            list.push(recent);
            found = found || recent.value === currentChoice;
        }
        if (!found && currentChoice.indexOf("target:") === 0)
            list.push({value: currentChoice, text: KI18n.i18n("A saved connection")});
        return list;
    }

    RecentModel {
        id: recentModel

        onCountChanged: root.rebuildRecents()
        Component.onCompleted: root.rebuildRecents()
    }

    ColumnLayout {
        Layout.fillWidth: true
        spacing: Theme.space2

        UpsellNote {
            objectName: "defaultUpsell"
            Layout.fillWidth: true
            visible: Daemon.maxTier === 0
            feature: KI18n.i18n("Default connection")
        }

        Controls.Label {
            Layout.fillWidth: true
            text: KI18n.i18n("Default connection")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textNorm
            font.pixelSize: Theme.fontBody
        }

        SettingChoice {
            objectName: "defaultConnection"
            Layout.fillWidth: true
            key: "DefaultConnection"
            title: KI18n.i18n("Default connection")
            groupName: "defaultChoices"
            optionPrefix: "default-"
            current: root.currentChoice
            model: root.choices
            convert: value => value === "fastest" ? {} : value === "random" ? {Random: true}
                              : value === "last" ? {Last: true} : JSON.parse(value.substring(7))
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        spacing: Theme.space2

        Controls.Label {
            Layout.fillWidth: true
            text: KI18n.i18n("Excluded locations")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textNorm
            font.pixelSize: Theme.fontBody
        }

        Controls.Label {
            Layout.fillWidth: true
            text: KI18n.i18n("The fastest and random connections never use these countries and cities.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textWeak
            font.pixelSize: Theme.fontCaption
        }

        ValueList {
            id: excludedList

            objectName: "excludedLocations"
            Layout.fillWidth: true
            key: "ExcludedLocations"
            entries: root.excluded
            withField: false
            addText: KI18n.i18n("Add locations")
            emptyText: KI18n.i18n("No excluded locations.")
            limit: 100
            display: code => {
                const parts = code.split("/");
                const country = AppInfo.countryName(parts[0]);
                return parts.length > 1 ? parts.slice(1).join("/") + ", " + country : country;
            }
            onRemoved: value => Daemon.setSettings({ExcludedLocations: root.excluded.filter(code => code !== value)})
            onAddClicked: {
                picker.active = true;
                const dialog = picker.item as LocationPicker;
                dialog.returnFocusTo = excludedList.addButton;
                dialog.open();
            }
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        spacing: Theme.space3

        SettingSwitch {
            objectName: "connectOnUntrustedWifiSwitch"
            Layout.fillWidth: true
            key: "ConnectOnUntrustedWifi"
            title: KI18n.i18n("Connect on untrusted Wi-Fi")
            description: KI18n.i18n("Connect automatically when you join a Wi-Fi network that is not in the trusted list.")
        }

        Controls.Label {
            Layout.fillWidth: true
            text: KI18n.i18n("Trusted Wi-Fi networks")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textNorm
            font.pixelSize: Theme.fontBody
        }

        ValueList {
            objectName: "trustedNetworks"
            Layout.fillWidth: true
            key: "TrustedNetworks"
            entries: root.trusted
            placeholder: KI18n.i18n("Name of a Wi-Fi network")
            emptyText: KI18n.i18n("No trusted networks.")
            limit: 100
            validator: value => Validate.ssid(value)
            onAdded: value => Daemon.setSettings({TrustedNetworks: root.trusted.concat([value])})
            onRemoved: value => Daemon.setSettings({TrustedNetworks: root.trusted.filter(name => name !== value)})
        }

        // The current network's name wraps on its own line (a long name
        // never widens the button), the button keeps a short text.
        Controls.Label {
            objectName: "currentNetworkName"
            Layout.fillWidth: true
            visible: root.ssid !== ""
            text: KI18n.i18n("Current network: %1", root.ssid)
            textFormat: Text.PlainText
            wrapMode: Text.WrapAnywhere
            color: Theme.textWeak
            font.pixelSize: Theme.fontCaption
        }

        Controls.Button {
            id: addCurrent

            objectName: "addCurrentNetwork"
            visible: root.ssid !== ""
            enabled: Daemon.present && !SettingsState.busy && root.trusted.indexOf(root.ssid) < 0
                     && Daemon.busy.indexOf("SetSettings:TrustedNetworks") < 0
            text: KI18n.i18n("Add current network")
            Accessible.name: KI18n.i18n("Add current network (%1)", root.ssid)
            onClicked: Daemon.setSettings({TrustedNetworks: root.trusted.concat([root.ssid])})

            // The network name is the access point's choice: never markup.
            PlainToolTip {
                objectName: "tip"
                visible: addCurrent.hovered
                text: addCurrent.Accessible.name
            }
        }
    }

    Loader {
        id: picker

        objectName: "locationPickerLoader"
        active: false
        sourceComponent: LocationPicker {
            current: root.excluded
        }
    }
}
