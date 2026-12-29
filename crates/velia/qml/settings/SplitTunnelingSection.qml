pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia
import "../logic/SettingsText.js" as SettingsText

// Split tunneling: the switch and mode of the quick panel, the apps and
// addresses of the mode in use, each with "Remove" and an "Add" that opens a
// picker. The lists are the saved ones: a change waits for the daemon.
ColumnLayout {
    id: root

    objectName: "section-split-tunneling"
    spacing: Theme.space4

    readonly property string mode: Daemon.settings.SplitTunneling ?? "off"
    // The lists shown: the mode in use, else the one a switch would turn on.
    readonly property string listMode: mode === "include" ? "include" : mode === "exclude" ? "exclude" : control.lastMode
    readonly property string appsKey: listMode === "include" ? "SplitIncludeApps" : "SplitExcludeApps"
    readonly property string ipsKey: listMode === "include" ? "SplitIncludeIps" : "SplitExcludeIps"
    readonly property var apps: Daemon.settings[appsKey] ?? []
    readonly property var addresses: Daemon.settings[ipsKey] ?? []
    readonly property bool locked: control.locked
    readonly property bool busy: SettingsState.busy || Daemon.busy.some(name => name.indexOf("SetSettings:Split") === 0)
    // The latest refusal when the page was made: older ones are not shown.
    property real since: -1

    Component.onCompleted: since = SettingsText.latestSerial(SettingsState.errors)

    // Desktop id → name, once the apps are read.
    property var names: ({})

    // The kernel holds the split now: a removal moves an app or address to
    // the other side of the VPN.
    readonly property bool engaged: mode !== "off"
                                    && ["connecting", "connected", "reconnecting"].indexOf(Daemon.connectionState) >= 0

    function removeFrom(key: string, list: var, value: string, app: bool, from: Item): void {
        const change = {};
        change[key] = list.filter(entry => entry !== value);
        if (!engaged) {
            Daemon.setSettings(change);
            return;
        }
        const name = app ? nameOf(value) : value;
        // Exclude: the entry comes back into the VPN; include: it leaves it.
        let message;
        if (app)
            message = mode === "exclude" ? KI18n.i18n("%1 will use the VPN again. Its open connections will be closed.", name)
                                         : KI18n.i18n("%1 will no longer use the VPN. Its open connections may stop working.", name);
        else
            message = mode === "exclude" ? KI18n.i18n("Traffic to %1 will use the VPN again. Open connections to it may stop working.", name)
                                         : KI18n.i18n("Traffic to %1 will no longer use the VPN. Open connections to it may stop working.", name);
        confirm.ask(KI18n.i18n("Remove %1?", name), message, KI18n.i18n("Remove"), change, from);
    }

    function nameOf(id: string): string {
        return names[id] ?? id;
    }

    AppCatalog {
        id: known

        onCountChanged: {
            const found = {};
            for (let i = 0; i < count; ++i) {
                const at = index(i, 0);
                found[data(at, 0x100)] = data(at, 0x101);
            }
            root.names = found;
        }
        Component.onCompleted: load()
    }

    UpsellNote {
        objectName: "splitUpsell"
        Layout.fillWidth: true
        visible: root.locked
        feature: KI18n.i18n("Split tunneling")
    }

    SplitTunnelingControl {
        id: control

        Layout.fillWidth: true
    }

    component EntryList: ColumnLayout {
        id: block

        required property string heading
        required property string addText
        required property string listKey
        required property var entries
        property bool apps: false
        property string error: ""
        readonly property Item addButton: addButton

        signal addRequested
        signal removeRequested(string value, Item from)

        objectName: apps ? "splitApps" : "splitAddresses"
        Layout.fillWidth: true
        spacing: Theme.space2

        Controls.Label {
            Layout.fillWidth: true
            text: block.heading
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            font.weight: Font.DemiBold
            color: Theme.textNorm
            Accessible.role: Accessible.Heading
            Accessible.name: text
        }

        Controls.Label {
            objectName: "emptyList"
            Layout.fillWidth: true
            visible: block.entries.length === 0
            text: block.apps ? KI18n.i18n("No apps on the list.") : KI18n.i18n("No addresses on the list.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textWeak
        }

        ListView {
            id: list

            objectName: block.apps ? "splitAppList" : "splitAddressList"
            Layout.fillWidth: true
            Layout.preferredHeight: Math.min(contentHeight, Theme.space8 * 6)
            visible: block.entries.length > 0
            clip: true
            model: block.entries
            boundsBehavior: Flickable.StopAtBounds
            Controls.ScrollBar.vertical: Controls.ScrollBar {}

            delegate: RowLayout {
                id: row

                required property string modelData

                objectName: "entry"
                width: list.width - Theme.space4
                spacing: Theme.space2

                Controls.Label {
                    objectName: "entryName"
                    Layout.fillWidth: true
                    text: block.apps ? root.nameOf(row.modelData) : row.modelData
                    textFormat: Text.PlainText
                    elide: Text.ElideMiddle
                    color: Theme.textNorm
                    property bool elideAllowed: true
                }

                Controls.ToolButton {
                    id: removeButton

                    objectName: "remove"
                    enabled: !root.busy && !root.locked
                    icon.name: "list-remove"
                    display: Controls.AbstractButton.IconOnly
                    text: KI18n.i18n("Remove %1", block.apps ? root.nameOf(row.modelData) : row.modelData)
                    Accessible.name: text
                    onClicked: block.removeRequested(row.modelData, block.addButton)

                    PlainToolTip {
                        objectName: "tip"
                        visible: removeButton.hovered
                        text: removeButton.text
                    }
                }
            }
        }

        StatusLine {
            objectName: "listStatus"
            Layout.fillWidth: true
            status: root.busy ? "applying" : block.error !== "" ? "refused" : (SettingsState.statuses[block.listKey] ?? "in-effect") === "not-in-effect" ? "not-in-effect" : "in-effect"
            reason: SettingsState.reasons[block.listKey] ?? ""
            message: block.error
        }

        Controls.Button {
            id: addButton

            objectName: block.apps ? "addApps" : "addAddresses"
            enabled: !root.busy && !root.locked
            text: block.addText
            icon.name: "list-add"
            Accessible.name: text
            onClicked: block.addRequested()
        }
    }

    EntryList {
        id: appsBlock

        heading: root.listMode === "include" ? KI18n.i18n("Apps that use the VPN") : KI18n.i18n("Apps outside the VPN")
        addText: KI18n.i18n("Add apps")
        listKey: root.appsKey
        entries: root.apps
        apps: true
        error: SettingsText.fresh(SettingsState.errors[root.appsKey], root.since)?.message ?? ""
        onAddRequested: {
            appPicker.active = true;
            const picker = appPicker.item as AppPicker;
            picker.returnFocusTo = appsBlock.addButton;
            picker.open();
        }
        onRemoveRequested: (value, from) => root.removeFrom(root.appsKey, root.apps, value, true, from)
    }

    EntryList {
        id: addressesBlock

        heading: root.listMode === "include" ? KI18n.i18n("Addresses that use the VPN") : KI18n.i18n("Addresses outside the VPN")
        addText: KI18n.i18n("Add addresses")
        listKey: root.ipsKey
        entries: root.addresses
        error: SettingsText.fresh(SettingsState.errors[root.ipsKey], root.since)?.message ?? ""
        onAddRequested: {
            ipPicker.active = true;
            const picker = ipPicker.item as IpPicker;
            picker.returnFocusTo = addressesBlock.addButton;
            picker.open();
        }
        onRemoveRequested: (value, from) => root.removeFrom(root.ipsKey, root.addresses, value, false, from)
    }

    Controls.Label {
        objectName: "splitNote"
        Layout.fillWidth: true
        text: KI18n.i18n("Apps started from the application menu are recognised. For a program started in a terminal, use \"velia-cli run\".")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textWeak
        font.pixelSize: Theme.fontCaption
    }

    SplitConfirm {
        id: confirm
    }

    // The pickers are made when first opened.
    Loader {
        id: appPicker

        objectName: "appPickerLoader"
        active: false
        sourceComponent: AppPicker {
            key: root.appsKey
            current: root.apps
            mode: root.mode
        }
    }

    Loader {
        id: ipPicker

        objectName: "ipPickerLoader"
        active: false
        sourceComponent: IpPicker {
            key: root.ipsKey
            current: root.addresses
            mode: root.mode
        }
    }
}
