pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia
import "../logic/SettingsText.js" as SettingsText

// The addresses of the list of split tunneling, as networks (`10.0.0.0/8`,
// `192.168.1.5/32`): each one is checked before it is added; "Apply" sends
// the whole list in one SetSettings, "Cancel" sends nothing.
OverlayDialog {
    id: root

    objectName: "ipPicker"

    // The key of the list in `Settings` (SplitExcludeIps or SplitIncludeIps).
    property string key
    property var current: []
    property var draft: []
    // The split mode in use: `off`, `exclude` or `include`.
    property string mode: "off"
    readonly property bool engaged: mode !== "off" && ["connecting", "connected", "reconnecting"].indexOf(Daemon.connectionState) >= 0
    // The daemon keeps at most 100 entries in a list.
    readonly property int limit: 100
    readonly property bool full: draft.length >= limit
    readonly property bool differs: JSON.stringify(draft) !== JSON.stringify(current)
    readonly property bool applying: Daemon.busy.indexOf("SetSettings:" + key) >= 0
    // The latest refusal at the opening: older ones are not shown.
    property real since: -1
    readonly property var refusal: SettingsText.fresh(SettingsState.errors[key], since)
    property bool waiting: false

    function apply(): void {
        const change = {};
        change[key] = draft;
        waiting = true;
        Daemon.setSettings(change);
    }

    title: KI18n.i18n("Add addresses")
    onAboutToShow: {
        since = SettingsText.latestSerial(SettingsState.errors);
        draft = current.slice();
        waiting = false;
    }

    Connections {
        target: Daemon

        function onSettingsSaved(keys: var, pending: var): void {
            if (root.waiting && keys.indexOf(root.key) >= 0) {
                root.waiting = false;
                root.close();
            }
        }

        function onCallFailed(method: string, error: string, message: string): void {
            if (method === "SetSettings")
                root.waiting = false;
        }
    }

    Controls.Label {
        Layout.fillWidth: true
        text: KI18n.i18n("Type a network such as 10.0.0.0/8 or a single address with /32.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textWeak
    }

    EditableList {
        objectName: "ipDraft"
        Layout.fillWidth: true
        enabled: !root.waiting
        canAdd: !root.full
        model: root.draft
        placeholder: KI18n.i18n("Address and prefix length")
        validator: value => Validate.cidr(value)
        onAdded: value => root.draft = root.draft.concat([value])
        onRemoved: value => root.draft = root.draft.filter(entry => entry !== value)
    }

    Controls.Label {
        objectName: "ipPickerWarning"
        Layout.fillWidth: true
        visible: root.engaged && root.differs
        text: KI18n.i18n("Open connections to addresses that move into or out of the VPN may stop working.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.warningText
    }

    Controls.Label {
        objectName: "ipPickerLimit"
        Layout.fillWidth: true
        visible: root.full
        text: KI18n.i18n("The list is full: it holds at most %1 addresses.", root.limit)
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textWeak
    }

    StatusLine {
        objectName: "ipPickerStatus"
        Layout.fillWidth: true
        status: root.waiting && root.applying ? "applying" : root.refusal && !root.waiting ? "refused" : "in-effect"
        message: root.refusal ? root.refusal.message : ""
    }

    buttons: [
        Controls.Button {
            objectName: "ipPickerApply"
            highlighted: true
            enabled: !root.waiting && Daemon.present && !SettingsState.busy && !root.applying && root.draft.length <= root.limit
            text: KI18n.i18n("Apply")
            Accessible.name: text
            onClicked: root.apply()
        },
        Controls.Button {
            objectName: "ipPickerCancel"
            text: KI18n.i18n("Cancel")
            Accessible.name: text
            onClicked: root.close()
        }
    ]
}
