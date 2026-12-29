pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia
import "../logic/SettingsText.js" as SettingsText

// The installed apps, to put on the list of split tunneling: a search field,
// a check for each app, "Apply" (one SetSettings with the whole list) and
// "Cancel" (nothing is sent). The apps are read the first time it opens.
OverlayDialog {
    id: root

    objectName: "appPicker"

    // The key of the list in `Settings` (SplitExcludeApps or SplitIncludeApps).
    property string key
    // The apps of the list now, desktop ids.
    property var current: []
    // The apps checked, desktop id → true.
    property var checked: ({})
    // The split mode in use: `off`, `exclude` or `include`.
    property string mode: "off"
    readonly property bool engaged: mode !== "off" && ["connecting", "connected", "reconnecting"].indexOf(Daemon.connectionState) >= 0
    // Apps checked that are not on the list, and listed ones unchecked.
    readonly property bool adds: Object.keys(checked).some(id => checked[id] === true && current.indexOf(id) < 0)
    readonly property bool drops: current.some(id => checked[id] !== true)
    // A mark goes (the app moves into the VPN): `velia-helper` closes its
    // sockets. A mark comes (it moves out): its connections may break.
    // The daemon keeps at most 100 entries in a list.
    readonly property int limit: 100
    readonly property bool tooMany: chosenList().length > limit
    readonly property bool movesIn: mode === "exclude" ? drops : adds
    readonly property bool movesOut: mode === "exclude" ? adds : drops
    readonly property bool applying: Daemon.busy.indexOf("SetSettings:" + key) >= 0
    // The latest refusal at the opening: older ones are not shown.
    property real since: -1
    readonly property var refusal: SettingsText.fresh(SettingsState.errors[key], since)
    // The user pressed "Apply" and the answer is not here yet.
    property bool waiting: false

    AppCatalog {
        id: catalog
    }

    function chosenList(): var {
        const list = current.filter(id => checked[id] === true);
        for (const id of Object.keys(checked)) {
            if (checked[id] === true && list.indexOf(id) < 0)
                list.push(id);
        }
        return list;
    }

    function apply(): void {
        const change = {};
        change[key] = chosenList();
        waiting = true;
        Daemon.setSettings(change);
    }

    title: KI18n.i18n("Add apps")
    onAboutToShow: {
        since = SettingsText.latestSerial(SettingsState.errors);
        const marks = {};
        for (const id of current)
            marks[id] = true;
        checked = marks;
        waiting = false;
        search.clear();
        catalog.filter = "";
        catalog.load();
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

    Controls.TextField {
        id: search

        objectName: "appSearch"
        Layout.fillWidth: true
        placeholderText: KI18n.i18n("Search apps")
        Accessible.name: KI18n.i18n("Search apps")
        onTextChanged: catalog.filter = text
    }

    ListView {
        id: apps

        objectName: "appList"
        Layout.fillWidth: true
        Layout.preferredHeight: Theme.space8 * 7
        clip: true
        model: catalog
        boundsBehavior: Flickable.StopAtBounds
        Controls.ScrollBar.vertical: Controls.ScrollBar {}

        delegate: Controls.CheckDelegate {
            id: entry

            required property string appId
            required property string name
            required property var model

            objectName: "app-" + appId
            width: apps.width - Theme.space4
            text: name
            checked: root.checked[appId] === true
            enabled: !root.waiting
            Accessible.name: name
            Accessible.description: appId
            contentItem: RowLayout {
                spacing: Theme.space2

                Kirigami.Icon {
                    Layout.preferredWidth: Kirigami.Units.iconSizes.small
                    Layout.preferredHeight: Kirigami.Units.iconSizes.small
                    source: entry.model.icon === "" ? "application-x-executable" : entry.model.icon
                    fallback: "application-x-executable"
                    Accessible.ignored: true
                }

                Controls.Label {
                    Layout.fillWidth: true
                    text: entry.name
                    textFormat: Text.PlainText
                    elide: Text.ElideMiddle
                    verticalAlignment: Text.AlignVCenter
                    color: Theme.textNorm
                    property bool elideAllowed: true
                }
            }
            onToggled: {
                const marks = Object.assign({}, root.checked);
                marks[appId] = checked;
                root.checked = marks;
            }
        }

        Controls.Label {
            anchors.centerIn: parent
            visible: apps.count === 0
            text: catalog.loading ? KI18n.i18n("Looking for apps…") : KI18n.i18n("No apps found.")
            textFormat: Text.PlainText
            color: Theme.textWeak
        }
    }

    Controls.Label {
        objectName: "appPickerWarningIn"
        Layout.fillWidth: true
        visible: root.engaged && root.movesIn
        text: KI18n.i18n("Apps that move into the VPN lose their open connections.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.warningText
    }

    Controls.Label {
        objectName: "appPickerWarningOut"
        Layout.fillWidth: true
        visible: root.engaged && root.movesOut
        text: KI18n.i18n("The open connections of apps that move out of the VPN may stop working.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.warningText
    }

    Controls.Label {
        objectName: "appPickerLimit"
        Layout.fillWidth: true
        visible: root.tooMany
        text: KI18n.i18n("At most %1 apps can be on the list.", root.limit)
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.dangerText
        Accessible.role: Accessible.AlertMessage
        Accessible.name: text
    }

    StatusLine {
        objectName: "appPickerStatus"
        Layout.fillWidth: true
        status: root.waiting && root.applying ? "applying" : root.refusal && !root.waiting ? "refused" : "in-effect"
        message: root.refusal ? root.refusal.message : ""
    }

    buttons: [
        Controls.Button {
            objectName: "appPickerApply"
            highlighted: true
            enabled: !root.waiting && Daemon.present && !SettingsState.busy && !root.applying && !root.tooMany
            text: KI18n.i18n("Apply")
            Accessible.name: text
            onClicked: root.apply()
        },
        Controls.Button {
            objectName: "appPickerCancel"
            text: KI18n.i18n("Cancel")
            Accessible.name: text
            onClicked: root.close()
        }
    ]
}
