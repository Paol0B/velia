pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia
import "../logic/SettingsText.js" as SettingsText

// The countries (and, when a country is opened, its cities) the fastest and
// random connections never choose. "Apply" sends the whole list in one
// SetSettings; "Cancel" sends nothing.
OverlayDialog {
    id: root

    objectName: "locationPicker"

    property var current: []
    // The locations checked, `CH` or `US/Miami` → true.
    property var checked: ({})
    readonly property bool applying: Daemon.busy.indexOf("SetSettings:ExcludedLocations") >= 0
    // The latest refusal at the opening: older ones are not shown.
    property real since: -1
    readonly property var refusal: SettingsText.fresh(SettingsState.errors.ExcludedLocations, since)
    property bool waiting: false

    function codeOf(key: string): string {
        return key.indexOf("country:") === 0 ? key.substring(8) : key.indexOf("city:") === 0 ? key.substring(5) : "";
    }

    function chosenList(): var {
        const list = current.filter(code => checked[code] === true);
        for (const code of Object.keys(checked)) {
            if (checked[code] === true && list.indexOf(code) < 0)
                list.push(code);
        }
        return list;
    }

    title: KI18n.i18n("Add locations")
    onAboutToShow: {
        since = SettingsText.latestSerial(SettingsState.errors);
        const marks = {};
        for (const code of current)
            marks[code] = true;
        checked = marks;
        waiting = false;
    }

    Connections {
        target: Daemon

        function onSettingsSaved(keys: var, pending: var): void {
            if (root.waiting && keys.indexOf("ExcludedLocations") >= 0) {
                root.waiting = false;
                root.close();
            }
        }

        function onCallFailed(method: string, error: string, message: string): void {
            if (method === "SetSettings")
                root.waiting = false;
        }
    }

    ConnectionListModel {
        id: places

        tab: "all"
    }

    ListView {
        id: list

        objectName: "locationList"
        Layout.fillWidth: true
        Layout.preferredHeight: Theme.space8 * 8
        clip: true
        model: places
        boundsBehavior: Flickable.StopAtBounds
        Controls.ScrollBar.vertical: Controls.ScrollBar {}

        delegate: Item {
            id: place

            required property int index
            required property string kind
            required property string key
            required property string title
            required property bool expanded
            readonly property string code: root.codeOf(key)

            objectName: code === "" ? "" : "place-" + code
            width: list.width - Theme.space4
            visible: code !== ""
            height: visible ? check.implicitHeight : 0

            RowLayout {
                anchors.fill: parent
                spacing: Theme.space1

                Controls.CheckDelegate {
                    id: check

                    Layout.fillWidth: true
                    Layout.leftMargin: place.kind === "city" ? Theme.space6 : 0
                    checked: root.checked[place.code] === true
                    enabled: !root.waiting
                    text: place.kind === "country" ? AppInfo.countryName(place.code) : place.title
                    Accessible.name: text
                    contentItem: Controls.Label {
                        text: check.text
                        textFormat: Text.PlainText
                        elide: Text.ElideRight
                        verticalAlignment: Text.AlignVCenter
                        color: Theme.textNorm
                        property bool elideAllowed: true
                    }
                    onToggled: {
                        const marks = Object.assign({}, root.checked);
                        marks[place.code] = checked;
                        root.checked = marks;
                    }
                }

                Controls.ToolButton {
                    objectName: "openCities"
                    visible: place.kind === "country"
                    icon.name: place.expanded ? "arrow-up" : "arrow-down"
                    display: Controls.AbstractButton.IconOnly
                    text: place.expanded ? KI18n.i18n("Hide the cities of %1", AppInfo.countryName(place.code))
                                         : KI18n.i18n("Show the cities of %1", AppInfo.countryName(place.code))
                    Accessible.name: text
                    onClicked: places.toggle(place.index)
                }
            }
        }
    }

    StatusLine {
        objectName: "locationStatus"
        Layout.fillWidth: true
        status: root.waiting && root.applying ? "applying" : root.refusal && !root.waiting ? "refused" : "in-effect"
        message: root.refusal ? root.refusal.message : ""
    }

    buttons: [
        Controls.Button {
            objectName: "locationApply"
            highlighted: true
            enabled: !root.waiting && Daemon.present && !SettingsState.busy && !root.applying
            text: KI18n.i18n("Apply")
            Accessible.name: text
            onClicked: {
                const change = {ExcludedLocations: root.chosenList()};
                root.waiting = true;
                Daemon.setSettings(change);
            }
        },
        Controls.Button {
            objectName: "locationCancel"
            text: KI18n.i18n("Cancel")
            Accessible.name: text
            onClicked: root.close()
        }
    ]
}
