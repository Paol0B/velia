import QtQuick
import QtQuick.Layouts
import org.kde.ki18n
import Velia
import "../logic/SettingsText.js" as SettingsText

// One key of `Settings` with a few values (radio buttons), with its state
// under it: the value the daemon saved, asked with SetSettings and waited
// for, then applying, refused, pending until reconnect, not in effect or
// locked by the plan.
ColumnLayout {
    id: root

    // The key of `Settings`.
    property string key
    property string title
    // [{value, text, description, enabled}]; `value` is a string.
    property alias model: group.model
    // The saved value of the key as one of the values of the model.
    property string current
    // From a value of the model to the value sent.
    property var convert: value => value
    property alias groupName: group.objectName
    property alias optionPrefix: group.optionPrefix

    readonly property string status: SettingsState.statuses[key] ?? "in-effect"
    // The latest refusal when the page was made: older ones are not shown.
    property real since: -1
    readonly property var refusal: SettingsText.fresh(SettingsState.errors[key], since)

    Component.onCompleted: since = SettingsText.latestSerial(SettingsState.errors)
    readonly property bool changing: Daemon.busy.indexOf("SetSettings:" + key) >= 0
    property string asked

    spacing: Theme.space1

    onChangingChanged: if (!changing) asked = ""

    ChoiceGroup {
        id: group

        Layout.fillWidth: true
        title: root.title
        enabled: Daemon.present && !SettingsState.busy && root.status !== "locked" && !root.changing && root.status !== "applying"
        current: root.current
        busyValue: root.changing ? root.asked : ""
        Accessible.description: line.text
        onChosen: value => {
            root.asked = value;
            const change = {};
            change[root.key] = root.convert(value);
            Daemon.setSettings(change);
        }
    }

    StatusLine {
        id: line

        objectName: "statusLine"
        Layout.fillWidth: true
        status: root.refusal && !root.changing ? "refused" : root.status
        reason: SettingsState.reasons[root.key] ?? ""
        message: root.refusal && !root.changing ? KI18n.i18n("Could not change the setting: %1", root.refusal.message) : ""
    }
}
