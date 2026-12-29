import QtQuick
import QtQuick.Layouts
import org.kde.ki18n
import Velia
import "../logic/SettingsText.js" as SettingsText

// NetShield: Off, malware only, or ads, trackers and malware. One control
// for the quick panel and the settings. Shows the level the daemon saved and
// waits for the call; on the free plan it is locked and says so.
ColumnLayout {
    id: root

    objectName: "netShieldControl"

    readonly property int level: Daemon.settings.NetShield ?? 0
    readonly property string status: SettingsState.statuses.NetShield ?? "in-effect"
    // The latest refusal when the page or panel opened: older ones are not shown.
    property real since: -1
    readonly property var refusal: SettingsText.fresh(SettingsState.errors.NetShield, since)

    function forgetRefusals(): void {
        since = SettingsText.latestSerial(SettingsState.errors);
    }

    Component.onCompleted: forgetRefusals()
    readonly property bool changing: Daemon.busy.indexOf("SetSettings:NetShield") >= 0
    readonly property bool locked: status === "locked"
    // The level this control asked for, while its call runs.
    property string asked

    spacing: Theme.space2

    onChangingChanged: if (!changing) asked = ""

    ChoiceGroup {
        objectName: "netShieldChoices"
        Layout.fillWidth: true
        title: KI18n.i18n("NetShield")
        optionPrefix: "netShield-"
        enabled: Daemon.present && !SettingsState.busy && !root.locked && !root.changing && root.status !== "applying"
        current: String(root.level)
        busyValue: root.changing ? root.asked : ""
        Accessible.description: statusLine.text
        model: [
            {value: "0", text: KI18n.i18n("Off")},
            {value: "1", text: KI18n.i18n("Block malware only")},
            {value: "2", text: KI18n.i18n("Block ads, trackers and malware")}
        ]
        onChosen: value => {
            root.asked = value;
            Daemon.setSettings({NetShield: Number(value)});
        }
    }

    StatusLine {
        id: statusLine

        objectName: "netShieldStatus"
        Layout.fillWidth: true
        status: root.refusal && !root.changing ? "refused" : root.status
        reason: SettingsState.reasons.NetShield ?? ""
        message: root.refusal && !root.changing ? KI18n.i18n("Could not change the setting: %1", root.refusal.message) : ""
    }
}
