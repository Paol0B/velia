pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia
import "../logic/SettingsText.js" as SettingsText

// Split tunneling: off, or the mode (Exclude: what you list stays outside
// the VPN; Include: only what you list goes through it), and how much is
// listed. One control for the quick panel and the settings. The lists
// themselves are edited in the settings.
ColumnLayout {
    id: root

    objectName: "splitTunnelingControl"

    readonly property string mode: Daemon.settings.SplitTunneling ?? "off"
    readonly property bool on: mode === "exclude" || mode === "include"
    // The mode a switch turns on: the last one used, Exclude at first.
    property string lastMode: "exclude"
    readonly property var keys: ["SplitTunneling", "SplitExcludeApps", "SplitExcludeIps", "SplitIncludeApps", "SplitIncludeIps"]
    // The mode's lists.
    readonly property int appCount: (Daemon.settings[mode === "include" ? "SplitIncludeApps" : "SplitExcludeApps"] ?? []).length
    readonly property int addressCount: (Daemon.settings[mode === "include" ? "SplitIncludeIps" : "SplitExcludeIps"] ?? []).length
    readonly property bool changing: Daemon.busy.some(name => name.indexOf("SetSettings:Split") === 0)
    // The state of the protection: the worst of the five keys.
    readonly property string status: {
        const states = keys.map(key => SettingsState.statuses[key] ?? "in-effect");
        for (const wanted of ["locked", "applying", "not-in-effect", "pending"]) {
            if (states.indexOf(wanted) >= 0)
                return wanted;
        }
        return "in-effect";
    }
    readonly property string reason: SettingsState.reasons[keys.find(key => SettingsState.statuses[key] === "not-in-effect") ?? ""] ?? ""
    // The latest refusal when the page or panel opened: older ones are not shown.
    property real since: -1
    readonly property var refusal: SettingsText.fresh(SettingsState.errors.SplitTunneling, since)

    function forgetRefusals(): void {
        since = SettingsText.latestSerial(SettingsState.errors);
    }

    Component.onCompleted: forgetRefusals()
    readonly property bool locked: status === "locked"
    readonly property bool enabledNow: Daemon.present && !SettingsState.busy && !locked && !changing && status !== "applying"
    // The kernel holds the split now: a change can close connections.
    readonly property bool engaged: ["connecting", "connected", "reconnecting"].indexOf(Daemon.connectionState) >= 0

    // Off, or the other mode: asks first while engaged.
    function send(wanted: string, from: Item): void {
        if (!engaged || !on || wanted === mode) {
            Daemon.setSettings({SplitTunneling: wanted});
            return;
        }
        if (wanted === "off") {
            confirm.ask(KI18n.i18n("Turn off split tunneling?"),
                        mode === "exclude"
                        ? KI18n.i18n("Every app and address will use the VPN. The apps now outside the VPN lose their open connections.")
                        : KI18n.i18n("Every app and address will use the VPN. The apps now outside the VPN, all those not on the list, lose their open connections."),
                        KI18n.i18n("Turn off and close connections"), {SplitTunneling: "off"}, from);
        } else {
            confirm.ask(KI18n.i18n("Change the split tunneling mode?"),
                        (wanted === "include"
                         ? KI18n.i18n("Only the listed apps and addresses will use the VPN.")
                         : KI18n.i18n("Every app and address will use the VPN except the listed ones."))
                        + " " + KI18n.i18n("Apps that move into the VPN lose their open connections; the connections of apps that move out of it may stop working."),
                        KI18n.i18n("Change mode"), {SplitTunneling: wanted}, from);
        }
    }

    spacing: Theme.space3

    onModeChanged: if (on) lastMode = mode

    ToggleRow {
        id: toggle

        objectName: "splitTunnelingSwitch"
        Layout.fillWidth: true
        title: KI18n.i18n("Split tunneling")
        description: KI18n.i18n("Choose which apps and addresses use the VPN and which do not.")
        checked: root.on
        busy: root.changing
        status: root.status
        reason: root.reason
        error: root.refusal && !root.changing ? KI18n.i18n("Could not change the setting: %1", root.refusal.message) : ""
        enabled: root.enabledNow
        onToggled: wanted => root.send(wanted ? root.lastMode : "off", toggle)
    }

    ChoiceGroup {
        id: modes

        objectName: "splitModeChoices"
        Layout.fillWidth: true
        title: KI18n.i18n("Split tunneling mode")
        optionPrefix: "splitMode-"
        enabled: root.enabledNow && root.on
        current: root.mode
        model: [
            {value: "exclude", text: KI18n.i18n("Exclude"),
             description: KI18n.i18n("The apps and addresses you list stay outside the VPN.")},
            {value: "include", text: KI18n.i18n("Include"),
             description: KI18n.i18n("Only the apps and addresses you list use the VPN.")}
        ]
        onChosen: value => root.send(value, modes)
    }

    Controls.Label {
        objectName: "splitCounts"
        Layout.fillWidth: true
        visible: root.on
        text: KI18n.i18np("%1 app", "%1 apps", root.appCount) + ", " + KI18n.i18np("%1 address", "%1 addresses", root.addressCount)
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textWeak
    }

    SplitConfirm {
        id: confirm
    }
}
