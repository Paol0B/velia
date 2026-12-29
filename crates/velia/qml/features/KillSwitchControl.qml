pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia
import "../logic/SettingsText.js" as SettingsText

// The kill switch: Off, Standard or Advanced. One control for
// the quick panel and the settings, so that both show the same state. It
// shows the level the daemon saved, never the one asked for: a click asks
// and waits. "Off" is the long call that can wait for an administrator
// password in another window (up to 150 s), the page stays alive meanwhile.
ColumnLayout {
    id: root

    objectName: "killSwitchControl"

    // The level saved by the daemon.
    readonly property string saved: Daemon.settings.KillSwitch ?? "off"
    readonly property string status: SettingsState.statuses.KillSwitch ?? "in-effect"
    readonly property string reason: SettingsState.reasons.KillSwitch ?? ""
    // The latest refusal when the page or panel opened: older ones are not shown.
    property real since: -1
    readonly property var refusal: SettingsText.fresh(SettingsState.errors.KillSwitch, since)

    function forgetRefusals(): void {
        since = SettingsText.latestSerial(SettingsState.errors);
    }

    Component.onCompleted: forgetRefusals()
    // The "Off" call waits for an administrator.
    readonly property bool disabling: Daemon.busy.indexOf("DisableKillSwitch") >= 0
    readonly property bool changing: Daemon.busy.indexOf("SetSettings:KillSwitch") >= 0
    // A call is running or the service has not taken the value yet.
    readonly property bool working: disabling || changing || status === "applying"
    // The level this control asked for, while its call runs.
    property string asked
    readonly property bool notInEffect: status === "not-in-effect" && !working

    spacing: Theme.space2

    function refusalText(): string {
        if (!refusal)
            return "";
        if (refusal.call === "ResetSettings")
            return KI18n.i18n("Could not restore the defaults: %1", refusal.message);
        if (refusal.call === "DisableKillSwitch") {
            switch (refusal.error) {
            case "NotAuthorized": return KI18n.i18n("Not authorized. The kill switch stays on.");
            case "Timeout": return KI18n.i18n("No answer in time. The kill switch may still be on.");
            default: return KI18n.i18n("The Velia system service failed. The kill switch stays on.");
            }
        }
        return KI18n.i18n("Could not change the kill switch: %1", refusal.message);
    }

    function choose(level: string): void {
        asked = level;
        if (level === "off")
            Daemon.disableKillSwitch();
        else
            Daemon.setSettings({KillSwitch: level});
    }

    readonly property bool online: Daemon.connectionState === "connected" || Daemon.connectionState === "reconnecting"
    // The daemon hands a level to the service only when it changes, so the
    // same level again does nothing: "Off" is asked again, any other level
    // is applied by the next connection.
    function reapply(): void {
        if (saved === "off") {
            asked = "off";
            Daemon.disableKillSwitch();
        } else if (Daemon.busy.indexOf("Reconnect") < 0) {
            Daemon.reconnect();
        }
    }

    onWorkingChanged: if (!working) asked = ""

    ChoiceGroup {
        id: group

        objectName: "killSwitchChoices"
        Layout.fillWidth: true
        title: KI18n.i18n("Kill switch")
        optionPrefix: "killSwitch-"
        enabled: Daemon.present && !root.working && !SettingsState.busy
        current: root.saved
        busyValue: root.disabling ? "off" : root.changing ? root.asked : ""
        Accessible.description: statusLine.text
        model: [
            {value: "off", text: KI18n.i18n("Off"),
             description: KI18n.i18n("Does not block the internet when the VPN is not connected.")},
            {value: "standard", text: KI18n.i18n("Standard"),
             description: KI18n.i18n("Blocks the internet if the VPN connection drops while you are connected.")},
            {value: "advanced", text: KI18n.i18n("Advanced"),
             description: KI18n.i18n("Blocks the internet whenever the VPN is not connected, also after a restart.")}
        ]
        onChosen: value => {
            if (value === "advanced")
                confirm.open();
            else
                root.choose(value);
        }
    }

    StatusLine {
        id: statusLine

        objectName: "killSwitchStatus"
        Layout.fillWidth: true
        // Not in force wins over an older refusal: it is the state now.
        readonly property bool refused: root.refusal !== undefined && !root.working && !root.notInEffect
        status: root.disabling ? "authorizing"
                : refused ? "refused"
                : root.status === "pending" ? "in-effect" : root.status
        reason: root.reason
        // Saved "off" while the kernel may still hold the old block (a reset
        // or an "Off" the service refused): never "not holding it".
        message: refused ? root.refusalText()
                 : root.heldOff ? (root.reason === "not-applied"
                                   ? KI18n.i18n("the kill switch may still block your internet")
                                   : KI18n.i18n("the kill switch may still block your internet (%1)", SettingsText.reasonText(root.reason)))
                 : ""
    }

    Controls.Label {
        objectName: "killSwitchHint"
        Layout.fillWidth: true
        visible: root.disabling
        text: KI18n.i18n("A password prompt may be waiting in another window.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textWeak
        font.pixelSize: Theme.fontCaption
    }

    Controls.Label {
        objectName: "killSwitchNotInForce"
        Layout.fillWidth: true
        visible: root.notInEffect
        text: root.saved === "off" ? KI18n.i18n("The kill switch may still be blocking your internet.")
                                   : KI18n.i18n("The kill switch is not in force: your internet is not protected by it.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.dangerText
        font.pixelSize: Theme.fontCaption
        Accessible.role: Accessible.AlertMessage
        Accessible.name: text
    }

    // Only for `not-applied` (the service is ready but holds nothing of it):
    // a refusing or missing service is said by the status line, and neither
    // a connection nor a reconnection applies it then.
    readonly property bool resendable: notInEffect && reason === "not-applied"
    // Saved "off", but the kernel may still block: "Off" again (it can ask
    // for a password, so it may work where the change was refused), for
    // every reason.
    readonly property bool heldOff: notInEffect && saved === "off"

    Controls.Label {
        objectName: "killSwitchNextConnection"
        Layout.fillWidth: true
        // Advanced while disconnected: the daemon sends a level to the
        // service only when it changes, so the same level again does
        // nothing; the next Connect sends the whole policy.
        visible: root.resendable && root.saved !== "off" && !root.online
        text: KI18n.i18n("Velia applies it again when you connect. Until then nothing is blocked.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textWeak
        font.pixelSize: Theme.fontCaption
    }

    // What sends the policy now: a change of level (the daemon sends a
    // level that changed), Standard then Advanced.
    Controls.Label {
        objectName: "killSwitchBlockNow"
        Layout.fillWidth: true
        visible: root.resendable && root.saved === "advanced" && !root.online
        text: KI18n.i18n("To block it now, choose Standard and then Advanced again.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textWeak
        font.pixelSize: Theme.fontCaption
    }

    Controls.Button {
        objectName: "killSwitchReapply"
        visible: root.heldOff || (root.resendable && root.online)
        enabled: Daemon.present && Daemon.busy.indexOf("Reconnect") < 0 && Daemon.busy.indexOf("DisableKillSwitch") < 0
        text: root.saved === "off" ? KI18n.i18n("Try again") : KI18n.i18n("Reconnect to apply it")
        Accessible.name: text
        onClicked: root.reapply()
    }

    OverlayDialog {
        id: confirm

        objectName: "killSwitchConfirm"
        title: KI18n.i18n("Turn on the advanced kill switch?")
        returnFocusTo: group
        buttons: [
            Controls.Button {
                objectName: "killSwitchConfirmCancel"
                text: KI18n.i18n("Cancel")
                Accessible.name: text
                onClicked: confirm.close()
            },
            Controls.Button {
                objectName: "killSwitchConfirmApply"
                highlighted: true
                text: KI18n.i18n("Turn on")
                Accessible.name: text
                onClicked: {
                    confirm.close();
                    root.choose("advanced");
                }
            }
        ]

        Controls.Label {
            Layout.fillWidth: true
            text: KI18n.i18n("Blocks the internet whenever the VPN is not connected, also after a restart.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textNorm
        }

        Controls.Label {
            objectName: "killSwitchConfirmPassword"
            Layout.fillWidth: true
            text: KI18n.i18n("Turning it off later may ask for an administrator password.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textNorm
        }
    }
}
