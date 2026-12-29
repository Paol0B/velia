import QtQuick
import QtQuick.Controls as Controls
import Velia
import "../logic/SettingsText.js" as SettingsText

// The state of a setting under its control: nothing while it is in
// effect, "Applying…", "Reconnect to apply.", a danger line when it is
// saved but not in effect (read out at once), or the plan it needs.
Controls.Label {
    id: root

    // `in-effect`, `applying`, `authorizing` (a call waits for an administrator
    // password), `pending`, `not-in-effect`, `refused` (the daemon refused the
    // call: `message` is the whole text) or `locked`.
    property string status: "in-effect"
    // With `not-in-effect`: `helper-missing`, `helper-failed`,
    // `not-authorized` or `not-applied`.
    property string reason
    // The daemon's message, in place of the reason's text.
    property string message

    // The call that holds every change of the settings (SettingsState):
    // a control at rest says it waits for it.
    property string blockedBy: SettingsState.busyCall
    readonly property bool waiting: blockedBy !== "" && (status === "in-effect" || status === "pending")

    readonly property bool danger: status === "not-in-effect" || status === "refused"

    visible: text !== ""
    text: waiting ? SettingsText.statusText("waiting", blockedBy, "") : SettingsText.statusText(status, reason, message)
    textFormat: Text.PlainText
    wrapMode: Text.Wrap
    color: danger ? Theme.dangerText : Theme.textWeak
    font.pixelSize: Theme.fontCaption
    Accessible.role: danger ? Accessible.AlertMessage : Accessible.StaticText
    Accessible.name: text
}
