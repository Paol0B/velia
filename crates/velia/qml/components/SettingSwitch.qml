import QtQuick
import org.kde.ki18n
import Velia
import "../logic/SettingsText.js" as SettingsText

// The switch of one boolean key of `Settings`: it shows the value the daemon
// saved, asks with SetSettings and waits for it; the state under it comes
// from SettingsState (applying, refused, pending until reconnect, not in
// effect, locked by the plan).
ToggleRow {
    id: root

    // The key of `Settings`.
    property string key
    // The latest refusal when the page was made: older ones are not shown.
    property real since: -1
    readonly property var refusal: SettingsText.fresh(SettingsState.errors[key], since)

    Component.onCompleted: since = SettingsText.latestSerial(SettingsState.errors)

    checked: Daemon.settings[key] === true
    status: SettingsState.statuses[key] ?? "in-effect"
    reason: SettingsState.reasons[key] ?? ""
    error: refusal ? KI18n.i18n("Could not change the setting: %1", refusal.message) : ""
    // A call is in flight.
    busy: Daemon.busy.indexOf("SetSettings:" + key) >= 0
    enabled: Daemon.present && !SettingsState.busy && status !== "locked" && status !== "applying"

    // Turning it off asks first: confirmationRequested(false) comes instead
    // of the call, and the page calls `send(false)` once the user agrees.
    property bool confirmOff: false

    signal confirmationRequested(bool wanted)

    function send(wanted: bool): void {
        const change = {};
        change[key] = wanted;
        Daemon.setSettings(change);
    }

    onToggled: wanted => {
        if (confirmOff && !wanted)
            confirmationRequested(wanted);
        else
            send(wanted);
    }

}
