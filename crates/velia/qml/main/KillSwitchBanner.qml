pragma ComponentBehavior: Bound
import QtQuick
import org.kde.ki18n
import Velia

// The kill switch blocks the traffic and the user is out of the account or
// the VPN is down: say so and offer "Disable kill switch". The call can wait
// for an administrator password in another window (up to 150 s), so the
// button waits and the page stays alive.
NoticeBanner {
    id: root

    objectName: "killSwitchBanner"

    readonly property bool waiting: Daemon.busy.indexOf("DisableKillSwitch") >= 0
    // The last failure of the call, shown in the banner.
    property string failure

    // Only while the rules block: with the VPN up the standard kill switch
    // keeps its rules in place and nothing is blocked.
    readonly property bool blocking: Daemon.killSwitchActive && Daemon.connectionState !== "connected"
    // A page that shows the banner only out of the account clears this.
    property bool allowed: true

    visible: allowed && blocking
    tone: "warning"
    text: KI18n.i18n("The kill switch is blocking your internet connection.")
          + (failure === "" ? "" : " " + failure)
          + (waiting ? " " + KI18n.i18n("A password prompt may be waiting in another window.") : "")
    actionText: waiting ? KI18n.i18n("Waiting for authorization…") : KI18n.i18n("Disable kill switch")
    // Not while another change of the kill switch or the settings runs.
    actionEnabled: !waiting && !SettingsState.busy && Daemon.busy.indexOf("SetSettings:KillSwitch") < 0
    onActionClicked: {
        failure = "";
        Daemon.disableKillSwitch();
    }

    Connections {
        target: Daemon

        function onCallFailed(method: string, error: string, message: string): void {
            if (method !== "DisableKillSwitch")
                return;
            root.failure = error === "NotAuthorized" ? KI18n.i18n("Not authorized.")
                                                     : KI18n.i18n("Could not disable the kill switch: %1", message);
        }

        function onStateChanged(): void {
            if (!Daemon.killSwitchActive)
                root.failure = "";
        }
    }
}
