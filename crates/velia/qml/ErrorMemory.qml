pragma Singleton
import QtQuick
import Velia

// The error the user dismissed, for the life of the app process and outside
// any page (a page is rebuilt at every sign-in and service restart). A
// dismissed error stays hidden until LastError changes (a cleared LastError
// forgets it). A tunnel loss is not shown while the VPN is connected:
// `LastError` outlives the reconnection, and a red "Connection lost" above
// "Protected" is wrong. Other errors (helper, not-authorized, settings) still
// matter while connected.
// A new attempt (connecting, reconnecting) forgets the dismissal.
QtObject {
    id: root

    property string dismissedKey
    property string lastState

    readonly property string key: Daemon.lastErrorCode + "\n" + Daemon.lastErrorMessage
    readonly property bool visibleError: Daemon.lastErrorCode !== "" && key !== dismissedKey
                                         && !(Daemon.lastErrorCode === "tunnel-lost" && Daemon.connectionState === "connected")

    function dismiss(): void {
        dismissedKey = key;
    }

    // For the tests: the app starts again.
    function reset(): void {
        dismissedKey = "";
    }

    property Connections watch: Connections {
        target: Daemon

        function onStateChanged(): void {
            if (Daemon.lastErrorCode === "")
                root.dismissedKey = "";
            const state = Daemon.connectionState;
            if (state !== root.lastState && (state === "connecting" || state === "reconnecting"))
                root.dismissedKey = "";
            root.lastState = state;
        }
    }
}
