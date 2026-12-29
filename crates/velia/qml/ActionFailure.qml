pragma Singleton
import QtQuick
import Velia
import "logic/ErrorCatalog.js" as ErrorCatalog

// The last user action the daemon refused (Connect, Disconnect, Reconnect,
// ChangeServer, a pin or a remove of a recent), as a catalog code and the
// daemon's message, until the user dismisses it or tries again. The daemon
// does not keep these in LastError.
QtObject {
    id: root

    readonly property var actions: ["Connect", "Disconnect", "Reconnect", "ChangeServer", "PinRecent", "RemoveRecent"]

    property string code
    property string message

    readonly property bool shown: code !== ""

    function dismiss(): void {
        code = "";
        message = "";
    }

    property Connections watch: Connections {
        target: Daemon

        function onCallFailed(method: string, error: string, text: string): void {
            if (root.actions.indexOf(method) < 0)
                return;
            root.code = ErrorCatalog.fromCall(method, error);
            root.message = text;
        }

        function onBusyChanged(): void {
            if (root.actions.some(method => Daemon.busy.indexOf(method) >= 0))
                root.dismiss();
        }
    }
}
