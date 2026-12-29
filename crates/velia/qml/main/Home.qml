pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import QtQuick.Window
import org.kde.ki18n
import Velia
import "../logic/ErrorCatalog.js" as ErrorCatalog
import "../logic/HeaderState.js" as HeaderState

// The status page: the map over the whole page, and over it the glass: the status and the banners
// at the top, the connection and its details in one panel at the bottom.
Item {
    id: root

    objectName: "home"

    // The map is not made in tests that do not look at it, nor in the compact window.
    property bool mapEnabled: true
    // The last target the user sent from this window: "Try again" repeats it.
    property var lastTarget: ({})
    // The target above was sent from this window and its connection has not finished yet
    // (it came up or failed): only then it says where the connection goes. A connection
    // started elsewhere (the tray, the CLI) leaves it false.
    property bool targetPending: false

    // The distance from the left and the right edge of the page to the free space between the
    // sidebar (or its rail) and the bar of features.
    property real leftReserve: 0
    property real rightReserve: 0
    readonly property real panelWidth: Math.max(0, Math.min(640, free.width - Theme.space3 * 2))
    // The map, once it is made: the glass panels blur it.
    readonly property Item mapItem: mapLoader.item as Item
    // The glass panel of the connection, at the bottom.
    readonly property Item connectionPanel: panel

    signal countryRequested(string code)
    signal targetChosen(var target)

    readonly property bool windowShown: Window.window !== null && Window.window.visible
                                        && Window.window.visibility !== Window.Minimized
    readonly property string connState: Daemon.connectionState
    readonly property bool online: connState === "connected" || connState === "reconnecting"
    readonly property var connection: Daemon.connection
    readonly property var header: HeaderState.header(Daemon.connectionState, Daemon.killSwitchActive, Daemon.killSwitchMode)
    readonly property bool freePlan: Daemon.maxTier === 0
    readonly property var errorInfo: ErrorCatalog.describe(Daemon.lastErrorCode, Daemon.lastErrorMessage)
    readonly property bool hasError: ErrorMemory.visibleError
    // A refused user action takes the panel before the daemon's LastError.
    readonly property bool actionFailed: ActionFailure.shown
    // Where the API sees the user, with the country as a name.
    readonly property var locationView: Object.assign({}, Daemon.location, Daemon.location.Country
                                                      ? {Country: AppInfo.countryName(Daemon.location.Country)} : {})
    // The first frame of the page is on screen: the map may load.
    property bool firstFrame: false

    // The target a click on "Connect" sends: the fastest server, or, while
    // connected, a switch to it.
    function connectFastest(): void {
        send({});
    }

    function rememberTarget(target: var): void {
        lastTarget = target;
        targetPending = true;
    }

    function send(target: var): void {
        const sent = Object.assign({}, target);
        rememberTarget(sent);
        root.targetChosen(sent);
        if (online)
            sent.Switch = true;
        Daemon.connectTo(sent);
    }

    function retry(): void {
        if (Daemon.busy.indexOf("Connect") >= 0 || Daemon.busy.indexOf("Reconnect") >= 0)
            return;
        if (online)
            Daemon.reconnect();
        else
            Daemon.connectTo(root.lastTarget);
    }

    function runAction(action: string): void {
        if (action === "retry")
            root.retry();
        else if (action === "sign-in")
            Daemon.logout();
        else if (action === "report")
            Qt.openUrlExternally(AppInfo.reportIssueUrl);
        else if (action === "open-settings")
            Navigation.open("settings", ErrorCatalog.lookup(errorPanel.code).section);
    }

    // The country of the card: the connection's, else (while the tunnel comes up) the one this window asked for.
    readonly property string shownCountry: connection.Country ?? (connState !== "disconnected" && targetPending ? (lastTarget.Country ?? "") : "")

    onConnStateChanged: {
        if (connState === "connected" || connState === "disconnected")
            targetPending = false;
    }

    // Where the user is when no tunnel runs: the card shows it as the place of the connection.
    readonly property string homeCountry: connState === "disconnected" ? (Daemon.location.Country ?? "") : ""
    readonly property string cardCountry: shownCountry !== "" ? shownCountry : homeCountry

    function titleOf(): string {
        if (connection.ProfileName)
            return connection.ProfileName;
        const code = shownCountry !== "" ? shownCountry : homeCountry;
        return code === "" ? KI18n.i18n("Fastest country") : AppInfo.countryName(code);
    }

    function subtitleOf(): string {
        if (connection.Server === undefined) {
            if (connState !== "disconnected")
                return "";
            return Daemon.location.Ip ? KI18n.i18n("Your IP %1 is visible", Daemon.location.Ip)
                                      : KI18n.i18n("The best server is picked for you.");
        }
        return connection.City ? KI18n.i18nc("city, then the server", "%1, server %2", connection.City, connection.Server)
                               : connection.Server;
    }

    Window.onWindowChanged: firstFrame = false

    // The map sits under everything; the glass panels float over it.
    Rectangle {
        anchors.fill: parent
        color: Theme.mainBackground
    }

    Connections {
        target: root.Window.window
        enabled: !root.firstFrame

        function onFrameSwapped(): void {
            root.firstFrame = true;
        }
    }

    Loader {
        id: mapLoader

        objectName: "mapLoader"
        anchors.fill: parent
        asynchronous: true
        active: root.mapEnabled && root.firstFrame
        sourceComponent: WorldMap {
            objectName: "worldMap"
            onCountryClicked: code => root.countryRequested(code)
        }
    }

    // The free space between the sidebar and the bar of features: the status, the banners and
    // the connection panel are centered in it.
    Item {
        id: free

        x: root.leftReserve
        width: Math.max(0, root.width - root.leftReserve - root.rightReserve)
        height: root.height

        ColumnLayout {
            id: column

            anchors.top: parent.top
            anchors.topMargin: Theme.space6
            anchors.horizontalCenter: parent.horizontalCenter
            width: root.panelWidth
            spacing: Theme.space3

            StatusHeader {
                objectName: "statusHeader"
                Layout.fillWidth: true
                Layout.bottomMargin: Theme.space2
                glass: true
                connectionState: Daemon.connectionState
                killSwitchActive: Daemon.killSwitchActive
                killSwitchMode: Daemon.killSwitchMode
                showNote: !killSwitchBanner.blocking
                since: root.connection.Since ?? 0
                nextAttempt: root.connection.NextAttempt ?? 0
            }

            GlassPanel {
                Layout.fillWidth: true
                visible: reconnectBanner.needed
                implicitHeight: reconnectBanner.implicitHeight
                radius: Theme.space4
                source: root.mapItem

                ReconnectBanner {
                    id: reconnectBanner

                    anchors.fill: parent
                }
            }

            GlassPanel {
                Layout.fillWidth: true
                visible: killSwitchBanner.blocking
                implicitHeight: killSwitchBanner.implicitHeight
                radius: Theme.space4
                source: root.mapItem

                KillSwitchBanner {
                    id: killSwitchBanner

                    anchors.fill: parent
                }
            }

            GlassPanel {
                Layout.fillWidth: true
                visible: root.actionFailed || (root.hasError && root.errorInfo.kind === "error")
                implicitHeight: errorPanel.implicitHeight
                radius: Theme.space4
                source: root.mapItem

                ErrorPanel {
                    id: errorPanel

                    objectName: "errorPanel"
                    anchors.fill: parent
                    code: root.actionFailed ? ActionFailure.code : Daemon.lastErrorCode
                    message: root.actionFailed ? ActionFailure.message : Daemon.lastErrorMessage
                    onActionClicked: action => root.runAction(action)
                    onDismissed: root.actionFailed ? ActionFailure.dismiss() : ErrorMemory.dismiss()
                }
            }

            GlassPanel {
                Layout.fillWidth: true
                visible: !root.actionFailed && root.hasError && root.errorInfo.kind === "notice"
                implicitHeight: noticeBanner.implicitHeight
                radius: Theme.space4
                source: root.mapItem

                NoticeBanner {
                    id: noticeBanner

                    objectName: "noticeBanner"
                    anchors.fill: parent
                    tone: "warning"
                    text: root.errorInfo.message === "" ? root.errorInfo.title : root.errorInfo.title + ". " + root.errorInfo.message
                    actionText: KI18n.i18n("Dismiss")
                    onActionClicked: ErrorMemory.dismiss()
                }
            }
        }

        // The connection and its facts in one panel, at the bottom.
        GlassPanel {
            id: panel

            objectName: "connectionPanel"
            anchors.bottom: parent.bottom
            anchors.bottomMargin: Theme.space3
            anchors.horizontalCenter: parent.horizontalCenter
            width: root.panelWidth
            height: panelColumn.implicitHeight
            radius: 22
            source: root.mapItem

            ColumnLayout {
                id: panelColumn

                anchors.top: parent.top
                anchors.left: parent.left
                anchors.right: parent.right
                spacing: 0

                ConnectionCard {
                    objectName: "connectionCard"
                    Layout.fillWidth: true
                    glass: true
                    connectionState: Daemon.connectionState
                    title: root.titleOf()
                    subtitle: root.subtitleOf()
                    code: root.cardCountry
                    entryCode: root.connection.EntryCountry ?? ""
                    profileCategory: root.connection.ProfileName ? "browsing" : ""
                    features: root.connection.Features ?? 0
                    freePlan: root.freePlan
                    changeServerAt: Daemon.changeServerAt
                    busy: Daemon.busy.indexOf("Connect") >= 0 || Daemon.busy.indexOf("Disconnect") >= 0
                          || Daemon.busy.indexOf("Reconnect") >= 0 || Daemon.busy.indexOf("ChangeServer") >= 0
                    onConnectClicked: root.connectFastest()
                    onCancelClicked: if (Daemon.busy.indexOf("Disconnect") < 0) Daemon.disconnectVpn()
                    onDisconnectClicked: Daemon.disconnectVpn()
                    onChangeServerClicked: Daemon.changeServer()
                }

                Rectangle {
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.space4
                    Layout.rightMargin: Theme.space4
                    implicitHeight: 1
                    color: Theme.glassBorder
                }

                DetailsPanel {
                    id: details

                    objectName: "detailsPanel"
                    Layout.fillWidth: true
                    glass: true
                    connected: Daemon.connectionState === "connected"
                    location: root.locationView
                    connection: root.connection
                    rxBytes: Traffic.rxBytes
                    txBytes: Traffic.txBytes
                    rxSpeed: Traffic.rxSpeed
                    txSpeed: Traffic.txSpeed
                    history: Traffic.history
                }
            }
        }
    }

    // The speed of the tunnel, once a second, only while connected and shown.
    Timer {
        objectName: "trafficTimer"
        interval: 1000
        repeat: true
        running: root.visible && root.windowShown && Daemon.connectionState === "connected"
        triggeredOnStart: true
        onTriggered: Traffic.sample()
    }
}
