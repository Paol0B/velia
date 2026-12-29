pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import QtQuick.Window
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia
import "../logic/HeaderState.js" as HeaderState

// The compact window: the status, the connection card, the six latest
// connections and the buttons to open the main window or close this one. No
// map and no details. Out of the account it only says to open the app.
Rectangle {
    id: root

    objectName: "compactView"

    // The most recents shown.
    readonly property int maxRecents: 6
    readonly property bool inAccount: Daemon.present && Daemon.sessionState === "logged-in"
    readonly property var connection: Daemon.connection
    readonly property var header: HeaderState.header(Daemon.connectionState, Daemon.killSwitchActive, Daemon.killSwitchMode)
    readonly property bool online: Daemon.connectionState === "connected" || Daemon.connectionState === "reconnecting"
    readonly property bool windowShown: Window.window !== null && Window.window.visible
                                        && Window.window.visibility !== Window.Minimized

    signal openMainRequested
    signal closeRequested

    // The glass design of the main window, without the map: always dark, so the
    // colors of Kirigami inside are the glass tokens in the light KDE theme too.
    color: Theme.mainBackground
    Kirigami.Theme.inherit: false
    Kirigami.Theme.colorSet: Kirigami.Theme.Window
    Kirigami.Theme.textColor: Theme.glassText
    Kirigami.Theme.disabledTextColor: Theme.glassTextWeak
    Kirigami.Theme.highlightColor: Theme.stateSelected
    Kirigami.Theme.hoverColor: Theme.stateSelected
    Kirigami.Theme.focusColor: Theme.stateSelected
    Kirigami.Theme.backgroundColor: Theme.mainBackground
    Kirigami.Theme.alternateBackgroundColor: Theme.mainBackground
    focus: true
    Keys.onEscapePressed: root.closeRequested()

    function titleOf(): string {
        if (connection.ProfileName)
            return connection.ProfileName;
        const code = connection.Country ?? "";
        return code === "" ? KI18n.i18n("Fastest country") : AppInfo.countryName(code);
    }

    function subtitleOf(): string {
        if (connection.Server === undefined)
            return Daemon.connectionState === "disconnected" ? KI18n.i18n("The best server is picked for you.") : "";
        return connection.City ? connection.City + " · " + connection.Server : connection.Server;
    }

    function send(target: var): void {
        const sent = Object.assign({}, target);
        if (online)
            sent.Switch = true;
        Daemon.connectTo(sent);
    }

    StatusGradient {
        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        implicitHeight: Kirigami.Units.gridUnit * 12
        gradient: root.header.gradient
        visible: root.windowShown && root.inAccount
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.space4
        spacing: Theme.space3
        visible: root.windowShown

        // In the account.
        StatusHeader {
            objectName: "statusHeader"
            Layout.fillWidth: true
            Layout.topMargin: Theme.space2
            visible: root.inAccount
            glass: true
            connectionState: Daemon.connectionState
            killSwitchActive: Daemon.killSwitchActive
            killSwitchMode: Daemon.killSwitchMode
            since: root.connection.Since ?? 0
            nextAttempt: root.connection.NextAttempt ?? 0
        }

        GlassPanel {
            Layout.fillWidth: true
            visible: root.inAccount
            implicitHeight: card.implicitHeight
            radius: Theme.space4

            ConnectionCard {
                id: card

                objectName: "connectionCard"
                anchors.fill: parent
                glass: true
                connectionState: Daemon.connectionState
                title: root.titleOf()
                subtitle: root.subtitleOf()
                code: root.connection.Country ?? ""
                entryCode: root.connection.EntryCountry ?? ""
                profileCategory: root.connection.ProfileName ? "browsing" : ""
                features: root.connection.Features ?? 0
                freePlan: Daemon.maxTier === 0
                changeServerAt: Daemon.changeServerAt
                busy: Daemon.busy.indexOf("Connect") >= 0 || Daemon.busy.indexOf("Disconnect") >= 0
                      || Daemon.busy.indexOf("Reconnect") >= 0 || Daemon.busy.indexOf("ChangeServer") >= 0
                onConnectClicked: root.send({})
                onCancelClicked: if (Daemon.busy.indexOf("Disconnect") < 0) Daemon.disconnectVpn()
                onDisconnectClicked: Daemon.disconnectVpn()
                onChangeServerClicked: Daemon.changeServer()
            }
        }

        // A user action the daemon refused.
        ErrorPanel {
            objectName: "actionFailure"
            Layout.fillWidth: true
            visible: root.inAccount && ActionFailure.shown
            code: ActionFailure.code
            message: ActionFailure.message
            onActionClicked: action => {
                if (action === "retry")
                    root.send({});
            }
            onDismissed: ActionFailure.dismiss()
        }

        Controls.ScrollView {
            id: recentsView

            objectName: "recentsView"
            Layout.fillWidth: true
            Layout.fillHeight: true
            visible: root.inAccount && recents.count > 0
            contentWidth: availableWidth

            ColumnLayout {
                width: recentsView.availableWidth
                spacing: 0

                Controls.Label {
                    Layout.fillWidth: true
                    Layout.leftMargin: Theme.space3
                    Layout.bottomMargin: Theme.space1
                    text: KI18n.i18n("Recents")
                    textFormat: Text.PlainText
                    color: Theme.glassTextWeak
                    font.pixelSize: Theme.fontCaption
                    font.weight: Font.DemiBold
                }

                Repeater {
                    model: RecentModel {
                        id: recents
                    }

                    delegate: ConnectionRowDelegate {
                        id: row

                        required property int index
                        required property var target

                        Layout.fillWidth: true
                        visible: index < root.maxRecents
                        Layout.preferredHeight: visible ? implicitHeight : 0
                        onConnectRequested: {
                            if (Daemon.connectionState === "connecting" || Daemon.connectionState === "disconnecting"
                                    || Daemon.busy.indexOf("Connect") >= 0)
                                return;
                            Daemon.connectTo(root.online ? Object.assign({Switch: true}, row.target) : row.target);
                        }
                        onPinRequested: recents.pin(row.index, !row.pinned)
                        onRemoveRequested: recents.remove(row.index)
                    }
                }
            }
        }

        Item {
            Layout.fillHeight: true
            visible: root.inAccount && recents.count === 0
        }

        // Out of the account, or the service is not running.
        KillSwitchBanner {
            Layout.fillWidth: true
            allowed: !root.inAccount
        }

        Item {
            Layout.fillHeight: true
            visible: !root.inAccount
        }

        Kirigami.Icon {
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: Kirigami.Units.iconSizes.huge
            Layout.preferredHeight: Kirigami.Units.iconSizes.huge
            visible: !root.inAccount
            source: "qrc:/velia/app/io.github.paol0b.Velia.svg"
            Accessible.ignored: true
        }

        Controls.Label {
            objectName: "signInHint"
            Layout.fillWidth: true
            visible: !root.inAccount
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            text: Daemon.present ? KI18n.i18n("Open the app to sign in") : KI18n.i18n("The Velia service is not running")
            textFormat: Text.PlainText
            color: Theme.glassText
            font.pixelSize: Theme.fontBodyMedium
        }

        Item {
            Layout.fillHeight: true
            visible: !root.inAccount
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.space2

            Controls.Button {
                id: openButton

                objectName: "openButton"
                Layout.fillWidth: true
                text: KI18n.i18n("Open Velia")
                font.weight: Font.DemiBold
                Accessible.name: text
                onClicked: root.openMainRequested()

                // Out of the account it is the way on: the accent; in it, a quiet glass button.
                GlassSkin {
                    button: openButton
                    fill: root.inAccount ? Qt.alpha(Theme.glassText, 0.12) : Theme.stateSelected
                    textColor: root.inAccount ? Theme.glassText : Theme.mainBackground
                }
            }

            Controls.Button {
                id: closeButton

                objectName: "closeButton"
                Layout.fillWidth: !root.inAccount
                leftPadding: Theme.space6
                rightPadding: Theme.space6
                visible: true
                text: KI18n.i18n("Close")
                font.weight: Font.DemiBold
                Accessible.name: text
                onClicked: root.closeRequested()

                GlassSkin {
                    button: closeButton
                }
            }
        }
    }
}
