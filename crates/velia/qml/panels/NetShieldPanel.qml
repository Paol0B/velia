import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import QtQuick.Window
import org.kde.ki18n
import Velia

// NetShield: the control and, while connected, what it blocked: read when
// the panel opens and every 30 s while it stays open and the window shows.
QuickPanel {
    id: root

    objectName: "netShieldPanel"
    title: KI18n.i18n("NetShield")

    readonly property bool connected: Daemon.connectionState === "connected"
    // The window of the button the panel belongs to (a popup has no Window attached).
    readonly property var window: anchorItem ? anchorItem.Window.window : null
    readonly property bool windowShown: window !== null && window.visible && window.visibility !== Window.Minimized
    // Blocked since the connection started; undefined until the first answer.
    property var stats: null

    Connections {
        target: Daemon

        function onNetShieldStatsArrived(stats: var): void {
            root.stats = stats;
        }
    }

    onConnectedChanged: if (!connected) stats = null

    Timer {
        objectName: "netShieldStatsTimer"
        interval: 30000
        repeat: true
        running: root.visible && root.connected && root.windowShown
        triggeredOnStart: true
        onTriggered: Daemon.netShieldStats()
    }

    UpsellNote {
        objectName: "panelUpsell"
        Layout.fillWidth: true
        visible: Daemon.maxTier === 0
        feature: KI18n.i18n("NetShield")
    }

    NetShieldControl {
        Layout.fillWidth: true
    }

    Controls.Label {
        objectName: "netShieldPanelDnsNote"
        Layout.fillWidth: true
        visible: Effective.netShieldOffByDns
        text: KI18n.i18n("NetShield is off while custom DNS servers are set.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.warningText
    }

    ColumnLayout {
        objectName: "netShieldStats"
        Layout.fillWidth: true
        visible: root.connected && root.stats !== null && Effective.netShieldLevel > 0
        spacing: Theme.space1

        component StatLine: RowLayout {
            id: line

            required property string label
            required property var amount

            Layout.fillWidth: true

            Controls.Label {
                Layout.fillWidth: true
                text: line.label
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                color: Theme.textWeak
            }

            Controls.Label {
                text: String(line.amount)
                textFormat: Text.PlainText
                color: Theme.textNorm
                font.weight: Font.DemiBold
            }
        }

        StatLine {
            objectName: "statAds"
            label: KI18n.i18n("Ads blocked")
            amount: root.stats?.Ads ?? 0
        }

        StatLine {
            objectName: "statTrackers"
            label: KI18n.i18n("Trackers blocked")
            amount: root.stats?.Trackers ?? 0
        }

        StatLine {
            objectName: "statMalware"
            label: KI18n.i18n("Malware blocked")
            amount: root.stats?.Malware ?? 0
        }
    }

    OpenSettingsLink {
        onClicked: {
            root.close();
            Navigation.open("settings", "netshield");
        }
    }
}
