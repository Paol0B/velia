pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia
import "../logic/Format.js" as Format

// The facts under the status: disconnected, where the API sees the user
// (IP, country, provider); connected, the VPN's IP, the server's load, the
// protocol, the volume and the speed with its chart.
Rectangle {
    id: root

    property bool connected: false
    // The daemon's Location and Connection.
    property var location: ({})
    property var connection: ({})
    property real rxBytes: 0
    property real txBytes: 0
    property real rxSpeed: 0
    property real txSpeed: 0
    property var history: []
    // Inside a glass panel: no background of its own; connected, the four facts in a row
    // (the volume and the chart stay in the plain panel); disconnected, one line of advice.
    property bool glass: false

    readonly property string protocol: {
        const name = connection.Protocol === "stealth" ? KI18n.i18n("Stealth") : KI18n.i18n("WireGuard");
        return connection.Smart === true ? KI18n.i18nc("protocol, then the Smart choice", "%1 (Smart)", name) : name;
    }

    implicitWidth: Kirigami.Units.gridUnit * 20
    implicitHeight: (glass ? glassContent.wanted : grid.implicitHeight) + Theme.space4 * 2
    radius: Theme.radius
    color: glass ? "transparent" : Theme.backgroundWeak
    border.width: glass ? 0 : 1
    border.color: Theme.borderWeak
    Accessible.role: Accessible.Grouping
    Accessible.name: KI18n.i18n("Connection details")

    component Key: Controls.Label {
        Layout.alignment: Qt.AlignTop
        Layout.maximumWidth: Kirigami.Units.gridUnit * 10
        elide: Text.ElideRight
        color: Theme.textWeak
        font.pixelSize: Theme.fontBody
    }

    component Value: Controls.Label {
        property bool elideAllowed: true
        Layout.fillWidth: true
        Layout.alignment: Qt.AlignTop
        textFormat: Text.PlainText
        elide: Text.ElideRight
        color: Theme.textNorm
        font.pixelSize: Theme.fontBody
        font.features: {"tnum": 1}
    }

    GridLayout {
        id: grid

        anchors.fill: parent
        anchors.margins: Theme.space4
        visible: !root.glass
        columns: 2
        columnSpacing: Theme.space6
        rowSpacing: Theme.space3

        Key {
            visible: !root.connected
            text: KI18n.i18n("Your IP")
        }

        Value {
            objectName: "your-ip"
            visible: !root.connected
            text: root.location.Ip ?? "-"
        }

        Key {
            visible: !root.connected
            text: KI18n.i18n("Country")
        }

        Value {
            objectName: "country"
            visible: !root.connected
            text: root.location.Country ?? "-"
        }

        Key {
            visible: !root.connected
            text: KI18n.i18n("ISP")
        }

        Value {
            objectName: "isp"
            visible: !root.connected
            text: root.location.Isp ?? "-"
        }

        Key {
            visible: root.connected
            text: KI18n.i18n("VPN IP")
        }

        // The VPN's address: Location keeps the real one while connected.
        Value {
            objectName: "vpn-ip"
            visible: root.connected
            text: root.connection.ExitIp ?? "-"
        }

        Key {
            visible: root.connected
            text: KI18n.i18n("Server load")
        }

        LoadIndicator {
            objectName: "load"
            Layout.alignment: Qt.AlignTop
            visible: root.connected
            load: root.connection.Load ?? 0
        }

        Key {
            visible: root.connected
            text: KI18n.i18n("Protocol")
        }

        Value {
            objectName: "protocol"
            visible: root.connected
            text: root.protocol
        }

        Key {
            visible: root.connected
            text: KI18n.i18n("Volume")
        }

        Value {
            objectName: "volume"
            visible: root.connected
            text: KI18n.i18nc("downloaded and uploaded data", "↓ %1   ↑ %2", Format.dataSize(root.rxBytes), Format.dataSize(root.txBytes))
        }

        Key {
            visible: root.connected
            text: KI18n.i18n("Speed")
        }

        Value {
            objectName: "speed"
            visible: root.connected
            text: KI18n.i18nc("download and upload speed", "↓ %1   ↑ %2", Format.speed(root.rxSpeed), Format.speed(root.txSpeed))
        }

        SpeedChart {
            objectName: "chart"
            Layout.columnSpan: 2
            Layout.fillWidth: true
            visible: root.connected
            history: root.history
        }
    }

    component GlassKey: Controls.Label {
        Layout.fillWidth: true
        elide: Text.ElideRight
        color: Theme.glassTextWeak
        font.pixelSize: Theme.fontCaption
    }

    component GlassValue: Controls.Label {
        property bool elideAllowed: true
        Layout.fillWidth: true
        textFormat: Text.PlainText
        elide: Text.ElideRight
        color: Theme.glassText
        font.pixelSize: Theme.fontBody
        font.weight: Font.DemiBold
        font.features: {"tnum": 1}
    }

    Item {
        id: glassContent

        readonly property real wanted: root.connected ? facts.implicitHeight : advice.implicitHeight

        anchors.fill: parent
        anchors.margins: Theme.space4
        visible: root.glass

        Controls.Label {
            id: advice

            objectName: "advice"
            anchors.left: parent.left
            anchors.right: parent.right
            visible: !root.connected
            wrapMode: Text.WordWrap
            text: KI18n.i18n("Connect picks the fastest server near you. Or choose a country on the map.")
            textFormat: Text.PlainText
            color: Theme.glassTextWeak
            font.pixelSize: Theme.fontBody
        }

        GridLayout {
            id: facts

            anchors.left: parent.left
            anchors.right: parent.right
            visible: root.connected
            columns: root.width >= Kirigami.Units.gridUnit * 30 ? 4 : 2
            columnSpacing: Theme.space4
            rowSpacing: Theme.space3

            ColumnLayout {
                Layout.fillWidth: true
                spacing: Theme.space1

                GlassKey {
                    text: KI18n.i18n("Your IP")
                }

                GlassValue {
                    objectName: "glass-vpn-ip"
                    text: root.connection.ExitIp ?? "-"
                }
            }

            ColumnLayout {
                Layout.fillWidth: true
                spacing: Theme.space1

                GlassKey {
                    text: KI18n.i18n("Server load")
                }

                LoadIndicator {
                    objectName: "glassLoad"
                    load: root.connection.Load ?? 0
                }
            }

            ColumnLayout {
                Layout.fillWidth: true
                spacing: Theme.space1

                GlassKey {
                    text: KI18n.i18n("Protocol")
                }

                // "WireGuard (Smart)" goes onto two lines before it is cut.
                GlassValue {
                    objectName: "glass-protocol"
                    text: root.protocol
                    wrapMode: Text.Wrap
                    maximumLineCount: 2
                }
            }

            ColumnLayout {
                Layout.fillWidth: true
                spacing: Theme.space1

                GlassKey {
                    text: KI18n.i18n("Speed")
                }

                // Download and upload one under the other: neither is cut.
                GlassValue {
                    objectName: "glass-speed"
                    text: KI18n.i18nc("download speed", "↓ %1", Format.speed(root.rxSpeed))
                }

                GlassValue {
                    objectName: "glass-upload"
                    text: KI18n.i18nc("upload speed", "↑ %1", Format.speed(root.txSpeed))
                }
            }
        }
    }
}
