pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia
import "../logic/Format.js" as Format
import "../logic/HeaderState.js" as HeaderState

// The title and the subtitle of the status page: "Unprotected", "Connecting",
// "Protected" with the session time, and so on. The gradient is behind it.
ColumnLayout {
    id: root

    // The daemon's ConnectionState.
    property string connectionState: "disconnected"
    property bool killSwitchActive: false
    property string killSwitchMode: "off"
    // Unix seconds the tunnel came up, and when the next attempt starts.
    property real since: 0
    property real nextAttempt: 0

    property real now: Date.now() / 1000
    // On the glass page: a shield and the title in one line, in the colors of the state.
    property bool glass: false

    readonly property var header: HeaderState.header(connectionState, killSwitchActive, killSwitchMode)
    readonly property bool busy: connectionState === "connecting" || connectionState === "reconnecting" || connectionState === "disconnecting"
    readonly property string title: glass && header.key === "unprotected" ? KI18n.i18n("Not protected") : header.title
    readonly property string subtitle: {
        let main = header.subtitle;
        if (header.subtitleKey === "session")
            main = since > 0 ? (glass ? KI18n.i18n("Connected for %1", Format.duration(now - since)) : Format.duration(now - since)) : "";
        else if (header.subtitleKey === "next-attempt")
            main = HeaderState.reconnectSubtitle(nextAttempt - now);
        else if (glass && header.key === "unprotected")
            main = KI18n.i18n("Websites can see your real location");
        return main;
    }
    // The sentence about the blocked connection, on a line of its own; the
    // page hides it when a banner already says it.
    property bool showNote: true
    readonly property string note: showNote ? header.note : ""
    readonly property color toneColor: {
        if (glass) {
            switch (header.tone) {
            case "danger": return Theme.stateUnprotected;
            case "warning": return Theme.loadHigh;
            case "protected": return Theme.stateProtected;
            default: return Theme.glassText;
            }
        }
        switch (header.tone) {
        case "danger": return Theme.dangerText;
        case "warning": return Theme.warningText;
        case "protected": return Theme.protectedText;
        default: return Theme.textNorm;
        }
    }

    spacing: Theme.space2
    Accessible.role: Accessible.StaticText
    Accessible.name: root.title
    Accessible.description: note === "" ? subtitle : (subtitle === "" ? note : subtitle + " " + note)

    Controls.BusyIndicator {
        objectName: "busy"
        Layout.alignment: Qt.AlignHCenter
        Layout.preferredWidth: Kirigami.Units.iconSizes.medium
        Layout.preferredHeight: Kirigami.Units.iconSizes.medium
        visible: root.busy
        running: root.busy && root.visible
        Accessible.name: KI18n.i18n("Working")
    }

    RowLayout {
        Layout.alignment: Qt.AlignHCenter
        Layout.fillWidth: true
        spacing: Theme.space2

        Item {
            Layout.fillWidth: true
        }

        VeliaIcon {
            visible: root.glass
            implicitWidth: Theme.fontTitle
            implicitHeight: Theme.fontTitle
            name: "shield"
            color: root.toneColor
        }

        Controls.Label {
            objectName: "title"
            Layout.fillWidth: true
            Layout.maximumWidth: implicitWidth
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            text: root.title
            textFormat: Text.PlainText
            color: root.toneColor
            font.pixelSize: Theme.fontTitle
            font.weight: Font.DemiBold
        }

        Item {
            Layout.fillWidth: true
        }
    }

    Controls.Label {
        objectName: "subtitle"
        Layout.fillWidth: true
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: text !== ""
        text: root.subtitle
        textFormat: Text.PlainText
        color: root.glass ? Theme.glassTextWeak : Theme.textWeak
        font.pixelSize: Theme.fontBody
        font.features: {"tnum": 1}
    }

    Controls.Label {
        objectName: "note"
        Layout.fillWidth: true
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.WordWrap
        visible: text !== ""
        text: root.note
        textFormat: Text.PlainText
        color: root.glass ? Theme.glassTextWeak : Theme.textWeak
        font.pixelSize: Theme.fontBody
    }

    // The clock only matters while a time is on screen.
    Timer {
        objectName: "tick"
        interval: 1000
        repeat: true
        running: root.visible && (root.connectionState === "connected" || root.connectionState === "reconnecting")
        onTriggered: root.now = Date.now() / 1000
    }

    onVisibleChanged: if (visible) now = Date.now() / 1000
}
