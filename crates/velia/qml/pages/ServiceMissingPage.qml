pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// The daemon is not on the bus. Nothing of the old state stays on screen;
// the page leaves by itself when the daemon appears.
Kirigami.Page {
    id: root

    objectName: "serviceMissingPage"

    // The start failed.
    property bool failed: false

    signal startRequested

    padding: 0
    globalToolBarStyle: Kirigami.ApplicationHeaderStyle.None

    // The first moments of the app, before the daemon's first answer, are not
    // a missing service: the page appears after a short pause.
    opacity: 0
    SequentialAnimation on opacity {
        objectName: "appear"
        running: true

        PauseAnimation {
            duration: Kirigami.Units.veryLongDuration
        }

        NumberAnimation {
            to: 1
            duration: Kirigami.Units.longDuration
        }
    }

    ColumnLayout {
        anchors.centerIn: parent
        width: Math.min(Theme.loginWidth + Theme.space8 * 2, parent.width - Theme.space4 * 2)
        spacing: Theme.space3

        Kirigami.Icon {
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: Kirigami.Units.iconSizes.enormous
            Layout.preferredHeight: Kirigami.Units.iconSizes.enormous
            source: "network-disconnect"
            Accessible.ignored: true
        }

        Kirigami.Heading {
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            level: 1
            type: Kirigami.Heading.Type.Primary
            text: KI18n.i18n("The Velia service is not running")
            textFormat: Text.PlainText
        }

        Controls.Label {
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            text: KI18n.i18n("Velia needs its background service to work.")
            textFormat: Text.PlainText
            color: Theme.textWeak
        }

        Controls.Label {
            objectName: "startError"
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            visible: root.failed
            text: KI18n.i18n("Could not start the service. Check it with \"systemctl --user status velia-daemon\".")
            textFormat: Text.PlainText
            color: Theme.dangerText
            Accessible.role: Accessible.AlertMessage
            Accessible.name: text
        }

        Controls.Button {
            objectName: "startServiceButton"
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Theme.space3
            highlighted: true
            enabled: Daemon.busy.indexOf("StartService") < 0
            text: enabled ? KI18n.i18n("Start service") : KI18n.i18n("Starting…")
            Accessible.name: KI18n.i18n("Start service")
            onClicked: root.startRequested()
        }
    }
}
