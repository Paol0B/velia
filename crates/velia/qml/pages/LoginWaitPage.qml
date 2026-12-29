pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// A login or a session restore is in progress. The call can last up to
// 90 s: the page says so and offers "Cancel" (not while the daemon restores
// the saved session, which is quick and cannot be cancelled).
Kirigami.Page {
    id: root

    objectName: "loginWaitPage"

    // Milliseconds before "This is taking longer than usual."
    property int slowAfter: 15000
    property bool cancellable: true
    property bool slow: false

    signal cancelRequested

    padding: 0
    globalToolBarStyle: Kirigami.ApplicationHeaderStyle.None

    // Once, when the wait is long.
    Timer {
        objectName: "slowTimer"
        interval: root.slowAfter
        running: root.visible && !root.slow
        onTriggered: root.slow = true
    }

    ColumnLayout {
        anchors.centerIn: parent
        width: Math.min(Theme.loginWidth, parent.width - Theme.space4 * 2)
        spacing: Theme.space3

        Controls.BusyIndicator {
            objectName: "busy"
            Layout.alignment: Qt.AlignHCenter
            Layout.preferredWidth: Kirigami.Units.iconSizes.large
            Layout.preferredHeight: Kirigami.Units.iconSizes.large
            running: root.visible
            Accessible.name: KI18n.i18n("Working")
        }

        Kirigami.Heading {
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            level: 1
            type: Kirigami.Heading.Type.Primary
            text: KI18n.i18n("Signing in")
            textFormat: Text.PlainText
        }

        Controls.Label {
            objectName: "slowLabel"
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            visible: root.slow
            text: KI18n.i18n("This is taking longer than usual.")
            textFormat: Text.PlainText
            color: Theme.textWeak
        }

        Controls.Button {
            objectName: "cancelButton"
            Layout.alignment: Qt.AlignHCenter
            Layout.topMargin: Theme.space3
            visible: root.cancellable
            text: KI18n.i18n("Cancel")
            Accessible.name: text
            onClicked: root.cancelRequested()
        }
    }
}
