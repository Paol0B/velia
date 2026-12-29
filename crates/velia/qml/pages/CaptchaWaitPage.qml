import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// While the CAPTCHA window is open: a spinner and Cancel. The spinner turns
// only while this page is shown.
Kirigami.Page {
    id: root

    objectName: "captchaWaitPage"

    signal cancelRequested

    padding: 0
    globalToolBarStyle: Kirigami.ApplicationHeaderStyle.None

    Keys.onEscapePressed: root.cancelRequested()

    ColumnLayout {
        anchors.centerIn: parent
        width: Math.min(Theme.loginWidth, root.width - Theme.space4 * 2)
        spacing: Theme.space4

        Controls.BusyIndicator {
            objectName: "captchaBusy"
            Layout.alignment: Qt.AlignHCenter
            running: root.visible
            Accessible.ignored: true
        }

        Controls.Label {
            objectName: "captchaText"
            Layout.fillWidth: true
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            text: KI18n.i18n("Complete the verification in the window that opened.")
            textFormat: Text.PlainText
            Accessible.role: Accessible.StaticText
            Accessible.name: text
        }

        // Only the daemon may reach Proton while the kill switch blocks, so
        // the window's page cannot load.
        Controls.Label {
            objectName: "captchaKillSwitch"
            Layout.fillWidth: true
            visible: Daemon.killSwitchActive && Daemon.connectionState !== "connected"
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            text: KI18n.i18n("The kill switch is blocking the verification page. Cancel, then use Disable kill switch on the sign-in page.")
            textFormat: Text.PlainText
            color: Theme.textWeak
            Accessible.role: Accessible.StaticText
            Accessible.name: text
        }

        Controls.Button {
            objectName: "captchaCancel"
            Layout.alignment: Qt.AlignHCenter
            text: KI18n.i18n("Cancel")
            Accessible.name: text
            onClicked: root.cancelRequested()
            Component.onCompleted: forceActiveFocus()
        }
    }
}
