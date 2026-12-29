pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// The sign-in form. The page only collects the two fields and reports them;
// `AppView` calls the daemon and says what went wrong in `message`.
Kirigami.Page {
    id: root

    objectName: "loginPage"

    // The user name to start from (kept in memory by the window, never on disk).
    property string username
    // The inline error of the last attempt.
    property string message
    // A notice above the form, such as "Your session expired".
    property string notice
    // The account has only a security key: a link to its security settings.
    property bool securityLink: false

    // The password goes up in this signal and is never kept.
    signal submitted(string user, string password)

    function submit() {
        if (usernameField.text === "" || passwordField.text === "")
            return;
        const user = usernameField.text;
        root.submitted(user, passwordField.take());
    }

    onMessageChanged: if (message !== "") passwordField.forceActiveFocus()

    padding: 0
    globalToolBarStyle: Kirigami.ApplicationHeaderStyle.None

    Flickable {
        id: flick

        anchors.fill: parent
        contentWidth: width
        contentHeight: Math.max(height, form.implicitHeight + Theme.space8 * 2)
        boundsBehavior: Flickable.StopAtBounds
        clip: true
        Controls.ScrollBar.vertical: Controls.ScrollBar {}

        ColumnLayout {
            id: form

            x: Math.round((flick.width - width) / 2)
            y: Math.max(Theme.space8, Math.round((flick.height - implicitHeight) / 2))
            width: Math.min(Theme.loginWidth, flick.width - Theme.space4 * 2)
            spacing: Theme.space3

            Kirigami.Icon {
                Layout.alignment: Qt.AlignHCenter
                Layout.preferredWidth: Kirigami.Units.iconSizes.huge
                Layout.preferredHeight: Kirigami.Units.iconSizes.huge
                source: "qrc:/velia/app/io.github.paol0b.Velia.svg"
                Accessible.ignored: true
            }

            Kirigami.Heading {
                Layout.fillWidth: true
                Layout.topMargin: Theme.space2
                horizontalAlignment: Text.AlignHCenter
                level: 1
                type: Kirigami.Heading.Type.Primary
                text: KI18n.i18n("Sign in")
                textFormat: Text.PlainText
            }

            Controls.Label {
                Layout.fillWidth: true
                Layout.bottomMargin: Theme.space3
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                text: KI18n.i18n("Use your Proton account")
                textFormat: Text.PlainText
                color: Theme.textWeak
            }

            NoticeBanner {
                objectName: "noticeBanner"
                Layout.fillWidth: true
                visible: root.notice !== ""
                tone: "warning"
                text: root.notice
            }

            KillSwitchBanner {
                Layout.fillWidth: true
            }

            Controls.Label {
                Layout.fillWidth: true
                text: KI18n.i18n("Email or username")
                textFormat: Text.PlainText
                color: Theme.textWeak
                font.pixelSize: Theme.fontCaption
            }

            Controls.TextField {
                id: usernameField

                objectName: "usernameField"
                Layout.fillWidth: true
                Layout.topMargin: -Theme.space2
                text: root.username
                inputMethodHints: Qt.ImhNoAutoUppercase | Qt.ImhEmailCharactersOnly | Qt.ImhNoPredictiveText
                Accessible.name: KI18n.i18n("Email or username")
                KeyNavigation.tab: passwordField
                onAccepted: passwordField.forceActiveFocus()
                Component.onCompleted: if (text === "") forceActiveFocus()
            }

            Controls.Label {
                Layout.fillWidth: true
                text: KI18n.i18n("Password")
                textFormat: Text.PlainText
                color: Theme.textWeak
                font.pixelSize: Theme.fontCaption
            }

            SecretField {
                id: passwordField

                objectName: "passwordField"
                Layout.fillWidth: true
                Layout.topMargin: -Theme.space2
                label: KI18n.i18n("Password")
                onAccepted: root.submit()
                Component.onCompleted: if (usernameField.text !== "") forceActiveFocus()
            }

            Controls.Label {
                objectName: "loginError"
                Layout.fillWidth: true
                visible: root.message !== ""
                wrapMode: Text.Wrap
                text: root.message
                textFormat: Text.PlainText
                color: Theme.dangerText
                Accessible.role: Accessible.AlertMessage
                Accessible.name: text
            }

            Kirigami.LinkButton {
                objectName: "accountSecurityLink"
                Layout.fillWidth: true
                visible: root.securityLink
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                text: KI18n.i18n("Open account security settings")
                Accessible.name: text
                onClicked: Qt.openUrlExternally("https://account.proton.me/")
            }

            Controls.Button {
                objectName: "signInButton"
                Layout.fillWidth: true
                Layout.topMargin: Theme.space2
                highlighted: true
                enabled: usernameField.text !== "" && passwordField.text !== ""
                text: KI18n.i18n("Sign in")
                Accessible.name: text
                onClicked: root.submit()
            }

            Flow {
                Layout.alignment: Qt.AlignHCenter
                Layout.topMargin: Theme.space2
                Layout.maximumWidth: form.width
                spacing: Theme.space4

                Kirigami.LinkButton {
                    objectName: "createAccountLink"
                    text: KI18n.i18n("Create an account")
                    Accessible.name: text
                    onClicked: Qt.openUrlExternally("https://account.proton.me/signup")
                }

                Kirigami.LinkButton {
                    objectName: "forgotPasswordLink"
                    text: KI18n.i18n("Forgot password?")
                    Accessible.name: text
                    onClicked: Qt.openUrlExternally("https://account.proton.me/reset-password")
                }
            }
        }
    }
}
