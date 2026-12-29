pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// The code of the authenticator app: one field of six digits.
Kirigami.Page {
    id: root

    objectName: "twoFactorPage"

    // The inline error of the last attempt.
    property string message
    // The account also has a security key, which Velia cannot use yet.
    property bool keyNote: false

    // The code goes up in this signal and is never kept.
    signal submitted(string code)
    signal backClicked

    function submit() {
        if (!codeField.acceptableInput)
            return;
        const code = codeField.text;
        codeField.text = "";
        root.submitted(code);
    }

    padding: 0
    globalToolBarStyle: Kirigami.ApplicationHeaderStyle.None

    Keys.onEscapePressed: root.backClicked()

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
                text: KI18n.i18n("Two-factor authentication")
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
            }

            Controls.Label {
                Layout.fillWidth: true
                Layout.bottomMargin: Theme.space3
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.Wrap
                text: KI18n.i18n("Enter the 6-digit code from your authenticator app.")
                textFormat: Text.PlainText
                color: Theme.textWeak
            }

            Controls.TextField {
                id: codeField

                objectName: "codeField"
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignHCenter
                font.pixelSize: Theme.fontSubtitle
                font.features: {"tnum": 1}
                maximumLength: 6
                validator: RegularExpressionValidator {
                    regularExpression: /^[0-9]{6}$/
                }
                inputMethodHints: Qt.ImhDigitsOnly | Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                Accessible.name: KI18n.i18n("Authentication code")
                Accessible.description: KI18n.i18n("6 digits")
                onAccepted: root.submit()
                Component.onCompleted: forceActiveFocus()
            }

            Controls.Label {
                objectName: "securityKeyNote"
                Layout.fillWidth: true
                visible: root.keyNote
                wrapMode: Text.Wrap
                text: KI18n.i18n("Security keys are not supported yet: use your authenticator app.")
                textFormat: Text.PlainText
                color: Theme.textWeak
                font.pixelSize: Theme.fontCaption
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

            Controls.Button {
                objectName: "authenticateButton"
                Layout.fillWidth: true
                Layout.topMargin: Theme.space2
                highlighted: true
                enabled: codeField.acceptableInput
                text: KI18n.i18n("Authenticate")
                Accessible.name: text
                onClicked: root.submit()
            }

            Controls.Button {
                objectName: "backButton"
                Layout.fillWidth: true
                flat: true
                text: KI18n.i18n("Back")
                Accessible.name: text
                onClicked: root.backClicked()
            }
        }
    }
}
