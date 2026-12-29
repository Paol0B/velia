pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Window
import org.kde.ki18n
import Velia

// A password field with its own named show button (the inline button of
// Kirigami.PasswordField has no Accessible.name). Callers read the secret
// once with take(), which empties the field; "Show" turns off when the
// field or its window is hidden.
FocusScope {
    id: root

    // The accessible name and the placeholder.
    property string label
    // Read only for callers: take() gives it and empties the field.
    readonly property string text: input.text
    readonly property int echoMode: input.echoMode
    readonly property int inputMethodHints: input.inputMethodHints
    property bool showing: false

    signal accepted

    // The secret, once: the field is empty afterwards.
    function take(): string {
        const secret = input.text;
        input.clear();
        showing = false;
        return secret;
    }

    function clear(): void {
        input.clear();
        showing = false;
    }

    implicitWidth: input.implicitWidth
    implicitHeight: input.implicitHeight
    activeFocusOnTab: false

    onVisibleChanged: if (!visible) showing = false

    Connections {
        target: root.Window.window

        function onVisibilityChanged(): void {
            const window = root.Window.window;
            if (window && (!window.visible || window.visibility === Window.Minimized))
                root.showing = false;
        }
    }

    Controls.TextField {
        id: input

        objectName: "secretInput"
        anchors.fill: parent
        focus: true
        rightPadding: showButton.width + Theme.space1
        echoMode: root.showing ? TextInput.Normal : TextInput.Password
        inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
        Accessible.name: root.label
        onAccepted: root.accepted()

        Controls.ToolButton {
            id: showButton

            objectName: "showPasswordButton"
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            width: input.height - 2
            height: width
            focusPolicy: Qt.TabFocus
            icon.name: root.showing ? "password-show-off" : "password-show-on"
            display: Controls.AbstractButton.IconOnly
            text: root.showing ? KI18n.i18n("Hide password") : KI18n.i18n("Show password")
            Accessible.name: text
            Controls.ToolTip.visible: hovered || activeFocus
            Controls.ToolTip.text: text
            onClicked: root.showing = !root.showing
        }
    }
}
