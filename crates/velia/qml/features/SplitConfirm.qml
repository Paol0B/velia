import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia

// Asks before a change of split tunneling that closes or breaks open
// connections while it is engaged: `velia-helper` closes the sockets of the
// apps whose mark goes (they move into the VPN), and the connections of apps
// or addresses that move out of it may stop working. `ask` opens it with the
// texts and the change to send; Cancel, the default, sends nothing.
OverlayDialog {
    id: root

    objectName: "splitConfirm"

    property string message
    property string confirmText
    // The change for Daemon.setSettings once the user agrees.
    property var change: null

    // Opens the dialog for `change`.
    function ask(title: string, message: string, confirmText: string, change: var, focusBack: Item): void {
        root.title = title;
        root.message = message;
        root.confirmText = confirmText;
        root.change = change;
        root.returnFocusTo = focusBack;
        open();
    }

    onOpened: cancel.forceActiveFocus(Qt.TabFocusReason)

    Controls.Label {
        objectName: "splitConfirmText"
        Layout.fillWidth: true
        text: root.message
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textNorm
    }

    buttons: [
        Controls.Button {
            objectName: "splitConfirmApply"
            text: root.confirmText
            Accessible.name: text
            onClicked: {
                const change = root.change;
                root.close();
                if (change !== null)
                    Daemon.setSettings(change);
            }
        },
        Controls.Button {
            id: cancel

            objectName: "splitConfirmCancel"
            highlighted: true
            text: KI18n.i18n("Cancel")
            Accessible.name: text
            onClicked: root.close()
        }
    ]
}
