import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import Velia

// A modal dialog over the whole window, made here (Kirigami.Dialog has
// unnamed inner buttons). The window behind is dimmed; the focus goes in at
// opening, Tab stays inside, Esc closes only the topmost dialog, and the
// focus goes back to `returnFocusTo`. No endless animation.
Controls.Popup {
    id: root

    property string title
    // Where the focus goes after closing.
    property Item returnFocusTo: null
    // The body.
    default property alias content: body.data
    // The buttons, right-aligned in the footer.
    property alias buttons: buttonRow.data

    parent: Controls.Overlay.overlay
    anchors.centerIn: parent
    width: Math.min(Theme.space8 * 15, (parent ? parent.width : 480) - Theme.space6 * 2)
    height: Math.min(implicitHeight, (parent ? parent.height : 640) - Theme.space6 * 2)
    modal: true
    dim: true
    focus: true
    closePolicy: Controls.Popup.CloseOnEscape
    padding: Theme.space6
    enter: null
    exit: null

    // The window behind, darkened.
    Controls.Overlay.modal: Rectangle {
        color: Theme.backdropNorm
    }

    background: Rectangle {
        radius: Theme.radius
        color: Theme.backgroundNorm
        border.width: 1
        border.color: Theme.borderNorm
    }

    onOpened: {
        const first = body.nextItemInFocusChain(true);
        if (first && first !== body)
            first.forceActiveFocus(Qt.TabFocusReason);
        else
            contentItem.forceActiveFocus(Qt.TabFocusReason);
    }
    onClosed: if (returnFocusTo) returnFocusTo.forceActiveFocus(Qt.OtherFocusReason)

    contentItem: Flickable {
        objectName: "dialogContent"
        implicitHeight: column.implicitHeight
        contentWidth: width
        contentHeight: column.implicitHeight
        boundsBehavior: Flickable.StopAtBounds
        clip: true
        Controls.ScrollBar.vertical: Controls.ScrollBar {}
        Accessible.role: Accessible.Dialog
        Accessible.name: root.title

        ColumnLayout {
            id: column

            width: parent.width
            spacing: Theme.space4

            Controls.Label {
                objectName: "dialogTitle"
                Layout.fillWidth: true
                text: root.title
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                font.pixelSize: Theme.fontSubtitle
                font.weight: Font.DemiBold
                color: Theme.textNorm
                Accessible.role: Accessible.Heading
                Accessible.name: text
            }

            ColumnLayout {
                id: body

                Layout.fillWidth: true
                spacing: Theme.space3
            }

            Flow {
                id: buttonRow

                Layout.fillWidth: true
                Layout.topMargin: Theme.space2
                layoutDirection: Qt.RightToLeft
                spacing: Theme.space2
            }
        }
    }
}
