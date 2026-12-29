import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import Velia

// A small panel 320 px wide on the left of `anchorItem` (a button of the
// right bar). Esc or a click outside closes it; the focus goes in when it
// opens and back to `anchorItem` when it closes.
Controls.Popup {
    id: root

    property Item anchorItem: null
    property string title
    default property alias content: body.data

    // Left of the button, its top level with the button's; never past the
    // left, top or bottom edge of the window. Placed at each opening: the
    // button may have moved.
    function place(): void {
        if (!anchorItem || !anchorItem.Window.window)
            return;
        const at = anchorItem.mapToItem(null, 0, 0);
        const window = anchorItem.Window.window;
        x = Math.max(Theme.space2 - at.x, -width - Theme.space2);
        y = Math.max(Theme.space2 - at.y, Math.min(0, window.height - Theme.space2 - height - at.y));
    }

    parent: anchorItem
    width: 320
    height: Math.min(implicitHeight, anchorItem && anchorItem.Window.window
                     ? anchorItem.Window.window.height - Theme.space2 * 2 : implicitHeight)
    modal: false
    focus: true
    closePolicy: Controls.Popup.CloseOnEscape | Controls.Popup.CloseOnPressOutsideParent
    padding: Theme.space4
    enter: null
    exit: null

    background: Rectangle {
        radius: Theme.radius
        color: Theme.backgroundNorm
        border.width: 1
        border.color: Theme.borderNorm
    }

    onAboutToShow: place()
    onHeightChanged: if (visible) place()
    onOpened: {
        const first = body.nextItemInFocusChain(true);
        if (first && first !== body)
            first.forceActiveFocus(Qt.TabFocusReason);
        else
            contentItem.forceActiveFocus(Qt.TabFocusReason);
    }
    onClosed: if (anchorItem) anchorItem.forceActiveFocus(Qt.OtherFocusReason)

    contentItem: Flickable {
        objectName: "panelContent"
        implicitHeight: column.implicitHeight
        contentWidth: width
        contentHeight: column.implicitHeight
        boundsBehavior: Flickable.StopAtBounds
        clip: true
        Accessible.role: Accessible.Dialog
        Accessible.name: root.title

        ColumnLayout {
            id: column

            width: parent.width
            spacing: Theme.space3

            Controls.Label {
                objectName: "panelTitle"
                Layout.fillWidth: true
                text: root.title
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                font.pixelSize: Theme.fontBodyMedium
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
        }
    }
}
