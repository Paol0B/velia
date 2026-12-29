pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls

// A tooltip that shows its text literally: for text from the daemon, the API
// or the user, which must never be read as markup.
Controls.ToolTip {
    id: root

    delay: 700
    contentItem: Controls.Label {
        text: root.text
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: root.palette.toolTipText
    }
}
