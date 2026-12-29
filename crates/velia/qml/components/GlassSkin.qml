pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Templates as T
import Velia

// Gives a button of the glass design its own pill and its own label. The desktop
// style draws a button's text in its background: replacing the background alone
// leaves the button blank, so both are replaced together. When `active` is false
// the button keeps the style's look.
QtObject {
    id: skin

    required property T.AbstractButton button
    property bool active: true
    // The pill's fill and the label's color. The default is a quiet glass button.
    property color fill: Qt.alpha(Theme.glassText, 0.12)
    property color textColor: Theme.glassText
    // An icon of assets/icons before the text, or "" for none.
    property string iconName: ""
    // false: the icon alone; the text stays the accessible name.
    property bool showText: true
    // The least height of the pill; the padding around the label may make it taller.
    property real height: 36

    readonly property Rectangle pill: Rectangle {
        implicitHeight: skin.height
        radius: height / 2
        color: skin.button?.down ? Qt.darker(skin.fill, 1.15)
            : skin.button?.hovered ? Qt.lighter(skin.fill, 1.12) : skin.fill
        opacity: skin.button?.enabled ? 1 : 0.5
        border.width: skin.button?.visualFocus ? 2 : 0
        border.color: Theme.stateSelected
    }

    // The label, centered in the room the button gives it.
    readonly property Item label: Item {
        implicitWidth: labelRow.implicitWidth
        implicitHeight: labelRow.implicitHeight
        opacity: skin.button?.enabled ? 1 : 0.6

        Row {
            id: labelRow

            anchors.centerIn: parent
            spacing: Theme.space1

            VeliaIcon {
                anchors.verticalCenter: parent.verticalCenter
                visible: skin.iconName !== ""
                name: skin.iconName
                color: skin.textColor
            }

            Controls.Label {
                anchors.verticalCenter: parent.verticalCenter
                visible: skin.showText
                text: skin.button?.text ?? ""
                textFormat: Text.PlainText

                Binding on font {
                    when: skin.button !== null
                    value: skin.button?.font
                }
                color: skin.textColor
            }
        }
    }

    readonly property Binding backgroundBinding: Binding {
        target: skin.button
        property: "background"
        value: skin.pill
        when: skin.active
    }

    readonly property Binding contentBinding: Binding {
        target: skin.button
        property: "contentItem"
        value: skin.label
        when: skin.active
    }
}
