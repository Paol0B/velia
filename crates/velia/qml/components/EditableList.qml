pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia

// A list of short texts (networks, DNS servers, Wi-Fi names) with a field to
// add one. The list shows `model` (the daemon's values) and never changes by
// itself: added(value) and removed(value) ask. "Add" is on only for a value
// that `validator` takes and that is not in the list yet.
ColumnLayout {
    id: root

    // The entries, strings.
    property var model: []
    property string placeholder
    // value → bool; empty takes everything not blank.
    property var validator: null
    // The name of the field, for screen readers.
    property string fieldName: placeholder

    signal added(string value)
    signal removed(string value)

    readonly property string candidate: field.text.trim()
    // False when the list is full: nothing more can be added.
    property bool canAdd: true
    readonly property bool valid: canAdd && candidate !== "" && root.model.indexOf(candidate) < 0
                                  && (root.validator === null || root.validator(candidate))

    function add(): void {
        if (!valid)
            return;
        const value = candidate;
        field.clear();
        root.added(value);
    }

    spacing: Theme.space2

    Repeater {
        model: root.model

        delegate: RowLayout {
            id: entry

            required property string modelData

            Layout.fillWidth: true
            spacing: Theme.space2

            Controls.Label {
                Layout.fillWidth: true
                text: entry.modelData
                textFormat: Text.PlainText
                elide: Text.ElideMiddle
                property bool elideAllowed: true
                color: Theme.textNorm
            }

            Controls.ToolButton {
                id: removeButton

                objectName: "remove"
                icon.name: "list-remove"
                display: Controls.AbstractButton.IconOnly
                text: KI18n.i18n("Remove %1", entry.modelData)
                Accessible.name: text
                onClicked: root.removed(entry.modelData)

                PlainToolTip {
                    objectName: "tip"
                    visible: removeButton.hovered
                    text: removeButton.text
                }
            }
        }
    }

    RowLayout {
        Layout.fillWidth: true
        spacing: Theme.space2

        Controls.TextField {
            id: field

            objectName: "addField"
            Layout.fillWidth: true
            Layout.minimumWidth: Theme.space8 * 3
            placeholderText: root.placeholder
            inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
            Accessible.name: root.fieldName
            onAccepted: root.add()
        }

        Controls.Button {
            objectName: "addButton"
            enabled: root.valid
            icon.name: "list-add"
            text: KI18n.i18n("Add")
            Accessible.name: text
            onClicked: root.add()
        }
    }
}
