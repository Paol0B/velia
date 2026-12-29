pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import Velia

// One choice among a few (radio buttons). `current` is the daemon's value
// and never changes by itself: a choice asks with chosen(value). Up and
// Down move between the options, Space chooses. An option whose `enabled` is
// false in the model is off. While `busyValue` is set,
// every option is off and that one shows a spinner.
ColumnLayout {
    id: root

    // [{value, text, description}], description optional.
    property var model: []
    property string current
    property string busyValue
    // The name of the group, for screen readers.
    property string title
    // The objectName of an option is this followed by its value.
    property string optionPrefix: "choice-"

    signal chosen(string value)

    spacing: Theme.space1
    Accessible.role: Accessible.Grouping
    Accessible.name: title

    Repeater {
        id: options

        model: root.model

        delegate: ColumnLayout {
            id: option

            required property var modelData
            required property int index

            Layout.fillWidth: true
            spacing: 0

            RowLayout {
                Layout.fillWidth: true
                spacing: Theme.space2

                Controls.RadioButton {
                    id: radio

                    objectName: root.optionPrefix + option.modelData.value
                    Layout.fillWidth: true
                    autoExclusive: false
                    enabled: root.busyValue === "" && option.modelData.enabled !== false
                    checked: option.modelData.value === root.current
                    text: option.modelData.text
                    Accessible.name: option.modelData.text
                    Accessible.description: option.modelData.description ?? ""
                    contentItem: Controls.Label {
                        leftPadding: radio.indicator.width + radio.spacing
                        text: radio.text
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                        verticalAlignment: Text.AlignVCenter
                        color: radio.enabled ? Theme.textNorm : Theme.textDisabled
                    }
                    Keys.onDownPressed: root.focusOption(option.index + 1)
                    Keys.onUpPressed: root.focusOption(option.index - 1)
                    onClicked: {
                        checked = Qt.binding(() => option.modelData.value === root.current);
                        if (option.modelData.value !== root.current)
                            root.chosen(option.modelData.value);
                    }
                }

                Controls.BusyIndicator {
                    objectName: "choiceBusy"
                    Layout.preferredWidth: Theme.space6
                    Layout.preferredHeight: Theme.space6
                    visible: root.busyValue === option.modelData.value
                    running: visible
                    Accessible.ignored: true
                }
            }

            Controls.Label {
                objectName: "choiceDescription"
                Layout.fillWidth: true
                Layout.leftMargin: Theme.space6 + Theme.space2
                visible: text !== ""
                text: option.modelData.description ?? ""
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                color: Theme.textWeak
                font.pixelSize: Theme.fontCaption
                Accessible.ignored: true
            }
        }
    }

    function focusOption(index: int): void {
        if (index < 0 || index >= options.count)
            return;
        const row = options.itemAt(index);
        if (row)
            row.children[0].children[0].forceActiveFocus(Qt.TabFocusReason);
    }
}
