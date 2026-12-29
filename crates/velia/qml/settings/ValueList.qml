pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia
import "../logic/SettingsText.js" as SettingsText

// A saved list of short values (DNS servers, Wi-Fi names, locations): the
// list scrolls inside its own area, each value has "Remove", and values are
// added by a field (checked by `validator`) or by `addClicked`. The list is
// the saved one and never changes by itself: added and removed ask.
ColumnLayout {
    id: root

    // The values, strings.
    property var entries: []
    // What a value shows as; the value itself by default.
    property var display: value => value
    // With a field: its placeholder; without one, only the button.
    property bool withField: true
    property string placeholder
    property var validator: null
    // Without a field: the text of the button that asks for a value.
    property string addText
    property string emptyText
    // The most values the daemon keeps: the field is off at that count, and
    // a line says why.
    property int limit: 100
    // The state: the list's key in `Settings`, for the line under it.
    property string key
    property bool locked: false

    readonly property bool busy: Daemon.busy.indexOf("SetSettings:" + key) >= 0
    readonly property string status: SettingsState.statuses[key] ?? "in-effect"
    // The latest refusal when the page was made: older ones are not shown.
    property real since: -1
    readonly property var refusal: SettingsText.fresh(SettingsState.errors[key], since)

    Component.onCompleted: since = SettingsText.latestSerial(SettingsState.errors)
    readonly property bool usable: Daemon.present && !SettingsState.busy && !locked && !busy && status !== "locked" && status !== "applying"
    readonly property alias addButton: addButton

    signal added(string value)
    signal removed(string value)
    signal addClicked

    spacing: Theme.space2

    Controls.Label {
        objectName: "emptyList"
        Layout.fillWidth: true
        visible: root.entries.length === 0 && root.emptyText !== ""
        text: root.emptyText
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textWeak
    }

    ListView {
        id: list

        objectName: "valueList"
        Layout.fillWidth: true
        Layout.preferredHeight: Math.min(contentHeight, Theme.space8 * 6)
        visible: root.entries.length > 0
        clip: true
        model: root.entries
        boundsBehavior: Flickable.StopAtBounds
        Controls.ScrollBar.vertical: Controls.ScrollBar {}

        delegate: RowLayout {
            id: row

            required property string modelData

            objectName: "entry"
            width: list.width - Theme.space4
            spacing: Theme.space2

            Controls.Label {
                objectName: "entryName"
                Layout.fillWidth: true
                text: root.display(row.modelData)
                textFormat: Text.PlainText
                elide: Text.ElideMiddle
                color: Theme.textNorm
                property bool elideAllowed: true
            }

            Controls.ToolButton {
                id: removeButton

                objectName: "remove"
                enabled: root.usable
                icon.name: "list-remove"
                display: Controls.AbstractButton.IconOnly
                text: KI18n.i18n("Remove %1", root.display(row.modelData))
                Accessible.name: text
                onClicked: root.removed(row.modelData)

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
            visible: root.withField
            enabled: root.usable && root.entries.length < root.limit
            placeholderText: root.placeholder
            inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
            Accessible.name: root.placeholder
            onAccepted: addButton.clicked()
        }

        Controls.Button {
            id: addButton

            objectName: "addButton"
            enabled: root.usable && root.entries.length < root.limit
                     && (!root.withField || (field.text.trim() !== "" && root.entries.indexOf(field.text.trim()) < 0
                                             && (root.validator === null || root.validator(field.text.trim()))))
            icon.name: "list-add"
            text: root.withField ? KI18n.i18n("Add") : root.addText
            Accessible.name: text
            onClicked: {
                if (!enabled)
                    return;
                if (root.withField) {
                    const value = field.text.trim();
                    field.clear();
                    root.added(value);
                } else {
                    root.addClicked();
                }
            }
        }
    }

    Controls.Label {
        objectName: "limitNote"
        Layout.fillWidth: true
        visible: root.entries.length >= root.limit
        text: KI18n.i18np("The list is full: it holds at most %1 entry.", "The list is full: it holds at most %1 entries.", root.limit)
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textWeak
        font.pixelSize: Theme.fontCaption
    }

    StatusLine {
        objectName: "listStatus"
        Layout.fillWidth: true
        status: root.busy ? "applying" : root.refusal ? "refused" : root.status
        reason: SettingsState.reasons[root.key] ?? ""
        message: root.refusal ? KI18n.i18n("Could not change the setting: %1", root.refusal.message) : ""
    }
}
