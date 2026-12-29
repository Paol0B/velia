pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia
import "../logic/HeaderState.js" as HeaderState

// What the VPN is, or would be, connected to: the flag (two for Secure Core)
// or the profile icon, the name, the features and the button of the state.
Rectangle {
    id: root

    // The daemon's ConnectionState.
    property string connectionState: "disconnected"
    property string title
    property string subtitle
    property string code
    property string entryCode
    property string profileCategory
    property string profileColor: "blue"
    property int features: 0
    property bool freePlan: false
    // Unix seconds from which "Change server" is allowed.
    property real changeServerAt: 0
    // A call to the daemon is in flight.
    property bool busy: false
    // Inside a glass panel: no background of its own, the text in the glass colors.
    property bool glass: false

    signal connectClicked
    signal cancelClicked
    signal disconnectClicked
    signal changeServerClicked

    readonly property string button: HeaderState.header(connectionState, false, "off").button
    readonly property bool narrow: width < Kirigami.Units.gridUnit * 30

    implicitWidth: Kirigami.Units.gridUnit * 20
    implicitHeight: grid.implicitHeight + Theme.space4 * 2
    radius: Theme.radius
    color: glass ? "transparent" : Theme.backgroundWeak
    border.width: glass ? 0 : 1
    border.color: Theme.borderWeak
    Accessible.role: Accessible.Grouping
    Accessible.name: root.title
    Accessible.description: root.subtitle

    GridLayout {
        id: grid

        anchors.fill: parent
        anchors.margins: Theme.space4
        columns: root.narrow ? 1 : 3
        columnSpacing: Theme.space4
        rowSpacing: Theme.space3

        RowLayout {
            Layout.fillWidth: true
            Layout.columnSpan: root.narrow ? 1 : 2
            spacing: Theme.space4

            Item {
                Layout.alignment: Qt.AlignVCenter
                Layout.preferredWidth: 54
                Layout.preferredHeight: 36

                ProfileIcon {
                    anchors.left: parent.left
                    visible: root.profileCategory !== ""
                    category: root.profileCategory
                    color: root.profileColor
                }

                FlagIcon {
                    visible: root.profileCategory === ""
                    code: root.code
                    entryCode: root.entryCode
                }
            }

            ColumnLayout {
                Layout.fillWidth: true
                spacing: Theme.space1

                Controls.Label {
                    id: titleLabel

                    objectName: "title"
                    property bool elideAllowed: true
                    Layout.fillWidth: true
                    text: root.title
                    textFormat: Text.PlainText
                    elide: Text.ElideRight
                    color: root.glass ? Theme.glassText : Theme.textNorm
                    font.pixelSize: Theme.fontSubtitle
                    font.weight: Font.DemiBold

                    HoverHandler {
                        id: titleHover
                    }

                    Loader {
                        active: titleHover.hovered && titleLabel.truncated
                        sourceComponent: PlainToolTip {
                            visible: true
                            text: root.title
                        }
                    }
                }

                Controls.Label {
                    objectName: "subtitle"
                    property bool elideAllowed: true
                    Layout.fillWidth: true
                    visible: text !== ""
                    text: root.subtitle
                    textFormat: Text.PlainText
                    elide: Text.ElideRight
                    color: root.glass ? Theme.glassTextWeak : Theme.textWeak
                    font.pixelSize: Theme.fontBody
                }

                // Under the name, wrapping: the name keeps its room, the tags never run out of the card.
                FeatureTags {
                    Layout.fillWidth: true
                    Layout.topMargin: Theme.space1
                    features: root.features
                }
            }
        }

        RowLayout {
            Layout.alignment: root.narrow ? Qt.AlignLeft : Qt.AlignVCenter | Qt.AlignRight
            spacing: Theme.space2
            visible: root.button !== "none"

            ChangeServerButton {
                id: changeServer

                objectName: "change-server"
                visible: root.freePlan && root.connectionState === "connected"
                enabled: !root.busy && !changeServer.waiting
                changeServerAt: root.changeServerAt
                onClicked: root.changeServerClicked()
            }

            Controls.Button {
                id: connectButton

                objectName: "connect"
                Keys.onReturnPressed: clicked()
                Keys.onEnterPressed: clicked()
                visible: root.button === "connect"
                enabled: !root.busy
                text: KI18n.i18n("Connect")
                Accessible.name: KI18n.i18n("Connect")
                Accessible.description: root.title
                flat: root.glass
                highlighted: !root.glass
                font.weight: root.glass ? Font.DemiBold : Font.Normal

                GlassSkin {
                    button: connectButton
                    active: root.glass
                    fill: Theme.stateProtected
                    textColor: Theme.stateOnProtected
                }

                Binding {
                    target: connectButton
                    property: "leftPadding"
                    value: Theme.space6
                    when: root.glass
                }

                Binding {
                    target: connectButton
                    property: "rightPadding"
                    value: Theme.space6
                    when: root.glass
                }
                onClicked: root.connectClicked()
            }

            Controls.Button {
                id: cancelButton

                objectName: "cancel"
                Keys.onReturnPressed: clicked()
                Keys.onEnterPressed: clicked()
                visible: root.button === "cancel"
                text: KI18n.i18n("Cancel")
                Accessible.name: KI18n.i18n("Cancel")
                font.weight: root.glass ? Font.DemiBold : Font.Normal
                leftPadding: root.glass ? Theme.space6 : undefined
                rightPadding: root.glass ? Theme.space6 : undefined

                GlassSkin {
                    button: cancelButton
                    active: root.glass
                }
                onClicked: root.cancelClicked()
            }

            Controls.Button {
                id: disconnectButton

                objectName: "disconnect"
                Keys.onReturnPressed: clicked()
                Keys.onEnterPressed: clicked()
                visible: root.button === "disconnect"
                enabled: !root.busy
                text: KI18n.i18n("Disconnect")
                Accessible.name: KI18n.i18n("Disconnect")
                font.weight: root.glass ? Font.DemiBold : Font.Normal
                leftPadding: root.glass ? Theme.space6 : undefined
                rightPadding: root.glass ? Theme.space6 : undefined

                GlassSkin {
                    button: disconnectButton
                    active: root.glass
                }
                onClicked: root.disconnectClicked()
            }
        }
    }
}
