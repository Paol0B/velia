pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// The features of a server as small tags: P2P (bit 4), Tor (2), Smart routing
// and streaming (8). Each tag has a tooltip that says what it is.
Flow {
    id: root

    property int features: 0

    readonly property var tags: {
        const list = [];
        if (features & 4)
            list.push({icon: "p2p", text: KI18n.i18n("P2P"), tip: KI18n.i18n("P2P: this server allows file sharing")});
        if (features & 2)
            list.push({icon: "tor", text: KI18n.i18n("Tor"), tip: KI18n.i18n("Tor: your traffic goes through the Tor network")});
        if (features & 8) {
            list.push({icon: "smart-routing", text: KI18n.i18n("Smart routing"),
                       tip: KI18n.i18n("Smart routing: the server is in a different country than its location suggests, to give better access")});
            list.push({icon: "streaming", text: KI18n.i18n("Streaming"), tip: KI18n.i18n("Streaming: this server works with streaming services")});
        }
        return list;
    }

    spacing: Theme.space2
    visible: tags.length > 0

    Repeater {
        model: root.tags

        delegate: Item {
            id: tag

            required property var modelData

            implicitWidth: row.implicitWidth + Theme.space2 * 2
            implicitHeight: row.implicitHeight + Theme.space1
            Accessible.role: Accessible.StaticText
            Accessible.name: tag.modelData.text
            Accessible.description: tag.modelData.tip

            Rectangle {
                anchors.fill: parent
                radius: height / 2
                color: Theme.interactionDefault
                border.width: 1
                border.color: Theme.borderWeak
            }

            RowLayout {
                id: row

                anchors.centerIn: parent
                spacing: Theme.space1

                VeliaIcon {
                    name: tag.modelData.icon
                    color: tag.modelData.icon === "tor" ? Theme.glassTor : Theme.textWeak
                    implicitWidth: Kirigami.Units.iconSizes.small
                    implicitHeight: Kirigami.Units.iconSizes.small
                }

                Controls.Label {
                    text: tag.modelData.text
                    color: Theme.textWeak
                    font.pixelSize: Theme.fontCaption
                }
            }

            HoverHandler {
                id: hover
            }

            Controls.ToolTip.visible: hover.hovered
            Controls.ToolTip.delay: Kirigami.Units.toolTipDelay
            Controls.ToolTip.text: tag.modelData.tip
        }
    }
}
