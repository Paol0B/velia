pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import QtQuick.Window
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// The settings, in the right frame of the main window: a list of sections
// and the section chosen by `Navigation.section`. Below `wideWidth` the
// list becomes a menu above the section. Each section is made when it is
// opened.
FocusScope {
    id: root

    objectName: "settingsView"

    readonly property real wideWidth: 600
    readonly property bool wide: width >= wideWidth
    // The sections of the settings, in the order of the list.
    readonly property var sections: [
        {id: "protocol", title: KI18n.i18n("Protocol")},
        {id: "netshield", title: KI18n.i18n("NetShield")},
        {id: "kill-switch", title: KI18n.i18n("Kill switch")},
        {id: "port-forwarding", title: KI18n.i18n("Port forwarding")},
        {id: "split-tunneling", title: KI18n.i18n("Split tunneling")},
        {id: "vpn-accelerator", title: KI18n.i18n("VPN Accelerator")},
        {id: "connection", title: KI18n.i18n("Connection preferences")},
        {id: "advanced", title: KI18n.i18n("Advanced")},
        {id: "startup", title: KI18n.i18n("Startup")},
        {id: "general", title: KI18n.i18n("General")},
        {id: "support", title: KI18n.i18n("Support")},
        {id: "about", title: KI18n.i18n("About")}
    ].filter(section => root.available.indexOf(section.id) >= 0)
    // The sections that exist.
    readonly property var available: ["protocol", "netshield", "kill-switch", "port-forwarding", "split-tunneling", "vpn-accelerator", "connection", "advanced", "startup", "general", "support", "about"]
    readonly property string current: {
        const wanted = Navigation.section;
        return available.indexOf(wanted) >= 0 ? wanted : (sections.length > 0 ? sections[0].id : "");
    }
    readonly property var currentTitle: sections.find(section => section.id === current)?.title ?? ""

    Rectangle {
        anchors.fill: parent
        color: Theme.backgroundNorm
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: Theme.space4
        spacing: Theme.space3

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.space2

            // A round button with the arrow, so it reads as a button and not as part of the title.
            Controls.ToolButton {
                id: backButton

                objectName: "frameBack"
                focus: true
                text: KI18n.i18n("Back")
                display: Controls.AbstractButton.IconOnly
                implicitWidth: 36
                implicitHeight: 36
                Accessible.name: text
                Controls.ToolTip.visible: hovered
                Controls.ToolTip.text: text
                Controls.ToolTip.delay: Kirigami.Units.toolTipDelay
                contentItem: VeliaIcon {
                    name: "chevron-left"
                    color: Theme.textNorm
                }
                background: Rectangle {
                    radius: height / 2
                    color: backButton.down ? Qt.alpha(Theme.textNorm, 0.18)
                        : backButton.hovered ? Qt.alpha(Theme.textNorm, 0.12) : Qt.alpha(Theme.textNorm, 0.06)
                    border.width: backButton.visualFocus ? 2 : 0
                    border.color: Theme.stateSelected
                }
                onClicked: Navigation.back()
            }

            Kirigami.Heading {
                objectName: "settingsHeading"
                Layout.fillWidth: true
                level: 1
                text: KI18n.i18n("Settings")
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                Accessible.role: Accessible.Heading
                Accessible.name: text
            }
        }

        ReconnectBanner {
            Layout.fillWidth: true
        }

        // The list as a menu, only in a narrow frame.
        Loader {
            objectName: "settingsNavMenuLoader"
            Layout.fillWidth: true
            active: !root.wide
            visible: active
            sourceComponent: Controls.ComboBox {
                objectName: "settingsNavMenu"
                model: root.sections
                textRole: "title"
                valueRole: "id"
                currentIndex: Math.max(0, root.sections.findIndex(section => section.id === root.current))
                Accessible.name: KI18n.i18n("Section")
                onActivated: Navigation.open("settings", currentValue)
            }
        }

        RowLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            spacing: Theme.space4

            Flickable {
                id: navFlick

                objectName: "settingsNav"
                Layout.preferredWidth: Kirigami.Units.gridUnit * 11
                Layout.fillHeight: true
                visible: root.wide
                contentWidth: width
                contentHeight: navColumn.implicitHeight
                boundsBehavior: Flickable.StopAtBounds
                clip: true

                ColumnLayout {
                    id: navColumn

                    width: navFlick.width
                    spacing: 0

                    Repeater {
                        model: root.sections

                        delegate: Controls.ItemDelegate {
                            id: entry

                            required property var modelData

                            objectName: "nav-" + modelData.id
                            Layout.fillWidth: true
                            text: modelData.title
                            highlighted: modelData.id === root.current
                            // The chosen section: a quiet pill, as in the sidebar, not the style's accent.
                            background: Rectangle {
                                radius: Theme.radius
                                color: entry.highlighted ? Qt.alpha(Theme.textNorm, 0.10)
                                    : entry.hovered ? Qt.alpha(Theme.textNorm, 0.05) : "transparent"
                                border.width: entry.visualFocus ? 2 : 0
                                border.color: Theme.stateSelected
                            }
                            contentItem: Controls.Label {
                                text: entry.text
                                textFormat: Text.PlainText
                                wrapMode: Text.Wrap
                                verticalAlignment: Text.AlignVCenter
                                color: entry.highlighted ? Theme.textNorm : Theme.textWeak
                                font.weight: entry.highlighted ? Font.DemiBold : Font.Normal
                            }
                            Accessible.name: text
                            Accessible.description: highlighted ? KI18n.i18n("Current section") : ""
                            onClicked: Navigation.open("settings", modelData.id)
                        }
                    }
                }
            }

            Flickable {
                id: flick

                objectName: "settingsContent"
                Layout.fillWidth: true
                Layout.fillHeight: true
                contentWidth: width
                contentHeight: heading.height + Theme.space3 + ((sectionLoader.item as Item)?.implicitHeight ?? 0)
                boundsBehavior: Flickable.StopAtBounds
                clip: true
                Controls.ScrollBar.vertical: Controls.ScrollBar {}

                readonly property real columnWidth: Math.min(Kirigami.Units.gridUnit * 36, width - Theme.space4)

                Kirigami.Heading {
                    id: heading

                    objectName: "sectionHeading"
                    width: flick.columnWidth
                    level: 2
                    text: root.currentTitle
                    textFormat: Text.PlainText
                    wrapMode: Text.Wrap
                    Accessible.role: Accessible.Heading
                    Accessible.name: text
                }

                Loader {
                    id: sectionLoader

                    y: heading.height + Theme.space3
                    width: flick.columnWidth
                    sourceComponent: root.componentFor(root.current)
                }
            }
        }
    }

    // The control that has the focus shows: the section scrolls to it.
    Connections {
        target: root.Window.window

        function onActiveFocusItemChanged(): void {
            const focused = root.Window.window.activeFocusItem;
            if (!focused || !flick.contentItem.children.length || !sectionLoader.item)
                return;
            for (let o = focused; o; o = o.parent) {
                if (o === sectionLoader) {
                    const top = focused.mapToItem(flick.contentItem, 0, 0).y;
                    const bottom = top + focused.height;
                    if (top < flick.contentY)
                        flick.contentY = Math.max(0, top - Theme.space3);
                    else if (bottom > flick.contentY + flick.height)
                        flick.contentY = Math.min(flick.contentHeight - flick.height, bottom - flick.height + Theme.space3);
                    return;
                }
            }
        }
    }

    function componentFor(id: string): Component {
        switch (id) {
        case "protocol": return protocolSection;
        case "netshield": return netShieldSection;
        case "kill-switch": return killSwitchSection;
        case "split-tunneling": return splitSection;
        case "port-forwarding": return portForwardingSection;
        case "vpn-accelerator": return acceleratorSection;
        case "connection": return connectionSection;
        case "startup": return startupSection;
        case "general": return generalSection;
        case "support": return supportSection;
        case "advanced": return advancedSection;
        case "about": return aboutSection;
        default: return null;
        }
    }

    Component {
        id: protocolSection

        ProtocolSection {
        }
    }

    Component {
        id: netShieldSection

        NetShieldSection {
        }
    }

    Component {
        id: killSwitchSection

        KillSwitchSection {
        }
    }

    Component {
        id: splitSection

        SplitTunnelingSection {
        }
    }

    Component {
        id: advancedSection

        AdvancedSection {
        }
    }

    Component {
        id: portForwardingSection

        PortForwardingSection {
        }
    }

    Component {
        id: acceleratorSection

        VpnAcceleratorSection {
        }
    }

    Component {
        id: connectionSection

        ConnectionSection {
        }
    }

    Component {
        id: startupSection

        StartupSection {
        }
    }

    Component {
        id: generalSection

        GeneralSection {
        }
    }

    Component {
        id: supportSection

        SupportSection {
        }
    }

    Component {
        id: aboutSection

        AboutSection {
        }
    }
}
