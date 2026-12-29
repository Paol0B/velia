pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import QtQuick.Window
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// A row of any of the connection models: the fastest row, a country, a city,
// a server, a profile or a recent. Enter connects; Space, Right and Left
// open and close a country or a city. The delegate reads the roles of the
// models and reports what the user asked through signals.
Controls.ItemDelegate {
    id: root

    required property string kind
    required property int depth
    required property string code
    required property string entryCode
    required property string title
    required property string subtitle
    required property int load
    required property int features
    required property bool locked
    required property bool maintenance
    required property bool expanded
    required property bool current
    required property bool pinned

    signal connectRequested
    signal toggleRequested
    signal pinRequested
    signal removeRequested

    // On a dark surface (the glass) the tones of the dark theme, whatever the theme of the desktop.
    readonly property bool darkSurface: Kirigami.Theme.backgroundColor.hslLightness < 0.5
    readonly property bool expandable: kind === "country" || kind === "city"
    readonly property bool unavailable: locked || maintenance
    readonly property string displayTitle: kind === "fastest" ? KI18n.i18n("Fastest country") : title
    // The actions show on hover and while the row or one of them has the focus.
    readonly property bool focusInside: {
        for (let o = Window.window ? Window.window.activeFocusItem : null; o; o = o.parent) {
            if (o === root)
                return true;
        }
        return false;
    }
    readonly property bool showActions: hovered || focusInside
    // The connection is shown once, on the lowest row that is open to see: an open
    // country or city leaves it to its child and keeps only a green dot.
    readonly property bool currentHere: current && !(expandable && expanded)
    readonly property bool currentInside: current && !currentHere
    // A narrow row keeps the room for the title: the button is only its icon.
    readonly property bool compactActions: width < 220
    // Below this the Connect button is a round arrow, so the title keeps room to be read.
    readonly property bool iconConnect: width < 260
    // What gives way as the row narrows, first to last: the feature tags, the load's bar (the
    // percentage stays), the load while the actions show (the Connect button needs the room), the
    // title (it elides). The maintenance icon never gives way.
    readonly property bool showTags: kind === "server" && features !== 0 && !unavailable && width > Kirigami.Units.gridUnit * 32
    readonly property bool loadBar: width > Kirigami.Units.gridUnit * 22
    readonly property bool showLoad: kind === "server" && !maintenance && !(showActions && !loadBar && !unavailable)

    implicitWidth: Kirigami.Units.gridUnit * 20
    implicitHeight: Math.max(depth === 0 ? 48 : 40, contentItem.implicitHeight + topPadding + bottomPadding)
    leftPadding: Theme.space3 + depth * Theme.space4
    rightPadding: Theme.space3
    topPadding: 0
    bottomPadding: 0
    Accessible.name: displayTitle
    Accessible.description: [subtitle, locked ? KI18n.i18n("Requires a paid plan") : "",
                             maintenance ? KI18n.i18n("Under maintenance") : "",
                             current ? KI18n.i18n("Current connection") : ""].filter(t => t !== "").join(", ")

    onClicked: expandable ? toggleRequested() : connectRequested()

    Keys.onReturnPressed: event => { connectRequested(); event.accepted = true; }
    Keys.onEnterPressed: event => { connectRequested(); event.accepted = true; }
    Keys.onSpacePressed: event => {
        if (expandable)
            toggleRequested();
        else
            connectRequested();
        event.accepted = true;
    }
    Keys.onRightPressed: event => {
        if (expandable && !expanded)
            toggleRequested();
        event.accepted = expandable;
    }
    Keys.onLeftPressed: event => {
        if (expandable && expanded)
            toggleRequested();
        event.accepted = expandable;
    }

    // The current connection: a faint green tint.
    background: Rectangle {
        anchors.topMargin: 1
        anchors.bottomMargin: 1
        radius: 12
        color: root.currentHere ? Qt.alpha(Theme.stateProtected, 0.08)
               : root.highlighted ? Qt.alpha(Theme.glassText, 0.10)
               : root.hovered ? Qt.alpha(Theme.glassText, 0.06) : "transparent"
    }

    contentItem: RowLayout {
        spacing: Theme.space2

        // The arrow's place is kept on every row, so the icons line up.
        Item {
            Layout.preferredWidth: Kirigami.Units.iconSizes.small
            Layout.preferredHeight: Kirigami.Units.iconSizes.small

            Loader {
                anchors.fill: parent
                active: root.expandable
                sourceComponent: VeliaIcon {
                    name: root.expanded ? "chevron-down" : "chevron-right"
                    color: Qt.alpha(Kirigami.Theme.textColor, 0.7)
                }
            }
        }

        // One icon by kind: a flag, the profile square, or a symbol.
        Loader {
            // A city has no icon of its own: its title follows the arrow. A narrow row
            // spares the server icon for the title.
            visible: root.kind !== "city" && !(root.kind === "server" && root.compactActions)
            Layout.preferredWidth: Kirigami.Units.gridUnit * 1.5
            Layout.preferredHeight: Kirigami.Units.iconSizes.smallMedium
            sourceComponent: root.kind === "country" || (root.kind === "recent" && root.code !== "") ? flag
                : root.kind === "profile" ? profile : root.kind === "city" ? null : symbol
        }

        ColumnLayout {
            Layout.fillWidth: true
            spacing: 0

            Controls.Label {
                id: titleLabel

                objectName: "title"
                property bool elideAllowed: true

                Layout.fillWidth: true
                text: root.displayTitle
                textFormat: Text.PlainText
                elide: Text.ElideRight
                color: root.unavailable ? Theme.glassTextWeak : Theme.glassText
                font.pixelSize: Theme.fontBody
                font.weight: root.currentHere ? Font.DemiBold : Font.Normal
                rightPadding: root.currentInside ? insideDot.width + Theme.space2 : 0

                Rectangle {
                    id: insideDot

                    objectName: "currentInsideDot"
                    visible: root.currentInside
                    x: Math.min(titleLabel.contentWidth, titleLabel.width - titleLabel.rightPadding) + Theme.space2
                    anchors.verticalCenter: parent.verticalCenter
                    width: 6
                    height: 6
                    radius: 3
                    color: Theme.stateProtected
                }
            }

            Controls.Label {
                objectName: "subtitle"
                property bool elideAllowed: true

                Layout.fillWidth: true
                visible: text !== ""
                text: root.currentHere && root.subtitle === "" ? KI18n.i18n("Connected") : root.subtitle
                textFormat: Text.PlainText
                elide: Text.ElideRight
                color: root.currentHere ? Theme.stateProtected : Theme.glassTextWeak
                font.pixelSize: Theme.fontCaption
            }
        }

        Loader {
            active: root.showTags
            visible: active
            sourceComponent: FeatureTags {
                features: root.features
            }
        }

        Loader {
            active: root.showLoad
            visible: active
            sourceComponent: LoadIndicator {
                load: root.load
                compact: !root.loadBar
            }
        }

        Loader {
            active: root.locked
            visible: active
            sourceComponent: VeliaIcon {
                objectName: "lock-icon"
                name: "lock"
                color: Qt.alpha(Kirigami.Theme.textColor, 0.7)
                Accessible.ignored: false
                Accessible.role: Accessible.StaticText
                Accessible.name: KI18n.i18n("Requires a paid plan")

                HoverHandler {
                    id: lockHover
                }

                Controls.ToolTip.visible: lockHover.hovered
                Controls.ToolTip.text: KI18n.i18n("Requires a paid plan")
            }
        }

        Loader {
            active: root.maintenance
            visible: active
            sourceComponent: VeliaIcon {
                objectName: "maintenance-icon"
                name: "wrench"
                color: darkSurface ? Theme.glassWarning : Theme.warningText
                Accessible.ignored: false
                Accessible.role: Accessible.StaticText
                Accessible.name: KI18n.i18n("Under maintenance")

                HoverHandler {
                    id: wrenchHover
                }

                Controls.ToolTip.visible: wrenchHover.hovered
                Controls.ToolTip.text: KI18n.i18n("Under maintenance")
            }
        }

        Loader {
            active: root.kind === "recent" && root.showActions
            visible: active
            sourceComponent: Controls.ToolButton {
                objectName: "pin-button"
                display: Controls.AbstractButton.IconOnly
                // The style does not tint a ToolButton's icon: the icon is drawn by the item.
                contentItem: VeliaIcon {
                    name: root.pinned ? "pin-slash" : "pin"
                    color: Qt.alpha(Kirigami.Theme.textColor, 0.7)
                }
                text: root.pinned ? KI18n.i18n("Unpin") : KI18n.i18n("Pin")
                Accessible.name: text
                Controls.ToolTip.visible: hovered
                Controls.ToolTip.text: text
                onClicked: root.pinRequested()
            }
        }

        Loader {
            active: root.kind === "recent" && root.showActions
            visible: active
            sourceComponent: Controls.ToolButton {
                objectName: "remove-button"
                display: Controls.AbstractButton.IconOnly
                contentItem: VeliaIcon {
                    name: "cross"
                    color: Qt.alpha(Kirigami.Theme.textColor, 0.7)
                }
                text: KI18n.i18n("Remove")
                Accessible.name: text
                Controls.ToolTip.visible: hovered
                Controls.ToolTip.text: text
                onClicked: root.removeRequested()
            }
        }

        Loader {
            active: root.showActions && !root.unavailable
            visible: active
            sourceComponent: Controls.Button {
                id: rowConnect

                objectName: "connect-button"
                text: KI18n.i18n("Connect")
                display: Controls.AbstractButton.TextOnly
                flat: true
                font.pixelSize: Theme.fontCaption
                font.weight: Font.DemiBold
                topPadding: Theme.space1
                bottomPadding: Theme.space1
                leftPadding: root.iconConnect ? Theme.space1 : Theme.space3
                rightPadding: root.iconConnect ? Theme.space1 : Theme.space3
                Controls.ToolTip.visible: root.iconConnect && hovered
                Controls.ToolTip.text: text
                GlassSkin {
                    button: rowConnect
                    height: 0
                    showText: !root.iconConnect
                    iconName: root.iconConnect ? "chevron-right" : ""
                    fill: Theme.stateProtected
                    textColor: Theme.stateOnProtected
                }
                Accessible.name: KI18n.i18n("Connect to %1", root.displayTitle)
                onClicked: root.connectRequested()
            }
        }
    }

    Component {
        id: flag

        FlagIcon {
            size: Kirigami.Units.gridUnit * 1.5
            code: root.code
            entryCode: root.entryCode
        }
    }

    Component {
        id: profile

        ProfileIcon {
            size: Kirigami.Units.iconSizes.smallMedium
            category: ""
        }
    }

    Component {
        id: symbol

        // A Tor server shows the onion in Tor's purple: the narrow sidebar has no room for its tag.
        VeliaIcon {
            readonly property bool tor: root.kind === "server" && (root.features & 2) !== 0

            objectName: tor ? "tor-icon" : ""
            name: root.kind === "fastest" ? "bolt" : tor ? "tor" : "servers"
            color: tor ? Theme.glassTor : Qt.alpha(Kirigami.Theme.textColor, 0.7)
            Accessible.ignored: !tor
            Accessible.name: tor ? KI18n.i18n("Tor server") : ""
        }
    }

    // The full title, when it is cut short; literal, whatever it holds.
    Loader {
        objectName: "titleTip"
        active: root.hovered && titleLabel.truncated
        sourceComponent: PlainToolTip {
            // At the side of the row, over the map: never over the search, the tabs or the filters.
            x: root.width + Theme.space4
            y: (root.height - height) / 2
            visible: true
            text: root.displayTitle
        }
    }
}
