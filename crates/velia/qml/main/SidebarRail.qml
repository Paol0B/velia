pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// The sidebar reduced to icons, on a glass panel: a click opens the sidebar on that tab.
GlassPanel {
    id: root

    objectName: "sidebarRail"

    // Whether recent connections have a tab.
    property bool showRecents: false

    // The button of `tab` takes the focus (back from the sidebar).
    function focusButton(tab: string): void {
        const buttons = {"": expandButton, "search": railSearch, "recents": railRecents, "countries": railCountries,
                         "profiles": railProfiles};
        const button = buttons[tab] ?? expandButton;
        (button.visible ? button : expandButton).forceActiveFocus();
    }

    // `tab`: "search", "recents", "countries" or "profiles"; "" for the plain expand button.
    signal expandRequested(string tab)
    // The menu button was pressed: the page opens its menu under `anchor`.
    signal menuRequested(Item anchor)

    radius: 18
    implicitWidth: Theme.railWidth
    implicitHeight: column.implicitHeight + Theme.space2 * 2

    component RailButton: Controls.ToolButton {
        id: button

        required property string tab
        required property string iconName

        Layout.alignment: Qt.AlignHCenter
        display: Controls.AbstractButton.IconOnly
        // The style does not tint a ToolButton's icon: the icon is drawn by the item.
        contentItem: VeliaIcon {
            implicitWidth: Kirigami.Units.iconSizes.smallMedium
            implicitHeight: Kirigami.Units.iconSizes.smallMedium
            name: button.iconName
            color: button.hovered || button.activeFocus ? Theme.glassText : Theme.glassTextWeak
        }
        Accessible.name: text
        Controls.ToolTip.visible: hovered
        Controls.ToolTip.text: text
        Controls.ToolTip.delay: 500
        onClicked: root.expandRequested(tab)
    }

    ColumnLayout {
        id: column

        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.topMargin: Theme.space2
        spacing: Theme.space2

        Controls.ToolButton {
            id: menuButton

            objectName: "railMenuButton"
            Layout.alignment: Qt.AlignHCenter
            icon.name: "overflow-menu"
            display: Controls.AbstractButton.IconOnly
            text: KI18n.i18n("Main menu")
            Accessible.name: text
            Controls.ToolTip.visible: hovered
            Controls.ToolTip.text: text
            onClicked: root.menuRequested(menuButton)
        }

        RailButton {
            id: expandButton

            objectName: "expandButton"
            tab: ""
            iconName: "chevrons-right"
            text: KI18n.i18n("Expand sidebar")
        }

        RailButton {
            id: railSearch

            objectName: "railSearch"
            tab: "search"
            iconName: "magnifier"
            text: KI18n.i18n("Search")
        }

        RailButton {
            id: railRecents

            objectName: "railRecents"
            visible: root.showRecents
            tab: "recents"
            iconName: "clock"
            text: KI18n.i18n("Recents")
        }

        RailButton {
            id: railCountries

            objectName: "railCountries"
            tab: "countries"
            iconName: "globe"
            text: KI18n.i18n("Countries")
        }

        RailButton {
            id: railProfiles

            objectName: "railProfiles"
            tab: "profiles"
            iconName: "user"
            text: KI18n.i18n("Profiles")
        }

    }
}
