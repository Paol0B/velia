pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import QtQuick.Window
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// The window of an account: the map over the whole page, and floating over it the
// sidebar (or its rail) with the menu of the app, the bar of features and the status.
Kirigami.Page {
    id: root

    objectName: "mainPage"

    property bool mapEnabled: true

    signal aboutRequested

    readonly property real minSidebar: 240
    readonly property real maxSidebar: 480
    // Below this width of the window the sidebar is only its rail.
    readonly property real narrowWidth: 760
    readonly property bool narrow: width < narrowWidth
    readonly property bool collapsed: narrow || AppController.windowState.sidebarCollapsed === true
    // The sidebar opened over the page from the rail of a narrow window.
    property bool overlayOpen: false
    // The rail button that opened the sidebar: the focus comes back to it.
    property string opener
    property real sidebarWidth: clampWidth(AppController.windowState.sidebarWidth ?? Theme.sidebarWidth)
    readonly property bool sidebarShown: !collapsed || overlayOpen
    // The sidebar as drawn: the saved width, kept from leaving less than 300 px of free area at the side of it.
    readonly property real shownWidth: narrow ? Math.min(sidebarWidth, width - Theme.railWidth - gap * 3)
                                              : Math.min(sidebarWidth, Math.max(minSidebar, width - Theme.railWidth - gap * 3 - 300))
    readonly property real leftWidth: collapsed ? Theme.railWidth : shownWidth
    // The distance of the floating panels from the edges of the window.
    readonly property real gap: Theme.space3

    function clampWidth(value: real): real {
        return Math.min(maxSidebar, Math.max(minSidebar, Math.round(value)));
    }

    function expandTo(tab: string): void {
        opener = tab;
        popover.close();
        if (narrow) {
            overlayOpen = true;
        } else {
            AppController.saveWindowState({sidebarCollapsed: false});
        }
        if (tab !== "search" && tab !== "")
            sidebar.currentTab = tab;
        // The sidebar shows on the next turn: then it takes the focus.
        Qt.callLater(() => tab === "search" ? sidebar.focusSearch() : sidebar.focusEntry());
    }

    function collapse(): void {
        if (narrow)
            overlayOpen = false;
        else
            AppController.saveWindowState({sidebarCollapsed: true});
        Qt.callLater(() => rail.focusButton(opener));
    }

    function signOut(): void {
        if (Daemon.connectionState === "disconnected")
            Daemon.logout();
        else
            signOutDialog.open();
    }

    padding: 0
    globalToolBarStyle: Kirigami.ApplicationHeaderStyle.None
    Keys.onEscapePressed: event => {
        if (popover.visible) {
            event.accepted = true;
            popover.close();
        } else if (overlayOpen) {
            event.accepted = true;
            collapse();
        } else if (Navigation.view !== "home") {
            event.accepted = true;
            Navigation.back();
        } else {
            event.accepted = false;
        }
    }
    onNarrowChanged: if (!narrow) overlayOpen = false
    // A new account starts at its home.
    Component.onDestruction: Navigation.back()

    // The menu of the account, opened from the button of the sidebar or of its rail.
    Controls.Menu {
        id: menu

        Controls.Menu {
            title: KI18n.i18n("Help")
            icon.name: "help-contents"

            Controls.MenuItem {
                action: reportIssueAction
            }
        }

        Controls.MenuItem {
            action: accountAction
        }

        Controls.MenuItem {
            action: settingsAction
        }

        Controls.MenuItem {
            action: aboutAction
        }

        Controls.MenuSeparator {}

        Controls.MenuItem {
            action: signOutAction
        }

        Controls.MenuItem {
            action: closeAction
        }
    }

    function openMenu(anchor: Item): void {
        menu.popup(anchor, anchor.width - menu.width, anchor.height);
    }

    Shortcut {
        sequence: "Ctrl+K"
        enabled: !root.overlayOpen && Navigation.view === "home"
        onActivated: root.expandTo("search")
    }

    Controls.Action {
        id: reportIssueAction

        objectName: "reportIssueAction"
        text: KI18n.i18n("Report an issue")
        icon.name: "tools-report-bug"
        onTriggered: Qt.openUrlExternally(AppInfo.reportIssueUrl)
    }

    Controls.Action {
        id: accountAction

        objectName: "accountAction"
        text: KI18n.i18n("Account")
        icon.name: "user-identity"
        onTriggered: Qt.openUrlExternally("https://account.proton.me/")
    }

    Controls.Action {
        id: settingsAction

        objectName: "settingsAction"
        text: KI18n.i18n("Settings")
        icon.name: "configure"
        onTriggered: Navigation.open("settings", "")
    }

    Controls.Action {
        id: aboutAction

        objectName: "aboutAction"
        text: KI18n.i18n("About Velia")
        icon.name: "help-about"
        onTriggered: root.aboutRequested()
    }

    Controls.Action {
        id: signOutAction

        objectName: "signOutAction"
        text: KI18n.i18n("Sign out")
        icon.name: "system-log-out"
        onTriggered: root.signOut()
    }

    Controls.Action {
        id: closeAction

        objectName: "closeAction"
        text: KI18n.i18n("Close")
        icon.name: "window-close"
        onTriggered: if (root.Window.window) root.Window.window.close()
    }

    // The sidebar is kept (its lists keep their place) and only hidden by the rail.
    Sidebar {
        id: sidebar

        anchors.top: parent.top
        anchors.bottom: parent.bottom
        anchors.left: parent.left
        anchors.margins: root.gap
        width: root.shownWidth
        source: home.mapItem
        visible: root.sidebarShown
        z: 2
        onMenuRequested: anchor => root.openMenu(anchor)
        onTargetChosen: target => home.rememberTarget(target)
        onCollapseRequested: root.collapse()
        onWidthRequested: width => root.sidebarWidth = root.clampWidth(width)
        onWidthCommitted: AppController.saveWindowState({sidebarWidth: root.sidebarWidth})
    }

    // Narrow window, sidebar over the page: a click on the page closes it.
    MouseArea {
        anchors.fill: parent
        anchors.leftMargin: sidebar.width + root.gap * 2
        visible: root.overlayOpen
        z: 1
        onClicked: root.overlayOpen = false

        Rectangle {
            anchors.fill: parent
            color: Theme.backdropNorm
        }
    }

    SidebarRail {
        id: rail

        anchors.top: parent.top
        anchors.left: parent.left
        anchors.margins: root.gap
        width: Theme.railWidth
        height: implicitHeight
        source: home.mapItem
        z: 1
        visible: root.collapsed && !root.overlayOpen
        showRecents: sidebar.showRecents
        onMenuRequested: anchor => root.openMenu(anchor)
        onExpandRequested: tab => root.expandTo(tab)
    }

    Home {
        id: home

        anchors.fill: parent
        leftReserve: root.gap + root.leftWidth
        rightReserve: root.gap + Theme.railWidth
        mapEnabled: root.mapEnabled
        // Under the settings or a profile the home stays, faded and inert.
        enabled: !root.overlayOpen && Navigation.view === "home"
        opacity: Navigation.view === "home" ? 1 : 0.4
        onCountryRequested: code => {
            const map = home.mapItem;
            if (!map)
                return;
            map.selectedCode = code;
            popover.code = code;
            popover.open();
        }
        onTargetChosen: target => home.rememberTarget(target)
    }

    FeatureBar {
        id: featureBar

        anchors.top: parent.top
        anchors.right: parent.right
        anchors.margins: root.gap
        width: Theme.railWidth
        height: implicitHeight
        source: home.mapItem
        z: 0
        // The sidebar over the page of a narrow window is modal.
        enabled: !root.overlayOpen
    }

    // The country of a click on the map, next to its point; the sidebar and the bars keep their places.
    CountryPopover {
        id: popover

        readonly property Item map: home.mapItem
        readonly property Item panel: home.connectionPanel

        mapSource: map
        z: 3
        // The free area between the sidebar and the bar of features, and the connection panel in it.
        bounds: Qt.rect(home.leftReserve, root.gap, Math.max(0, home.width - home.leftReserve - home.rightReserve), Math.max(0, home.height - root.gap * 2))
        avoid: {
            void [home.width, home.height, home.leftReserve, home.rightReserve, panel.width, panel.height, panel.x, panel.y];
            const p = panel.mapToItem(popover.parent, 0, 0, panel.width, panel.height);
            return Qt.rect(p.x, p.y, p.width, p.height);
        }
        anchorPoint: {
            if (!map || code === "")
                return Qt.point(0, 0);
            void [map.panX, map.panY, map.mapScale, map.width, map.height];
            return map.mapToItem(popover.parent, map.pointOnScreen(code));
        }
        onTargetChosen: target => home.rememberTarget(target)
        onClosed: if (map) map.selectedCode = ""

        // The popover belongs to the home: under the settings or a profile it goes.
        Connections {
            target: Navigation

            function onViewChanged(): void {
                popover.close();
            }
        }
    }

    Connections {
        target: home.mapItem

        function onBackgroundClicked(): void {
            popover.close();
        }
    }

    // The settings or the profile editor, over the faded home.
    Loader {
        id: frameLoader

        objectName: "rightFrame"
        anchors.fill: parent
        anchors.leftMargin: home.leftReserve
        anchors.rightMargin: home.rightReserve
        asynchronous: true
        active: Navigation.view !== "home"
        visible: active && status === Loader.Ready
        sourceComponent: Navigation.view === "profile" ? profilePlaceholder : settingsPage
        onLoaded: (item as Item).forceActiveFocus()
        onActiveChanged: if (!active) home.forceActiveFocus()
    }

    Component {
        id: settingsPage

        SettingsView {
        }
    }

    component FramePlaceholder: FocusScope {
        id: placeholder

        property string heading

        ColumnLayout {
            anchors.fill: parent
            anchors.margins: Theme.space6
            spacing: Theme.space4

            Controls.ToolButton {
                objectName: "frameBack"
                focus: true
                icon.name: "go-previous"
                text: KI18n.i18n("Back")
                Accessible.name: text
                onClicked: Navigation.back()
            }

            Kirigami.Heading {
                Layout.fillWidth: true
                level: 1
                text: placeholder.heading
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
            }

            Item {
                Layout.fillHeight: true
            }
        }
    }

    Component {
        id: profilePlaceholder

        FramePlaceholder {
            objectName: "profileEditor"
            heading: KI18n.i18n("Profile")
        }
    }

    Controls.Dialog {
        id: signOutDialog

        objectName: "signOutDialog"
        parent: Controls.Overlay.overlay
        anchors.centerIn: parent
        modal: true
        title: KI18n.i18n("Sign out?")
        width: Math.min(Kirigami.Units.gridUnit * 24, root.width - Theme.space6 * 2)

        contentItem: Controls.Label {
            wrapMode: Text.Wrap
            text: KI18n.i18n("Signing out disconnects the VPN.")
            textFormat: Text.PlainText
        }

        footer: Controls.DialogButtonBox {
            Controls.Button {
                objectName: "signOutConfirm"
                text: KI18n.i18n("Sign out")
                Accessible.name: text
                highlighted: true
                Controls.DialogButtonBox.buttonRole: Controls.DialogButtonBox.AcceptRole
            }

            Controls.Button {
                objectName: "signOutCancel"
                text: KI18n.i18n("Cancel")
                Accessible.name: text
                Controls.DialogButtonBox.buttonRole: Controls.DialogButtonBox.RejectRole
            }
        }

        onAccepted: Daemon.logout()
    }
}
