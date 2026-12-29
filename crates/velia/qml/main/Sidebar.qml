pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import QtQuick.Window
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// The connection lists: the search, the tabs (Recents, Countries, Profiles)
// and the list of the tab, under the name of the app and the menu of the
// account, on a glass panel. Every row goes through the models; the sidebar
// reads no D-Bus.
GlassPanel {
    id: root

    objectName: "sidebar"

    // "recents", "countries" or "profiles".
    property string currentTab: "countries"
    readonly property bool searching: searchField.text !== ""
    readonly property bool showRecents: Daemon.maxTier > 0 || recentModel.count > 0
    readonly property bool canConnect: Daemon.connectionState !== "connecting" && Daemon.connectionState !== "disconnecting"
    readonly property real minWidth: 240
    readonly property real maxWidth: 480
    readonly property real handleWidth: Kirigami.Units.smallSpacing * 1.5
    // The width the controls share: the sidebar without its margins and the handle.
    readonly property real innerWidth: width - Theme.space3 - handleWidth - Theme.space2

    // The target of a row the user chose to connect to.
    signal targetChosen(var target)
    signal collapseRequested
    // The menu button was pressed: the page opens its menu under `anchor`.
    signal menuRequested(Item anchor)
    // The user drags or presses the handle: the width asked.
    signal widthRequested(real width)
    // The user finished changing the width: save it.
    signal widthCommitted

    // Opens the country `code` in the list and brings it into view.
    function openCountry(code: string): void {
        searchField.text = "";
        currentTab = "countries";
        const row = countryModel.openCountry(code);
        if (row < 0)
            return;
        list.currentIndex = row;
        Qt.callLater(() => list.positionViewAtIndex(row, ListView.Beginning));
    }

    function focusSearch(): void {
        searchField.forceActiveFocus();
    }

    // The focus goes in when the sidebar opens: the list, or the search field when the list is empty.
    function focusEntry(): void {
        if (list.visible)
            list.forceActiveFocus();
        else
            searchField.forceActiveFocus();
    }

    radius: 20

    ConnectionListModel {
        id: countryModel
    }

    SearchModel {
        id: searchModel

        query: searchField.text
    }

    RecentModel {
        id: recentModel
    }

    ProfileModel {
        id: profileModel
    }

    readonly property var activeModel: searching ? searchModel : currentTab === "recents" ? recentModel
                                       : currentTab === "profiles" ? profileModel : countryModel
    readonly property bool empty: {
        if (searching)
            return searchModel.count === 0 && !searchModel.searching;
        if (currentTab === "countries")
            return !countryModel.loading && countryModel.count <= (countryModel.tab === "all" ? 1 : 0);
        return activeModel.count === 0;
    }

    onShowRecentsChanged: if (!showRecents && currentTab === "recents") currentTab = "countries"

    ColumnLayout {
        anchors.fill: parent
        anchors.leftMargin: Theme.space3
        anchors.rightMargin: root.handleWidth + Theme.space2
        anchors.topMargin: Theme.space3
        spacing: Theme.space2

        RowLayout {
            Layout.fillWidth: true
            spacing: Theme.space2

            Image {
                Layout.preferredWidth: Kirigami.Units.iconSizes.smallMedium
                Layout.preferredHeight: Kirigami.Units.iconSizes.smallMedium
                source: "qrc:/velia/app/io.github.paol0b.Velia.svg"
                sourceSize.width: width * 2
                sourceSize.height: height * 2
                Accessible.ignored: true
            }

            Controls.Label {
                text: "Velia"
                textFormat: Text.PlainText
                font.pixelSize: Theme.fontBodyLarge
                font.weight: Font.DemiBold
            }

            Controls.Label {
                objectName: "accountName"
                property bool elideAllowed: true
                Layout.fillWidth: true
                horizontalAlignment: Text.AlignRight
                visible: text !== ""
                text: Daemon.accountName
                textFormat: Text.PlainText
                elide: Text.ElideMiddle
                color: Theme.glassTextWeak
                font.pixelSize: Theme.fontCaption
            }

            Item {
                Layout.fillWidth: true
                visible: Daemon.accountName === ""
            }

            Controls.ToolButton {
                id: menuButton

                objectName: "menuButton"
                icon.name: "overflow-menu"
                display: Controls.AbstractButton.IconOnly
                text: KI18n.i18n("Main menu")
                Accessible.name: text
                Controls.ToolTip.visible: hovered
                Controls.ToolTip.text: text
                onClicked: root.menuRequested(menuButton)
            }
        }

        Kirigami.SearchField {
            id: searchField

            objectName: "searchField"
            Layout.fillWidth: true
            placeholderText: KI18n.i18nc("placeholder of the sidebar search field, kept short", "Search")
            Accessible.name: KI18n.i18n("Search countries, cities and servers")
            maximumLength: 64
            inputMethodHints: Qt.ImhNoPredictiveText
            // Ctrl+K reaches the field (MainPage); Kirigami's Ctrl+F and its tooltip would contradict the hint.
            focusSequences: []
            // Kirigami's own clear button has no explicit accessible name: the field
            // has none, and this one stands in its place.
            rightActions: []
            rightPadding: clearButton.visible ? clearButton.width + Kirigami.Units.smallSpacing : undefined
            Keys.onDownPressed: list.forceActiveFocus()
            // Esc clears the text first; with no text it goes on (it closes the overlay).
            Keys.onEscapePressed: event => {
                event.accepted = text !== "";
                if (text !== "")
                    text = "";
            }

            Controls.Label {
                objectName: "searchHint"
                anchors.right: parent.right
                anchors.rightMargin: Theme.space3
                anchors.verticalCenter: parent.verticalCenter
                visible: searchField.text === ""
                text: KI18n.i18nc("keyboard shortcut of the search", "Ctrl K")
                textFormat: Text.PlainText
                color: Theme.glassTextWeak
                font.pixelSize: Theme.fontCaption
            }

            Controls.ToolButton {
                id: clearButton

                objectName: "clearSearch"
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                visible: searchField.text !== ""
                icon.name: "edit-clear"
                display: Controls.AbstractButton.IconOnly
                text: KI18n.i18n("Clear search")
                Accessible.name: text
                focusPolicy: Qt.TabFocus
                onClicked: {
                    searchField.text = "";
                    searchField.forceActiveFocus();
                }
            }
        }

        Controls.TabBar {
            id: tabs

            objectName: "tabs"
            Layout.fillWidth: true
            visible: !root.searching
            currentIndex: tabList.findIndex(t => t.id === root.currentTab)
            padding: 2
            background: Rectangle {
                radius: height / 2
                color: Qt.alpha(Theme.glassText, 0.06)
            }

            readonly property var tabList: root.showRecents
                ? [{id: "recents", name: "recentsTab", label: KI18n.i18n("Recents")},
                   {id: "countries", name: "countriesTab", label: KI18n.i18n("Countries")},
                   {id: "profiles", name: "profilesTab", label: KI18n.i18n("Profiles")}]
                : [{id: "countries", name: "countriesTab", label: KI18n.i18n("Countries")},
                   {id: "profiles", name: "profilesTab", label: KI18n.i18n("Profiles")}]

            Repeater {
                model: tabs.tabList

                delegate: Controls.TabButton {
                    id: tabButton

                    required property var modelData

                    objectName: modelData.name
                    // The tabs share the bar's width, whatever the font: the bar never overflows.
                    width: Math.floor((root.innerWidth - tabs.padding * 2) / tabs.count)
                    text: modelData.label
                    Accessible.name: text
                    leftPadding: Theme.space1
                    rightPadding: Theme.space1
                    // The desktop style draws the text in its background: the pill needs its own label.
                    contentItem: Controls.Label {
                        text: tabButton.text
                        font: tabButton.font
                        color: tabButton.checked ? Theme.glassText : Theme.glassTextWeak
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                        // A third of the narrowest sidebar is short for a large font: the label shrinks to fit.
                        fontSizeMode: Text.HorizontalFit
                        minimumPixelSize: Theme.fontCaption
                        elide: Text.ElideRight
                    }
                    background: Rectangle {
                        radius: height / 2
                        color: tabButton.checked ? Qt.alpha(Theme.glassText, 0.14) : "transparent"
                    }
                    onClicked: root.currentTab = modelData.id
                }
            }
        }

        Flow {
            id: filters

            objectName: "filters"
            Layout.fillWidth: true
            visible: !root.searching && root.currentTab === "countries"
            spacing: Theme.space1

            Repeater {
                model: [{id: "all", name: "filterAll", label: KI18n.i18n("All")},
                        {id: "secure-core", name: "filterSecureCore", label: KI18n.i18n("Secure Core")},
                        {id: "p2p", name: "filterP2p", label: KI18n.i18n("P2P")},
                        {id: "tor", name: "filterTor", label: KI18n.i18n("Tor")}]

                delegate: Controls.ToolButton {
                    id: filter

                    required property var modelData

                    objectName: modelData.name
                    checkable: true
                    autoExclusive: true
                    checked: countryModel.tab === modelData.id
                    text: modelData.label
                    font.pixelSize: Theme.fontCaption
                    leftPadding: Theme.space2
                    rightPadding: Theme.space2
                    topPadding: Theme.space1
                    bottomPadding: Theme.space1
                    Accessible.name: text
                    contentItem: Controls.Label {
                        text: filter.text
                        font: filter.font
                        color: filter.checked ? Theme.glassText : Theme.glassTextWeak
                        horizontalAlignment: Text.AlignHCenter
                        verticalAlignment: Text.AlignVCenter
                    }
                    background: Rectangle {
                        radius: height / 2
                        color: filter.checked ? Qt.alpha(Theme.glassText, 0.14) : "transparent"
                        border.width: 1
                        border.color: filter.checked ? "transparent" : Theme.glassBorder
                    }
                    onClicked: countryModel.tab = modelData.id
                }
            }
        }

        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true

            ListView {
                id: list

                objectName: "connectionList"
                anchors.fill: parent
                clip: true
                visible: !root.empty
                model: root.activeModel
                reuseItems: true
                boundsBehavior: Flickable.StopAtBounds
                keyNavigationEnabled: true
                activeFocusOnTab: true
                currentIndex: 0
                highlightFollowsCurrentItem: true
                // The rows end before the bar: the bar has its own strip, it covers no row.
                readonly property real barReserve: vbar.visible ? vbar.width : 0
                Controls.ScrollBar.vertical: Controls.ScrollBar {
                    id: vbar

                    objectName: "listScrollBar"
                }
                Accessible.role: Accessible.List
                Accessible.name: root.searching ? KI18n.i18n("Search results")
                                 : root.currentTab === "recents" ? KI18n.i18n("Recent connections")
                                 : root.currentTab === "profiles" ? KI18n.i18n("Profiles") : KI18n.i18n("Countries")

                // The focus goes to the row, so its buttons show and Tab reaches them.
                onActiveFocusChanged: if (activeFocus && currentItem)
                    currentItem.forceActiveFocus()
                onCurrentItemChanged: if (currentItem && root.listHasFocus)
                    currentItem.forceActiveFocus()

                delegate: ConnectionRowDelegate {
                    id: row

                    required property int index
                    required property var target

                    width: list.width - list.barReserve
                    // A row that left the model (index -1, waiting in the pool) draws nothing.
                    visible: row.index >= 0
                    activeFocusOnTab: false
                    highlighted: ListView.isCurrentItem && root.listHasFocus
                    onPressed: list.currentIndex = row.index
                    onConnectRequested: {
                        // While the tunnel comes up or goes down the rows wait.
                        if (!root.canConnect || Daemon.busy.indexOf("Connect") >= 0)
                            return;
                        root.targetChosen(row.target);
                        root.activeModel.connectRow(row.index);
                    }
                    onToggleRequested: {
                        if (root.searching)
                            root.openCountry(row.code);
                        else if (root.currentTab === "countries")
                            countryModel.toggle(row.index);
                        else
                            row.connectRequested();
                    }
                    onPinRequested: recentModel.pin(row.index, !row.pinned)
                    onRemoveRequested: recentModel.remove(row.index)
                }
            }

            ColumnLayout {
                objectName: "emptyState"
                anchors.centerIn: parent
                width: parent.width - Theme.space4
                visible: root.empty
                spacing: Theme.space2

                Controls.Label {
                    objectName: "emptyTitle"
                    Layout.fillWidth: true
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.Wrap
                    text: root.searching ? KI18n.i18n("No results found")
                          : root.currentTab === "recents" ? KI18n.i18n("No recent connections")
                          : root.currentTab === "profiles" ? KI18n.i18n("No profiles")
                          : countryModel.tab === "all" ? KI18n.i18n("No servers available")
                          : KI18n.i18n("No servers in this category")
                    textFormat: Text.PlainText
                    color: Theme.glassText
                    font.pixelSize: Theme.fontBodyMedium
                    font.weight: Font.DemiBold
                }

                Controls.Label {
                    Layout.fillWidth: true
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.Wrap
                    visible: text !== ""
                    text: root.searching ? ""
                          : root.currentTab === "recents" ? KI18n.i18n("The servers you connect to appear here.")
                          : root.currentTab === "profiles" ? KI18n.i18n("Your profiles appear here.") : ""
                    textFormat: Text.PlainText
                    color: Theme.glassTextWeak
                    font.pixelSize: Theme.fontBody
                }

                Controls.Button {
                    objectName: "tryAgainButton"
                    Layout.alignment: Qt.AlignHCenter
                    visible: !root.searching && root.currentTab === "countries" && countryModel.tab === "all"
                    text: KI18n.i18n("Try again")
                    Accessible.name: text
                    onClicked: countryModel.refresh()
                }
            }
        }

        Controls.ToolButton {
            id: collapseButton

            objectName: "collapseButton"
            Layout.alignment: Qt.AlignLeft
            Layout.bottomMargin: Theme.space2
            text: KI18n.i18n("Collapse sidebar")
            display: Controls.AbstractButton.IconOnly
            contentItem: RowLayout {
                spacing: Theme.space2

                VeliaIcon {
                    implicitWidth: Kirigami.Units.iconSizes.smallMedium
                    implicitHeight: Kirigami.Units.iconSizes.smallMedium
                    name: "chevrons-left"
                    color: Theme.glassTextWeak
                }

                Controls.Label {
                    text: collapseButton.text
                    textFormat: Text.PlainText
                    color: Theme.glassText
                }
            }
            Accessible.name: text
            onClicked: root.collapseRequested()
        }
    }

    readonly property bool listHasFocus: {
        for (let o = Window.window ? Window.window.activeFocusItem : null; o; o = o.parent) {
            if (o === list)
                return true;
        }
        return false;
    }

    // The handle at the right edge: drag, or the arrow keys in steps of 8 px.
    Item {
        id: handle

        objectName: "resizeHandle"
        anchors.top: parent.top
        anchors.bottom: parent.bottom
        anchors.right: parent.right
        width: root.handleWidth
        activeFocusOnTab: true
        Accessible.role: Accessible.Slider
        Accessible.name: KI18n.i18n("Resize sidebar")
        Accessible.description: KI18n.i18n("Use the left and right arrow keys")

        Rectangle {
            anchors.fill: parent
            color: Theme.accent
            opacity: handleArea.pressed || handle.activeFocus ? 0.5 : handleArea.containsMouse ? 0.25 : 0
        }

        MouseArea {
            id: handleArea

            anchors.fill: parent
            hoverEnabled: true
            cursorShape: Qt.SplitHCursor
            onPositionChanged: mouse => {
                if (pressed)
                    root.widthRequested(mapToItem(root, mouse.x, 0).x);
            }
            onReleased: root.widthCommitted()
        }

        Keys.onLeftPressed: event => {
            root.widthRequested(root.width - 8);
            root.widthCommitted();
            event.accepted = true;
        }
        Keys.onRightPressed: event => {
            root.widthRequested(root.width + 8);
            root.widthCommitted();
            event.accepted = true;
        }
    }
}
