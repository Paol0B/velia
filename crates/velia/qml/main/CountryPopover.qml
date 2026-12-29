pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import QtQuick.Shapes
import org.kde.ki18n
import Velia
import "../components"

// The panel of a country that opens from the map, next to the country's point: its flag and name,
// the button that connects to it, and its cities. It sits in the free space between the sidebar and the
// bar of features, never over the connection panel.
FocusScope {
    id: root

    objectName: "countryPopover"

    property string code
    // The country's point, in the coordinates of the parent.
    property point anchorPoint
    // The free area of the parent and the rectangle that must stay free (the connection panel).
    property rect bounds: Qt.rect(0, 0, 0, 0)
    property rect avoid: Qt.rect(0, 0, 0, 0)
    // The item the glass blurs (the map).
    property Item mapSource: null

    readonly property real arrow: 8
    readonly property real pad: Theme.space4
    readonly property bool onRight: anchorPoint.x + arrow + panelWidth <= bounds.x + bounds.width
    readonly property real panelWidth: 270
    readonly property string countryName: AppInfo.countryName(code)
    readonly property bool locked: countryData !== null && countryData.locked
    readonly property bool maintenance: countryData !== null && countryData.maintenance
    readonly property bool online: Daemon.connectionState === "connected" || Daemon.connectionState === "reconnecting"
    readonly property bool switching: online && (Daemon.connection.Country ?? "") !== code
    readonly property bool canConnect: Daemon.connectionState !== "connecting" && Daemon.connectionState !== "disconnecting"
                                       && Daemon.busy.indexOf("Connect") < 0
    // Only the cities of this country: a flat list of {code, title, load, locked, maintenance, target}.
    property var cityRows: []
    property var countryData: null
    // The country this popover expanded in its model (and must collapse again).
    property string expandedCode

    signal closed
    signal targetChosen(var target)

    function open(): void {
        collapse();
        visible = true;
        refresh();
        forceActiveFocus();
    }

    function close(): void {
        if (!visible)
            return;
        collapse();
        visible = false;
        cityRows = [];
        countryData = null;
        root.closed();
    }

    function rowOf(wanted: string): int {
        for (let i = 0; i < rows.count; ++i) {
            const r = rows.itemAt(i);
            if (r && r.kind === "country" && r.code === wanted)
                return i;
        }
        return -1;
    }

    function collapse(): void {
        if (expandedCode === "")
            return;
        const row = rowOf(expandedCode);
        const r = row >= 0 ? rows.itemAt(row) : null;
        if (r && r.expanded)
            listModel.toggle(row);
        expandedCode = "";
    }

    // Reads the rows of the model again: the country and the cities that follow it.
    function refresh(): void {
        if (!visible || code === "")
            return;
        const row = rowOf(code);
        if (row < 0)
            return;
        if (expandedCode !== code) {
            collapse();
            expandedCode = code;
            if (!rows.itemAt(row).expanded)
                listModel.openCountry(code);
        }
        const country = rows.itemAt(row);
        const cities = [];
        for (let i = row + 1; i < rows.count; ++i) {
            const r = rows.itemAt(i);
            if (!r || r.depth !== 1)
                break;
            cities.push({code: r.code, title: r.title, load: r.load, locked: r.locked, maintenance: r.maintenance, target: r.target});
        }
        countryData = {locked: country.locked, maintenance: country.maintenance, target: country.target};
        cityRows = cities;
    }

    // Connects to the country of the popover, or to its city titled `wanted` (the code of a city row is its country's): the row is looked up now, the model may have moved since it was read.
    function connectRow(kind: string, wanted: string, target: var): void {
        if (!canConnect)
            return;
        let row = -1;
        for (let i = 0; i < rows.count; ++i) {
            const r = rows.itemAt(i);
            if (r && r.kind === kind && r.code === code && (kind === "country" || r.title === wanted)) {
                row = i;
                break;
            }
        }
        if (row < 0)
            return;
        root.targetChosen(target);
        listModel.connectRow(row);
        root.close();
    }

    visible: false
    width: panelWidth
    height: Math.max(0, Math.min(column.implicitHeight + pad * 2, availBottom - availTop))
    x: Math.min(bounds.x + bounds.width - width, Math.max(bounds.x, onRight ? anchorPoint.x + arrow : anchorPoint.x - arrow - width))
    y: Math.min(availBottom - height, Math.max(availTop, anchorPoint.y - height / 2))

    readonly property real availTop: bounds.y
    readonly property real availBottom: {
        const left = Math.min(bounds.x + bounds.width - width, Math.max(bounds.x, onRight ? anchorPoint.x + arrow : anchorPoint.x - arrow - width));
        const meets = avoid.width > 0 && left < avoid.x + avoid.width && avoid.x < left + width;
        return meets ? Math.min(bounds.y + bounds.height, avoid.y - Theme.space3) : bounds.y + bounds.height;
    }

    Keys.onEscapePressed: root.close()

    ConnectionListModel {
        id: listModel

        tab: "all"
    }

    // The rows of the model, read here without drawing them.
    Repeater {
        id: rows

        model: listModel
        onItemAdded: Qt.callLater(root.refresh)
        onItemRemoved: Qt.callLater(root.refresh)

        delegate: Item {
            required property string kind
            required property int depth
            required property string code
            required property string title
            required property int load
            required property bool locked
            required property bool maintenance
            required property bool expanded
            required property var target

            onExpandedChanged: Qt.callLater(root.refresh)
            onLoadChanged: Qt.callLater(root.refresh)
            onLockedChanged: Qt.callLater(root.refresh)
        }
    }

    Connections {
        target: listModel

        function onCountChanged(): void {
            Qt.callLater(root.refresh);
        }
    }

    // The arrow toward the country's point.
    Shape {
        x: root.onRight ? -root.arrow : root.width
        y: Math.min(root.height - 30, Math.max(14, root.anchorPoint.y - root.y - root.arrow))
        width: root.arrow
        height: root.arrow * 2
        preferredRendererType: Shape.CurveRenderer

        ShapePath {
            fillColor: Qt.alpha(Theme.mainBackground, 0.9)
            strokeColor: "transparent"
            startX: root.onRight ? root.arrow : 0
            startY: 0
            PathLine {
                x: root.onRight ? 0 : root.arrow
                y: root.arrow
            }
            PathLine {
                x: root.onRight ? root.arrow : 0
                y: root.arrow * 2
            }
        }
    }

    GlassPanel {
        anchors.fill: parent
        radius: 20
        source: root.mapSource

        ColumnLayout {
            id: column

            anchors.fill: parent
            anchors.margins: root.pad
            spacing: Theme.space3

            RowLayout {
                Layout.fillWidth: true
                spacing: Theme.space3

                FlagIcon {
                    code: root.code
                    size: 40
                }

                ColumnLayout {
                    Layout.fillWidth: true
                    spacing: 0

                    Controls.Label {
                        objectName: "popoverName"
                        Layout.fillWidth: true
                        text: root.countryName
                        color: Theme.glassText
                        font.family: Theme.fontFamily
                        font.pixelSize: Theme.fontBodyMedium
                        font.weight: Font.DemiBold
                        elide: Text.ElideRight
                    }

                    Controls.Label {
                        visible: root.cityRows.length > 0
                        text: KI18n.i18np("%1 city", "%1 cities", root.cityRows.length)
                        color: Theme.glassTextWeak
                        font.family: Theme.fontFamily
                        font.pixelSize: Theme.fontCaption
                    }
                }

                Controls.ToolButton {
                    objectName: "popoverClose"
                    Layout.alignment: Qt.AlignTop
                    icon.name: "window-close"
                    icon.color: Theme.glassTextWeak
                    display: Controls.AbstractButton.IconOnly
                    text: KI18n.i18n("Close")
                    Accessible.name: KI18n.i18n("Close")
                    onClicked: root.close()
                }
            }

            Controls.Button {
                id: connect

                objectName: "popoverConnect"
                Layout.fillWidth: true
                Layout.preferredHeight: 40
                enabled: root.countryData !== null && !root.locked && !root.maintenance && root.canConnect
                text: root.locked ? KI18n.i18n("Requires a paid plan")
                      : root.maintenance ? KI18n.i18n("Under maintenance")
                      : root.switching ? KI18n.i18n("Switch to %1", root.countryName) : KI18n.i18n("Connect to %1", root.countryName)
                Accessible.name: text
                onClicked: {
                    const data = root.countryData;
                    if (data !== null)
                        root.connectRow("country", root.code, data.target);
                }

                background: Rectangle {
                    radius: 12
                    color: connect.enabled ? (connect.down ? Qt.darker(Theme.stateProtected, 1.15) : Theme.stateProtected) : Qt.alpha(Theme.glassText, 0.12)
                    border.width: connect.visualFocus ? 2 : 0
                    border.color: Theme.glassText
                }

                contentItem: Controls.Label {
                    text: connect.text
                    color: connect.enabled ? Theme.stateOnProtected : Theme.glassTextWeak
                    font.family: Theme.fontFamily
                    font.pixelSize: Theme.fontBody
                    font.weight: Font.DemiBold
                    horizontalAlignment: Text.AlignHCenter
                    verticalAlignment: Text.AlignVCenter
                    elide: Text.ElideRight
                }
            }

            Controls.Label {
                visible: root.cityRows.length > 0
                text: KI18n.i18n("Or choose a city")
                color: Theme.glassTextWeak
                font.family: Theme.fontFamily
                font.pixelSize: Theme.fontCaption
            }

            ListView {
                id: cities

                objectName: "popoverCities"
                visible: root.cityRows.length > 0
                Layout.fillWidth: true
                Layout.fillHeight: true
                Layout.minimumHeight: Math.min(contentHeight, 44)
                Layout.preferredHeight: contentHeight
                clip: true
                model: root.cityRows
                boundsBehavior: Flickable.StopAtBounds
                Controls.ScrollBar.vertical: Controls.ScrollBar {
                }

                delegate: Controls.ItemDelegate {
                    id: city

                    required property var modelData
                    readonly property string title: modelData.title
                    readonly property real load: modelData.load

                    objectName: "popoverCity"
                    width: cities.width
                    height: 40
                    leftPadding: Theme.space2
                    rightPadding: Theme.space2
                    enabled: !modelData.locked && !modelData.maintenance && root.canConnect
                    text: title
                    Accessible.name: KI18n.i18n("Connect to %1", title)
                    onClicked: root.connectRow("city", modelData.title, modelData.target)

                    background: Rectangle {
                        radius: 12
                        color: city.hovered || city.visualFocus ? Qt.alpha(Theme.glassText, 0.08) : "transparent"
                    }

                    contentItem: RowLayout {
                        spacing: Theme.space3

                        Controls.Label {
                            Layout.fillWidth: true
                            text: city.title
                            color: city.enabled ? Theme.glassText : Theme.glassTextWeak
                            font.family: Theme.fontFamily
                            font.pixelSize: Theme.fontBody
                            elide: Text.ElideRight
                        }

                        Rectangle {
                            Layout.preferredWidth: 44
                            Layout.preferredHeight: 4
                            radius: 2
                            color: Qt.alpha(Theme.glassText, 0.14)

                            Rectangle {
                                width: Math.max(parent.height, parent.width * Math.min(100, city.load) / 100)
                                height: parent.height
                                radius: 2
                                color: city.load > 75 ? Theme.loadHigh : Theme.stateProtected
                            }
                        }
                    }
                }
            }
        }
    }
}
