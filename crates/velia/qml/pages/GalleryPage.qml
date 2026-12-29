pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia
import "../logic/ErrorCatalog.js" as ErrorCatalog

// Each component in each of its states, with data from properties only.
Kirigami.ScrollablePage {
    id: root

    readonly property real now: Date.now() / 1000
    readonly property var errorCodes: ["no-server", "certificate", "certificate-expired", "network-manager",
        "tunnel-lost", "api", "network", "session-expired", "stealth", "vpn-blocked", "max-sessions", "agent",
        "port-forwarding", "account", "helper", "not-authorized", "settings", "teleport"]
    readonly property var categories: ["speed", "streaming", "protection", "privacy", "anonymous", "terminal",
        "gaming", "download", "business", "shopping", "security", "browsing"]
    readonly property var colors: ["blue", "purple", "green", "red", "orange", "yellow"]
    readonly property var trayStates: ["connected", "disconnected", "error", "logged-out", "warning"]
    readonly property var featureSets: [
        {name: "p2p", bits: 4}, {name: "tor", bits: 2}, {name: "smart-streaming", bits: 8},
        {name: "p2p-tor", bits: 6}, {name: "p2p-smart-streaming", bits: 12},
        {name: "tor-smart-streaming", bits: 10}, {name: "all", bits: 14}]
    readonly property var history: {
        const points = [];
        for (let i = 0; i < 60; ++i)
            points.push(Qt.point(2.4e6 + 1.6e6 * Math.sin(i / 5) + 3e5 * Math.sin(i * 1.7),
                                 4e5 + 2.5e5 * Math.sin(i / 7 + 1) + 5e4 * Math.sin(i * 2.3)));
        return points;
    }

    title: KI18n.i18n("Components")

    background: Rectangle {
        color: Theme.backgroundNorm
    }

    // A titled group of samples.
    component Section: ColumnLayout {
        property string heading

        Layout.fillWidth: true
        Layout.maximumWidth: Theme.contentMaxWidth
        spacing: Theme.space3

        Kirigami.Heading {
            Layout.fillWidth: true
            Layout.topMargin: Theme.space4
            level: 2
            text: parent.heading
            elide: Text.ElideRight
            property bool elideAllowed: true
            Accessible.role: Accessible.Heading
            Accessible.name: text
        }
    }

    // One state of a component: a caption above it.
    component Sample: ColumnLayout {
        property string caption

        Layout.fillWidth: true
        spacing: Theme.space1

        Controls.Label {
            Layout.fillWidth: true
            text: parent.caption
            elide: Text.ElideRight
            property bool elideAllowed: true
            color: Theme.textWeak
            font.pixelSize: Theme.fontCaption
        }
    }

    ColumnLayout {
        width: root.width - root.leftPadding - root.rightPadding
        spacing: Theme.space6

        Section {
            objectName: "section-status-header"
            heading: "StatusHeader"

            Repeater {
                model: [
                    {name: "disconnected", state: "disconnected", ks: false, mode: "off"},
                    {name: "kill-switch", state: "disconnected", ks: true, mode: "advanced"},
                    {name: "connecting", state: "connecting", ks: false, mode: "off"},
                    {name: "reconnecting", state: "reconnecting", ks: false, mode: "off"},
                    {name: "reconnecting-kill-switch", state: "reconnecting", ks: true, mode: "standard"},
                    {name: "connected", state: "connected", ks: false, mode: "off"},
                    {name: "disconnecting", state: "disconnecting", ks: false, mode: "off"},
                    {name: "unknown", state: "unknown", ks: false, mode: "off"}
                ]

                delegate: Sample {
                    id: headerSample

                    required property var modelData

                    caption: modelData.state + (modelData.ks ? ", kill switch " + modelData.mode : "")
                    Layout.maximumWidth: Theme.contentMaxWidth

                    Item {
                        objectName: "gallery-status-header-" + headerSample.modelData.name
                        Layout.fillWidth: true
                        Layout.preferredHeight: Kirigami.Units.gridUnit * 8
                        clip: true

                        StatusGradient {
                            anchors.fill: parent
                            gradient: header.header.gradient
                        }

                        StatusHeader {
                            id: header

                            anchors.centerIn: parent
                            width: parent.width - Theme.space4 * 2
                            connectionState: headerSample.modelData.state
                            killSwitchActive: headerSample.modelData.ks
                            killSwitchMode: headerSample.modelData.mode
                            since: root.now - 3723
                            nextAttempt: root.now + 45
                        }
                    }
                }
            }
        }

        Section {
            objectName: "section-connection-card"
            heading: "ConnectionCard"

            Sample {
                caption: "disconnected"

                ConnectionCard {
                    objectName: "gallery-connection-card-disconnected"
                    Layout.fillWidth: true
                    connectionState: "disconnected"
                    title: "Fastest country"
                    subtitle: "Switzerland"
                    code: "CH"
                    features: 0
                }
            }

            Sample {
                caption: "connecting"

                ConnectionCard {
                    objectName: "gallery-connection-card-connecting"
                    Layout.fillWidth: true
                    connectionState: "connecting"
                    title: "Switzerland"
                    subtitle: "CH#12"
                    code: "CH"
                }
            }

            Sample {
                caption: "connected, paid plan"

                ConnectionCard {
                    objectName: "gallery-connection-card-connected-paid"
                    Layout.fillWidth: true
                    connectionState: "connected"
                    title: "United States"
                    subtitle: "New York, US#104"
                    code: "US"
                    features: 4
                }
            }

            Sample {
                caption: "connected, free plan, waiting"

                ConnectionCard {
                    objectName: "gallery-connection-card-connected-free-waiting"
                    Layout.fillWidth: true
                    connectionState: "connected"
                    title: "Netherlands"
                    subtitle: "NL-FREE#8"
                    code: "NL"
                    freePlan: true
                    changeServerAt: root.now + 754
                }
            }

            Sample {
                caption: "connected, free plan, change allowed"

                ConnectionCard {
                    objectName: "gallery-connection-card-connected-free-ready"
                    Layout.fillWidth: true
                    connectionState: "connected"
                    title: "Japan"
                    subtitle: "JP-FREE#3"
                    code: "JP"
                    freePlan: true
                    changeServerAt: root.now - 10
                }
            }

            Sample {
                caption: "connected, Secure Core"

                ConnectionCard {
                    objectName: "gallery-connection-card-connected-secure-core"
                    Layout.fillWidth: true
                    connectionState: "connected"
                    title: "Iceland via Switzerland"
                    subtitle: "IS-CH#1"
                    code: "IS"
                    entryCode: "CH"
                    features: 2
                }
            }

            Sample {
                caption: "connected, from a profile"

                ConnectionCard {
                    objectName: "gallery-connection-card-connected-profile"
                    Layout.fillWidth: true
                    connectionState: "connected"
                    title: "Streaming at home with a profile name that is much too long for a narrow window"
                    subtitle: "United Kingdom"
                    profileCategory: "streaming"
                    profileColor: "purple"
                    features: 8
                }
            }
        }

        Section {
            objectName: "section-error-panel"
            heading: "ErrorPanel"

            Repeater {
                model: root.errorCodes

                delegate: Sample {
                    id: errorSample

                    required property string modelData

                    caption: modelData

                    ErrorPanel {
                        objectName: "gallery-error-panel-" + errorSample.modelData
                        Layout.fillWidth: true
                        code: errorSample.modelData
                        message: errorSample.modelData === "teleport"
                                 ? "An unknown code from a newer daemon."
                                 : "What the daemon said goes here, and it wraps when the window is narrow: " + errorSample.modelData
                    }
                }
            }
        }

        Section {
            objectName: "section-notice-banner"
            heading: "NoticeBanner"

            Sample {
                caption: "settings"

                NoticeBanner {
                    objectName: "gallery-notice-banner-settings"
                    Layout.fillWidth: true
                    tone: "warning"
                    text: ErrorCatalog.describe("settings", "").title + ": the defaults are in use."
                    actionText: KI18n.i18n("Open settings")
                }
            }

            Sample {
                caption: "different versions"

                NoticeBanner {
                    objectName: "gallery-notice-banner-version-mismatch"
                    Layout.fillWidth: true
                    tone: "danger"
                    text: KI18n.i18n("Velia and its system service are different versions. Restart the service to continue.")
                }
            }

            Sample {
                caption: "kill switch on the sign-in page"

                NoticeBanner {
                    objectName: "gallery-notice-banner-kill-switch-login"
                    Layout.fillWidth: true
                    tone: "info"
                    text: KI18n.i18n("The kill switch blocks your internet connection until you sign in or turn it off.")
                    actionText: KI18n.i18n("Turn off kill switch")
                }
            }
        }

        Section {
            objectName: "section-settings"
            heading: "Settings controls"

            Repeater {
                model: [{name: "in-effect", status: "in-effect", reason: ""},
                    {name: "applying", status: "applying", reason: ""},
                    {name: "pending", status: "pending", reason: ""},
                    {name: "not-in-effect", status: "not-in-effect", reason: "not-authorized"},
                    {name: "not-applied", status: "not-in-effect", reason: "not-applied"},
                    {name: "locked", status: "locked", reason: ""}]

                delegate: Sample {
                    id: statusSample

                    required property var modelData

                    caption: "SettingRow " + statusSample.modelData.name

                    SettingRow {
                        objectName: "gallery-status-line-" + statusSample.modelData.name
                        Layout.fillWidth: true
                        title: KI18n.i18n("Allow connections to devices on the local network, such as printers and file servers")
                        description: KI18n.i18n("While the kill switch blocks, the local networks stay reachable; DNS towards them does not.")
                        status: statusSample.modelData.status
                        reason: statusSample.modelData.reason

                        Controls.Switch {
                            checked: true
                            Accessible.name: KI18n.i18n("Allow LAN connections")
                        }
                    }
                }
            }

            Sample {
                caption: "ToggleRow busy"

                ToggleRow {
                    objectName: "gallery-toggle-row-busy"
                    Layout.fillWidth: true
                    title: KI18n.i18n("VPN Accelerator, faster connections over long distances on most networks")
                    description: KI18n.i18n("Applies at once.")
                    checked: false
                    busy: true
                    status: "applying"
                }
            }

            Sample {
                caption: "ChoiceGroup with a choice in flight"

                ChoiceGroup {
                    objectName: "gallery-choice-group-pending"
                    Layout.fillWidth: true
                    title: KI18n.i18n("Kill switch")
                    current: "off"
                    busyValue: "standard"
                    model: [{value: "off", text: KI18n.i18n("Off")},
                        {value: "standard", text: KI18n.i18n("Standard: blocks the internet when the VPN connection drops unexpectedly")},
                        {value: "advanced", text: KI18n.i18n("Advanced: blocks the internet whenever the VPN is not connected, also after a restart")}]
                }
            }

            Sample {
                caption: "UpsellNote"

                UpsellNote {
                    objectName: "gallery-upsell-note"
                    Layout.fillWidth: true
                    feature: KI18n.i18n("Split tunneling")
                }
            }

            Sample {
                caption: "EditableList empty"

                EditableList {
                    objectName: "gallery-editable-list-empty"
                    Layout.fillWidth: true
                    placeholder: "10.0.0.0/8"
                    fieldName: KI18n.i18n("Network")
                    validator: value => Validate.cidr(value)
                }
            }

            Sample {
                caption: "EditableList full"

                EditableList {
                    objectName: "gallery-editable-list-full"
                    Layout.fillWidth: true
                    placeholder: "10.0.0.0/8"
                    fieldName: KI18n.i18n("Network")
                    model: ["10.0.0.0/8", "192.168.178.0/24", "2001:db8:1234:5678:9abc:def0:1234:0/112", "172.16.0.0/12"]
                    validator: value => Validate.cidr(value)
                }
            }

            Sample {
                caption: "OverlayDialog and QuickPanel"

                Flow {
                    Layout.fillWidth: true
                    spacing: Theme.space2

                    Controls.Button {
                        objectName: "gallery-open-dialog"
                        text: KI18n.i18n("Open dialog")
                        Accessible.name: text
                        onClicked: galleryDialog.open()
                    }

                    Controls.Button {
                        id: panelOpener

                        objectName: "gallery-open-panel"
                        text: KI18n.i18n("Open panel")
                        Accessible.name: text
                        onClicked: galleryPanel.open()
                    }
                }

                OverlayDialog {
                    id: galleryDialog

                    objectName: "gallery-overlay-dialog"
                    title: KI18n.i18n("With the kill switch on, Velia reaches the VPN service only through alternative routing")
                    returnFocusTo: panelOpener

                    Controls.Label {
                        Layout.fillWidth: true
                        text: KI18n.i18n("Sign-in and new certificates will fail. Turn alternative routing off anyway?")
                        textFormat: Text.PlainText
                        wrapMode: Text.Wrap
                    }

                    buttons: [
                        Controls.Button {
                            text: KI18n.i18n("Turn off")
                            Accessible.name: text
                        },
                        Controls.Button {
                            text: KI18n.i18n("Cancel")
                            Accessible.name: text
                            onClicked: galleryDialog.close()
                        }
                    ]
                }

                QuickPanel {
                    id: galleryPanel

                    objectName: "gallery-quick-panel"
                    anchorItem: panelOpener
                    title: KI18n.i18n("Kill switch")

                    ToggleRow {
                        Layout.fillWidth: true
                        title: KI18n.i18n("Block the internet when the VPN connection drops")
                        checked: true
                        status: "not-in-effect"
                        reason: "not-applied"
                    }

                    UpsellNote {
                        Layout.fillWidth: true
                        feature: KI18n.i18n("NetShield")
                    }
                }
            }
        }

        Section {
            objectName: "section-feature-controls"
            heading: "Feature controls"

            Sample {
                caption: "FeatureBar"

                Item {
                    Layout.preferredWidth: Theme.railWidth
                    Layout.preferredHeight: Theme.space8 * 8

                    FeatureBar {
                        objectName: "gallery-feature-bar"
                        anchors.fill: parent
                    }
                }
            }

            Sample {
                caption: "KillSwitchControl (the state follows the fake daemon's scenario)"

                KillSwitchControl {
                    Layout.fillWidth: true
                }
            }

            Sample {
                caption: "NetShieldControl"

                NetShieldControl {
                    Layout.fillWidth: true
                }
            }

            Sample {
                caption: "PortForwardingControl"

                PortForwardingControl {
                    Layout.fillWidth: true
                }
            }

            Sample {
                caption: "SplitTunnelingControl"

                SplitTunnelingControl {
                    Layout.fillWidth: true
                }
            }
        }

        Section {
            objectName: "section-details-panel"
            heading: "DetailsPanel"

            Sample {
                caption: "disconnected"

                DetailsPanel {
                    objectName: "gallery-details-panel-disconnected"
                    Layout.fillWidth: true
                    connected: false
                    location: ({Ip: "203.0.113.42", Country: "Italy", Isp: "Example Telecom S.p.A."})
                }
            }

            Sample {
                caption: "connected"

                DetailsPanel {
                    objectName: "gallery-details-panel-connected"
                    Layout.fillWidth: true
                    connected: true
                    connection: ({ExitIp: "198.51.100.7", Load: 42, Protocol: "wireguard", Smart: true})
                    rxBytes: 734003200
                    txBytes: 52428800
                    rxSpeed: 2400000
                    txSpeed: 400000
                    history: root.history
                }
            }
        }

        Section {
            objectName: "section-speed-chart"
            heading: "SpeedChart"

            Sample {
                caption: "empty"

                SpeedChart {
                    objectName: "gallery-speed-chart-empty"
                    Layout.fillWidth: true
                    history: []
                }
            }

            Sample {
                caption: "60 seconds"

                SpeedChart {
                    objectName: "gallery-speed-chart-full"
                    Layout.fillWidth: true
                    history: root.history
                }
            }
        }

        Section {
            objectName: "section-world-map"
            heading: "WorldMap"

            Sample {
                caption: "connected: focus on the exit country"

                WorldMap {
                    objectName: "gallery-world-map-connected"
                    Layout.fillWidth: true
                    Layout.preferredHeight: 280
                    loggedIn: true
                    connectionState: "connected"
                    exitCountry: "CH"
                }
            }

            Sample {
                caption: "disconnected: focus on the user's location"

                WorldMap {
                    objectName: "gallery-world-map-disconnected"
                    Layout.fillWidth: true
                    Layout.preferredHeight: 280
                    loggedIn: true
                    connectionState: "disconnected"
                }
            }

            Sample {
                caption: "signed out: the whole world"

                WorldMap {
                    objectName: "gallery-world-map-logged-out"
                    Layout.fillWidth: true
                    Layout.preferredHeight: 280
                    loggedIn: false
                    connectionState: "disconnected"
                }
            }
        }

        Section {
            objectName: "section-load-indicator"
            heading: "LoadIndicator"

            Flow {
                Layout.fillWidth: true
                spacing: Theme.space6

                Repeater {
                    model: [10, 80, 95]

                    delegate: Sample {
                        id: loadSample

                        required property int modelData

                        caption: modelData + " %"
                        Layout.fillWidth: false

                        LoadIndicator {
                            objectName: "gallery-load-indicator-" + loadSample.modelData
                            load: loadSample.modelData
                        }
                    }
                }
            }
        }

        Section {
            objectName: "section-feature-tags"
            heading: "FeatureTags"

            Repeater {
                model: root.featureSets

                delegate: Sample {
                    id: tagSample

                    required property var modelData

                    caption: modelData.name

                    FeatureTags {
                        objectName: "gallery-feature-tags-" + tagSample.modelData.name
                        Layout.fillWidth: true
                        features: tagSample.modelData.bits
                    }
                }
            }
        }

        Section {
            objectName: "section-flag-icon"
            heading: "FlagIcon"

            Flow {
                Layout.fillWidth: true
                spacing: Theme.space6

                Repeater {
                    model: [{name: "ch", code: "CH", entry: ""}, {name: "us", code: "US", entry: ""},
                            {name: "xx", code: "XX", entry: ""}, {name: "is-ch", code: "IS", entry: "CH"}]

                    delegate: Sample {
                        id: flagSample

                        required property var modelData

                        caption: modelData.entry === "" ? modelData.code : modelData.code + " via " + modelData.entry
                        Layout.fillWidth: false

                        FlagIcon {
                            objectName: "gallery-flag-icon-" + flagSample.modelData.name
                            code: flagSample.modelData.code
                            entryCode: flagSample.modelData.entry
                        }
                    }
                }
            }
        }

        Section {
            objectName: "section-connection-row"
            heading: "ConnectionRowDelegate"

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 0

                Repeater {
                    model: ListModel {
                        id: rows

                        ListElement { name: "fastest"; kind: "fastest"; depth: 0; code: ""; entryCode: ""; title: ""; subtitle: ""; load: 0; features: 0; locked: false; maintenance: false; expanded: false; current: false; pinned: false }
                        ListElement { name: "country"; kind: "country"; depth: 0; code: "CH"; entryCode: ""; title: "Switzerland"; subtitle: "12 cities, 180 servers"; load: 0; features: 0; locked: false; maintenance: false; expanded: false; current: false; pinned: false }
                        ListElement { name: "country-expanded"; kind: "country"; depth: 0; code: "US"; entryCode: ""; title: "United States"; subtitle: "3 cities, 420 servers"; load: 0; features: 0; locked: false; maintenance: false; expanded: true; current: false; pinned: false }
                        ListElement { name: "city"; kind: "city"; depth: 1; code: "US"; entryCode: ""; title: "New York"; subtitle: "42 servers"; load: 0; features: 0; locked: false; maintenance: false; expanded: false; current: false; pinned: false }
                        ListElement { name: "server"; kind: "server"; depth: 2; code: "US"; entryCode: ""; title: "US#104"; subtitle: ""; load: 38; features: 4; locked: false; maintenance: false; expanded: false; current: false; pinned: false }
                        ListElement { name: "server-high-load"; kind: "server"; depth: 2; code: "US"; entryCode: ""; title: "US#105"; subtitle: ""; load: 96; features: 0; locked: false; maintenance: false; expanded: false; current: false; pinned: false }
                        ListElement { name: "server-locked"; kind: "server"; depth: 2; code: "US"; entryCode: ""; title: "US#106"; subtitle: ""; load: 52; features: 14; locked: true; maintenance: false; expanded: false; current: false; pinned: false }
                        ListElement { name: "server-maintenance"; kind: "server"; depth: 2; code: "US"; entryCode: ""; title: "US#107"; subtitle: ""; load: 0; features: 2; locked: false; maintenance: true; expanded: false; current: false; pinned: false }
                        ListElement { name: "current"; kind: "country"; depth: 0; code: "NL"; entryCode: ""; title: "Netherlands"; subtitle: "Connected"; load: 0; features: 0; locked: false; maintenance: false; expanded: false; current: true; pinned: false }
                        ListElement { name: "long-title"; kind: "country"; depth: 0; code: "GB"; entryCode: ""; title: "The United Kingdom of Great Britain and Northern Ireland, with a very long name"; subtitle: "A subtitle that is also longer than any window can show in one line"; load: 0; features: 0; locked: false; maintenance: false; expanded: false; current: false; pinned: false }
                        ListElement { name: "recent"; kind: "recent"; depth: 0; code: "DE"; entryCode: ""; title: "Germany"; subtitle: "Fastest server"; load: 0; features: 0; locked: false; maintenance: false; expanded: false; current: false; pinned: false }
                        ListElement { name: "recent-pinned"; kind: "recent"; depth: 0; code: ""; entryCode: ""; title: "DE#31"; subtitle: "Pinned server"; load: 0; features: 0; locked: false; maintenance: false; expanded: false; current: false; pinned: true }
                        ListElement { name: "profile"; kind: "profile"; depth: 0; code: ""; entryCode: ""; title: "Streaming at home"; subtitle: "United Kingdom, WireGuard"; load: 0; features: 0; locked: false; maintenance: false; expanded: false; current: false; pinned: false }
                    }

                    delegate: ConnectionRowDelegate {
                        id: rowDelegate

                        required property string name
                        required property int index

                        objectName: "gallery-row-" + name
                        Layout.fillWidth: true
                        onToggleRequested: rows.setProperty(index, "expanded", !expanded)
                        onPinRequested: rows.setProperty(index, "pinned", !pinned)
                    }
                }
            }
        }

        Section {
            objectName: "section-profile-icon"
            heading: "ProfileIcon"

            Repeater {
                model: root.categories

                delegate: Flow {
                    id: categoryRow

                    required property string modelData

                    Layout.fillWidth: true
                    spacing: Theme.space2

                    Controls.Label {
                        width: Kirigami.Units.gridUnit * 6
                        height: Kirigami.Units.iconSizes.large
                        verticalAlignment: Text.AlignVCenter
                        text: categoryRow.modelData
                        elide: Text.ElideRight
                        property bool elideAllowed: true
                        color: Theme.textWeak
                        font.pixelSize: Theme.fontCaption
                    }

                    Repeater {
                        model: root.colors

                        delegate: ProfileIcon {
                            id: profileSample

                            required property string modelData

                            objectName: "gallery-profile-icon-" + categoryRow.modelData + "-" + modelData
                            category: categoryRow.modelData
                            color: modelData
                        }
                    }
                }
            }
        }

        Section {
            objectName: "section-app-icons"
            heading: KI18n.i18n("App and tray icons")

            Flow {
                Layout.fillWidth: true
                spacing: Theme.space6

                Sample {
                    caption: "app"
                    Layout.fillWidth: false

                    Kirigami.Icon {
                        objectName: "gallery-app-icon"
                        source: "qrc:/velia/app/io.github.paol0b.Velia.svg"
                        Layout.preferredWidth: Kirigami.Units.iconSizes.huge
                        Layout.preferredHeight: Kirigami.Units.iconSizes.huge
                        Accessible.role: Accessible.Graphic
                        Accessible.name: KI18n.i18n("Velia")
                    }
                }

                Repeater {
                    model: root.trayStates

                    delegate: Sample {
                        id: traySample

                        required property string modelData

                        caption: modelData
                        Layout.fillWidth: false

                        Kirigami.Icon {
                            objectName: "gallery-tray-" + traySample.modelData
                            source: "qrc:/velia/tray/io.github.paol0b.Velia-tray-" + traySample.modelData + ".svg"
                            Layout.preferredWidth: Kirigami.Units.iconSizes.large
                            Layout.preferredHeight: Kirigami.Units.iconSizes.large
                            Accessible.role: Accessible.Graphic
                            Accessible.name: traySample.modelData
                        }
                    }
                }
            }
        }
    }
}
