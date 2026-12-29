pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// The bar at the right of the main window: a button for each feature
// with a quick panel, and the settings, on a glass panel as high as its buttons.
GlassPanel {
    id: root

    objectName: "featureBar"

    // The state of a feature as the button says it.
    function stateOf(key: string): string {
        return SettingsState.statuses[key] ?? "in-effect";
    }

    readonly property string netShieldState: Effective.netShieldOffByDns ? KI18n.i18n("off (custom DNS)")
                                             : Effective.netShieldLevel > 0 ? KI18n.i18n("on") : KI18n.i18n("off")
    readonly property string killSwitchLevel: {
        switch (Daemon.settings.KillSwitch ?? "off") {
        case "standard": return KI18n.i18n("standard");
        case "advanced": return KI18n.i18n("advanced");
        default: return KI18n.i18n("off");
        }
    }
    readonly property string portState: Daemon.settings.PortForwarding === true && stateOf("PortForwarding") !== "locked"
                                        ? KI18n.i18n("on") : KI18n.i18n("off")
    readonly property string splitState: {
        if (stateOf("SplitTunneling") === "locked")
            return KI18n.i18n("off");
        switch (Daemon.settings.SplitTunneling ?? "off") {
        case "exclude": return KI18n.i18n("exclude");
        case "include": return KI18n.i18n("include");
        default: return KI18n.i18n("off");
        }
    }
    // A protection saved but not in effect: a dot, never the "on" tone.
    readonly property bool killSwitchWarn: stateOf("KillSwitch") === "not-in-effect"
    readonly property bool splitWarn: ["SplitTunneling", "SplitExcludeApps", "SplitExcludeIps", "SplitIncludeApps", "SplitIncludeIps"]
                                      .some(key => stateOf(key) === "not-in-effect")

    radius: 18
    implicitWidth: Theme.railWidth
    implicitHeight: column.implicitHeight + Theme.space2 * 2

    // A button of the bar: an icon, a name that says the state, and a dot
    // when the saved value is not in effect.
    component BarButton: Controls.ToolButton {
        id: button

        required property string iconName
        // The icon is in the "on" tone.
        property bool active: false
        // The saved value is not in effect: a dot of warning, never the "on" tone.
        property bool warn: false

        Layout.alignment: Qt.AlignHCenter
        display: Controls.AbstractButton.IconOnly
        // The style does not tint a ToolButton's icon: the icon is drawn by the item.
        contentItem: VeliaIcon {
            implicitWidth: Kirigami.Units.iconSizes.smallMedium
            implicitHeight: Kirigami.Units.iconSizes.smallMedium
            name: button.iconName
            color: button.warn ? Theme.loadHigh
                               : button.active ? Theme.stateProtected
                                               : button.hovered || button.activeFocus ? Theme.glassText : Theme.glassTextWeak
        }
        // An active feature: the green icon on a faint green.
        background: Rectangle {
            radius: 12
            color: button.active ? Qt.alpha(Theme.stateProtected, 0.14)
                   : button.checked ? Qt.alpha(Theme.glassText, 0.10)
                   : button.hovered ? Qt.alpha(Theme.glassText, 0.06) : "transparent"
        }
        Accessible.name: text
        // Enter acts as Space does.
        Keys.onReturnPressed: click()
        Keys.onEnterPressed: click()
        Controls.ToolTip.visible: hovered
        Controls.ToolTip.text: text
        Controls.ToolTip.delay: 500

        Rectangle {
            objectName: "warningDot"
            visible: button.warn
            anchors.top: parent.top
            anchors.right: parent.right
            anchors.margins: Theme.space1
            width: Theme.space2
            height: width
            radius: width / 2
            color: Theme.loadHigh
        }
    }

    // Opens the panel of `loader` (made at the first opening), or closes it
    // when it shows.
    function toggle(loader: Loader): void {
        loader.active = true;
        const panel = loader.item as Controls.Popup;
        if (panel.visible)
            panel.close();
        else
            panel.open();
    }

    // A panel is open.
    function showing(loader: Loader): bool {
        return loader.item !== null && (loader.item as Controls.Popup).visible;
    }

    Loader {
        id: netShieldPanel

        objectName: "netShieldPanelLoader"
        active: false
        sourceComponent: NetShieldPanel {
            anchorItem: netShieldButton
        }
    }

    Loader {
        id: killSwitchPanel

        objectName: "killSwitchPanelLoader"
        active: false
        sourceComponent: KillSwitchPanel {
            anchorItem: killSwitchButton
        }
    }

    Loader {
        id: portForwardingPanel

        objectName: "portForwardingPanelLoader"
        active: false
        sourceComponent: PortForwardingPanel {
            anchorItem: portButton
        }
    }

    Loader {
        id: splitTunnelingPanel

        objectName: "splitTunnelingPanelLoader"
        active: false
        sourceComponent: SplitTunnelingPanel {
            anchorItem: splitButton
        }
    }

    ColumnLayout {
        id: column

        anchors.top: parent.top
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.topMargin: Theme.space2
        spacing: Theme.space2

        BarButton {
            id: netShieldButton

            objectName: "featureNetShield"
            iconName: "shield"
            text: KI18n.i18n("NetShield: %1", root.netShieldState)
            active: Effective.netShieldLevel > 0 && root.stateOf("NetShield") !== "applying"
            checked: root.showing(netShieldPanel)
            onClicked: root.toggle(netShieldPanel)
        }

        BarButton {
            id: killSwitchButton

            objectName: "featureKillSwitch"
            iconName: "lock"
            text: root.killSwitchWarn ? KI18n.i18n("Kill switch: %1, not in effect", root.killSwitchLevel)
                                      : KI18n.i18n("Kill switch: %1", root.killSwitchLevel)
            active: (Daemon.settings.KillSwitch ?? "off") !== "off" && !root.killSwitchWarn && root.stateOf("KillSwitch") !== "applying"
            warn: root.killSwitchWarn
            checked: root.showing(killSwitchPanel)
            onClicked: root.toggle(killSwitchPanel)
        }

        BarButton {
            id: portButton

            objectName: "featurePortForwarding"
            iconName: "port"
            text: KI18n.i18n("Port forwarding: %1", root.portState)
            active: root.portState === KI18n.i18n("on")
            checked: root.showing(portForwardingPanel)
            onClicked: root.toggle(portForwardingPanel)
        }

        BarButton {
            id: splitButton

            objectName: "featureSplitTunneling"
            iconName: "split"
            text: root.splitWarn ? KI18n.i18n("Split tunneling: %1, not in effect", root.splitState)
                                 : KI18n.i18n("Split tunneling: %1", root.splitState)
            active: root.splitState !== KI18n.i18n("off") && !root.splitWarn
                    && !["SplitTunneling", "SplitExcludeApps", "SplitExcludeIps", "SplitIncludeApps", "SplitIncludeIps"]
                        .some(key => root.stateOf(key) === "applying")
            warn: root.splitWarn
            checked: root.showing(splitTunnelingPanel)
            onClicked: root.toggle(splitTunnelingPanel)
        }

        BarButton {
            objectName: "featureSettings"
            iconName: "wrench"
            text: KI18n.i18n("Settings")
            checked: Navigation.view === "settings"
            onClicked: Navigation.open("settings", Navigation.section)
        }
    }
}
