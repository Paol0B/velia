pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.ki18n
import Velia
import "../logic/SettingsText.js" as SettingsText

// "Restore defaults?": every setting goes back to its default, the profiles
// stay. The dialog lists what changes for the protection, from the current
// settings and the daemon's defaults (`Settings::default()`): only the lines
// that differ. Connected, it says whether a reconnection follows; once the
// daemon answered, it reconnects if something waits for a new connection.
// Cancel is the default button.
OverlayDialog {
    id: root

    objectName: "resetDialog"

    readonly property bool online: Daemon.connectionState === "connected" || Daemon.connectionState === "reconnecting"
    readonly property bool running: Daemon.busy.indexOf("ResetSettings") >= 0
    // The button was pressed and the answer is not here yet.
    property bool waiting: false
    property string failure

    readonly property var settings: Daemon.settings
    readonly property bool killSwitchOn: (settings.KillSwitch ?? "off") !== "off"
    // The protection lines: [{name, text, danger}], only what differs from
    // the daemon's defaults (`Settings::default()` in velia-core: kill
    // switch off, LAN allowed, split off with empty lists, IPv6 on, no custom
    // DNS, NetShield 2, protocol smart, alternative routing on, no automatic
    // connection, no trusted networks, window not opened at login).
    readonly property var changes: {
        const list = [];
        const add = (name, text, danger) => list.push({name: name, text: text, danger: danger === true});
        if (killSwitchOn)
            add("resetKillSwitch", KI18n.i18n("The kill switch will be turned off."), true);
        if (settings.KillSwitch === "advanced")
            add("resetAdvanced", KI18n.i18n("The internet will no longer be blocked while the VPN is disconnected."), true);
        if (settings.AllowLan === false)
            add("resetAllowLan", KI18n.i18n("Devices on your local network will be reachable again (Allow LAN turns on)."));
        if ((settings.SplitTunneling ?? "off") !== "off")
            add("resetSplit", KI18n.i18n("Split tunneling will be turned off: every app and address will use the VPN."));
        if (["SplitExcludeApps", "SplitExcludeIps", "SplitIncludeApps", "SplitIncludeIps"].some(key => (settings[key] ?? []).length > 0))
            add("resetSplitLists", KI18n.i18n("The split tunneling lists of apps and addresses will be emptied."));
        if (settings.Ipv6 === false)
            add("resetIpv6", KI18n.i18n("IPv6 will be turned on."));
        if ((settings.CustomDns ?? []).length > 0)
            add("resetCustomDns", KI18n.i18n("Your custom DNS servers will be removed."));
        // On the free plan NetShield stays off whatever is saved.
        if (Daemon.maxTier !== 0 && settings.NetShield !== undefined && settings.NetShield !== 2)
            add("resetNetShield", KI18n.i18n("NetShield will block ads, trackers and malware."));
        if (settings.Protocol !== undefined && settings.Protocol !== "smart")
            add("resetProtocol", KI18n.i18n("The protocol will go back to Smart."));
        if (settings.AlternativeRouting === false)
            add("resetAlternativeRouting", KI18n.i18n("Alternative routing will be turned on: Velia may reach Proton through third-party servers when the usual routes are blocked."));
        if (settings.AutoConnect === true)
            add("resetAutoConnect", KI18n.i18n("Velia will no longer connect when you log in."), true);
        if (settings.ConnectOnUntrustedWifi === true)
            add("resetUntrustedWifi", KI18n.i18n("Velia will no longer connect by itself on untrusted Wi-Fi."), true);
        const trusted = (settings.TrustedNetworks ?? []).length;
        if (trusted > 0)
            add("resetTrustedNetworks", KI18n.i18np("%1 trusted Wi-Fi network will be removed.", "%1 trusted Wi-Fi networks will be removed.", trusted));
        if (settings.OpenWindowAtLogin === true)
            add("resetOpenAtLogin", KI18n.i18n("The window will no longer open when you log in."));
        return list;
    }
    // Connected: whether a reconnection follows the reset, "yes", "maybe" or
    // "no". `PendingSettings` after the reset lists the keys whose value
    // differs from the one the connection started with: a key not pending
    // now started with its current value; a pending `Ipv6` with the other one.
    // The protocol may be fixed by the connection, and a pending protocol or
    // DNS list may have started with any value: "maybe" then.
    readonly property string reconnect: {
        if (!online)
            return "no";
        const pending = Daemon.pendingSettings;
        let result = "no";
        const ipv6 = settings.Ipv6 !== false;
        if (pending.indexOf("Ipv6") >= 0 ? ipv6 : !ipv6)
            result = "yes";
        const dns = Daemon.maxTier !== 0 && (settings.CustomDns ?? []).length > 0;
        if (pending.indexOf("CustomDns") >= 0)
            result = dns ? (result === "yes" ? "yes" : "maybe") : "yes";
        else if (dns)
            result = "yes";
        if (result === "no" && (pending.indexOf("Protocol") >= 0 || (settings.Protocol ?? "smart") !== "smart"))
            result = "maybe";
        return result;
    }

    title: KI18n.i18n("Restore defaults?")
    onAboutToShow: {
        waiting = false;
        answered = false;
        held = false;
        failure = "";
    }
    onOpened: cancel.forceActiveFocus(Qt.TabFocusReason)

    // The reset was answered; connected, the dialog waits for the settings
    // it wrote to show before it reads `PendingSettings`.
    property bool answered: false

    // The keys of the next connection show their defaults: `PendingSettings`
    // comes in the same change of the daemon's properties, so it is the one
    // after the reset (the reply may come before that change).
    function settled(): bool {
        return Daemon.settings.Ipv6 !== false && (Daemon.settings.CustomDns ?? []).length === 0
               && (Daemon.settings.Protocol ?? "smart") === "smart";
    }

    // The reset is done, but the kernel may still hold the old kill switch
    // (the service refused the change): the dialog stays and says so.
    property bool held: false

    function finish(): void {
        if (root.online && !root.settled())
            return;
        // Wait for the kill switch's state after the reset: saved "off",
        // and no longer on its way to the service.
        if (Daemon.settings.KillSwitch !== "off" || SettingsState.statuses.KillSwitch === "applying")
            return;
        root.answered = false;
        if (root.online && Daemon.pendingSettings.length > 0)
            Daemon.reconnect();
        if (SettingsState.statuses.KillSwitch === "not-in-effect")
            root.held = true;
        else
            root.close();
    }

    Connections {
        target: Daemon

        // The reply of ResetSettings: a `settingsSaved` without keys (a
        // SetSettings always names its keys).
        function onSettingsSaved(keys: var, pending: var): void {
            if (!root.waiting || keys.length > 0)
                return;
            root.waiting = false;
            root.answered = true;
            root.finish();
        }

        function onStateChanged(): void {
            if (root.answered)
                root.finish();
        }

        function onCallFailed(method: string, error: string, message: string): void {
            if (method !== "ResetSettings" || !root.waiting)
                return;
            root.waiting = false;
            root.failure = KI18n.i18n("Could not restore the defaults: %1", message);
        }
    }

    Connections {
        target: SettingsState

        function onChanged(): void {
            if (root.answered)
                root.finish();
        }
    }

    Controls.Label {
        Layout.fillWidth: true
        text: KI18n.i18n("Every setting goes back to its default value. Your profiles are kept.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textNorm
    }

    Controls.Label {
        objectName: "resetProtectionHeading"
        Layout.fillWidth: true
        visible: !root.held
        text: root.changes.length > 0 ? KI18n.i18n("For your protection, this means:")
                                      : KI18n.i18n("Nothing changes for your protection.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textNorm
        font.weight: Font.DemiBold
    }

    Repeater {
        model: root.changes

        delegate: Controls.Label {
            required property var modelData

            objectName: modelData.name
            Layout.fillWidth: true
            visible: !root.held
            text: "• " + modelData.text
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: modelData.danger ? Theme.dangerText : Theme.textNorm
            font.weight: modelData.danger ? Font.DemiBold : Font.Normal
            Accessible.role: modelData.danger ? Accessible.AlertMessage : Accessible.StaticText
            Accessible.name: modelData.text
        }
    }

    Controls.Label {
        objectName: "resetReconnect"
        Layout.fillWidth: true
        visible: root.online && !root.held
        text: root.reconnect === "yes" ? KI18n.i18n("Velia then reconnects to apply the new IPv6 or DNS settings: the VPN stops for a moment.")
              : root.reconnect === "maybe" ? KI18n.i18n("Velia then reconnects if the protocol, IPv6 or DNS of this connection change: the VPN stops for a moment.")
              : KI18n.i18n("The VPN connection stays up.")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.textWeak
    }

    Controls.Label {
        objectName: "resetKillSwitchHeld"
        Layout.fillWidth: true
        visible: root.held
        text: KI18n.i18n("The defaults are restored, but the kill switch may still be blocking your internet: %1. Choose \"Try again\" in the kill switch settings.",
                         SettingsText.reasonText(SettingsState.reasons.KillSwitch ?? ""))
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.dangerText
        font.weight: Font.DemiBold
        Accessible.role: Accessible.AlertMessage
        Accessible.name: text
    }

    Controls.Label {
        objectName: "resetFailure"
        Layout.fillWidth: true
        visible: root.failure !== ""
        text: root.failure
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
        color: Theme.dangerText
        Accessible.role: Accessible.AlertMessage
        Accessible.name: text
    }

    buttons: [
        Controls.Button {
            objectName: "resetConfirm"
            visible: !root.held
            enabled: !root.waiting && !root.answered
            text: root.killSwitchOn ? KI18n.i18n("Restore defaults and turn off the kill switch") : KI18n.i18n("Restore defaults")
            Accessible.name: text
            onClicked: {
                root.failure = "";
                root.waiting = true;
                Daemon.resetSettings();
            }
        },
        Controls.Button {
            id: cancel

            objectName: "resetCancel"
            highlighted: true
            enabled: !root.waiting
            text: root.held ? KI18n.i18n("Close") : KI18n.i18n("Cancel")
            Accessible.name: text
            onClicked: root.close()
        }
    ]
}
