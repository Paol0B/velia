.pragma library
.import org.kde.ki18n as KI18n

function state(key, title, subtitle, tone, gradient, button, subtitleKey, note) {
    return {key: key, title: title, subtitle: subtitle, tone: tone, gradient: gradient, button: button,
            subtitleKey: subtitleKey, note: note};
}

// The header of the status page for a connection state. Two subtitles depend
// on the clock and are not text here: `subtitleKey` "session" (the time since
// the tunnel came up, Format.duration) and "next-attempt" (reconnectSubtitle),
// which the page fills in. `note` is a sentence to add under the subtitle
// when the kill switch blocks the traffic while the VPN is not up.
function header(connectionState, killSwitchActive, killSwitchMode) {
    const i18n = KI18n.KI18n.i18n;
    const blocked = killSwitchActive ? i18n("Your internet connection is blocked until the VPN is back.") : "";
    switch (connectionState) {
    case "disconnected":
        if (killSwitchActive) {
            return state("kill-switch",
                         killSwitchMode === "advanced" ? i18n("Advanced kill switch activated") : i18n("Kill switch activated"),
                         i18n("Connect to VPN to restore your internet connection."), "warning", "warning", "connect", "", "");
        }
        return state("unprotected", i18n("Unprotected"), i18n("Encrypt your online activity by connecting to VPN."),
                     "danger", "unprotected", "connect", "", "");
    case "connecting":
        return state("connecting", i18n("Connecting"), i18n("Protecting your digital identity..."), "normal", "connecting", "cancel", "", blocked);
    case "reconnecting":
        return state("reconnecting", i18n("Reconnecting"), "", "warning", "connecting", "cancel", "next-attempt", blocked);
    case "connected":
        return state("connected", i18n("Protected"), "", "protected", "protected", "disconnect", "session", "");
    case "disconnecting":
        return state("disconnecting", i18n("Disconnecting"), "", "normal", "connecting", "none", "", "");
    default:
        return state("unknown", i18n("Unprotected"), "", "danger", "unprotected", "none", "", "");
    }
}

function reconnectSubtitle(secondsLeft) {
    const i18n = KI18n.KI18n.i18n;
    return secondsLeft > 0 ? i18n("Next attempt in %1 s", Math.ceil(secondsLeft)) : i18n("Trying again now");
}
