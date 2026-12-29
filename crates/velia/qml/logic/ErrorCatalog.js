.pragma library
.import org.kde.ki18n as KI18n

// `section`: with the action "open-settings", the settings section it opens.
function entry(kind, title, action, section) {
    return {kind: kind, title: title, action: action, section: section === undefined ? "" : section};
}

function lookup(code) {
    const i18n = KI18n.KI18n.i18n;
    switch (code) {
    case "no-server": return entry("error", i18n("No server available"), "retry");
    case "certificate": return entry("error", i18n("Could not get a VPN certificate"), "retry");
    case "certificate-expired": return entry("error", i18n("The VPN certificate expired"), "retry");
    case "network-manager": return entry("error", i18n("NetworkManager did not respond"), "retry");
    case "tunnel-lost": return entry("error", i18n("Connection lost"), "none");
    case "api": return entry("error", i18n("The VPN service answered with an error"), "retry");
    case "network": return entry("error", i18n("Cannot reach the VPN service"), "retry");
    case "session-expired": return entry("error", i18n("Your session expired"), "sign-in");
    case "stealth": return entry("error", i18n("Stealth could not connect"), "open-settings", "protocol");
    case "vpn-blocked": return entry("error", i18n("This network blocks VPN connections"), "open-settings", "protocol");
    case "max-sessions": return entry("error", i18n("Device limit reached"), "retry");
    case "agent": return entry("error", i18n("The server refused the connection"), "retry");
    case "port-forwarding": return entry("error", i18n("Port forwarding failed"), "open-settings", "port-forwarding");
    case "account": return entry("error", i18n("Your account was refused"), "report");
    case "helper": return entry("error", i18n("The Velia system service is missing or failed"), "report");
    case "not-authorized": return entry("error", i18n("Velia is not allowed to change the firewall"), "report");
    case "not-supported": return entry("error", i18n("This option is not available"), "none");
    case "invalid-state": return entry("error", i18n("That is not possible right now"), "none");
    case "timeout": return entry("error", i18n("The Velia service took too long to answer"), "retry");
    case "no-service": return entry("error", i18n("The Velia service is not running"), "none");
    case "recents": return entry("error", i18n("Could not change your recents"), "none");
    case "settings": return entry("notice", i18n("Your settings file was not valid"), "open-settings", "general");
    default: return entry("error", i18n("Something went wrong"), "report");
    }
}

// The daemon's message always goes under the title.
function describe(code, message) {
    const found = lookup(code);
    found.message = message === undefined ? "" : message;
    return found;
}

// The catalog code of a refused call: `method` is the call that failed and
// `error` the short error name that the bridge reports (`NoServer`, `Timeout`).
function fromCall(method, error) {
    if (method === "PinRecent" || method === "RemoveRecent")
        return "recents";
    switch (error) {
    case "NoServer": return "no-server";
    case "NotSupported": return "not-supported";
    case "InvalidState": return "invalid-state";
    case "Network": return "network";
    case "Timeout": return "timeout";
    case "NoService": return "no-service";
    default: return "unknown";
    }
}

function actionLabel(action) {
    const i18n = KI18n.KI18n.i18n;
    switch (action) {
    case "retry": return i18n("Try again");
    case "sign-in": return i18n("Sign in");
    case "report": return i18n("Report an issue");
    case "open-settings": return i18n("Open settings");
    default: return "";
    }
}
