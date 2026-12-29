.pragma library
.import org.kde.ki18n as KI18n

// The texts of a settings control's state: `status` and `reason` as
// SettingsState gives them; `message` the daemon's, when there is one.

// Why a saved protection is not in effect.
function reasonText(reason) {
    const i18n = KI18n.KI18n.i18n;
    switch (reason) {
    case "helper-missing": return i18n("the Velia system service is not installed or not running");
    case "helper-failed": return i18n("the Velia system service failed");
    case "not-authorized": return i18n("the change was not authorized");
    case "not-applied": return i18n("the system service is not holding it");
    default: return i18n("the Velia system service did not take it");
    }
}

// The largest `serial` of the refusals in `errors` (SettingsState.errors).
function latestSerial(errors) {
    let latest = 0;
    for (const key in errors)
        latest = Math.max(latest, errors[key].serial ?? 0);
    return latest;
}

// `refusal` when it came after `since` (the latest serial when the page or
// picker opened), else undefined: an older one is not shown again.
function fresh(refusal, since) {
    return refusal !== undefined && (refusal.serial ?? 0) > since ? refusal : undefined;
}

// The line under a control; empty when the value is in effect.
function statusText(status, reason, message) {
    const i18n = KI18n.KI18n.i18n;
    switch (status) {
    case "applying": return i18n("Applying…");
    case "authorizing": return i18n("Waiting for authorization…");
    case "refused": return message !== undefined ? message : "";
    case "pending": return i18n("Reconnect to apply.");
    // Another call holds every change of the settings: `reason` names it.
    case "waiting":
        return reason === "ResetSettings" ? i18n("Waiting for the defaults to be restored…")
                                          : i18n("Waiting for the kill switch to be turned off…");
    case "not-in-effect":
        return i18n("Saved, but not in effect: %1", message !== undefined && message !== "" ? message : reasonText(reason));
    case "locked": return i18n("Requires a paid plan");
    default: return "";
    }
}
