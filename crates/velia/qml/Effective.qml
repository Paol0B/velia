pragma Singleton
import QtQuick
import Velia

// What a feature does now, from the saved settings and the plan, as the
// daemon works it out (`velia_core::settings::effective`): the one place the
// pages read it from.
QtObject {
    // NetShield is off while custom DNS servers are set; the free
    // plan has neither.
    readonly property bool netShieldOffByDns: Daemon.maxTier !== 0 && (Daemon.settings.CustomDns ?? []).length > 0
    readonly property bool netShieldLocked: (SettingsState.statuses.NetShield ?? "") === "locked"
    // The level in use: 0 when locked or turned off by custom DNS.
    readonly property int netShieldLevel: netShieldLocked || netShieldOffByDns ? 0 : (Daemon.settings.NetShield ?? 0)
}
