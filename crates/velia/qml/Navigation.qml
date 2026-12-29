pragma Singleton
import QtQuick

// What the right frame of the main window shows: the home, the settings
// (at `section`) or the profile editor (of `profileId`, "" for a new one).
QtObject {
    id: root

    // `home`, `settings` or `profile`.
    property string view: "home"
    // A settings section: `protocol`, `netshield`, `kill-switch`,
    // `port-forwarding`, `split-tunneling`, `vpn-accelerator`, `connection`,
    // `advanced`, `startup`, `general`, `support` or `about`.
    property string section: ""
    property string profileId: ""

    // Opens `view`; `arg` is the section of the settings or the id of the
    // profile.
    function open(view: string, arg: string): void {
        if (view === "settings") {
            section = arg === undefined || arg === null ? "" : arg;
        } else if (view === "profile") {
            profileId = arg === undefined || arg === null ? "" : arg;
        } else {
            view = "home";
        }
        root.view = view;
    }

    function back(): void {
        root.view = "home";
    }
}
