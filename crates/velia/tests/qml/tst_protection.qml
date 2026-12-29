pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

// The settings that change the protection: the kill switch and the
// local network, as the section of the settings shows them. The behaviours
// used have parity scripts in crates/velia-daemon/tests/fake_parity.rs
// (protection_applied_follows_the_helper, refused_change_keeps_protection_applied,
// refused_disable_and_reset_while_connected, recovery_clears_protection_applied).
Item {
    id: root

    width: 1016
    height: 659

    Component {
        id: appComponent

        AppView {
            width: root.width
            height: root.height
            mapEnabled: false
        }
    }

    TestCase {
        id: test

        name: "Protection"
        when: windowShown

        property var app: null
        property var frame: null
        property var home: null
        // The statuses the kill switch had, in order, while the test watched.
        property var seen: []

        Connections {
            target: SettingsState

            function onChanged(): void {
                const status = SettingsState.statuses.KillSwitch;
                if (status !== undefined && test.seen[test.seen.length - 1] !== status)
                    test.seen.push(status);
            }
        }

        function start(scenario) {
            FakeControl.setHelper("ready", 0);
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            // The level of the scenario: a change of scenario on a running
            // fake arrives as a signal, after the old values.
            const level = {"connected-kill-switch": "standard", "disconnected-advanced": "advanced"}[scenario] ?? "off";
            tryVerify(() => Daemon.settings.KillSwitch === level && Daemon.protectionApplied.KillSwitch === level, 3000);
            tryCompare(Daemon, "connectionState", scenario.indexOf("connected") === 0 ? "connected" : "disconnected", 3000);
            tryVerify(() => Daemon.busy.length === 0, 5000);
            Window.window.requestActivate();
            root.width = 1016;
            app = createTemporaryObject(appComponent, root);
            verify(app);
            tryVerify(() => Tree.shown(app, "mainPage"), 5000);
            frame = Tree.find(app, "rightFrame");
            home = Tree.find(app, "home");
            verify(frame);
            seen = [];
        }

        function cleanup() {
            Navigation.back();
            FakeControl.delay("SetSettings", 0);
            FakeControl.delay("DisableKillSwitch", 0);
            FakeControl.delay("Reconnect", 0);
            FakeControl.setHelper("ready", 0);
            tryVerify(() => Daemon.busy.length === 0, 8000);
        }

        function find(name) {
            return frame.item ? Tree.find(frame.item, name) : null;
        }

        function open(section) {
            Navigation.open("settings", section);
            tryVerify(() => find("section-" + section) !== null, 3000);
            wait(50);
        }

        function bar(name) {
            return Tree.find(Tree.find(app, "featureBar"), name);
        }

        // The kill switch panel, open.
        function openPanel() {
            const loader = bar("killSwitchPanelLoader");
            verify(loader);
            loader.active = true;
            const panel = loader.item;
            verify(panel);
            mouseClick(bar("featureKillSwitch"));
            tryVerify(() => panel.opened, 2000);
            wait(150);
            return panel;
        }

        function settingsCalls() {
            return FakeControl.callArgs("SetSettings");
        }

        function click(name) {
            const target = find(name);
            verify(target, name);
            mouseClick(target);
        }

        function test_kill_switch_waits_for_the_helper() {
            start("disconnected");
            open("kill-switch");
            FakeControl.setHelper("slow", 2000);
            const group = find("killSwitchChoices");
            click("killSwitch-standard");
            tryVerify(() => !group.enabled, 1000);
            // Still the saved value while the call runs.
            compare(Daemon.settings.KillSwitch, "off");
            verify(find("killSwitch-off").checked);
            verify(!find("killSwitch-standard").checked);
            tryVerify(() => Daemon.settings.KillSwitch === "standard", 4000);
            verify(find("killSwitch-standard").checked);
            tryVerify(() => find("killSwitchStatus").text === "Applying…" || SettingsState.statuses.KillSwitch === "in-effect", 3000);
            tryVerify(() => SettingsState.statuses.KillSwitch === "in-effect", 6000);
            compare(Daemon.protectionApplied.KillSwitch, "standard");
            compare(find("killSwitchStatus").visible, false);
            verify(group.enabled);
            compare(seen.indexOf("not-in-effect"), -1, JSON.stringify(seen));
        }

        function test_refused_change_is_never_shown_as_applied() {
            start("connected");
            open("kill-switch");
            FakeControl.setHelper("refuse-not-authorized", 0);
            click("killSwitch-standard");
            tryVerify(() => SettingsState.statuses.KillSwitch === "not-in-effect", 5000);
            verify(find("killSwitch-standard").checked);
            const status = find("killSwitchStatus");
            tryVerify(() => status.visible, 2000);
            compare(status.text, "Saved, but not in effect: the change was not authorized");
            compare(status.Accessible.role, Accessible.AlertMessage);
            verify(find("killSwitchNotInForce").visible);
            // A reconnection does not get past a refusing service: no promise of it.
            verify(!find("killSwitchReapply").visible);
            verify(!find("killSwitchNextConnection").visible);
        }

        // Corrected: this test used to assert "It applies the next time you
        // connect." for a service that refuses, which a connection does not
        // change. The page now says why and promises nothing.
        function test_not_authorized_while_disconnected_says_why() {
            start("disconnected");
            open("kill-switch");
            FakeControl.setHelper("refuse-not-authorized", 0);
            click("killSwitch-advanced");
            mouseClick(Tree.find(Tree.find(frame.item, "killSwitchConfirm").contentItem, "killSwitchConfirmApply"));
            tryVerify(() => SettingsState.statuses.KillSwitch === "not-in-effect", 5000);
            compare(SettingsState.reasons.KillSwitch, "not-authorized");
            tryCompare(find("killSwitchStatus"), "text", "Saved, but not in effect: the change was not authorized", 2000);
            verify(!find("killSwitchNextConnection").visible);
            verify(!find("killSwitchReapply").visible);
            verify(find("killSwitchNotInForce").visible);
        }

        function test_helper_missing_says_so() {
            start("connected");
            open("kill-switch");
            FakeControl.setHelper("missing", 0);
            click("killSwitch-standard");
            tryVerify(() => SettingsState.reasons.KillSwitch === "helper-missing", 5000);
            tryCompare(find("killSwitchStatus"), "text",
                       "Saved, but not in effect: the Velia system service is not installed or not running", 2000);
            verify(find("killSwitchNotInForce").visible);
            verify(!find("killSwitchReapply").visible);
            verify(!find("killSwitchNextConnection").visible);
        }

        function test_helper_failed_says_so() {
            start("disconnected");
            open("kill-switch");
            FakeControl.setHelper("refuse-failed", 0);
            click("killSwitch-advanced");
            mouseClick(Tree.find(Tree.find(frame.item, "killSwitchConfirm").contentItem, "killSwitchConfirmApply"));
            tryVerify(() => SettingsState.reasons.KillSwitch === "helper-failed", 5000);
            tryCompare(find("killSwitchStatus"), "text", "Saved, but not in effect: the Velia system service failed", 2000);
            verify(!find("killSwitchReapply").visible);
            verify(!find("killSwitchNextConnection").visible);
        }

        // Advanced, then an administrator's --recover (parity script
        // recovery_clears_protection_applied): not in force, and the page
        // says the next connection applies it (the same level sent again
        // would do nothing in the daemon).
        function test_not_in_effect_after_recovery_while_disconnected() {
            start("disconnected");
            open("kill-switch");
            click("killSwitch-advanced");
            mouseClick(Tree.find(Tree.find(frame.item, "killSwitchConfirm").contentItem, "killSwitchConfirmApply"));
            tryVerify(() => Daemon.settings.KillSwitch === "advanced", 5000);
            tryVerify(() => SettingsState.statuses.KillSwitch === "in-effect", 6000);
            compare(find("killSwitchNotInForce").visible, false);
            FakeControl.recover();
            tryVerify(() => SettingsState.reasons.KillSwitch === "not-applied", 5000);
            tryCompare(find("killSwitchStatus"), "text", "Saved, but not in effect: the system service is not holding it", 2000);
            verify(find("killSwitchNotInForce").visible);
            verify(find("killSwitchNextConnection").visible);
            compare(find("killSwitchNextConnection").text, "Velia applies it again when you connect. Until then nothing is blocked.");
            verify(!find("killSwitchReapply").visible);
            // What the page says works now: Standard, then Advanced again
            // (each a change of level, which the daemon sends: parity scripts
            // recovery_clears_protection_applied, advanced_kill_switch_states).
            const now = find("killSwitchBlockNow");
            verify(now.visible);
            compare(now.text, "To block it now, choose Standard and then Advanced again.");
            click("killSwitch-standard");
            tryVerify(() => Daemon.protectionApplied.KillSwitch === "standard", 5000);
            tryVerify(() => find("killSwitchChoices").enabled, 6000);
            click("killSwitch-advanced");
            mouseClick(Tree.find(Tree.find(frame.item, "killSwitchConfirm").contentItem, "killSwitchConfirmApply"));
            tryVerify(() => Daemon.protectionApplied.KillSwitch === "advanced", 5000);
            verify(Daemon.killSwitchActive);
            tryVerify(() => SettingsState.statuses.KillSwitch === "in-effect", 6000);
            verify(!find("killSwitchNotInForce").visible);
        }

        // Connected with the kernel not holding the saved level (the shown
        // state set directly: no parity script covers --recover while
        // connected): "Reconnect to apply it" reconnects once, and waits.
        function test_not_in_effect_while_connected_offers_reconnect() {
            start("connected-kill-switch");
            open("kill-switch");
            const applied = JSON.parse(JSON.stringify(Daemon.protectionApplied));
            applied.KillSwitch = "off";
            FakeControl.setDaemonMap("ProtectionApplied", applied);
            tryVerify(() => SettingsState.reasons.KillSwitch === "not-applied", 5000);
            const button = find("killSwitchReapply");
            tryVerify(() => button.visible, 2000);
            compare(button.text, "Reconnect to apply it");
            verify(!find("killSwitchNextConnection").visible);
            const before = FakeControl.calls().filter(m => m === "Reconnect").length;
            FakeControl.delay("Reconnect", 1500);
            mouseClick(button);
            tryVerify(() => !button.enabled, 1000);
            mouseClick(button);
            FakeControl.delay("Reconnect", 0);
            tryVerify(() => FakeControl.calls().filter(m => m === "Reconnect").length > before, 3000);
            wait(1700);
            compare(FakeControl.calls().filter(m => m === "Reconnect").length - before, 1);
        }

        function test_disable_waits_for_authorization() {
            start("connected-kill-switch");
            open("kill-switch");
            const before = FakeControl.calls().filter(m => m === "DisableKillSwitch").length;
            FakeControl.delay("DisableKillSwitch", 3000);
            verify(Daemon.settings.KillSwitch !== "off");
            click("killSwitch-off");
            const status = find("killSwitchStatus");
            tryVerify(() => status.text === "Waiting for authorization…", 2000);
            verify(find("killSwitchHint").visible);
            compare(find("killSwitchHint").text, "A password prompt may be waiting in another window.");
            verify(!find("killSwitchChoices").enabled);
            // A second click does not send a second request.
            mouseClick(find("killSwitch-off"));
            // The page stays alive: the search of the sidebar answers.
            const search = Tree.find(app, "searchField");
            verify(search);
            search.forceActiveFocus();
            for (const c of "ita")
                keyClick(c);
            tryCompare(search, "text", "ita", 1000);
            tryVerify(() => Daemon.settings.KillSwitch === "off", 6000);
            tryVerify(() => find("killSwitch-off").checked, 2000);
            compare(FakeControl.calls().filter(m => m === "DisableKillSwitch").length - before, 1);
            tryVerify(() => !status.visible, 3000);
            verify(find("killSwitchChoices").enabled);
        }

        function test_disable_not_authorized() {
            start("connected-kill-switch");
            open("kill-switch");
            const saved = Daemon.settings.KillSwitch;
            verify(saved !== "off");
            // A refusing service (parity script refused_disable_and_reset_while_connected).
            FakeControl.setHelper("refuse-not-authorized", 0);
            click("killSwitch-off");
            const status = find("killSwitchStatus");
            tryVerify(() => status.text === "Not authorized. The kill switch stays on.", 5000);
            compare(status.Accessible.role, Accessible.AlertMessage);
            verify(find("killSwitch-" + saved).checked);
            verify(!find("killSwitch-off").checked);
            verify(find("killSwitchChoices").enabled);
        }

        function test_disable_failure_texts() {
            start("connected-kill-switch");
            open("kill-switch");
            // "Timeout" (no answer in 150 s) is made by the client, which the fake cannot delay that long.
            // A failing service answers "Off" with Internal (parity script
            // refused_disable_and_reset_while_connected).
            FakeControl.setHelper("refuse-failed", 0);
            click("killSwitch-off");
            tryVerify(() => find("killSwitchStatus").text === "The Velia system service failed. The kill switch stays on.", 5000);
            // A refused level (not Off) uses the daemon's message (only the
            // text: nothing after it reads the fake's state).
            FakeControl.setHelper("ready", 0);
            FakeControl.failNext("SetSettings", "InvalidArguments", "no such level");
            find("killSwitchControl").choose("advanced");
            tryVerify(() => find("killSwitchStatus").text === "Could not change the kill switch: no such level", 5000);
        }

        function test_advanced_asks_first() {
            start("disconnected");
            open("kill-switch");
            const before = settingsCalls().length;
            click("killSwitch-advanced");
            tryVerify(() => Tree.find(frame.item, "killSwitchConfirm") !== null && Tree.find(frame.item, "killSwitchConfirm").opened, 2000);
            const dialog = Tree.find(frame.item, "killSwitchConfirm");
            verify(Tree.texts(dialog.contentItem).join("|").indexOf("Blocks the internet whenever the VPN is not connected, also after a restart.") >= 0);
            compare(Tree.find(dialog.contentItem, "killSwitchConfirmPassword").text,
                    "Turning it off later may ask for an administrator password.");
            // Nothing was sent, the value is the saved one.
            compare(settingsCalls().length, before);
            verify(find("killSwitch-off").checked);
            mouseClick(Tree.find(dialog.contentItem, "killSwitchConfirmCancel"));
            tryVerify(() => !dialog.opened, 2000);
            compare(settingsCalls().length, before);
            click("killSwitch-advanced");
            tryVerify(() => dialog.opened, 2000);
            mouseClick(Tree.find(dialog.contentItem, "killSwitchConfirmApply"));
            tryVerify(() => Daemon.settings.KillSwitch === "advanced", 5000);
            tryVerify(() => SettingsState.statuses.KillSwitch === "in-effect", 6000);
            compare(settingsCalls().length, before + 1);
        }

        function test_allow_lan_same_rules() {
            start("disconnected-advanced");
            open("advanced");
            const toggle = Tree.find(find("allowLanSwitch"), "toggle");
            verify(toggle);
            verify(toggle.checked);
            FakeControl.setHelper("slow", 1500);
            mouseClick(toggle);
            tryVerify(() => !toggle.enabled, 1000);
            // The saved value until the daemon changes it.
            verify(toggle.checked);
            tryVerify(() => Daemon.settings.AllowLan === false, 4000);
            verify(!toggle.checked);
            const sent = settingsCalls();
            verify(/AllowLan\W+false/.test(sent[sent.length - 1]), sent[sent.length - 1]);
            tryVerify(() => SettingsState.statuses.AllowLan === "in-effect", 6000);
            tryVerify(() => toggle.enabled, 2000);
            compare(Daemon.protectionApplied.AllowLan, false);
            // A service that refuses: saved, but not in effect.
            FakeControl.setHelper("refuse-not-authorized", 0);
            mouseClick(toggle);
            tryVerify(() => SettingsState.statuses.AllowLan === "not-in-effect", 5000);
            const line = Tree.find(find("allowLanSwitch"), "statusLine");
            tryVerify(() => line.text.indexOf("Saved, but not in effect:") === 0, 2000);
        }

        function test_another_client_changes_the_setting() {
            start("disconnected");
            open("kill-switch");
            verify(find("killSwitch-off").checked);
            const settings = JSON.parse(JSON.stringify(Daemon.settings));
            settings.KillSwitch = "advanced";
            FakeControl.setDaemonMap("Settings", settings);
            tryVerify(() => find("killSwitch-advanced").checked, 3000);
            verify(!find("killSwitch-off").checked);
        }

        function test_panel_kill_switch_waits_for_the_helper() {
            start("disconnected");
            FakeControl.setHelper("slow", 2000);
            const panel = openPanel();
            const group = Tree.find(panel.contentItem, "killSwitchChoices");
            mouseClick(Tree.find(panel.contentItem, "killSwitch-standard"));
            tryVerify(() => !group.enabled, 1000);
            verify(Tree.find(panel.contentItem, "killSwitch-off").checked);
            tryVerify(() => Daemon.settings.KillSwitch === "standard", 4000);
            verify(Tree.find(panel.contentItem, "killSwitch-standard").checked);
            tryVerify(() => SettingsState.statuses.KillSwitch === "in-effect", 6000);
            compare(Tree.find(panel.contentItem, "killSwitchStatus").visible, false);
        }

        function test_refused_change_marks_the_bar_button() {
            start("connected");
            const button = bar("featureKillSwitch");
            compare(button.Accessible.name, "Kill switch: off");
            FakeControl.setHelper("refuse-not-authorized", 0);
            Daemon.setSettings({KillSwitch: "standard"});
            tryVerify(() => SettingsState.statuses.KillSwitch === "not-in-effect", 5000);
            tryVerify(() => button.Accessible.name === "Kill switch: standard, not in effect", 2000);
            verify(button.warn);
            verify(!button.active, "never the on tone");
            verify(Tree.find(button, "warningDot").visible);
        }

        function test_panel_and_section_agree() {
            start("disconnected");
            open("kill-switch");
            const panel = openPanel();
            FakeControl.setHelper("slow", 1500);
            mouseClick(Tree.find(panel.contentItem, "killSwitch-standard"));
            const inPanel = Tree.find(panel.contentItem, "killSwitchChoices");
            tryVerify(() => !inPanel.enabled, 1000);
            // The section is off too, with the same saved value.
            tryVerify(() => !find("killSwitchChoices").enabled, 1000);
            verify(find("killSwitch-off").checked);
            tryVerify(() => Daemon.settings.KillSwitch === "standard", 4000);
            verify(find("killSwitch-standard").checked);
            verify(Tree.find(panel.contentItem, "killSwitch-standard").checked);
            tryVerify(() => find("killSwitchStatus").text === Tree.find(panel.contentItem, "killSwitchStatus").text, 2000);
            tryVerify(() => SettingsState.statuses.KillSwitch === "in-effect", 6000);
            // The same refusal text on both, and on the banner of the window.
            FakeControl.setHelper("refuse-not-authorized", 0);
            mouseClick(Tree.find(panel.contentItem, "killSwitch-off"));
            tryVerify(() => find("killSwitchStatus").text === "Not authorized. The kill switch stays on.", 5000);
            compare(Tree.find(panel.contentItem, "killSwitchStatus").text, "Not authorized. The kill switch stays on.");
        }

        // The banner of the main page cannot send "Off" while a level change
        // runs, nor the level change while "Off" waits for a password.
        function test_banner_and_settings_do_not_overlap() {
            start("disconnected-advanced");
            tryVerify(() => Daemon.killSwitchActive, 3000);
            const banner = Tree.find(app, "killSwitchBanner");
            verify(banner);
            tryVerify(() => banner.visible, 2000);
            const action = Tree.find(banner, "action");
            verify(action.enabled);
            FakeControl.delay("SetSettings", 2000);
            Daemon.setSettings({KillSwitch: "standard"});
            tryVerify(() => !action.enabled, 1000);
            const disables = FakeControl.calls().filter(m => m === "DisableKillSwitch").length;
            mouseClick(action);
            compare(FakeControl.calls().filter(m => m === "DisableKillSwitch").length, disables);
            tryVerify(() => Daemon.busy.length === 0, 5000);
            // Back to advanced so the banner shows, then "Off" from it: the
            // section's levels wait.
            Daemon.setSettings({KillSwitch: "advanced"});
            tryVerify(() => Daemon.settings.KillSwitch === "advanced" && Daemon.busy.length === 0, 5000);
            tryVerify(() => banner.visible && action.enabled, 3000);
            FakeControl.delay("DisableKillSwitch", 2000);
            mouseClick(action);
            tryVerify(() => Daemon.busy.indexOf("DisableKillSwitch") >= 0, 1000);
            // Minor 7: the banner says a password prompt may be waiting.
            verify(banner.text.indexOf("A password prompt may be waiting in another window.") >= 0, banner.text);
            compare(action.text, "Waiting for authorization…");
            open("kill-switch");
            verify(!find("killSwitchChoices").enabled);
            tryVerify(() => Daemon.settings.KillSwitch === "off", 5000);
        }

        // A refused "Off" (parity script disable_kill_switch_clears_everything),
        // then the service goes and the kernel holds nothing: the page shows
        // the state now, not the old "stays on".
        function test_old_refusal_gives_way_to_the_state_now() {
            start("connected-kill-switch");
            open("kill-switch");
            FakeControl.setHelper("refuse-not-authorized", 0);
            click("killSwitch-off");
            const status = find("killSwitchStatus");
            tryCompare(status, "text", "Not authorized. The kill switch stays on.", 5000);
            // Past the settling of the call, the service is lost.
            wait(2300);
            compare(status.text, "Not authorized. The kill switch stays on.");
            const applied = JSON.parse(JSON.stringify(Daemon.protectionApplied));
            applied.KillSwitch = "off";
            FakeControl.setDaemonProperty("HelperState", "unavailable");
            FakeControl.setDaemonMap("ProtectionApplied", applied);
            tryVerify(() => SettingsState.statuses.KillSwitch === "not-in-effect", 3000);
            tryCompare(status, "text", "Saved, but not in effect: the Velia system service is not installed or not running", 2000);
            verify(find("killSwitchNotInForce").visible);
            compare(SettingsState.errors.KillSwitch, undefined);
        }

        // A failed reset is said as such, never with the texts of "Off".
        function test_failed_reset_is_not_an_off_refusal() {
            start("connected-kill-switch");
            open("kill-switch");
            FakeControl.setHelper("refuse-not-authorized", 0);
            click("killSwitch-off");
            const status = find("killSwitchStatus");
            tryCompare(status, "text", "Not authorized. The kill switch stays on.", 5000);
            // The reset's failure only as a text: nothing after it reads the fake's state.
            FakeControl.setHelper("ready", 0);
            FakeControl.failNext("ResetSettings", "Failed", "disk full");
            Daemon.resetSettings();
            tryCompare(status, "text", "Could not restore the defaults: disk full", 5000);
        }

        // A refusal belongs to the page that saw it: opened again, the page
        // starts clean; so does the quick panel.
        function test_reopened_page_and_panel_drop_old_refusals() {
            start("disconnected");
            open("kill-switch");
            FakeControl.failNext("SetSettings", "InvalidArguments", "no such level");
            click("killSwitch-standard");
            tryCompare(find("killSwitchStatus"), "text", "Could not change the kill switch: no such level", 5000);
            verify(SettingsState.errors.KillSwitch !== undefined);
            Navigation.back();
            tryVerify(() => find("section-kill-switch") === null || !find("section-kill-switch").visible, 3000);
            open("kill-switch");
            const status = find("killSwitchStatus");
            verify(status);
            compare(status.visible, false);
            const panel = openPanel();
            compare(Tree.find(panel.contentItem, "killSwitchStatus").visible, false);
        }

        // A reset under a refusing service saves "off" while the kernel
        // still holds the block (parity script
        // refused_disable_and_reset_while_connected).
        function heldOff() {
            start("connected-kill-switch");
            open("kill-switch");
            FakeControl.setHelper("refuse-not-authorized", 0);
            Daemon.resetSettings();
            tryVerify(() => Daemon.settings.KillSwitch === "off", 5000);
            tryVerify(() => SettingsState.statuses.KillSwitch === "not-in-effect", 5000);
            compare(Daemon.protectionApplied.KillSwitch, "standard");
            verify(Daemon.killSwitchActive);
        }

        function test_held_off_offers_try_again_data() {
            // not-authorized as the daemon leaves it; the other reasons set
            // on the shown state (no parity script makes them after a reset).
            return [
                {tag: "not-authorized", helper: "", text: "the kill switch may still block your internet (the change was not authorized)"},
                {tag: "helper-failed", helper: "failed", text: "the kill switch may still block your internet (the Velia system service failed)"},
                {tag: "helper-missing", helper: "unavailable",
                 text: "the kill switch may still block your internet (the Velia system service is not installed or not running)"},
                {tag: "not-applied", helper: "ready", text: "the kill switch may still block your internet"}
            ];
        }

        function test_held_off_offers_try_again(data) {
            heldOff();
            if (data.helper !== "")
                FakeControl.setDaemonProperty("HelperState", data.helper);
            tryCompare(SettingsState.reasons, "KillSwitch", data.tag, 3000);
            const status = find("killSwitchStatus");
            tryCompare(status, "text", "Saved, but not in effect: " + data.text, 2000);
            const danger = find("killSwitchNotInForce");
            verify(danger.visible);
            compare(danger.text, "The kill switch may still be blocking your internet.");
            const button = find("killSwitchReapply");
            verify(button.visible);
            compare(button.text, "Try again");
            verify(button.enabled);
            const before = FakeControl.calls().filter(m => m === "DisableKillSwitch").length;
            FakeControl.setHelper("ready", 0);
            mouseClick(button);
            tryVerify(() => FakeControl.calls().filter(m => m === "DisableKillSwitch").length === before + 1, 3000);
        }

        function test_long_refusal_text_stays_inside() {
            start("disconnected");
            open("kill-switch");
            FakeControl.failNext("SetSettings", "InvalidArguments", "x".repeat(40) + " " + "long text ".repeat(60));
            click("killSwitch-standard");
            tryVerify(() => find("killSwitchStatus").text.indexOf("Could not change the kill switch:") === 0, 5000);
            wait(100);
            compare(LayoutCheck.check(frame.item).join("\n"), "");
            const status = find("killSwitchStatus");
            const right = status.mapToItem(frame.item, 0, 0).x + status.width;
            verify(right <= frame.item.width + 1);
        }
    }
}
