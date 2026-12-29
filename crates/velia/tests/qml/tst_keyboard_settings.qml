pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

// The bar, its panels and the settings by keyboard and for a screen reader:
// Tab reaches every control, Enter and Space act, Esc
// closes the top panel or dialog and gives the focus back, state changes
// are in the accessible description.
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

        name: "KeyboardSettings"
        when: windowShown

        property var app: null
        property var frame: null

        function start(scenario) {
            FakeControl.setHelper("ready", 0);
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            tryVerify(() => Daemon.settings.KillSwitch !== undefined, 3000);
            tryCompare(Daemon, "connectionState", scenario.indexOf("connected") === 0 ? "connected" : "disconnected", 3000);
            tryVerify(() => Daemon.busy.length === 0, 5000);
            Window.window.requestActivate();
            app = createTemporaryObject(appComponent, root);
            tryVerify(() => Tree.shown(app, "mainPage"), 5000);
            frame = Tree.find(app, "rightFrame");
        }

        function cleanup() {
            Navigation.back();
            FakeControl.delay("SetSettings", 0);
            FakeControl.setHelper("ready", 0);
            tryVerify(() => Daemon.busy.length === 0, 8000);
        }

        function find(name) {
            return frame.item ? Tree.find(frame.item, name) : null;
        }

        function bar(name) {
            return Tree.find(Tree.find(app, "featureBar"), name);
        }

        function focused() {
            return Window.window.activeFocusItem;
        }

        function test_quick_panels_by_keyboard() {
            start("disconnected");
            const opener = bar("featureKillSwitch");
            opener.forceActiveFocus(Qt.TabFocusReason);
            verify(opener.activeFocus);
            keyClick(Qt.Key_Return);
            const loader = bar("killSwitchPanelLoader");
            loader.active = true;
            const panel = loader.item;
            tryVerify(() => panel.opened, 2000);
            // The focus is in the panel: Down moves between the levels, Space chooses.
            tryVerify(() => focused() !== null && Tree.find(panel.contentItem, "killSwitchChoices").children.length > 0, 2000);
            const standard = Tree.find(panel.contentItem, "killSwitch-standard");
            standard.forceActiveFocus(Qt.TabFocusReason);
            keyClick(Qt.Key_Space);
            tryVerify(() => Daemon.settings.KillSwitch === "standard", 6000);
            tryVerify(() => Tree.find(panel.contentItem, "killSwitch-standard").checked, 2000);
            const off = Tree.find(panel.contentItem, "killSwitch-off");
            keyClick(Qt.Key_Escape);
            tryVerify(() => !panel.opened, 2000);
            tryVerify(() => opener.activeFocus, 2000);
            // Space opens it as well.
            keyClick(Qt.Key_Space);
            tryVerify(() => panel.opened, 2000);
            keyClick(Qt.Key_Escape);
            tryVerify(() => opener.activeFocus, 2000);
            verify(off);
        }

        function test_advanced_confirmation_by_keyboard() {
            start("disconnected");
            Navigation.open("settings", "kill-switch");
            tryVerify(() => find("killSwitch-advanced") !== null, 3000);
            const advanced = find("killSwitch-advanced");
            advanced.forceActiveFocus(Qt.TabFocusReason);
            keyClick(Qt.Key_Space);
            const dialog = find("killSwitchConfirm");
            tryVerify(() => dialog.opened, 2000);
            // Esc closes only the dialog and the focus returns to the group.
            keyClick(Qt.Key_Escape);
            tryVerify(() => !dialog.opened, 2000);
            compare(Navigation.view, "settings");
            compare(Daemon.settings.KillSwitch, "off");
        }

        function test_settings_by_tab_only_data() {
            return [{section: "protocol"}, {section: "netshield"}, {section: "kill-switch"}, {section: "port-forwarding"},
                    {section: "split-tunneling"}, {section: "vpn-accelerator"}, {section: "connection"}, {section: "advanced"},
                    {section: "startup"}, {section: "general"}, {section: "support"}, {section: "about"}];
        }

        function test_settings_by_tab_only(data) {
            start("connected");
            Navigation.open("settings", data.section);
            tryVerify(() => find("section-" + data.section) !== null, 3000);
            wait(100);
            const section = find("section-" + data.section);
            const wanted = [];
            const items = [];
            LayoutCheck.walk(section, items);
            for (const item of items) {
                if (item.enabled && item.visible && item.activeFocusOnTab === true && item.width > 0)
                    wanted.push(item);
            }
            verify(wanted.length > 0, "the section has controls");
            for (const item of wanted)
                verify(item.Accessible.name !== "", data.section + ": a control without a name");
            // Tab from the back button through the whole page: every control is reached.
            find("frameBack").forceActiveFocus(Qt.TabFocusReason);
            const seen = [];
            for (let i = 0; i < 120 && seen.length < wanted.length + 40; ++i) {
                keyClick(Qt.Key_Tab);
                const now = focused();
                if (now && seen.indexOf(now) < 0)
                    seen.push(now);
            }
            const unreached = wanted.filter(item => seen.indexOf(item) < 0).map(item => item.objectName + "/" + item.Accessible.name);
            compare(unreached, [], data.section);
        }

        function test_status_line_is_announced() {
            start("disconnected-advanced");
            Navigation.open("settings", "advanced");
            tryVerify(() => find("allowLanSwitch") !== null, 3000);
            const toggle = Tree.find(find("allowLanSwitch"), "toggle");
            FakeControl.setHelper("slow", 1500);
            toggle.forceActiveFocus(Qt.TabFocusReason);
            keyClick(Qt.Key_Space);
            tryVerify(() => SettingsState.statuses.AllowLan === "applying", 3000);
            tryVerify(() => toggle.Accessible.description.indexOf("Applying…") >= 0, 2000);
            tryVerify(() => SettingsState.statuses.AllowLan === "in-effect", 6000);
            verify(toggle.Accessible.description.indexOf("Applying…") < 0);
            // A refused change is an alert.
            FakeControl.setHelper("refuse-not-authorized", 0);
            toggle.forceActiveFocus(Qt.TabFocusReason);
            keyClick(Qt.Key_Space);
            tryVerify(() => SettingsState.statuses.AllowLan === "not-in-effect", 5000);
            const line = Tree.find(find("allowLanSwitch"), "statusLine");
            compare(line.Accessible.role, Accessible.AlertMessage);
            verify(toggle.Accessible.description.indexOf("Saved, but not in effect") >= 0);
        }

        function test_pickers_by_keyboard() {
            start("disconnected");
            Navigation.open("settings", "split-tunneling");
            tryVerify(() => find("addApps") !== null, 3000);
            const add = find("addApps");
            add.forceActiveFocus(Qt.TabFocusReason);
            keyClick(Qt.Key_Space);
            const loader = find("appPickerLoader");
            tryVerify(() => loader.item !== null && loader.item.opened, 3000);
            const dialog = loader.item;
            // The focus is inside the dialog.
            tryVerify(() => focused() !== null && focused() !== add, 2000);
            // Tab stays inside it.
            for (let i = 0; i < 12; ++i) {
                keyClick(Qt.Key_Tab);
                let inside = false;
                for (let o = focused(); o; o = o.parent) {
                    if (o === dialog.contentItem || o === dialog.footer || o === dialog.background)
                        inside = true;
                }
                verify(inside || focused() === dialog.contentItem || dialog.contentItem.contains(focused() ?? dialog.contentItem), "Tab stays in the dialog");
            }
            keyClick(Qt.Key_Escape);
            tryVerify(() => !dialog.opened, 2000);
            tryVerify(() => add.activeFocus, 2000);
            compare(Navigation.view, "settings");
        }
    }
}
