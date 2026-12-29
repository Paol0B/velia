pragma ComponentBehavior: Bound
import QtQuick
import QtTest
import Velia
import "Tree.js" as Tree

// The right frame of the main window follows Navigation.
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
        name: "Navigation"
        when: windowShown

        property var app: null
        // The frame and the home, found once: a walk of the whole main page is slow.
        property var frame: null
        property var home: null

        function init() {
            FakeControl.startDaemon("disconnected");
            tryCompare(Daemon, "present", true, 3000);
            app = createTemporaryObject(appComponent, root);
            tryVerify(() => Tree.shown(app, "mainPage"), 5000);
            frame = Tree.find(app, "rightFrame");
            home = Tree.find(app, "home");
            verify(frame);
            verify(home);
        }

        // The page the frame shows: its objectName, or "" when none.
        function shown() {
            return frame.visible && frame.item ? frame.item.objectName : "";
        }

        function cleanup() {
            Navigation.back();
        }

        function test_open_settings_section() {
            Navigation.open("settings", "kill-switch");
            compare(Navigation.view, "settings");
            compare(Navigation.section, "kill-switch");
            tryVerify(() => shown() === "settingsView", 3000);
            verify(shown() !== "profileEditor");
            Navigation.open("profile", "p-1");
            compare(Navigation.profileId, "p-1");
            tryVerify(() => shown() === "profileEditor", 3000);
            Navigation.open("profile", "");
            compare(Navigation.profileId, "");
        }

        function test_back_and_escape() {
            Navigation.open("settings", "general");
            tryVerify(() => shown() === "settingsView", 3000);
            const back = Tree.find(frame.item, "frameBack");
            verify(back);
            tryVerify(() => back.activeFocus, 2000);
            keyClick(Qt.Key_Escape);
            compare(Navigation.view, "home");
            tryVerify(() => shown() !== "settingsView", 3000);
            Navigation.open("settings", "protocol");
            tryVerify(() => shown() === "settingsView", 3000);
            mouseClick(Tree.find(frame.item, "frameBack"));
            compare(Navigation.view, "home");
        }

        function test_home_fades_behind() {
            compare(home.opacity, 1);
            verify(home.enabled);
            Navigation.open("settings", "");
            tryVerify(() => shown() === "settingsView", 3000);
            compare(home.opacity, 0.4);
            verify(home.visible);
            verify(!home.enabled);
            Navigation.back();
            compare(home.opacity, 1);
            verify(home.enabled);
        }

        function test_open_settings_from_an_error() {
            FakeControl.setDaemonProperty("LastError", ["vpn-blocked", "blocked"]);
            const panel = Tree.find(home, "errorPanel");
            verify(panel);
            tryVerify(() => panel.visible && panel.parent.visible, 3000);
            const action = Tree.find(panel, "action");
            verify(action);
            compare(action.text, "Open settings");
            mouseClick(action);
            compare(Navigation.view, "settings");
            compare(Navigation.section, "protocol");
            FakeControl.setDaemonProperty("LastError", ["", ""]);
        }
    }
}
