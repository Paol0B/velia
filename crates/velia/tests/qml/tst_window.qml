import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree

// Main.qml itself: the window, its saved size, the compact window.
Item {
    id: root

    width: 400
    height: 300

    TestCase {
        id: test

        name: "Window"
        when: windowShown

        property var win: null

        function init() {
            FakeControl.startDaemon("logged-out");
            tryCompare(Daemon, "present", true, 3000);
            tryCompare(Daemon, "sessionState", "logged-out", 3000);
        }

        function cleanup() {
            if (win) {
                if (win.compactWindow)
                    win.compactWindow.close();
                win.destroy();
                win = null;
            }
        }

        function stateFile() {
            return FakeControl.readFile(FakeControl.environment("XDG_STATE_HOME") + "/velia/window.json");
        }

        function test_main_window_shows_the_login() {
            win = createTemporaryQmlObject("import Velia; Main {}", root);
            verify(win);
            compare(win.title, "Velia");
            compare(win.minimumWidth, 566);
            compare(win.minimumHeight, 609);
            tryVerify(() => win.visible, 3000);
            tryVerify(() => Tree.shown(win.pageStack, "loginPage"), 5000);
            verify(win.width >= 566 && win.height >= 609);
        }

        function test_close_saves_the_size() {
            win = createTemporaryQmlObject("import Velia; Main {}", root);
            tryVerify(() => win.visible, 3000);
            win.width = 900;
            win.height = 700;
            tryCompare(win, "width", 900, 3000);
            win.close();
            tryVerify(() => stateFile().length > 0 && JSON.parse(stateFile()).width === 900, 3000);
            compare(JSON.parse(stateFile()).height, 700);
        }

        function test_compact_window_on_request() {
            win = createTemporaryQmlObject("import Velia; Main {}", root);
            tryVerify(() => win.visible, 3000);
            verify(win.compactWindow === null);
            FakeControl.activateApp("compact");
            tryVerify(() => win.compactWindow !== null && win.compactWindow !== undefined, 3000);
            compare(win.compactWindow.objectName, "compactWindow");
            compare(win.compactWindow.width, 360);
            compare(win.compactWindow.height, 520);
            tryVerify(() => win.compactWindow.visible, 3000);
            win.compactWindow.openMainRequested();
            tryVerify(() => win.compactWindow === null || win.compactWindow === undefined, 3000);
            verify(win.visible);
        }
    }
}
