pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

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
            slowAfter: 200
        }
    }

    TestCase {
        id: test

        name: "Keyboard"
        when: windowShown

        property var app: null

        function start(scenario) {
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            app = createTemporaryObject(appComponent, root);
            verify(app);
        }

        function cleanup() {
            FakeControl.delay("Login", 0);
            tryVerify(() => Daemon.busy.length === 0, 8000);
        }

        function item(name) {
            return Tree.find(app, name);
        }

        function shows(name) {
            return Tree.shown(app, name);
        }

        function type(text) {
            for (let i = 0; i < text.length; ++i)
                keyClick(text[i]);
        }

        function list() {
            return item("connectionList");
        }

        function test_login_with_keys_only() {
            start("logged-out");
            tryVerify(() => shows("loginPage"), 3000);
            tryVerify(() => item("usernameField").activeFocus, 2000);
            type("alice");
            keyClick(Qt.Key_Tab);
            tryVerify(() => item("passwordField").activeFocus, 1000);
            type("good");
            keyClick(Qt.Key_Return);
            tryVerify(() => shows("mainPage"), 5000);
        }

        function test_two_factor_with_keys_only() {
            start("logged-out");
            tryVerify(() => shows("loginPage"), 3000);
            type("alice");
            keyClick(Qt.Key_Tab);
            type("totp");
            keyClick(Qt.Key_Return);
            tryVerify(() => shows("twoFactorPage"), 5000);
            tryVerify(() => item("codeField").activeFocus, 2000);
            type("123456");
            keyClick(Qt.Key_Return);
            tryVerify(() => shows("mainPage"), 5000);
        }

        function test_tab_reaches_connect_and_enter_connects() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            tryVerify(() => list().itemAtIndex(1) !== null, 3000);
            item("searchField").forceActiveFocus();
            const connect = Tree.find(item("connectionCard"), "connect");
            let presses = 0;
            while (!connect.activeFocus && presses < 40) {
                keyClick(Qt.Key_Tab);
                ++presses;
            }
            verify(connect.activeFocus, "Tab did not reach Connect");
            const before = FakeControl.callArgs("Connect").length;
            keyClick(Qt.Key_Return);
            tryVerify(() => FakeControl.callArgs("Connect").length > before, 3000);
        }

        function test_list_arrows_and_enter() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            tryVerify(() => list().itemAtIndex(4) !== null, 3000);
            list().forceActiveFocus();
            for (let i = 0; i < 4; ++i)
                keyClick(Qt.Key_Down);
            compare(list().currentIndex, 4);
            compare(list().currentItem.code, "CH");
            keyClick(Qt.Key_Right);
            tryVerify(() => list().count > 6, 3000);
            keyClick(Qt.Key_Down);
            compare(list().currentItem.kind, "city");
            const before = FakeControl.callArgs("Connect").length;
            keyClick(Qt.Key_Return);
            tryVerify(() => FakeControl.callArgs("Connect").length > before, 3000);
            const args = FakeControl.callArgs("Connect");
            verify(args[args.length - 1].indexOf("City") >= 0, args[args.length - 1]);
        }

        function test_names_on_every_page() {
            start("logged-out");
            tryVerify(() => shows("loginPage"), 3000);
            compare(LayoutCheck.check(app), []);
            FakeControl.delay("Login", 800);
            type("alice");
            keyClick(Qt.Key_Tab);
            type("totp");
            keyClick(Qt.Key_Return);
            tryVerify(() => shows("loginWaitPage"), 3000);
            compare(LayoutCheck.check(app), []);
            tryVerify(() => shows("twoFactorPage"), 5000);
            compare(LayoutCheck.check(app), []);
            tryVerify(() => item("codeField").activeFocus, 2000);
            type("123456");
            keyClick(Qt.Key_Return);
            tryVerify(() => shows("mainPage"), 5000);
            tryVerify(() => list().itemAtIndex(1) !== null, 3000);
            wait(200);
            compare(LayoutCheck.check(app).filter(e => e.indexOf("timer") < 0), []);
            Tree.find(app, "aboutAction").trigger();
            tryVerify(() => shows("aboutPage"), 3000);
            wait(200);
            const found = LayoutCheck.check(app).filter(e => e.indexOf("unnamed") >= 0);
            compare(found, []);
            FakeControl.stopDaemon();
            tryVerify(() => shows("serviceMissingPage"), 3000);
            tryVerify(() => item("serviceMissingPage").opacity === 1, 3000);
            compare(LayoutCheck.check(app), []);
        }
    }
}
