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

        name: "Login"
        when: windowShown

        property var app: null

        function start(scenario) {
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            app = createTemporaryObject(appComponent, root);
            verify(app);
        }

        function cleanup() {
            FakeControl.setCaptchaResult("closed");
            for (const method of ["Login", "SubmitTotp", "DisableKillSwitch", "Connect", "Logout"])
                FakeControl.delay(method, 0);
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

        function fill(field, text) {
            const f = item(field);
            verify(f, field);
            f.forceActiveFocus();
            type(text);
            compare(f.text, text);
        }

        function signIn(user, password) {
            tryVerify(() => shows("loginPage"), 3000);
            fill("usernameField", user);
            fill("passwordField", password);
            mouseClick(item("signInButton"));
        }

        function test_sign_in() {
            start("logged-out");
            tryVerify(() => shows("loginPage"), 3000);
            FakeControl.delay("Login", 800);
            fill("usernameField", "alice");
            fill("passwordField", "good");
            const password = item("passwordField");
            verify(item("signInButton").enabled);
            keyClick(Qt.Key_Return);
            compare(password.text, "");
            tryVerify(() => shows("mainPage"), 5000);
            verify(!shows("loginPage"));
        }

        function test_sign_in_button_needs_both_fields() {
            start("logged-out");
            tryVerify(() => shows("loginPage"), 3000);
            verify(!item("signInButton").enabled);
            fill("usernameField", "alice");
            verify(!item("signInButton").enabled);
            fill("passwordField", "x");
            verify(item("signInButton").enabled);
        }

        function test_password_field_is_a_password_field() {
            start("logged-out");
            tryVerify(() => shows("loginPage"), 3000);
            const field = item("passwordField");
            compare(field.echoMode, TextInput.Password);
            verify((field.inputMethodHints & Qt.ImhSensitiveData) !== 0);
            verify((field.inputMethodHints & Qt.ImhNoPredictiveText) !== 0);
        }

        function test_wrong_password_inline() {
            start("logged-out");
            signIn("alice", "bad");
            tryVerify(() => shows("loginError"), 5000);
            compare(item("loginError").text, "The email or password is wrong.");
            verify(shows("loginPage"));
            compare(item("passwordField").text, "");
            compare(item("usernameField").text, "alice");
            verify(!Tree.shown(app, "errorPanel"));
        }

        function test_two_factor() {
            start("logged-out");
            signIn("alice", "totp");
            tryVerify(() => shows("twoFactorPage"), 5000);
            fill("codeField", "123456");
            mouseClick(item("authenticateButton"));
            compare(item("codeField") === null ? "" : item("codeField").text, "");
            tryVerify(() => shows("mainPage"), 5000);
        }

        function test_two_factor_needs_six_digits() {
            start("logged-out");
            signIn("alice", "totp");
            tryVerify(() => shows("twoFactorPage"), 5000);
            fill("codeField", "123");
            verify(!item("authenticateButton").enabled);
            item("codeField").text = "abcdef";
            verify(!item("authenticateButton").enabled);
        }

        function test_two_factor_back() {
            start("logged-out");
            signIn("alice", "totp");
            tryVerify(() => shows("twoFactorPage"), 5000);
            mouseClick(item("backButton"));
            tryVerify(() => FakeControl.calls().indexOf("Logout") >= 0, 3000);
            tryVerify(() => shows("loginPage"), 3000);
        }

        function test_wrong_code() {
            start("logged-out");
            signIn("alice", "totp");
            tryVerify(() => shows("twoFactorPage"), 5000);
            FakeControl.failNext("SubmitTotp", "WrongTwoFactorCode", "the code is wrong");
            fill("codeField", "654321");
            mouseClick(item("authenticateButton"));
            tryVerify(() => shows("loginPage"), 5000);
            compare(item("loginError").text, "The code is wrong. Sign in again.");
            verify(!Tree.shown(app, "errorPanel"));
        }

        function test_invalid_code_stays_on_the_code_page() {
            start("logged-out");
            signIn("alice", "totp");
            tryVerify(() => shows("twoFactorPage"), 5000);
            FakeControl.failNext("SubmitTotp", "InvalidArguments", "bad code");
            fill("codeField", "654321");
            mouseClick(item("authenticateButton"));
            tryVerify(() => shows("loginError"), 5000);
            verify(shows("twoFactorPage"));
            compare(item("loginError").text, "Enter the 6-digit code.");
            compare(item("codeField").text, "");
        }

        function test_cancel_calls_logout() {
            start("logged-out");
            FakeControl.delay("Login", 5000);
            signIn("alice", "bad");
            tryVerify(() => shows("loginWaitPage"), 3000);
            mouseClick(item("cancelButton"));
            tryVerify(() => FakeControl.calls().indexOf("Logout") >= 0, 3000);
            tryVerify(() => shows("loginPage"), 3000);
            verify(!shows("loginWaitPage"));
            // The call that was cancelled answers later: nothing of it shows.
            tryVerify(() => Daemon.busy.indexOf("Login") < 0, 8000);
            verify(!shows("loginError"));
        }

        function test_second_click_does_not_start_a_second_login() {
            start("logged-out");
            FakeControl.delay("Login", 1000);
            const before = FakeControl.callArgs("Login").length;
            signIn("alice", "bad");
            tryVerify(() => shows("loginWaitPage"), 3000);
            compare(FakeControl.callArgs("Login").length, before + 1);
            Daemon.login("alice", "bad");
            wait(100);
            compare(FakeControl.callArgs("Login").length, before + 1);
        }

        function test_slow_login_message() {
            start("logged-out");
            FakeControl.delay("Login", 1500);
            signIn("alice", "bad");
            tryVerify(() => shows("loginWaitPage"), 3000);
            verify(!shows("slowLabel"));
            tryVerify(() => shows("slowLabel"), 1000);
            compare(item("slowLabel").text, "This is taking longer than usual.");
            verify(shows("cancelButton"));
        }

        function test_disable_kill_switch_waits() {
            start("logged-out-blocking");
            tryVerify(() => shows("loginPage"), 3000);
            tryVerify(() => shows("killSwitchBanner"), 3000);
            compare(item("killSwitchBanner").text, "The kill switch is blocking your internet connection.");
            FakeControl.delay("DisableKillSwitch", 3000);
            const button = Tree.find(item("killSwitchBanner"), "action");
            verify(button);
            compare(button.text, "Disable kill switch");
            const before = FakeControl.callArgs("DisableKillSwitch").length;
            mouseClick(button);
            tryCompare(button, "text", "Waiting for authorization…", 1000);
            verify(!button.enabled);
            // A second click starts no second call, and the page keeps up with changes.
            mouseClick(button);
            FakeControl.setDaemonProperty("HelperState", "unavailable");
            tryCompare(Daemon, "helperState", "unavailable", 1000);
            verify(shows("killSwitchBanner"));
            tryVerify(() => !shows("killSwitchBanner"), 6000);
            compare(FakeControl.callArgs("DisableKillSwitch").length, before + 1);
        }

        function test_disable_kill_switch_not_authorized() {
            start("logged-out-blocking");
            tryVerify(() => shows("killSwitchBanner"), 3000);
            FakeControl.failNext("DisableKillSwitch", "NotAuthorized", "no");
            mouseClick(Tree.find(item("killSwitchBanner"), "action"));
            tryVerify(() => item("killSwitchBanner").text.indexOf("Not authorized.") >= 0, 3000);
            verify(shows("killSwitchBanner"));
            verify(Tree.find(item("killSwitchBanner"), "action").enabled);
        }

        function count(method) {
            return FakeControl.calls().filter(m => m === method).length;
        }

        function test_captcha_flow() {
            start("logged-out");
            const before = count("Login");
            FakeControl.setCaptchaResult("solved");
            signIn("alice", "captcha");
            tryVerify(() => shows("captchaWaitPage"), 5000);
            compare(item("captchaText").text, "Complete the verification in the window that opened.");
            verify(Daemon.busy.indexOf("SolveCaptcha") >= 0);
            tryVerify(() => shows("mainPage"), 8000);
            compare(count("Login") - before, 2);
            const logins = FakeControl.callArgs("Login");
            const second = logins[logins.length - 1];
            verify(second.indexOf("HumanVerificationToken") >= 0, second);
            verify(second.indexOf("\"captcha\"") >= 0, second);
        }

        function test_captcha_closed_message() {
            start("logged-out");
            const before = count("Login");
            const again = () => {
                tryVerify(() => shows("loginPage"), 3000);
                fill("passwordField", "captcha");
                mouseClick(item("signInButton"));
            };
            for (const result of ["closed", "timeout"]) {
                FakeControl.setCaptchaResult(result);
                if (result === "closed")
                    signIn("alice", "captcha");
                else
                    again();
                tryVerify(() => shows("captchaWaitPage"), 5000);
                tryVerify(() => shows("loginPage") && shows("loginError"), 8000);
                compare(item("loginError").text, "The verification was not completed. Sign in again.");
                compare(item("usernameField").text, "alice");
                compare(item("passwordField").text, "");
            }
            FakeControl.setCaptchaResult("fail");
            again();
            tryVerify(() => shows("loginPage") && shows("loginError")
                      && item("loginError").text.indexOf("could not open") > 0, 8000);
            compare(item("loginError").text, "The verification window could not open: no display for the test window");
            compare(count("Login") - before, 3);
        }

        function test_captcha_page_not_loaded_message() {
            start("logged-out");
            FakeControl.setCaptchaResult("not-loaded");
            signIn("alice", "captcha");
            tryVerify(() => shows("captchaWaitPage"), 5000);
            verify(item("captchaKillSwitch"));
            verify(!shows("captchaKillSwitch"));
            tryVerify(() => shows("loginPage") && shows("loginError"), 8000);
            compare(item("loginError").text, "The verification page could not load. Check your connection and sign in again.");
        }

        function test_captcha_blocked_by_the_kill_switch() {
            start("logged-out-blocking");
            tryVerify(() => shows("killSwitchBanner"), 3000);
            const blocked = "The kill switch blocked the verification page. Use Disable kill switch on this page, then sign in again.";
            for (const result of ["not-loaded", "closed"]) {
                FakeControl.setCaptchaResult(result);
                if (result === "not-loaded") {
                    signIn("alice", "captcha");
                } else {
                    tryVerify(() => shows("loginPage"), 3000);
                    fill("passwordField", "captcha");
                    mouseClick(item("signInButton"));
                }
                tryVerify(() => shows("captchaWaitPage"), 5000);
                verify(shows("captchaKillSwitch"));
                compare(item("captchaKillSwitch").text, "The kill switch is blocking the verification page. Cancel, then use Disable kill switch on the sign-in page.");
                tryVerify(() => shows("loginPage") && shows("loginError"), 8000);
                compare(item("loginError").text, blocked);
                verify(shows("killSwitchBanner"));
            }
        }

        function test_captcha_cancel() {
            start("logged-out");
            const logins = count("Login");
            const logouts = count("Logout");
            FakeControl.setCaptchaResult("wait");
            signIn("alice", "captcha");
            tryVerify(() => shows("captchaWaitPage"), 5000);
            mouseClick(item("captchaCancel"));
            tryVerify(() => shows("loginPage"), 5000);
            tryVerify(() => count("Logout") > logouts, 3000);
            tryVerify(() => Daemon.busy.indexOf("SolveCaptcha") < 0, 5000);
            // The answer of the cancelled window is not shown, and no second Login went out.
            verify(!shows("loginError"));
            compare(count("Login") - logins, 1);
            compare(item("usernameField").text, "alice");
        }

        function test_security_key_only_message() {
            start("logged-out");
            const logouts = count("Logout");
            signIn("alice", "fido2");
            tryVerify(() => shows("loginError"), 5000);
            compare(item("loginError").text, "Security keys are not supported yet. Add an authenticator app to your Proton account, then sign in with its 6-digit code.");
            verify(shows("loginPage"));
            verify(item("accountSecurityLink") !== null);
            verify(shows("accountSecurityLink"));
            compare(item("accountSecurityLink").Accessible.name, "Open account security settings");
            tryVerify(() => count("Logout") > logouts, 3000);
            tryCompare(Daemon, "sessionState", "logged-out", 3000);
            compare(item("usernameField").text, "alice");
            verify(!shows("twoFactorPage"));
        }

        function test_totp_with_key_note() {
            start("logged-out");
            signIn("alice", "both");
            tryVerify(() => shows("twoFactorPage"), 5000);
            verify(item("securityKeyNote") !== null);
            verify(shows("securityKeyNote"));
            compare(item("securityKeyNote").text, "Security keys are not supported yet: use your authenticator app.");
            fill("codeField", "123456");
            mouseClick(item("authenticateButton"));
            tryVerify(() => shows("mainPage"), 5000);
        }

        function test_totp_only_has_no_key_note() {
            start("logged-out");
            signIn("alice", "totp");
            tryVerify(() => shows("twoFactorPage"), 5000);
            verify(item("securityKeyNote") !== null);
            verify(!shows("securityKeyNote"));
        }

        function test_fields_empty_after_submit() {
            start("logged-out");
            FakeControl.delay("Login", 600);
            tryVerify(() => shows("loginPage"), 3000);
            fill("usernameField", "alice");
            fill("passwordField", "bad");
            const password = item("passwordField");
            mouseClick(item("signInButton"));
            compare(password.text, "");
            compare(password.echoMode, TextInput.Password);
            tryVerify(() => shows("loginError"), 5000);
            compare(item("passwordField").text, "");
            // The password is in no property of the page or the window.
            const values = [];
            for (const o of [app, item("loginPage")])
                for (const key in o)
                    if (typeof o[key] === "string")
                        values.push(o[key]);
            verify(values.indexOf("bad") < 0);
        }

        function test_no_timer_at_rest_on_new_pages() {
            start("logged-out");
            signIn("alice", "fido2");
            tryVerify(() => shows("loginError"), 5000);
            tryVerify(() => Daemon.busy.length === 0, 5000);
            compare(LayoutCheck.check(app, {timers: true}).join("\n"), "");
        }

        function test_other_error_message() {
            start("logged-out");
            FakeControl.failNext("Login", "Network", "boom");
            signIn("alice", "bad");
            tryVerify(() => shows("loginError"), 5000);
            compare(item("loginError").text, "Cannot reach the VPN service.");
            FakeControl.failNext("Login", "NoServer", "odd <b>thing</b>");
            fill("passwordField", "bad");
            mouseClick(item("signInButton"));
            tryVerify(() => shows("loginError") && item("loginError").text.indexOf("Sign-in failed") === 0, 5000);
            compare(item("loginError").text, "Sign-in failed: odd <b>thing</b>");
            compare(item("loginError").textFormat, Text.PlainText);
        }

        function test_session_expired_notice() {
            start("disconnected");
            tryVerify(() => shows("mainPage"), 5000);
            FakeControl.setDaemonProperty("LastError", ["session-expired", "gone"]);
            FakeControl.setDaemonProperty("SessionState", "logged-out");
            tryVerify(() => shows("loginPage"), 3000);
            tryVerify(() => shows("noticeBanner"), 3000);
            compare(item("noticeBanner").text, "Your session expired. Sign in again.");
            verify(!Tree.shown(app, "errorPanel"));
        }

        function test_username_is_not_written_to_disk() {
            start("logged-out");
            signIn("alice-private-name", "bad");
            tryVerify(() => shows("loginError"), 5000);
            const dir = FakeControl.environment("XDG_STATE_HOME");
            verify(dir.length > 0);
            AppController.saveWindowState({width: 1016});
            const body = FakeControl.readFile(dir + "/velia/window.json");
            verify(body.length > 0);
            verify(body.indexOf("alice-private-name") < 0);
        }
    }
}
