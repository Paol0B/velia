pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import QtQuick.Window
import org.kde.ki18n
import Velia

// What the main window shows: the page the state of the daemon asks for
// (service missing, waiting for a login, two-factor, main, login), the version
// banner above all of them, and the About page over the main one. Pages read
// the daemon through `Daemon` and the models only; this item keeps what the
// login flow needs between its pages, in memory.
Item {
    id: root

    objectName: "appView"

    // False in the tests that do not look at the map.
    property bool mapEnabled: true
    // Milliseconds before the login wait says it takes long.
    property int slowAfter: 15000

    // The user name of the last attempt, to fill the form again after an error.
    property string username
    // The inline error of the login pages.
    property string loginMessage
    // A login was tried since the account was last signed in.
    property bool attempted: false
    // The user cancelled the call in flight: the wait page leaves at once and
    // the answer of that call is not shown.
    property bool cancelled: false
    property bool ignoreAnswer: false
    // The two-factor step is over for this window (wrong code, key only, Back).
    property bool abandoned: false
    // The session state a login result announced, until the properties follow.
    property string expected
    property bool serviceFailed: false
    property bool showAbout: false
    // The CAPTCHA window of this login is open (or its second Login runs).
    property bool captcha: false
    // CAPTCHAs this login asked for: a third ends it.
    property int captchas: 0
    // The user cancelled the CAPTCHA: its answer is not shown.
    property bool captchaCancelled: false
    // The last login ended because the account has only a security key.
    property bool securityKeyOnly: false
    // The second factors of the pending login.
    property var methods: []

    readonly property bool windowShown: Window.window !== null && Window.window.visible
                                        && Window.window.visibility !== Window.Minimized
    readonly property bool loginBusy: Daemon.busy.indexOf("Login") >= 0 || Daemon.busy.indexOf("SubmitTotp") >= 0
    readonly property string page: {
        if (!Daemon.present)
            return "service";
        if (captcha)
            return "captcha";
        if ((loginBusy && !cancelled) || Daemon.sessionState === "restoring"
                || (expected !== "" && Daemon.sessionState !== expected))
            return "wait";
        if (Daemon.sessionState === "two-factor-required" && !abandoned)
            return "two-factor";
        if (Daemon.sessionState === "logged-in")
            return "main";
        return "login";
    }

    function signIn(user: string, password: string): void {
        username = user;
        loginMessage = "";
        attempted = true;
        abandoned = false;
        cancelled = false;
        ignoreAnswer = false;
        securityKeyOnly = false;
        captchas = 0;
        captchaCancelled = false;
        Daemon.login(user, password);
    }

    // Cancel on the CAPTCHA page: the window closes, the held login goes, and
    // the daemon leaves the login.
    function cancelCaptcha(): void {
        captchaCancelled = true;
        captcha = false;
        Daemon.cancelCaptcha();
        Daemon.cancelLogin();
    }

    function submitCode(code: string): void {
        loginMessage = "";
        cancelled = false;
        Daemon.submitTotp(code);
    }

    function cancel(): void {
        cancelled = true;
        ignoreAnswer = loginBusy;
        Daemon.cancelLogin();
    }

    function back(): void {
        abandoned = true;
        loginMessage = "";
        Daemon.cancelLogin();
    }

    function loginFailure(error: string, message: string): string {
        switch (error) {
        case "WrongCredentials":
            return KI18n.i18n("The email or password is wrong.");
        case "WrongTwoFactorCode":
            return KI18n.i18n("The code is wrong. Sign in again.");
        case "ClientRejected":
            return KI18n.i18n("Proton refused this app.");
        case "Network":
            return KI18n.i18n("Cannot reach the VPN service.");
        case "Timeout":
            return KI18n.i18n("Signing in is taking too long. Try again.");
        case "InvalidArguments":
            return page === "two-factor" || Daemon.sessionState === "two-factor-required"
                ? KI18n.i18n("Enter the 6-digit code.") : KI18n.i18n("Sign-in failed: %1", message);
        default:
            return KI18n.i18n("Sign-in failed: %1", message);
        }
    }

    // The page under the wait: the login form stays (with its fields) while
    // a call runs, and comes back as it was.
    property string base: "login"

    onPageChanged: {
        if (page !== "wait")
            base = page;
        if (page !== "main")
            showAbout = false;
    }
    Component.onCompleted: {
        if (page !== "wait")
            base = page;
    }

    Connections {
        target: Daemon

        function onLoginFinished(result: string, methods: var): void {
            if (root.ignoreAnswer) {
                root.ignoreAnswer = false;
                return;
            }
            if (result === "captcha-failed" || result === "captcha-not-loaded") {
                root.captcha = false;
                if (root.captchaCancelled) {
                    root.captchaCancelled = false;
                    return;
                }
                // Only the daemon may reach Proton while the kill switch
                // blocks: the window's page cannot load.
                const blocked = Daemon.killSwitchActive && Daemon.connectionState !== "connected";
                if (result === "captcha-failed" && methods.length > 0)
                    root.loginMessage = KI18n.i18n("The verification window could not open: %1", methods[0]);
                else if (blocked)
                    root.loginMessage = KI18n.i18n("The kill switch blocked the verification page. Use Disable kill switch on this page, then sign in again.");
                else if (result === "captcha-not-loaded")
                    root.loginMessage = KI18n.i18n("The verification page could not load. Check your connection and sign in again.");
                else
                    root.loginMessage = KI18n.i18n("The verification was not completed. Sign in again.");
                return;
            }
            if (root.captchaCancelled)
                return;
            if (result === "logged-in") {
                root.captcha = false;
                if (Daemon.sessionState !== "logged-in")
                    root.expected = "logged-in";
            } else if (result === "two-factor-required") {
                root.captcha = false;
                root.methods = methods;
                if (methods.indexOf("totp") < 0) {
                    // No code to ask for; the daemon must not stay waiting.
                    root.abandoned = true;
                    root.securityKeyOnly = true;
                    root.loginMessage = KI18n.i18n("Security keys are not supported yet. Add an authenticator app to your Proton account, then sign in with its 6-digit code.");
                    Daemon.cancelLogin();
                } else {
                    if (Daemon.sessionState !== "two-factor-required")
                        root.expected = "two-factor-required";
                    root.loginMessage = "";
                }
            } else if (result === "human-verification-required") {
                root.captchas += 1;
                if (root.captchas > 2) {
                    root.captcha = false;
                    root.loginMessage = KI18n.i18n("The verification was not completed. Sign in again.");
                    return;
                }
                root.loginMessage = "";
                root.captcha = true;
                Daemon.solveCaptcha();
            }
        }

        function onCallFailed(method: string, error: string, message: string): void {
            if (method === "StartService") {
                root.serviceFailed = true;
            } else if (method === "Login" || method === "SubmitTotp") {
                root.expected = "";
                root.captcha = false;
                if (root.captchaCancelled) {
                    root.captchaCancelled = false;
                    return;
                }
                if (root.ignoreAnswer) {
                    root.ignoreAnswer = false;
                    return;
                }
                root.loginMessage = root.loginFailure(error, message);
                if (error === "WrongTwoFactorCode") {
                    root.abandoned = true;
                    if (Daemon.sessionState === "two-factor-required")
                        Daemon.logout();
                }
            }
        }

        function onStateChanged(): void {
            if (!Daemon.present) {
                root.expected = "";
                root.cancelled = false;
                root.ignoreAnswer = false;
                return;
            }
            if (root.expected !== "" && Daemon.sessionState === root.expected)
                root.expected = "";
            if (Daemon.sessionState !== "two-factor-required" && Daemon.sessionState !== "")
                root.abandoned = false;
            if (Daemon.sessionState === "logged-in") {
                root.loginMessage = "";
                root.attempted = false;
            }
            if (Daemon.present)
                root.serviceFailed = false;
        }

        function onBusyChanged(): void {
            if (!root.loginBusy)
                root.cancelled = false;
        }
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        NoticeBanner {
            objectName: "versionBanner"
            Layout.fillWidth: true
            Layout.margins: Theme.space3
            visible: Daemon.versionMismatch
            tone: "warning"
            text: KI18n.i18n("The Velia service (%1) and this app (%2) have different versions. Restart the service.",
                             Daemon.daemonVersion, AppInfo.version)
        }

        Item {
            Layout.fillWidth: true
            Layout.fillHeight: true

            // Hidden with the window: nothing under it keeps a timer or an animation.
            Loader {
                id: pageLoader

                objectName: "pageLoader"
                anchors.fill: parent
                visible: root.windowShown && root.page !== "wait"
                // Under the About page nothing takes a click or the Tab key.
                enabled: !aboutLoader.active
                sourceComponent: {
                    switch (root.base) {
                    case "service": return serviceComponent;
                    case "two-factor": return twoFactorComponent;
                    case "captcha": return captchaComponent;
                    case "main": return mainComponent;
                    default: return loginComponent;
                    }
                }
            }

            Loader {
                id: waitLoader

                objectName: "waitLoader"
                anchors.fill: parent
                active: root.page === "wait"
                visible: active && root.windowShown
                sourceComponent: waitComponent
            }

            Loader {
                id: aboutLoader

                objectName: "aboutLoader"
                anchors.fill: parent
                active: root.showAbout && root.page === "main"
                visible: active
                sourceComponent: aboutComponent
            }
        }
    }

    Component {
        id: serviceComponent

        ServiceMissingPage {
            failed: root.serviceFailed
            onStartRequested: {
                root.serviceFailed = false;
                Daemon.startService();
            }
        }
    }

    Component {
        id: waitComponent

        LoginWaitPage {
            slowAfter: root.slowAfter
            cancellable: Daemon.sessionState !== "restoring"
            onCancelRequested: root.cancel()
        }
    }

    Component {
        id: captchaComponent

        CaptchaWaitPage {
            onCancelRequested: root.cancelCaptcha()
        }
    }

    Component {
        id: twoFactorComponent

        TwoFactorPage {
            keyNote: root.methods.indexOf("fido2") >= 0
            message: root.loginMessage
            onSubmitted: code => root.submitCode(code)
            onBackClicked: root.back()
        }
    }

    Component {
        id: mainComponent

        MainPage {
            mapEnabled: root.mapEnabled
            onAboutRequested: root.showAbout = true
        }
    }

    Component {
        id: loginComponent

        LoginPage {
            username: root.username
            message: root.loginMessage
            notice: !root.attempted && Daemon.lastErrorCode === "session-expired"
                    ? KI18n.i18n("Your session expired. Sign in again.") : ""
            securityLink: root.securityKeyOnly
            onSubmitted: (user, password) => root.signIn(user, password)
        }
    }

    Component {
        id: aboutComponent

        Rectangle {
            color: Theme.backgroundNorm

            Keys.onEscapePressed: root.showAbout = false
            Component.onCompleted: forceActiveFocus()

            ColumnLayout {
                anchors.fill: parent
                spacing: 0

                Controls.ToolBar {
                    Layout.fillWidth: true

                    contentItem: RowLayout {
                        Controls.ToolButton {
                            objectName: "aboutBack"
                            icon.name: "go-previous"
                            display: Controls.AbstractButton.IconOnly
                            text: KI18n.i18n("Back")
                            Accessible.name: text
                            Controls.ToolTip.visible: hovered
                            Controls.ToolTip.text: text
                            onClicked: root.showAbout = false
                        }

                        Controls.Label {
                            Layout.fillWidth: true
                            text: KI18n.i18n("About Velia")
                            textFormat: Text.PlainText
                            font.weight: Font.DemiBold
                        }
                    }
                }

                AboutPage {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                }
            }
        }
    }
}
