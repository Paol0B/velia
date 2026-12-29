pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

// The screenshot matrix: every screen at the three window
// sizes, in the theme and the scale of the run. It runs only with
// VELIA_SHOTS_DIR (the folder of this theme and scale, made by
// tools/screenshots/matrix.sh). Each screen gets a layout check with zero
// violations, then its PNG is written to <dir>/<screen>-<w>x<h>.png.
Item {
    id: root

    width: 1016
    height: 659

    Component {
        id: appComponent

        AppView {
            width: root.width
            height: root.height
        }
    }

    Component {
        id: compactComponent

        CompactView {
            width: root.width
            height: root.height
        }
    }

    TestCase {
        id: test

        name: "Shots"
        when: windowShown

        property var view: null
        property string dir: FakeControl.environment("VELIA_SHOTS_DIR")

        readonly property var sizes: [{w: 566, h: 609}, {w: 1016, h: 659}, {w: 1920, h: 1080}]
        readonly property var screens: ["login", "login-kill-switch", "two-factor", "login-wait", "service-missing",
            "version-mismatch", "main-disconnected", "main-advanced-ks", "main-connecting", "main-connected",
            "main-connected-free", "main-reconnecting", "main-error-helper", "main-notice-settings", "main-search",
            "main-secure-core", "main-sidebar-collapsed", "main-country-expanded", "main-overlay", "main-recents",
            "main-profiles", "main-reconnected", "about", "gallery"]

        function init() {
            if (dir === "")
                skip("VELIA_SHOTS_DIR is not set");
        }

        function cleanup() {
            for (const method of ["Login", "Connect", "Disconnect", "ChangeServer", "Logout"])
                FakeControl.delay(method, 0);
            AppController.saveWindowState({sidebarCollapsed: false, sidebarWidth: 280});
            tryVerify(() => Daemon.busy.length === 0, 10000);
        }

        function item(name) {
            return Tree.find(view, name);
        }

        function shows(name) {
            return Tree.shown(view, name);
        }

        function resize(w, h) {
            Window.window.width = w;
            Window.window.height = h;
            tryCompare(Window.window, "width", w, 2000);
            tryCompare(Window.window, "height", h, 2000);
            root.width = w;
            root.height = h;
        }

        // The state of a scenario, as the daemon of the fake reports it.
        function begin(scenario) {
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            const wanted = scenario.indexOf("connected") === 0 ? "connected" : scenario === "connecting" ? "connecting"
                         : scenario === "reconnecting" ? "reconnecting" : "disconnected";
            if (scenario !== "logged-out" && scenario !== "logged-out-blocking" && scenario !== "two-factor")
                tryCompare(Daemon, "connectionState", wanted, 3000);
        }

        function open(page) {
            Window.window.requestActivate();
            view = createTemporaryObject(appComponent, root);
            verify(view);
            tryVerify(() => shows(page), 5000);
        }

        // The map is drawn and not moving.
        function settleMap() {
            tryVerify(() => {
                const map = findChild(view, "worldMap");
                return map !== null && map.visible && map.width > 0 && !map.animating;
            }, 8000);
        }

        function settle(withMap) {
            tryVerify(() => Daemon.busy.length === 0, 10000);
            if (withMap)
                settleMap();
            // No waitForRendering: it waits its whole timeout when nothing changes. grabImage renders.
            wait(400);
        }

        function openSidebarOf(name) {
            if (!shows("sidebar"))
                mouseClick(item(name));
            tryVerify(() => shows("sidebar"), 3000);
        }

        // The delegate of the first row of that kind with that code.
        function rowOf(kind, code) {
            const l = item("connectionList");
            for (let i = 0; i < l.count; ++i) {
                const d = l.itemAtIndex(i);
                if (d && d.kind === kind && d.code === code)
                    return d;
            }
            return null;
        }

        function prepare(screen) {
            switch (screen) {
            case "login":
                begin("logged-out");
                open("loginPage");
                return false;
            case "login-kill-switch":
                begin("logged-out-blocking");
                open("loginPage");
                tryVerify(() => shows("killSwitchBanner"), 3000);
                return false;
            case "two-factor":
                begin("two-factor");
                open("twoFactorPage");
                return false;
            case "login-wait":
                begin("logged-out");
                FakeControl.delay("Login", 2500);
                open("loginPage");
                view.signIn("alice", "bad");
                tryVerify(() => shows("loginWaitPage"), 3000);
                return false;
            case "service-missing":
                FakeControl.stopDaemon();
                tryCompare(Daemon, "present", false, 3000);
                open("serviceMissingPage");
                return false;
            case "version-mismatch":
                begin("logged-out");
                open("loginPage");
                FakeControl.setDaemonProperty("Version", "9.9.9");
                tryVerify(() => shows("versionBanner"), 3000);
                return false;
            case "main-disconnected":
                begin("disconnected");
                open("mainPage");
                return true;
            case "main-advanced-ks":
                begin("disconnected-advanced");
                open("mainPage");
                return true;
            case "main-connecting":
                begin("connecting");
                open("mainPage");
                return true;
            case "main-connected":
                begin("connected");
                open("mainPage");
                return true;
            case "main-connected-free":
                begin("connected-free");
                open("mainPage");
                return true;
            case "main-reconnecting":
                begin("reconnecting");
                open("mainPage");
                return true;
            case "main-error-helper":
                begin("error-helper");
                open("mainPage");
                return true;
            case "main-notice-settings":
                begin("notice-settings");
                open("mainPage");
                return true;
            case "main-search":
                begin("disconnected");
                open("mainPage");
                openSidebarOf("railSearch");
                item("searchField").forceActiveFocus();
                for (const c of "zur")
                    keyClick(c);
                tryVerify(() => shows("connectionList") && item("connectionList").count > 0, 3000);
                return true;
            case "main-secure-core":
                begin("disconnected");
                open("mainPage");
                openSidebarOf("railCountries");
                mouseClick(item("filterSecureCore"));
                tryVerify(() => item("connectionList").count >= 1, 3000);
                return true;
            case "main-sidebar-collapsed":
                begin("disconnected");
                open("mainPage");
                if (shows("sidebar"))
                    mouseClick(item("collapseButton"));
                tryVerify(() => shows("sidebarRail") && !shows("sidebar"), 3000);
                return true;
            case "main-country-expanded":
                begin("disconnected");
                open("mainPage");
                openSidebarOf("railCountries");
                tryVerify(() => rowOf("country", "CH") !== null, 3000);
                mouseClick(rowOf("country", "CH"));
                tryVerify(() => rowOf("country", "CH").expanded, 3000);
                tryVerify(() => item("connectionList").count > 4, 3000);
                return true;
            case "main-overlay":
                begin("disconnected");
                open("mainPage");
                openSidebarOf("railCountries");
                tryVerify(() => item("connectionList").count > 1, 3000);
                return true;
            case "main-recents":
                begin("disconnected");
                open("mainPage");
                openSidebarOf("railRecents");
                tryVerify(() => item("connectionList").count > 1 && Tree.find(view, "recentsTab").width > 0, 3000);
                wait(300);
                mouseClick(item("recentsTab"));
                tryVerify(() => item("connectionList").count === 2, 3000);
                return true;
            case "main-profiles":
                begin("disconnected");
                FakeControl.setProfiles([
                    {Id: "home", Name: "Streaming at home", Category: "streaming", Color: "blue", Target: {Country: "CH"}},
                    {Id: "work", Name: "Work", Category: "browsing", Color: "green", Target: {Country: "SE"}}]);
                open("mainPage");
                openSidebarOf("railProfiles");
                tryVerify(() => item("connectionList").count > 1 && Tree.find(view, "profilesTab").width > 0, 3000);
                wait(300);
                mouseClick(item("profilesTab"));
                tryVerify(() => item("connectionList").count === 2, 3000);
                return true;
            case "main-reconnected":
                begin("reconnecting");
                open("mainPage");
                tryVerify(() => shows("errorPanel"), 3000);
                FakeControl.finishReconnect();
                tryCompare(Daemon, "connectionState", "connected", 3000);
                tryVerify(() => !shows("errorPanel"), 3000);
                return true;
            case "about":
                begin("disconnected");
                open("mainPage");
                Tree.find(view, "aboutAction").trigger();
                tryVerify(() => shows("aboutPage"), 3000);
                return false;
            }
            fail("unknown screen " + screen);
            return false;
        }

        function save(name, w, h, suffix) {
            const path = dir + "/" + name + "-" + w + "x" + h + (suffix || "") + ".png";
            grabImage(Window.window.contentItem).save(path);
        }

        // The gallery in full height: Qt cannot grab a Flickable's content item
        // (grabToImage refuses it), so the page is scrolled by whole screens and
        // each one is saved as <dir>/gallery-<w>x<h>-<nn>.png.
        function saveGallery(page, w, h) {
            const flick = page.flickable;
            const last = Math.max(0, flick.contentHeight - flick.height);
            let n = 0;
            for (let y = 0; ; y += flick.height) {
                flick.contentY = Math.min(y, last);
                wait(150);
                n += 1;
                save("gallery", w, h, "-" + (n < 10 ? "0" : "") + n);
                if (y >= last)
                    break;
            }
        }

        // The named parts of the gallery, outermost first.
        function galleryParts(item, found) {
            for (const child of item.children || []) {
                if (child.objectName.indexOf("gallery-") === 0)
                    found.push(child);
                else
                    galleryParts(child, found);
            }
            return found;
        }

        function checkGallery(page) {
            const flick = page.flickable;
            const bad = [];
            for (const part of galleryParts(flick.contentItem, [])) {
                const y = part.mapToItem(flick.contentItem, 0, 0).y;
                flick.contentY = Math.max(0, Math.min(y - 8, flick.contentHeight - flick.height));
                wait(0);
                for (const v of LayoutCheck.check(part))
                    bad.push(v);
            }
            flick.contentY = 0;
            return bad;
        }

        function test_screen_data() {
            const rows = [];
            for (const screen of screens) {
                for (const size of sizes)
                    rows.push({tag: screen + "-" + size.w + "x" + size.h, screen: screen, w: size.w, h: size.h});
            }
            rows.push({tag: "compact-logged-out", screen: "compact-logged-out", w: 360, h: 520});
            rows.push({tag: "compact-connected", screen: "compact-connected", w: 360, h: 520});
            // VELIA_SHOTS_ONLY=<text>: only the screens whose name holds the text (to repeat one).
            const only = FakeControl.environment("VELIA_SHOTS_ONLY");
            return only === "" ? rows : rows.filter(r => r.tag.indexOf(only) >= 0);
        }

        function test_screen(data) {
            resize(data.w, data.h);
            AppController.saveWindowState({sidebarCollapsed: false, sidebarWidth: 280});
            if (data.screen.indexOf("compact-") === 0) {
                begin(data.screen === "compact-connected" ? "connected" : "logged-out");
                view = createTemporaryObject(compactComponent, root);
                verify(view);
                tryVerify(() => shows(data.screen === "compact-connected" ? "connectionCard" : "signInHint"), 5000);
                settle(false);
                save(data.screen, data.w, data.h);
                compare(LayoutCheck.check(view).join("\n"), "");
                return;
            }
            if (data.screen === "gallery") {
                const page = createTemporaryQmlObject("import QtQuick; import Velia; GalleryPage {}", root);
                page.width = Qt.binding(() => root.width);
                page.height = Qt.binding(() => root.height);
                waitForRendering(page);
                wait(400);
                saveGallery(page, data.w, data.h);
                const bad = checkGallery(page);
                page.destroy();
                compare(bad.join("\n"), "");
                return;
            }
            const withMap = prepare(data.screen);
            settle(withMap);
            // A list that changes its rows moves them for a moment: the layout is
            // judged when the rows have stopped, and a violation that stays is reported.
            let found = LayoutCheck.check(view);
            for (let i = 0; i < 20 && found.length > 0; ++i) {
                wait(150);
                found = LayoutCheck.check(view);
            }
            save(data.screen, data.w, data.h);
            compare(found.join("\n"), "");
        }
    }
}
