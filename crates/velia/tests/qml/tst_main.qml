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
        }
    }

    // Every title the header takes while it is watched (a stalled GUI thread
    // cannot make the test miss a short state).
    Connections {
        id: titleWatch

        property var titles: []

        target: Daemon
        enabled: false

        function onStateChanged() {
            if (test.app && test.item("statusHeader"))
                titles.push(test.item("statusHeader").header.title);
        }
    }

    TestCase {
        id: test

        name: "Main"
        when: windowShown

        property var app: null
        property int connectCalls: 0

        function start(scenario, mapEnabled) {
            FakeControl.startDaemon(scenario);
            tryCompare(Daemon, "present", true, 3000);
            // The state of the scenario, not what the test before left.
            const wanted = scenario.indexOf("connected") === 0 ? "connected" : scenario === "connecting" ? "connecting"
                         : scenario === "reconnecting" ? "reconnecting" : "disconnected";
            tryCompare(Daemon, "connectionState", wanted, 3000);
            root.width = 1016;
            // After a test that hid the window it is not the active one.
            Window.window.requestActivate();
            connectCalls = FakeControl.callArgs("Connect").length;
            app = createTemporaryObject(appComponent, root, {mapEnabled: mapEnabled === true});
            verify(app);
            tryVerify(() => shows("mainPage"), 5000);
            tryVerify(() => list().count > 1 && list().itemAtIndex(list().count - 1) !== null, 3000);
        }

        function cleanup() {
            for (const method of ["Connect", "Disconnect", "ChangeServer", "Logout"])
                FakeControl.delay(method, 0);
            root.width = 1016;
            AppController.saveWindowState({sidebarCollapsed: false, sidebarWidth: 280});
            tryVerify(() => Daemon.busy.length === 0, 8000);
            // A Connect of the test finishes 300 ms later in the fake: not in the next test.
            if (FakeControl.callArgs("Connect").length > connectCalls)
                wait(500);
        }

        function item(name) {
            return Tree.find(app, name);
        }

        function shows(name) {
            return Tree.shown(app, name);
        }

        function list() {
            return item("connectionList");
        }

        // The delegate of the first row with that kind and code (or title).
        function row(kind, key) {
            const l = list();
            for (let i = 0; i < l.count; ++i) {
                const d = l.itemAtIndex(i);
                if (d && d.kind === kind && (d.code === key || d.title === key))
                    return d;
            }
            return null;
        }

        function kinds() {
            const l = list();
            const found = [];
            for (let i = 0; i < l.count; ++i) {
                const d = l.itemAtIndex(i);
                found.push(d ? d.kind + ":" + (d.code || d.title) : "?");
            }
            return found;
        }

        // Hovers a row and gives its button `name`, once the row has laid it out.
        function hoverButton(d, name) {
            verify(d);
            mouseMove(d, 20, 10);
            tryVerify(() => Tree.find(d, name) !== null && Tree.find(d, name).mapToItem(d, 0, 0).x > 20, 2000);
            return Tree.find(d, name);
        }

        // Opens every city that shows, so that its servers show under it.
        function openCities() {
            tryVerify(() => kinds().some(k => k.indexOf("city:") === 0), 3000);
            const l = list();
            for (let i = l.count - 1; i >= 0; --i) {
                const d = l.itemAtIndex(i);
                if (d && d.kind === "city" && !d.expanded)
                    l.model.toggle(i);
            }
        }

        function connectRow(d) {
            mouseClick(hoverButton(d, "connect-button"));
        }

        function lastConnect() {
            const args = FakeControl.callArgs("Connect");
            return args.length > 0 ? args[args.length - 1] : "";
        }

        function waitConnect(before) {
            tryVerify(() => FakeControl.callArgs("Connect").length > before, 3000);
            return lastConnect();
        }

        function title() {
            return item("statusHeader").header.title;
        }

        function cardTitle() {
            return Tree.find(item("connectionCard"), "title").text;
        }

        // A connection started elsewhere (the tray, the CLI) is not the last target of this window.
        function test_card_title_ignores_a_stale_target_of_this_window() {
            start("connecting");
            const home = item("home");
            verify(home);
            home.lastTarget = {Country: "CH"};
            compare(home.connection.Country, undefined);
            compare(cardTitle(), "Fastest country");
            compare(Tree.find(item("connectionCard"), "subtitle").text, "");
        }

        function test_card_title_follows_the_target_this_window_sent() {
            start("connecting");
            const home = item("home");
            home.rememberTarget({Country: "CH"});
            compare(cardTitle(), "Switzerland");
        }

        function test_card_title_follows_the_connection_once_it_is_up() {
            start("connecting");
            const home = item("home");
            home.rememberTarget({Country: "SE"});
            verify(home.targetPending);
            FakeControl.setScenario("connected");
            tryCompare(Daemon, "connectionState", "connected", 3000);
            tryVerify(() => !home.targetPending, 2000);
            tryVerify(() => home.connection.Country !== undefined, 2000);
            compare(cardTitle(), AppInfo.countryName(home.connection.Country));
        }

        function test_connect_fastest() {
            start("disconnected");
            compare(title(), "Unprotected");
            const before = FakeControl.callArgs("Connect").length;
            const button = Tree.find(item("connectionCard"), "connect");
            verify(button && button.visible);
            titleWatch.titles = [];
            titleWatch.enabled = true;
            mouseClick(button);
            const args = waitConnect(before);
            verify(args.indexOf("Country") < 0 && args.indexOf("Server") < 0, args);
            tryVerify(() => title() === "Protected", 3000);
            titleWatch.enabled = false;
            verify(titleWatch.titles.indexOf("Connecting") >= 0, titleWatch.titles.join(","));
        }

        function test_connect_country_row() {
            start("disconnected");
            const ch = row("country", "CH");
            verify(ch);
            mouseClick(ch);
            tryVerify(() => row("city", "Zurich") !== null, 3000);
            verify(row("city", "Geneva") !== null);
            const before = FakeControl.callArgs("Connect").length;
            connectRow(row("country", "CH"));
            const args = waitConnect(before);
            verify(args.indexOf("Country") >= 0 && args.indexOf("CH") >= 0, args);
            verify(args.indexOf("Switch") < 0, args);
        }

        function test_switch_while_connected() {
            start("connected");
            const se = row("country", "SE");
            verify(se);
            mouseClick(se);
            openCities();
            tryVerify(() => row("server", "SE#1") !== null, 3000);
            const before = FakeControl.callArgs("Connect").length;
            titleWatch.titles = [];
            titleWatch.enabled = true;
            connectRow(row("server", "SE#1"));
            const args = waitConnect(before);
            verify(args.indexOf("SE#1") >= 0 && args.indexOf("Switch") >= 0, args);
            tryVerify(() => title() === "Protected" && titleWatch.titles.length > 0, 3000);
            titleWatch.enabled = false;
            verify(titleWatch.titles.indexOf("Reconnecting") >= 0, titleWatch.titles.join(","));
        }

        function test_rows_do_not_connect_while_connecting() {
            start("connecting");
            const before = FakeControl.callArgs("Connect").length;
            list().currentIndex = 0;
            list().forceActiveFocus();
            keyClick(Qt.Key_Return);
            wait(200);
            compare(FakeControl.callArgs("Connect").length, before);
        }

        function test_free_plan() {
            start("connected-free");
            const ch = row("country", "CH");
            verify(ch);
            mouseClick(ch);
            openCities();
            tryVerify(() => row("server", "CH#2") !== null, 3000);
            const locked = row("server", "CH#2");
            verify(locked.locked);
            mouseMove(locked, 20, 10);
            wait(100);
            verify(Tree.find(locked, "connect-button") === null);
            const change = Tree.find(item("connectionCard"), "change-server");
            verify(change && change.visible);
            verify(!change.enabled);
            verify(change.text.indexOf("Change server in") === 0, change.text);
        }

        function test_secure_core_tab() {
            start("disconnected");
            mouseClick(item("filterSecureCore"));
            tryVerify(() => list().count === 1 && row("country", "CH") !== null, 3000);
            compare(row("country", "CH").code, "CH");
            verify(row("fastest", "") === null);
            mouseClick(row("country", "CH"));
            tryVerify(() => list().count > 1, 3000);
            compare(row("city", "Zurich"), null);
        }

        // A row that left the model must not stay on the screen under the new ones.
        function test_no_ghost_row_after_a_filter_in_the_narrow_overlay() {
            start("disconnected", true);
            root.width = 566;
            app.width = 566;
            tryVerify(() => shows("sidebarRail"), 2000);
            mouseClick(item("railCountries"));
            tryVerify(() => shows("sidebar"), 2000);
            mouseClick(item("filterSecureCore"));
            tryVerify(() => list().count === 1, 3000);
            wait(300);
            const ghosts = [];
            for (const c of list().contentItem.children) {
                if (c.visible && c.index !== undefined && c.index < 0)
                    ghosts.push(c.kind + ":" + c.title);
            }
            compare(ghosts, []);
            compare(LayoutCheck.check(item("sidebar")).join("\n"), "");
        }

        function test_search_field_clear_button_has_a_name() {
            start("disconnected", true);
            item("searchField").forceActiveFocus();
            for (const c of "zur")
                keyClick(c);
            tryVerify(() => list().count > 0, 3000);
            wait(200);
            compare(item("searchField").text, "zur");
            verify(item("clearSearch").visible);
            compare(LayoutCheck.check(item("sidebar")).join("\n"), "");
        }

        function test_search() {
            start("disconnected");
            item("searchField").forceActiveFocus();
            for (const c of "zur")
                keyClick(c);
            tryVerify(() => list().count > 0 && shows("connectionList"), 3000);
            verify(row("city", "Zurich") !== null, kinds().join(","));
            verify(!shows("tabs"));
            for (let i = 0; i < 3; ++i)
                keyClick(Qt.Key_Backspace);
            for (const c of "zzzz")
                keyClick(c);
            tryVerify(() => shows("emptyState"), 3000);
            compare(item("emptyTitle").text, "No results found");
        }

        function test_recents_pin_and_remove() {
            start("disconnected");
            mouseClick(item("recentsTab"));
            // The fake starts with a pinned server and an unpinned country.
            tryVerify(() => list().count === 2 && list().itemAtIndex(1) !== null, 3000);
            compare(list().itemAtIndex(0).kind, "recent");
            verify(list().itemAtIndex(0).pinned);
            const second = list().itemAtIndex(1);
            verify(!second.pinned);
            mouseClick(hoverButton(second, "pin-button"));
            tryVerify(() => FakeControl.calls().indexOf("PinRecent") >= 0, 3000);
            // A pinned recent goes to the top.
            tryVerify(() => list().itemAtIndex(0) !== null && list().itemAtIndex(0).pinned && list().itemAtIndex(1) !== null
                      && list().itemAtIndex(1).pinned, 3000);
            compare(list().itemAtIndex(0).code, "SE");
            const last = list().itemAtIndex(1);
            mouseClick(hoverButton(last, "remove-button"));
            tryVerify(() => FakeControl.calls().indexOf("RemoveRecent") >= 0, 3000);
            tryVerify(() => list().count === 1, 3000);
        }

        function test_profiles_connect() {
            start("disconnected");
            FakeControl.setProfiles([{Id: "home", Name: "Streaming at home", Category: "streaming", Color: "blue",
                                      Target: {Country: "CH"}}]);
            mouseClick(item("profilesTab"));
            tryVerify(() => row("profile", "Streaming at home") !== null, 3000);
            const before = FakeControl.callArgs("Connect").length;
            connectRow(row("profile", "Streaming at home"));
            const args = waitConnect(before);
            verify(args.indexOf("Profile") >= 0 && args.indexOf("home") >= 0, args);
        }

        function test_details_panel() {
            start("disconnected");
            const panel = item("detailsPanel");
            verify(panel && panel.visible);
            // Not connected the panel only advises; the card says where the user is.
            const disconnected = Tree.texts(panel).join("|");
            verify(disconnected.indexOf("Connect picks the fastest server") >= 0, disconnected);
            const card = Tree.texts(item("connectionCard")).join("|");
            verify(card.indexOf("203.0.113.7") >= 0, card);
            FakeControl.setScenario("connected");
            tryCompare(Daemon, "connectionState", "connected", 3000);
            tryVerify(() => Tree.texts(item("detailsPanel")).join("|").indexOf("198.51.100.2") >= 0, 3000);
            const connected = Tree.texts(item("detailsPanel")).join("|");
            verify(connected.indexOf("203.0.113.7") < 0, connected);
        }

        function savedState() {
            return JSON.parse(FakeControl.readFile(FakeControl.environment("XDG_STATE_HOME") + "/velia/window.json"));
        }

        function test_sidebar_collapse_and_resize() {
            start("disconnected");
            verify(shows("sidebar"));
            verify(!shows("sidebarRail"));
            // The handle: arrow keys in steps of 8 px, between 240 and 480.
            const handle = item("resizeHandle");
            verify(handle);
            handle.forceActiveFocus();
            const first = item("sidebar").width;
            keyClick(Qt.Key_Right);
            compare(item("sidebar").width, first + 8);
            for (let i = 0; i < 60; ++i)
                keyClick(Qt.Key_Right);
            compare(item("sidebar").width, 480);
            for (let i = 0; i < 80; ++i)
                keyClick(Qt.Key_Left);
            compare(item("sidebar").width, 240);
            tryCompare(AppController.windowState, "sidebarWidth", 240, 2000);
            compare(savedState().sidebar_width, 240);
            // The button collapses to the rail, and the rail brings the bar back.
            mouseClick(item("collapseButton"));
            tryVerify(() => shows("sidebarRail"), 2000);
            verify(!shows("sidebar"));
            compare(savedState().sidebar_collapsed, true);
            mouseClick(item("railCountries"));
            tryVerify(() => shows("sidebar"), 2000);
            verify(!shows("sidebarRail"));
            compare(savedState().sidebar_collapsed, false);
            // A narrow window shows the rail by itself.
            root.width = 700;
            app.width = 700;
            tryVerify(() => shows("sidebarRail"), 2000);
            verify(!shows("sidebar"));
            mouseClick(item("railSearch"));
            tryVerify(() => shows("sidebar"), 2000);
            verify(item("sidebar").width <= 700 - 56);
            tryVerify(() => item("searchField").activeFocus, 2000);
        }

        function test_menu_actions() {
            start("disconnected");
            const about = Tree.find(app, "aboutAction");
            verify(about);
            about.trigger();
            tryVerify(() => shows("aboutPage"), 3000);
            verify(Tree.texts(item("aboutPage")).join("|").indexOf("Velia is an unofficial client and is not affiliated with Proton AG.") >= 0);
            mouseClick(item("aboutBack"));
            tryVerify(() => !shows("aboutPage"), 2000);
            // Disconnected: signing out needs no question.
            Tree.find(app, "signOutAction").trigger();
            tryVerify(() => shows("loginPage"), 3000);
        }

        function test_sign_out_asks_when_connected() {
            start("connected");
            Tree.find(app, "signOutAction").trigger();
            const dialog = Tree.find(app, "signOutDialog");
            verify(dialog);
            tryVerify(() => dialog.visible, 2000);
            compare(dialog.contentItem.text, "Signing out disconnects the VPN.");
            const before = FakeControl.calls().filter(m => m === "Logout").length;
            wait(100);
            compare(FakeControl.calls().filter(m => m === "Logout").length, before);
            dialog.accept();
            tryVerify(() => FakeControl.calls().filter(m => m === "Logout").length > before, 3000);
            tryVerify(() => shows("loginPage"), 3000);
        }

        function test_kill_switch_banner_on_the_main_page() {
            start("disconnected-advanced");
            tryVerify(() => shows("killSwitchBanner"), 3000);
            compare(title(), "Advanced kill switch activated");
        }

        function test_map_loads_after_the_first_frame_and_opens_a_country() {
            start("disconnected", true);
            tryVerify(() => item("home") !== null && item("home").mapItem !== null, 8000);
            item("worldMap").countryClicked("CH");
            // The country opens in its own panel on the map; the sidebar list stays as it was.
            tryVerify(() => item("countryPopover").visible && item("countryPopover").code === "CH", 3000);
            verify(row("city", "Zurich") === null);
        }

        function test_connected_with_the_kill_switch_on_says_nothing_is_blocked() {
            start("connected-kill-switch");
            compare(Daemon.killSwitchActive, true);
            compare(title(), "Protected");
            verify(!shows("killSwitchBanner"));
            verify(!Tree.shown(app, "note"));
            verify(Tree.texts(app).join("|").indexOf("blocking your internet") < 0);
        }

        function test_banner_when_the_kill_switch_blocks() {
            start("connected-kill-switch");
            FakeControl.setScenario("reconnecting");
            FakeControl.setDaemonProperty("KillSwitchActive", true);
            tryVerify(() => shows("killSwitchBanner"), 3000);
            compare(title(), "Reconnecting");
            // The banner says it: the header does not say it again.
            verify(!Tree.shown(app, "note"));
            FakeControl.setScenario("disconnected-advanced");
            tryVerify(() => shows("killSwitchBanner"), 3000);
            FakeControl.setScenario("connected-kill-switch");
            tryVerify(() => !shows("killSwitchBanner"), 3000);
        }

        function focusIn(name) {
            for (let o = Window.window.activeFocusItem; o; o = o.parent) {
                if (o.objectName === name)
                    return true;
            }
            return false;
        }

        function test_overlay_is_modal_for_the_keyboard() {
            start("disconnected");
            root.width = 700;
            app.width = 700;
            tryVerify(() => shows("sidebarRail"), 2000);
            mouseClick(item("railCountries"));
            tryVerify(() => shows("sidebar"), 2000);
            tryVerify(() => focusIn("sidebar"), 2000);
            for (let i = 0; i < 30; ++i) {
                keyClick(Qt.Key_Tab);
                verify(focusIn("sidebar"), "Tab left the sidebar at " + i);
            }
            keyClick(Qt.Key_Escape);
            tryVerify(() => !shows("sidebar") && shows("sidebarRail"), 2000);
            tryVerify(() => item("railCountries").activeFocus, 2000);
            // From the search: the first Esc clears the text, the second closes.
            mouseClick(item("railSearch"));
            tryVerify(() => item("searchField").activeFocus, 2000);
            keyClick("a");
            compare(item("searchField").text, "a");
            keyClick(Qt.Key_Escape);
            compare(item("searchField").text, "");
            verify(shows("sidebar"));
            keyClick(Qt.Key_Escape);
            tryVerify(() => !shows("sidebar"), 2000);
            tryVerify(() => item("railSearch").activeFocus, 2000);
        }

        function test_collapse_gives_the_focus_to_the_rail() {
            start("disconnected");
            item("collapseButton").clicked();
            tryVerify(() => shows("sidebarRail"), 2000);
            tryVerify(() => item("expandButton").activeFocus, 2000);
            item("expandButton").clicked();
            tryVerify(() => focusIn("sidebar"), 2000);
        }

        function test_details_show_the_country_name() {
            start("disconnected");
            // The card shows the home country by its name; its code is nowhere.
            const texts = Tree.texts(item("connectionCard"));
            verify(texts.indexOf("Italy") >= 0, texts.join("|"));
            verify(texts.indexOf("IT") < 0);
        }

        function test_double_enter_on_a_row_sends_one_connect() {
            start("disconnected");
            const before = FakeControl.callArgs("Connect").length;
            list().forceActiveFocus();
            list().currentIndex = 0;
            keyClick(Qt.Key_Return);
            keyClick(Qt.Key_Return);
            keyClick(Qt.Key_Return);
            tryVerify(() => FakeControl.callArgs("Connect").length > before, 3000);
            wait(200);
            compare(FakeControl.callArgs("Connect").length, before + 1);
        }

        function test_no_timer_at_rest() {
            start("disconnected");
            compare(LayoutCheck.check(app, {timers: true}), []);
            FakeControl.setScenario("connected");
            tryCompare(Daemon, "connectionState", "connected", 3000);
            tryVerify(() => LayoutCheck.check(app, {timers: true}).filter(e => e.indexOf("tick") >= 0).length > 0, 2000);
            const running = LayoutCheck.check(app, {timers: true}).join("\n");
            verify(running.indexOf("trafficTimer") >= 0, running);
            verify(running.indexOf("tick") >= 0, running);
            // Hidden or minimised: nothing runs, and the map does nothing.
            Window.window.hide();
            tryVerify(() => LayoutCheck.check(app, {timers: true}).length === 0, 3000);
            Window.window.show();
            tryVerify(() => LayoutCheck.check(app, {timers: true}).filter(e => e.indexOf("trafficTimer") >= 0).length > 0, 3000);
            FakeControl.setScenario("disconnected");
            tryCompare(Daemon, "connectionState", "disconnected", 3000);
            tryVerify(() => LayoutCheck.check(app, {timers: true}).length === 0, 3000);
        }

        function test_layout_in_every_main_state() {
            for (const scenario of ["disconnected", "connecting", "connected", "reconnecting", "error-helper", "notice-settings",
                                    "connected-free", "disconnected-advanced"]) {
                start(scenario);
                tryVerify(() => shows("statusHeader"), 3000);
                wait(200);
                const found = LayoutCheck.check(app).filter(e => e.indexOf("timer") < 0 && e.indexOf("animation") < 0);
                compare(found, [], scenario);
                app.destroy();
                wait(50);
            }
        }
    }
}
