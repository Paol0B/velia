import QtQuick
import QtQuick.Window
import QtTest
import "LayoutCheck.js" as LayoutCheck

// TestCase is not visible: the gallery goes under this Item.
Item {
    id: root

    width: 1016
    height: 659

    TestCase {
        id: test

        name: "Gallery"
        when: windowShown

        property var page: null

        readonly property var errorCodes: ["no-server", "certificate", "certificate-expired", "network-manager",
            "tunnel-lost", "api", "network", "session-expired", "stealth", "vpn-blocked", "max-sessions", "agent",
            "port-forwarding", "account", "helper", "not-authorized", "settings", "teleport"]

        function names() {
            const list = [];
            for (const s of ["disconnected", "kill-switch", "connecting", "reconnecting", "reconnecting-kill-switch", "connected", "disconnecting", "unknown"])
                list.push("gallery-status-header-" + s);
            for (const s of ["disconnected", "connecting", "connected-paid", "connected-free-waiting",
                             "connected-free-ready", "connected-secure-core", "connected-profile"])
                list.push("gallery-connection-card-" + s);
            for (const c of errorCodes)
                list.push("gallery-error-panel-" + c);
            for (const s of ["settings", "version-mismatch", "kill-switch-login"])
                list.push("gallery-notice-banner-" + s);
            for (const s of ["disconnected", "connected"])
                list.push("gallery-details-panel-" + s);
            for (const s of ["empty", "full"])
                list.push("gallery-speed-chart-" + s);
            for (const s of ["connected", "disconnected", "logged-out"])
                list.push("gallery-world-map-" + s);
            for (const s of [10, 80, 95])
                list.push("gallery-load-indicator-" + s);
            for (const s of ["p2p", "tor", "smart-streaming", "p2p-tor", "p2p-smart-streaming", "tor-smart-streaming", "all"])
                list.push("gallery-feature-tags-" + s);
            for (const s of ["ch", "us", "xx", "is-ch"])
                list.push("gallery-flag-icon-" + s);
            for (const s of ["fastest", "country", "country-expanded", "city", "server", "server-high-load",
                             "server-locked", "server-maintenance", "current", "long-title", "recent",
                             "recent-pinned", "profile"])
                list.push("gallery-row-" + s);
            for (const c of ["speed", "streaming", "protection", "privacy", "anonymous", "terminal", "gaming",
                             "download", "business", "shopping", "security", "browsing"]) {
                for (const color of ["blue", "purple", "green", "red", "orange", "yellow"])
                    list.push("gallery-profile-icon-" + c + "-" + color);
            }
            list.push("gallery-app-icon");
            for (const s of ["in-effect", "applying", "pending", "not-in-effect", "not-applied", "locked"])
                list.push("gallery-status-line-" + s);
            for (const s of ["gallery-toggle-row-busy", "gallery-choice-group-pending", "gallery-upsell-note",
                             "gallery-editable-list-empty", "gallery-editable-list-full"])
                list.push(s);
            for (const s of ["connected", "disconnected", "error", "logged-out", "warning"])
                list.push("gallery-tray-" + s);
            return list;
        }

        function open(w, h) {
            Window.window.width = w;
            Window.window.height = h;
            tryCompare(Window.window, "width", w, 2000);
            tryCompare(Window.window, "height", h, 2000);
            root.width = w;
            root.height = h;
            page = createTemporaryQmlObject("import QtQuick; import Velia; GalleryPage {}", root);
            page.width = Qt.binding(() => root.width);
            page.height = Qt.binding(() => root.height);
            waitForRendering(page);
        }

        function cleanup() {
            if (page) {
                page.destroy();
                page = null;
            }
        }

        function scrollTo(item) {
            const flick = page.flickable;
            const y = item.mapToItem(flick.contentItem, 0, 0).y;
            flick.contentY = Math.max(0, Math.min(y - 8, flick.contentHeight - flick.height));
            wait(0);
        }

        function test_every_item_is_there_and_fits_data() {
            return [{tag: "wide", w: 1016, h: 659}, {tag: "narrow", w: 566, h: 609}];
        }

        function test_every_item_is_there_and_fits(data) {
            open(data.w, data.h);
            const bad = [];
            for (const name of names()) {
                const item = findChild(page, name);
                if (!item) {
                    bad.push("missing: " + name);
                    continue;
                }
                // The wide profile grid and the rows are checked as a whole below.
                scrollTo(item);
                for (const v of LayoutCheck.check(item))
                    bad.push(v);
            }
            compare(bad.join("\n"), "");
        }

        function test_only_the_clocks_run_data() {
            return [{tag: "wide", w: 1016, h: 659}, {tag: "narrow", w: 566, h: 609}];
        }

        function test_only_the_clocks_run(data) {
            open(data.w, data.h);
            const allowedTimers = [/gallery-status-header-connected\/.*\/tick$/,
                                   /gallery-status-header-reconnecting(-kill-switch)?\/.*\/tick$/,
                                   /gallery-connection-card-connected-free-waiting\/.*\/countdown$/];
            // The spinner itself, or its animator (found by FakeControl.runningAtRest).
            const allowedAnimations = [/gallery-status-header-(connecting|reconnecting|reconnecting-kill-switch|disconnecting)\/.*\/busy(\/.*)?$/,
                                       // A call in flight.
                                       /gallery-toggle-row-busy\/.*\/busy(\/.*)?$/,
                                       /gallery-choice-group-pending\/.*\/choiceBusy(\/.*)?$/,
                                       // The same spinner by its object parents: a delegate of ChoiceGroup has none.
                                       /^animation: QQuickColumnLayout\/QQuickRowLayout\/choiceBusy(\/.*)?$/];
            const timers = [];
            const unexpected = [];
            for (const v of LayoutCheck.check(page, {timers: true})) {
                if (v.startsWith("timer: ")) {
                    timers.push(v);
                    if (!allowedTimers.some(re => re.test(v)))
                        unexpected.push(v);
                } else if (v.startsWith("animation: ")) {
                    if (!allowedAnimations.some(re => re.test(v)))
                        unexpected.push(v);
                }
            }
            compare(unexpected.join("\n"), "");
            compare(timers.length, 4);
        }

        function test_overlays_open_data() {
            return [{tag: "wide", w: 1016, h: 659}, {tag: "narrow", w: 566, h: 609}];
        }

        function test_overlays_open(data) {
            open(data.w, data.h);
            for (const name of ["gallery-overlay-dialog", "gallery-quick-panel"]) {
                const popup = findChild(page, name);
                verify(popup, name);
                if (name === "gallery-quick-panel")
                    scrollTo(findChild(page, "gallery-open-panel"));
                popup.open();
                tryCompare(popup, "opened", true, 2000);
                waitForRendering(popup.contentItem);
                compare(LayoutCheck.check(popup.contentItem).join("\n"), "", name);
                popup.close();
                tryCompare(popup, "visible", false, 2000);
            }
        }

        function test_row_heights_and_keys() {
            open(1016, 659);
            compare(findChild(page, "gallery-row-country").height, 48);
            compare(findChild(page, "gallery-row-city").height, 40);
            compare(findChild(page, "gallery-row-server").height, 40);

            const country = findChild(page, "gallery-row-country");
            scrollTo(country);
            const connects = createTemporaryQmlObject("import QtTest; SignalSpy {}", root);
            connects.target = country;
            connects.signalName = "connectRequested";
            country.forceActiveFocus();
            keyClick(Qt.Key_Return);
            compare(connects.count, 1);
            compare(country.expanded, false);
            keyClick(Qt.Key_Right);
            tryCompare(country, "expanded", true);
            keyClick(Qt.Key_Left);
            tryCompare(country, "expanded", false);
            keyClick(Qt.Key_Space);
            tryCompare(country, "expanded", true);
        }

        function find(item, name) {
            if (item.objectName === name)
                return item;
            for (let i = 0; i < item.children.length; ++i) {
                const found = find(item.children[i], name);
                if (found)
                    return found;
            }
            return null;
        }

        function test_actions_follow_focus_and_availability() {
            open(1016, 659);
            const plain = findChild(page, "gallery-row-server");
            verify(plain !== null);
            scrollTo(plain);
            verify(!find(plain, "connect-button"));
            plain.forceActiveFocus();
            verify(plain.showActions);
            const button = find(plain, "connect-button");
            verify(button !== null);
            verify(button.visible);
            for (const name of ["gallery-row-server-locked", "gallery-row-server-maintenance"]) {
                const row = findChild(page, name);
                verify(row !== null);
                scrollTo(row);
                row.forceActiveFocus();
                verify(row.showActions);
                verify(find(row, "connect-button") === null, name);
            }
        }

        function test_change_server_waits() {
            open(1016, 659);
            const waiting = findChild(page, "gallery-connection-card-connected-free-waiting");
            const button = findChild(waiting, "change-server");
            verify(button.visible);
            verify(!button.enabled);
            verify(/\d+:\d\d/.test(button.text));
            const ready = findChild(findChild(page, "gallery-connection-card-connected-free-ready"), "change-server");
            verify(ready.enabled);
            compare(ready.text, "Change server");
            verify(!findChild(findChild(page, "gallery-connection-card-connected-paid"), "change-server").visible);
        }

        function test_error_panel_signals() {
            open(1016, 659);
            const panel = findChild(page, "gallery-error-panel-session-expired");
            const spy = createTemporaryQmlObject("import QtTest; SignalSpy {}", root);
            spy.target = panel;
            spy.signalName = "actionClicked";
            const action = findChild(panel, "action");
            compare(action.text, "Sign in");
            action.clicked();
            compare(spy.count, 1);
            compare(spy.signalArguments[0][0], "sign-in");
            verify(!findChild(findChild(page, "gallery-error-panel-tunnel-lost"), "action").visible);
        }
    }
}
