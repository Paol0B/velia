pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

// Split tunneling in the settings: the mode, the lists of apps and addresses
// and their pickers (the apps are the desktop files of velia-client/tests/data/applications).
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

        name: "Split"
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
            verify(app);
            tryVerify(() => Tree.shown(app, "mainPage"), 5000);
            frame = Tree.find(app, "rightFrame");
            Navigation.open("settings", "split-tunneling");
            tryVerify(() => find("section-split-tunneling") !== null, 3000);
            wait(100);
        }

        function cleanup() {
            Navigation.back();
            FakeControl.delay("SetSettings", 0);
            FakeControl.delay("ResetSettings", 0);
            FakeControl.delay("DisableKillSwitch", 0);
            FakeControl.setHelper("ready", 0);
            tryVerify(() => Daemon.busy.length === 0, 8000);
        }

        function find(name) {
            return frame.item ? Tree.find(frame.item, name) : null;
        }

        function shot(name, target) {
            const dir = FakeControl.environment("VELIA_SETTINGS_SHOTS");
            if (dir === "")
                return;
            const scale = FakeControl.environment("VELIA_TEST_SCALE") || "1";
            const theme = FakeControl.environment("VELIA_TEST_THEME") || "light";
            waitForRendering(target ?? app);
            wait(200);
            (target ?? app).grabToImage(result => result.saveToFile(dir + "/" + name + "-" + theme + "-s" + scale + ".png"));
            wait(400);
        }

        function setSettings(changes) {
            const settings = JSON.parse(JSON.stringify(Daemon.settings));
            Object.assign(settings, changes);
            FakeControl.setDaemonMap("Settings", settings);
        }

        function picker(loader) {
            const l = find(loader);
            verify(l);
            tryVerify(() => l.item !== null && l.item.opened, 3000);
            return l.item;
        }

        function inside(dialog, name) {
            return Tree.find(dialog.contentItem, name);
        }

        function rows(list) {
            const found = [];
            for (const c of list.contentItem.children) {
                if (c.visible && c.objectName !== "")
                    found.push(c.objectName);
            }
            return found;
        }

        function sent() {
            return FakeControl.callArgs("SetSettings");
        }

        function test_app_picker_lists_fixture_apps() {
            start("disconnected");
            mouseClick(find("addApps"));
            const dialog = picker("appPickerLoader");
            const list = inside(dialog, "appList");
            tryVerify(() => list.count >= 4, 3000);
            wait(100);
            const names = rows(list);
            for (const id of ["app-calc", "app-org.kde.konsole", "app-beta"])
                verify(names.indexOf(id) >= 0, id + " in " + names.join(","));
            compare(LayoutCheck.check(dialog.contentItem).join("\n"), "");
            shot("split-app-picker", dialog.contentItem);
        }

        function test_search_filters() {
            start("disconnected");
            mouseClick(find("addApps"));
            const dialog = picker("appPickerLoader");
            const list = inside(dialog, "appList");
            tryVerify(() => list.count >= 4, 3000);
            const search = inside(dialog, "appSearch");
            search.forceActiveFocus();
            for (const c of "kon")
                keyClick(c);
            tryVerify(() => list.count === 1, 3000);
            tryVerify(() => rows(list).indexOf("app-org.kde.konsole") >= 0, 2000);
        }

        function test_apply_sends_one_full_list() {
            start("disconnected");
            mouseClick(find("addApps"));
            const dialog = picker("appPickerLoader");
            const list = inside(dialog, "appList");
            tryVerify(() => list.count >= 4, 3000);
            wait(100);
            const before = sent().length;
            for (const id of ["app-calc", "app-org.kde.konsole"]) {
                tryVerify(() => Tree.find(list.contentItem, id) !== null, 2000);
                mouseClick(Tree.find(list.contentItem, id));
            }
            compare(sent().length, before, "nothing is sent while choosing");
            mouseClick(inside(dialog, "appPickerApply"));
            tryVerify(() => Daemon.settings.SplitExcludeApps.length === 2, 5000);
            compare(sent().length, before + 1);
            verify(/SplitExcludeApps/.test(sent()[before]) && /calc/.test(sent()[before]) && /org\.kde\.konsole/.test(sent()[before]), sent()[before]);
            tryVerify(() => !dialog.opened, 3000);
            tryVerify(() => rows(find("splitAppList")).length === 2, 3000);
        }

        function test_cancel_sends_nothing() {
            start("disconnected");
            mouseClick(find("addApps"));
            const dialog = picker("appPickerLoader");
            const list = inside(dialog, "appList");
            tryVerify(() => list.count >= 4, 3000);
            const before = sent().length;
            tryVerify(() => Tree.find(list.contentItem, "app-calc") !== null, 2000);
            mouseClick(Tree.find(list.contentItem, "app-calc"));
            mouseClick(inside(dialog, "appPickerCancel"));
            tryVerify(() => !dialog.opened, 3000);
            compare(sent().length, before);
            compare(Daemon.settings.SplitExcludeApps.length, 0);
        }

        function test_ip_picker_validates() {
            start("disconnected");
            mouseClick(find("addAddresses"));
            const dialog = picker("ipPickerLoader");
            const field = Tree.find(dialog.contentItem, "addField");
            const add = Tree.find(dialog.contentItem, "addButton");
            verify(field);
            verify(add);
            field.forceActiveFocus();
            for (const c of "nonsense")
                keyClick(c);
            verify(!add.enabled);
            field.clear();
            for (const c of "10.0.0.0/8")
                keyClick(c);
            tryVerify(() => add.enabled, 1000);
            const before = sent().length;
            mouseClick(add);
            compare(sent().length, before, "adding only edits the draft");
            mouseClick(inside(dialog, "ipPickerApply"));
            tryVerify(() => Daemon.settings.SplitExcludeIps.length === 1, 5000);
            compare(Daemon.settings.SplitExcludeIps[0], "10.0.0.0/8");
            tryVerify(() => !dialog.opened, 3000);
        }

        function test_remove_app() {
            start("disconnected");
            setSettings({SplitExcludeApps: ["calc", "beta"]});
            tryVerify(() => rows(find("splitAppList")).length === 2, 3000);
            const list = find("splitAppList");
            const remove = Tree.find(list.contentItem, "remove");
            verify(remove);
            verify(remove.Accessible.name.indexOf("Remove ") === 0);
            mouseClick(remove);
            tryVerify(() => Daemon.settings.SplitExcludeApps.length === 1, 5000);
        }

        function test_include_mode_has_its_own_lists() {
            start("disconnected");
            setSettings({SplitTunneling: "include", SplitIncludeApps: ["beta"], SplitExcludeApps: ["calc"],
                         SplitIncludeIps: [], SplitExcludeIps: ["10.1.0.0/16"]});
            tryVerify(() => find("splitModeChoices") !== null && find("splitMode-include").checked, 3000);
            tryVerify(() => rows(find("splitAppList")).length === 1, 3000);
            compare(Tree.find(find("splitAppList").contentItem, "entryName").text, "beta");
            compare(find("splitAddresses").visible, true);
            verify(!find("splitAddressList").visible, "the exclude address is not shown in include mode");
            setSettings({SplitTunneling: "exclude"});
            tryVerify(() => find("splitMode-exclude").checked, 3000);
            tryVerify(() => Tree.find(find("splitAppList").contentItem, "entryName").text === "Calculator", 3000);
        }

        function test_switch_and_mode_send_their_key() {
            start("disconnected");
            const toggle = Tree.find(find("splitTunnelingSwitch"), "toggle");
            verify(!toggle.checked);
            mouseClick(toggle);
            tryVerify(() => Daemon.settings.SplitTunneling === "exclude", 5000);
            mouseClick(find("splitMode-include"));
            tryVerify(() => Daemon.settings.SplitTunneling === "include", 5000);
        }

        // The open confirmation of a split change, or null.
        function confirmation() {
            // The section's and the control's: the walk of Tree.find, through popups.
            const walk = item => {
                if (!item)
                    return null;
                if (item.objectName === "splitConfirm" && item.opened)
                    return item;
                for (const list of [item.children, item.data, item.contentData]) {
                    for (let i = 0; list && i < list.length; ++i) {
                        const found = walk(list[i]);
                        if (found)
                            return found;
                    }
                }
                return null;
            };
            return walk(frame.item);
        }

        function calls() {
            return sent().length;
        }

        // Connected, the picker words the warning by direction: adding to
        // Exclude moves an app out of the VPN, removing moves it in.
        function test_apply_while_connected_warns() {
            start("connected");
            setSettings({SplitTunneling: "exclude", SplitExcludeApps: ["calc"]});
            tryVerify(() => rows(find("splitAppList")).length === 1, 3000);
            mouseClick(find("addApps"));
            const dialog = picker("appPickerLoader");
            const warnIn = inside(dialog, "appPickerWarningIn");
            const warnOut = inside(dialog, "appPickerWarningOut");
            verify(warnIn);
            verify(warnOut);
            verify(!warnIn.visible && !warnOut.visible, "nothing changed yet");
            tryVerify(() => inside(dialog, "app-beta") !== null, 3000);
            mouseClick(inside(dialog, "app-beta"));
            tryVerify(() => warnOut.visible, 1000);
            compare(warnOut.text, "The open connections of apps that move out of the VPN may stop working.");
            verify(!warnIn.visible);
            mouseClick(inside(dialog, "app-calc"));
            tryVerify(() => warnIn.visible, 1000);
            compare(warnIn.text, "Apps that move into the VPN lose their open connections.");
            mouseClick(inside(dialog, "appPickerCancel"));
            tryVerify(() => !dialog.opened, 2000);
        }

        function test_ip_picker_warns_about_addresses() {
            start("connected");
            setSettings({SplitTunneling: "include"});
            tryVerify(() => find("splitMode-include").checked, 3000);
            mouseClick(find("addAddresses"));
            const dialog = picker("ipPickerLoader");
            const warning = inside(dialog, "ipPickerWarning");
            verify(warning);
            verify(!warning.visible);
            const field = Tree.find(dialog.contentItem, "addField");
            field.forceActiveFocus();
            for (const c of "10.0.0.0/8")
                keyClick(c);
            mouseClick(Tree.find(dialog.contentItem, "addButton"));
            tryVerify(() => warning.visible, 1000);
            compare(warning.text, "Open connections to addresses that move into or out of the VPN may stop working.");
            compare(inside(dialog, "appPickerWarning"), null);
            mouseClick(inside(dialog, "ipPickerCancel"));
            tryVerify(() => !dialog.opened, 2000);
        }

        function test_remove_while_connected_asks_first() {
            start("connected");
            setSettings({SplitTunneling: "exclude", SplitExcludeApps: ["calc", "beta"]});
            tryVerify(() => rows(find("splitAppList")).length === 2, 3000);
            const before = calls();
            mouseClick(Tree.find(find("splitAppList").contentItem, "remove"));
            tryVerify(() => confirmation() !== null, 2000);
            const dialog = confirmation();
            const text = Tree.find(dialog.contentItem, "splitConfirmText").text;
            verify(/^.+ will use the VPN again\. Its open connections will be closed\.$/.test(text), text);
            verify(Tree.find(dialog.contentItem, "splitConfirmCancel").highlighted);
            compare(calls(), before, "nothing sent before the answer");
            mouseClick(Tree.find(dialog.contentItem, "splitConfirmCancel"));
            tryVerify(() => !dialog.opened, 2000);
            compare(calls(), before);
            compare(Daemon.settings.SplitExcludeApps.length, 2);
            mouseClick(Tree.find(find("splitAppList").contentItem, "remove"));
            tryVerify(() => confirmation() !== null, 2000);
            mouseClick(Tree.find(confirmation().contentItem, "splitConfirmApply"));
            tryVerify(() => Daemon.settings.SplitExcludeApps.length === 1, 5000);
            compare(calls(), before + 1);
            // An address in Include mode: it leaves the VPN.
            setSettings({SplitTunneling: "include", SplitIncludeIps: ["10.0.0.0/8"]});
            tryVerify(() => find("splitAddressList").visible, 3000);
            mouseClick(Tree.find(find("splitAddressList").contentItem, "remove"));
            tryVerify(() => confirmation() !== null, 2000);
            compare(Tree.find(confirmation().contentItem, "splitConfirmText").text,
                    "Traffic to 10.0.0.0/8 will no longer use the VPN. Open connections to it may stop working.");
            mouseClick(Tree.find(confirmation().contentItem, "splitConfirmCancel"));
        }

        function test_switch_off_and_mode_while_connected_ask_first() {
            start("connected");
            setSettings({SplitTunneling: "exclude"});
            const toggle = Tree.find(find("splitTunnelingSwitch"), "toggle");
            tryVerify(() => toggle.checked, 3000);
            const before = calls();
            mouseClick(toggle);
            tryVerify(() => confirmation() !== null, 2000);
            compare(Tree.find(confirmation().contentItem, "splitConfirmText").text,
                    "Every app and address will use the VPN. The apps now outside the VPN lose their open connections.");
            compare(Tree.find(confirmation().contentItem, "splitConfirmApply").text, "Turn off and close connections");
            mouseClick(Tree.find(confirmation().contentItem, "splitConfirmCancel"));
            tryVerify(() => confirmation() === null, 2000);
            verify(toggle.checked, "the saved value stays");
            compare(calls(), before);
            mouseClick(find("splitMode-include"));
            tryVerify(() => confirmation() !== null, 2000);
            verify(Tree.find(confirmation().contentItem, "splitConfirmText").text.indexOf("Only the listed apps and addresses will use the VPN.") === 0);
            verify(find("splitMode-exclude").checked);
            mouseClick(Tree.find(confirmation().contentItem, "splitConfirmApply"));
            tryVerify(() => Daemon.settings.SplitTunneling === "include", 5000);
            compare(calls(), before + 1);
        }

        // A reset or a kill switch call runs: the lists and the pickers'
        // Apply wait.
        function test_lists_and_pickers_wait_for_reset_and_kill_switch() {
            start("disconnected");
            setSettings({SplitTunneling: "exclude", SplitExcludeApps: ["calc"]});
            tryVerify(() => rows(find("splitAppList")).length === 1, 3000);
            const remove = Tree.find(find("splitAppList").contentItem, "remove");
            verify(remove.enabled);
            verify(find("addApps").enabled);
            mouseClick(find("addAddresses"));
            const ips = picker("ipPickerLoader");
            const apply = inside(ips, "ipPickerApply");
            verify(apply.enabled);
            FakeControl.delay("ResetSettings", 2500);
            Daemon.resetSettings();
            tryVerify(() => !apply.enabled, 1000);
            verify(!remove.enabled);
            verify(!find("addApps").enabled);
            compare(inside(ips, "ipPickerStatus").text, "Waiting for the defaults to be restored…");
            tryVerify(() => apply.enabled, 6000);
            mouseClick(inside(ips, "ipPickerCancel"));
            tryVerify(() => !ips.opened, 2000);
            // The kill switch "Off", waiting for a password.
            Daemon.setSettings({KillSwitch: "standard"});
            tryVerify(() => Daemon.settings.KillSwitch === "standard" && Daemon.busy.length === 0, 5000);
            mouseClick(find("addApps"));
            const apps = picker("appPickerLoader");
            const appsApply = inside(apps, "appPickerApply");
            verify(appsApply.enabled);
            FakeControl.delay("DisableKillSwitch", 2500);
            Daemon.disableKillSwitch();
            tryVerify(() => !appsApply.enabled, 1000);
            verify(!Tree.find(find("splitTunnelingSwitch"), "toggle").enabled);
            tryVerify(() => appsApply.enabled, 6000);
            mouseClick(inside(apps, "appPickerCancel"));
        }

        // Minor 9: at most 100 addresses, as the daemon keeps.
        function test_ip_picker_stops_at_the_daemon_limit() {
            start("disconnected");
            const ips = [];
            for (let i = 0; i < 100; ++i)
                ips.push("10.%1.0.0/16".arg(i));
            setSettings({SplitExcludeIps: ips});
            tryVerify(() => Daemon.settings.SplitExcludeIps.length === 100, 3000);
            // Below the long list, out of the view: clicked as a keyboard would.
            find("addAddresses").clicked();
            const dialog = picker("ipPickerLoader");
            const note = inside(dialog, "ipPickerLimit");
            verify(note);
            verify(note.visible);
            compare(note.text, "The list is full: it holds at most 100 addresses.");
            const field = Tree.find(dialog.contentItem, "addField");
            field.forceActiveFocus();
            for (const c of "10.200.0.0/16")
                keyClick(c);
            verify(!Tree.find(dialog.contentItem, "addButton").enabled);
            inside(dialog, "ipPickerCancel").clicked();
            tryVerify(() => !dialog.opened, 2000);
        }

        function test_refused_list_keeps_the_choice_open() {
            start("disconnected");
            mouseClick(find("addAddresses"));
            const dialog = picker("ipPickerLoader");
            const field = Tree.find(dialog.contentItem, "addField");
            field.forceActiveFocus();
            for (const c of "10.0.0.0/8")
                keyClick(c);
            mouseClick(Tree.find(dialog.contentItem, "addButton"));
            FakeControl.failNext("SetSettings", "InvalidArguments", "address refused <b>x</b>");
            mouseClick(inside(dialog, "ipPickerApply"));
            tryVerify(() => inside(dialog, "ipPickerStatus").text === "address refused <b>x</b>", 5000);
            verify(dialog.opened);
            compare(Daemon.settings.SplitExcludeIps.length, 0);
            // Opened again, the picker does not show the old refusal.
            mouseClick(inside(dialog, "ipPickerCancel"));
            tryVerify(() => !dialog.opened, 2000);
            mouseClick(find("addAddresses"));
            tryVerify(() => dialog.opened, 2000);
            compare(inside(dialog, "ipPickerStatus").visible, false);
            mouseClick(inside(dialog, "ipPickerCancel"));
        }

        function test_long_lists_scroll_inside() {
            start("disconnected");
            const apps = [];
            for (let i = 0; i < 60; ++i)
                apps.push("some.very.long.application.name.number.%1.with.a.long.tail".arg(i));
            const ips = [];
            for (let i = 0; i < 50; ++i)
                ips.push("10.%1.0.0/16".arg(i));
            setSettings({SplitExcludeApps: apps, SplitExcludeIps: ips});
            tryVerify(() => find("splitAppList") !== null && find("splitAppList").count === 60, 3000);
            wait(200);
            const list = find("splitAppList");
            verify(list.height < 300, "the list is bounded: " + list.height);
            verify(find("splitAddressList").height < 300);
            compare(LayoutCheck.check(frame.item).join("\n"), "");
            shot("split-long-lists");
        }
    }
}
