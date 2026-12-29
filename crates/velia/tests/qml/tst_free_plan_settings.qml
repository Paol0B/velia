pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Window
import QtTest
import Velia
import "Tree.js" as Tree
import "LayoutCheck.js" as LayoutCheck

// The free plan: the keys it does not include are locked and say so; the
// kill switch, local network, IPv6, protocol and alternative routing work.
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

        name: "FreePlanSettings"
        when: windowShown

        readonly property var paid: ["NetShield", "VpnAccelerator", "ModerateNat", "PortForwarding", "CustomDns", "SplitTunneling",
                                     "SplitExcludeApps", "SplitExcludeIps", "SplitIncludeApps", "SplitIncludeIps", "DefaultConnection"]
        property var app: null
        property var frame: null

        function initTestCase() {
            FakeControl.setHelper("ready", 0);
            FakeControl.startDaemon("connected-free");
            tryCompare(Daemon, "present", true, 3000);
            tryCompare(Daemon, "connectionState", "connected", 3000);
            tryVerify(() => Daemon.settings.KillSwitch !== undefined && Daemon.maxTier === 0, 3000);
            Window.window.requestActivate();
            app = appComponent.createObject(root);
            tryVerify(() => Tree.shown(app, "mainPage"), 5000);
            frame = Tree.find(app, "rightFrame");
        }

        function cleanupTestCase() {
            Navigation.back();
            app.destroy();
            wait(300);
        }

        function cleanup() {
            Navigation.back();
        }

        function find(name) {
            return frame.item ? Tree.find(frame.item, name) : null;
        }

        function open(section) {
            Navigation.open("settings", section);
            tryVerify(() => find("section-" + section) !== null, 3000);
            wait(50);
        }

        function test_eleven_keys_are_locked() {
            compare(test.paid.length, 11);
            tryVerify(() => SettingsState.statuses.NetShield === "locked", 3000);
            for (const key of paid)
                compare(SettingsState.statuses[key], "locked", key);
            for (const key of ["KillSwitch", "AllowLan", "Ipv6", "Protocol", "AlternativeRouting"])
                compare(SettingsState.statuses[key], "in-effect", key);
        }

        function test_locked_controls_say_so_and_are_off() {
            const cases = [["netshield", ["netShield-0", "netShield-1", "netShield-2"], "netShieldStatus"],
                           ["vpn-accelerator", ["vpnAcceleratorSwitch"], "vpnAcceleratorSwitch"],
                           ["port-forwarding", ["portForwardingSwitch"], "portForwardingSwitch"],
                           ["split-tunneling", ["splitTunnelingSwitch", "splitMode-exclude"], "splitTunnelingSwitch"],
                           ["advanced", ["nat-moderate", "customDns"], "customDns"],
                           ["connection", ["default-fastest", "default-random"], "defaultConnection"]];
            for (const [section, controls] of cases) {
                open(section);
                for (const name of controls) {
                    const control = find(name);
                    verify(control, name);
                    const target = Tree.find(control, "addField") ?? control;
                    verify(!target.enabled, section + " " + name + " is off");
                }
                const texts = Tree.texts(find("section-" + section)).join("|");
                verify(texts.indexOf("Requires a paid plan") >= 0, section + ": " + texts);
                compare(LayoutCheck.check(find("settingsView")).join("\n"), "", section);
            }
        }

        function test_free_plan_controls_work() {
            open("kill-switch");
            verify(find("killSwitchChoices").enabled);
            open("advanced");
            for (const name of ["allowLanSwitch", "ipv6Switch", "alternativeRoutingSwitch"])
                verify(find(name).enabled, name);
            open("protocol");
            verify(find("protocol-wireguard").enabled);
            // The upsell notes show where the plan matters.
            open("netshield");
            verify(find("netShieldUpsell").visible);
        }
    }
}
