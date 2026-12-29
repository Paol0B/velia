import QtQuick
import QtTest
import "../../qml/logic/HeaderState.js" as HeaderState

Item {
    width: 100
    height: 100

    TestCase {
        name: "HeaderState"

        function check(h, key, title, subtitle, tone, gradient, button) {
            compare(h.key, key);
            compare(h.title, title);
            compare(h.subtitle, subtitle);
            compare(h.tone, tone);
            compare(h.gradient, gradient);
            compare(h.button, button);
        }

        function test_disconnected() {
            check(HeaderState.header("disconnected", false, "off"), "unprotected", "Unprotected",
                  "Encrypt your online activity by connecting to VPN.", "danger", "unprotected", "connect");
        }

        function test_kill_switch() {
            check(HeaderState.header("disconnected", true, "advanced"), "kill-switch",
                  "Advanced kill switch activated", "Connect to VPN to restore your internet connection.",
                  "warning", "warning", "connect");
            check(HeaderState.header("disconnected", true, "standard"), "kill-switch",
                  "Kill switch activated", "Connect to VPN to restore your internet connection.",
                  "warning", "warning", "connect");
        }

        function test_connecting() {
            check(HeaderState.header("connecting", false, "off"), "connecting", "Connecting",
                  "Protecting your digital identity...", "normal", "connecting", "cancel");
        }

        function test_reconnecting() {
            const h = HeaderState.header("reconnecting", false, "off");
            check(h, "reconnecting", "Reconnecting", "", "warning", "connecting", "cancel");
            compare(h.subtitleKey, "next-attempt");
            compare(HeaderState.reconnectSubtitle(7), "Next attempt in 7 s");
            compare(HeaderState.reconnectSubtitle(0), "Trying again now");
            compare(HeaderState.reconnectSubtitle(-3), "Trying again now");
        }

        function test_connected() {
            check(HeaderState.header("connected", false, "off"), "connected", "Protected", "",
                  "protected", "protected", "disconnect");
        }

        function test_disconnecting() {
            check(HeaderState.header("disconnecting", false, "off"), "disconnecting", "Disconnecting", "",
                  "normal", "connecting", "none");
        }

        readonly property string blocked: "Your internet connection is blocked until the VPN is back."

        function test_kill_switch_notes() {
            for (const mode of ["standard", "advanced"]) {
                const connecting = HeaderState.header("connecting", true, mode);
                compare(connecting.note, blocked);
                check(connecting, "connecting", "Connecting", "Protecting your digital identity...", "normal", "connecting", "cancel");
                const reconnecting = HeaderState.header("reconnecting", true, mode);
                compare(reconnecting.note, blocked);
                check(reconnecting, "reconnecting", "Reconnecting", "", "warning", "connecting", "cancel");
                compare(reconnecting.subtitleKey, "next-attempt");
                compare(HeaderState.header("disconnecting", true, mode).title, "Disconnecting");
                compare(HeaderState.header("disconnecting", true, mode).note, "");
                check(HeaderState.header("whatever", true, mode), "unknown", "Unprotected", "", "danger", "unprotected", "none");
                compare(HeaderState.header("connected", true, mode).note, "");
            }
            compare(HeaderState.header("connecting", false, "off").note, "");
            compare(HeaderState.header("reconnecting", false, "off").note, "");
            compare(HeaderState.header("connected", false, "off").subtitleKey, "session");
            compare(HeaderState.header("disconnected", false, "off").subtitleKey, "");
        }

        function test_other() {
            check(HeaderState.header("whatever", false, "off"), "unknown", "Unprotected", "",
                  "danger", "unprotected", "none");
        }
    }
}
