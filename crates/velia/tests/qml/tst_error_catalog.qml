import QtQuick
import QtTest
import "../../qml/logic/ErrorCatalog.js" as ErrorCatalog

Item {
    width: 100
    height: 100

    TestCase {
        name: "ErrorCatalog"

        function test_catalog_data() {
            return [
                {code: "no-server", kind: "error", title: "No server available", action: "retry"},
                {code: "certificate", kind: "error", title: "Could not get a VPN certificate", action: "retry"},
                {code: "certificate-expired", kind: "error", title: "The VPN certificate expired", action: "retry"},
                {code: "network-manager", kind: "error", title: "NetworkManager did not respond", action: "retry"},
                {code: "tunnel-lost", kind: "error", title: "Connection lost", action: "none"},
                {code: "api", kind: "error", title: "The VPN service answered with an error", action: "retry"},
                {code: "network", kind: "error", title: "Cannot reach the VPN service", action: "retry"},
                {code: "session-expired", kind: "error", title: "Your session expired", action: "sign-in"},
                {code: "stealth", kind: "error", title: "Stealth could not connect", action: "open-settings", section: "protocol"},
                {code: "vpn-blocked", kind: "error", title: "This network blocks VPN connections", action: "open-settings", section: "protocol"},
                {code: "max-sessions", kind: "error", title: "Device limit reached", action: "retry"},
                {code: "agent", kind: "error", title: "The server refused the connection", action: "retry"},
                {code: "port-forwarding", kind: "error", title: "Port forwarding failed", action: "open-settings", section: "port-forwarding"},
                {code: "account", kind: "error", title: "Your account was refused", action: "report"},
                {code: "helper", kind: "error", title: "The Velia system service is missing or failed", action: "report"},
                {code: "not-authorized", kind: "error", title: "Velia is not allowed to change the firewall", action: "report"},
                {code: "not-supported", kind: "error", title: "This option is not available", action: "none"},
                {code: "invalid-state", kind: "error", title: "That is not possible right now", action: "none"},
                {code: "timeout", kind: "error", title: "The Velia service took too long to answer", action: "retry"},
                {code: "no-service", kind: "error", title: "The Velia service is not running", action: "none"},
                {code: "recents", kind: "error", title: "Could not change your recents", action: "none"},
                {code: "settings", kind: "notice", title: "Your settings file was not valid", action: "open-settings", section: "general"},
                {code: "teleport", kind: "error", title: "Something went wrong", action: "report"}
            ];
        }

        function test_catalog(data) {
            const d = ErrorCatalog.describe(data.code, "daemon text");
            compare(d.kind, data.kind);
            compare(d.title, data.title);
            compare(d.action, data.action);
            compare(d.message, "daemon text");
            compare(d.section, data.section === undefined ? "" : data.section);
        }

        function test_refused_calls_map_to_codes() {
            compare(ErrorCatalog.fromCall("Connect", "NoServer"), "no-server");
            compare(ErrorCatalog.fromCall("Connect", "NotSupported"), "not-supported");
            compare(ErrorCatalog.fromCall("Reconnect", "InvalidState"), "invalid-state");
            compare(ErrorCatalog.fromCall("ChangeServer", "Network"), "network");
            compare(ErrorCatalog.fromCall("Disconnect", "Timeout"), "timeout");
            compare(ErrorCatalog.fromCall("Connect", "NoService"), "no-service");
            compare(ErrorCatalog.fromCall("Connect", "Whatever"), "unknown");
            compare(ErrorCatalog.fromCall("PinRecent", "NoService"), "recents");
            compare(ErrorCatalog.fromCall("RemoveRecent", "Internal"), "recents");
        }

        function test_message_is_kept_verbatim_or_empty() {
            compare(ErrorCatalog.describe("api", undefined).message, "");
            compare(ErrorCatalog.describe("api", "").message, "");
            compare(ErrorCatalog.describe("api", "<b>x</b>").message, "<b>x</b>");
            const empty = ErrorCatalog.describe("", "m");
            compare(empty.title, "Something went wrong");
            compare(empty.action, "report");
            compare(ErrorCatalog.describe(undefined, "m").kind, "error");
        }

        function test_action_labels() {
            compare(ErrorCatalog.actionLabel("retry"), "Try again");
            compare(ErrorCatalog.actionLabel("sign-in"), "Sign in");
            compare(ErrorCatalog.actionLabel("report"), "Report an issue");
            compare(ErrorCatalog.actionLabel("none"), "");
            compare(ErrorCatalog.actionLabel("open-settings"), "Open settings");
        }
    }
}
