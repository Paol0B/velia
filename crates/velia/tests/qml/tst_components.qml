import QtQuick
import QtQuick.Window
import QtTest
import Velia

Item {
    id: root

    width: 600
    height: 400

    readonly property string markup: '<b>x</b><img src="http://192.0.2.1/a.png">'

    Component {
        id: listComponent

        ListView {
            width: 600
            height: 300
            model: ListModel {
                ListElement { kind: "server"; depth: 2; code: "CH"; entryCode: ""; title: "<b>x</b><img src=\"http://192.0.2.1/a.png\">"; subtitle: "<i>y</i>"; load: 40; features: 0; locked: false; maintenance: false; expanded: false; current: false; pinned: false }
                ListElement { kind: "server"; depth: 2; code: "CH"; entryCode: ""; title: "CH#2"; subtitle: ""; load: 40; features: 0; locked: false; maintenance: false; expanded: false; current: false; pinned: false }
                ListElement { kind: "recent"; depth: 0; code: "CH"; entryCode: ""; title: "Switzerland"; subtitle: ""; load: 0; features: 0; locked: false; maintenance: false; expanded: false; current: false; pinned: false }
            }
            delegate: ConnectionRowDelegate {
                width: ListView.view.width
            }
        }
    }

    TestCase {
        name: "Components"
        when: windowShown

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

        function count(item) {
            let n = 1;
            for (let i = 0; i < item.children.length; ++i)
                n += count(item.children[i]);
            return n;
        }

        function header(props) {
            const h = createTemporaryObject(headerComponent, root, props);
            verify(h !== null);
            return h;
        }

        Component {
            id: headerComponent

            StatusHeader {
                width: 400
            }
        }

        function test_header_rendered_data() {
            return [
                {tag: "unprotected", state: "disconnected", title: "Unprotected", color: Theme.dangerText},
                {tag: "kill-switch", state: "disconnected", ks: true, mode: "advanced", title: "Advanced kill switch activated", color: Theme.warningText},
                {tag: "connecting", state: "connecting", title: "Connecting", color: Theme.textNorm},
                {tag: "reconnecting", state: "reconnecting", title: "Reconnecting", color: Theme.warningText},
                {tag: "connected", state: "connected", title: "Protected", color: Theme.protectedText},
                {tag: "disconnecting", state: "disconnecting", title: "Disconnecting", color: Theme.textNorm}
            ];
        }

        function test_header_rendered(data) {
            const now = Date.now() / 1000;
            const h = header({connectionState: data.state, killSwitchActive: data.ks === true,
                              killSwitchMode: data.mode ?? "off", since: now - 3723.5, nextAttempt: now + 6.5});
            const title = find(h, "title");
            compare(title.text, data.title);
            compare(title.color, data.color);
            const subtitle = find(h, "subtitle");
            if (data.state === "connected")
                compare(subtitle.text, "01:02:03");
            if (data.state === "reconnecting")
                compare(subtitle.text, "Next attempt in 7 s");
            if (data.state === "disconnected" && !data.ks)
                compare(subtitle.text, "Encrypt your online activity by connecting to VPN.");
        }

        function test_header_reconnecting_now() {
            const h = header({connectionState: "reconnecting", nextAttempt: Date.now() / 1000 - 5});
            compare(find(h, "subtitle").text, "Trying again now");
        }

        function test_header_says_the_internet_is_blocked() {
            for (const state of ["connecting", "reconnecting"]) {
                const h = header({connectionState: state, killSwitchActive: true, killSwitchMode: "standard",
                                  nextAttempt: Date.now() / 1000 + 30});
                compare(find(h, "note").text, "Your internet connection is blocked until the VPN is back.", state);
                verify(find(h, "subtitle").text.indexOf("blocked") < 0, state);
                h.showNote = false;
                compare(find(h, "note").visible, false, state);
            }
            const h = header({connectionState: "reconnecting", killSwitchActive: true, nextAttempt: Date.now() / 1000 + 30});
            verify(/Next attempt in \d+ s/.test(find(h, "subtitle").text));
            const free = header({connectionState: "connecting"});
            compare(find(free, "subtitle").text, "Protecting your digital identity...");
        }

        function test_daemon_text_is_plain() {
            const panel = createTemporaryQmlObject("import QtQuick; import Velia; ErrorPanel { width: 400 }", root);
            panel.code = "api";
            panel.message = root.markup;
            const message = find(panel, "message");
            compare(message.textFormat, Text.PlainText);
            compare(message.text, root.markup);
            compare(find(panel, "title").textFormat, Text.PlainText);
            panel.destroy();

            const banner = createTemporaryQmlObject("import QtQuick; import Velia; NoticeBanner { width: 400 }", root);
            banner.text = root.markup;
            const text = find(banner, "text");
            compare(text.textFormat, Text.PlainText);
            compare(text.text, root.markup);
            banner.destroy();

            const card = createTemporaryQmlObject("import QtQuick; import Velia; ConnectionCard { width: 500 }", root);
            card.title = root.markup;
            card.subtitle = root.markup;
            compare(find(card, "title").textFormat, Text.PlainText);
            compare(find(card, "subtitle").textFormat, Text.PlainText);
            compare(find(card, "title").text, root.markup);
            card.destroy();

            const details = createTemporaryQmlObject("import QtQuick; import Velia; DetailsPanel { width: 500 }", root);
            details.location = ({Ip: root.markup, Country: root.markup, Isp: root.markup});
            for (const name of ["your-ip", "country", "isp"]) {
                compare(find(details, name).textFormat, Text.PlainText, name);
                compare(find(details, name).text, root.markup, name);
            }
            details.destroy();
        }

        function test_row_text_is_plain() {
            const list = createTemporaryObject(listComponent, root);
            waitForRendering(list);
            const row = list.itemAtIndex(0);
            compare(find(row, "title").textFormat, Text.PlainText);
            compare(find(row, "subtitle").textFormat, Text.PlainText);
            compare(find(row, "title").text, root.markup);
            compare(find(row, "subtitle").text, "<i>y</i>");
        }

        function test_plain_row_builds_little() {
            const list = createTemporaryObject(listComponent, root);
            waitForRendering(list);
            const row = list.itemAtIndex(1);
            verify(count(row) <= 30, "a plain server row has " + count(row) + " items");
            verify(find(row, "connect-button") === null);
            row.forceActiveFocus();
            verify(find(row, "connect-button") !== null);
            verify(find(row, "connect-button").visible);
        }

        function test_actions_on_hover() {
            const list = createTemporaryObject(listComponent, root);
            waitForRendering(list);
            const row = list.itemAtIndex(1);
            verify(find(row, "connect-button") === null);
            mouseMove(row, 100, row.height / 2);
            tryVerify(() => find(row, "connect-button") !== null);
            mouseMove(root, 5, 390);
            tryVerify(() => find(row, "connect-button") === null);
        }

        function test_recent_actions_on_focus() {
            const list = createTemporaryObject(listComponent, root);
            waitForRendering(list);
            const row = list.itemAtIndex(2);
            verify(find(row, "pin-button") === null);
            row.forceActiveFocus();
            verify(find(row, "pin-button") !== null);
            verify(find(row, "remove-button") !== null);
            compare(find(row, "pin-button").Accessible.name, "Pin");
        }
    }
}
