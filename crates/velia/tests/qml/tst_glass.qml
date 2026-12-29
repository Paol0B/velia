import QtQuick
import QtQuick.Controls as Controls
import org.kde.kirigami as Kirigami
import QtTest
import Velia

TestCase {
    id: root

    name: "Glass"
    when: windowShown
    width: 300
    height: 200

    Component {
        id: panelComponent

        GlassPanel {
            width: 200
            height: 100

            Controls.Label {
                objectName: "label"
                text: "Hello"
            }
        }
    }

    Component {
        id: contentComponent

        GlassPanel {
            width: 400
            height: 200

            Column {
                width: parent.width

                NoticeBanner {
                    width: parent.width
                    tone: "warning"
                    text: "A notice"
                }

                ConnectionRowDelegate {
                    width: parent.width
                    kind: "server"
                    depth: 1
                    code: "DE"
                    entryCode: ""
                    title: "DE#53"
                    subtitle: ""
                    load: 40
                    features: 0
                    locked: true
                    maintenance: false
                    expanded: false
                    current: false
                    pinned: false
                }
            }
        }
    }

    // Under the light theme of the desktop (the default of the harness) the notices and the rows inside the glass keep the glass tokens.
    function test_texts_inside_follow_the_glass_in_the_light_theme() {
        verify(!Theme.dark, "the harness runs the light theme");
        const panel = createTemporaryObject(contentComponent, root);
        verify(panel);
        const text = findChild(panel, "text");
        verify(text);
        compare(text.color, Theme.glassText);
        const lock = findChild(panel, "lock-icon");
        verify(lock);
        compare(lock.color, Qt.alpha(Theme.glassText, 0.7));
        compare(panel.Kirigami.Theme.focusColor, Theme.stateSelected);
    }

    function test_tokens() {
        compare(Theme.stateProtected, "#3dd68c");
        verify(Math.abs(Theme.glassFill.a - 0.62) < 0.01);
        compare(Theme.mainBackground, "#0e1016");
    }

    function test_font() {
        compare(Theme.fontFamily, "Manrope");
    }

    Component {
        id: lightComponent

        Item {
            width: 300
            height: 200

            Kirigami.Theme.inherit: false
            Kirigami.Theme.colorSet: Kirigami.Theme.Window
            Kirigami.Theme.backgroundColor: "white"
            Kirigami.Theme.textColor: "black"

            GlassPanel {
                width: 200
                height: 100

                Controls.Label {
                    objectName: "label"
                    text: "Hello"
                }
            }
        }
    }

    Component {
        id: sourceComponent

        Item {
            property alias panel: sourcePanel

            width: 300
            height: 200

            GlassPanel {
                id: sourcePanel

                x: 10
                y: 20
                width: 100
                height: 50
                source: parent
            }
        }
    }

    function test_light_theme_inside() {
        const host = createTemporaryObject(lightComponent, root);
        verify(host);
        verify(host.Kirigami.Theme.textColor.hslLightness < 0.1);
        const label = findChild(host, "label");
        verify(label);
        compare(label.color, Theme.glassText);
    }

    // A TestCase is not visible, and its children inherit that.
    function init() {
        root.visible = true;
    }

    function cleanup() {
        root.visible = false;
    }

    function test_blur_follows_source() {
        const panel = createTemporaryObject(panelComponent, root);
        const blur = findChild(panel, "blur");
        verify(blur);
        verify(panel.visible);
        compare(blur.visible, false);
        const host = createTemporaryObject(sourceComponent, root);
        const p = host.panel;
        const behind = findChild(p, "behind");
        const sourceBlur = findChild(p, "blur");
        compare(sourceBlur.visible, true);
        tryCompare(behind.sourceRect, "x", 10);
        compare(behind.sourceRect.y, 20);
        p.x = 60;
        p.y = 70;
        tryCompare(behind.sourceRect, "x", 60);
        compare(behind.sourceRect.y, 70);
        host.x = 5;
        p.width = 80;
        tryCompare(behind.sourceRect, "width", 80);
        p.source = null;
        compare(sourceBlur.visible, false);
    }

    function test_without_source_has_no_blur() {
        const panel = createTemporaryObject(panelComponent, root);
        compare(panel.source, null);
        compare(panel.radius, 20);
        verify(panel.visible);
        compare(findChild(panel, "blur").visible, false);
    }
}
