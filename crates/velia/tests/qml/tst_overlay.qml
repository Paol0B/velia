pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import QtTest
import Velia
import "LayoutCheck.js" as LayoutCheck

// OverlayDialog and QuickPanel: focus in, Tab inside, Esc for the top one
// only, focus back, names and roles.
Item {
    id: root

    width: 800
    height: 600

    Controls.Button {
        id: opener

        objectName: "opener"
        x: 20
        y: 20
        text: "Open"
        Accessible.name: text
    }

    Controls.Button {
        id: barButton

        objectName: "barButton"
        x: root.width - width - 20
        y: 100
        text: "Bar"
        Accessible.name: text
    }

    Component {
        id: dialogComponent

        OverlayDialog {
            title: "A dialog with a long title that has to wrap on more than one line at narrow widths"
            returnFocusTo: opener

            Controls.Label {
                Layout.fillWidth: true
                text: "Body"
                wrapMode: Text.Wrap
            }

            Controls.TextField {
                objectName: "firstField"
                Accessible.name: "First"
            }

            buttons: [
                Controls.Button {
                    objectName: "okButton"
                    text: "OK"
                    Accessible.name: text
                },
                Controls.Button {
                    objectName: "cancelButton"
                    text: "Cancel"
                    Accessible.name: text
                }
            ]
        }
    }

    Component {
        id: panelComponent

        QuickPanel {
            anchorItem: barButton
            title: "Kill switch"

            Controls.Switch {
                objectName: "panelSwitch"
                text: "On"
                Accessible.name: text
            }
        }
    }

    TestCase {
        name: "Overlay"
        when: windowShown

        function find(item, name) {
            if (!item)
                return null;
            if (item.objectName === name)
                return item;
            const kids = item.children === undefined ? [] : item.children;
            for (let i = 0; i < kids.length; ++i) {
                const found = find(kids[i], name);
                if (found)
                    return found;
            }
            return null;
        }

        function openDialog() {
            const dialog = createTemporaryObject(dialogComponent, root);
            verify(dialog);
            opener.forceActiveFocus();
            dialog.open();
            tryCompare(dialog, "opened", true, 2000);
            return dialog;
        }

        function test_focus_enters_and_returns() {
            const dialog = openDialog();
            const field = find(dialog.contentItem, "firstField");
            verify(field);
            tryVerify(() => field.activeFocus, 2000);
            keyClick(Qt.Key_Escape);
            tryCompare(dialog, "visible", false, 2000);
            tryVerify(() => opener.activeFocus, 2000);
        }

        function test_tab_stays_inside() {
            const dialog = openDialog();
            tryVerify(() => find(dialog.contentItem, "firstField").activeFocus, 2000);
            for (let i = 0; i < 8; ++i) {
                keyClick(Qt.Key_Tab);
                verify(!opener.activeFocus && !barButton.activeFocus, "focus left the dialog at Tab " + i);
            }
            dialog.close();
        }

        function test_esc_closes_only_the_top() {
            const lower = openDialog();
            const upper = createTemporaryObject(dialogComponent, root);
            upper.returnFocusTo = find(lower.contentItem, "okButton");
            upper.open();
            tryCompare(upper, "opened", true, 2000);
            keyClick(Qt.Key_Escape);
            tryCompare(upper, "visible", false, 2000);
            verify(lower.visible);
            tryVerify(() => find(lower.contentItem, "okButton").activeFocus, 2000);
            keyClick(Qt.Key_Escape);
            tryCompare(lower, "visible", false, 2000);
            tryVerify(() => opener.activeFocus, 2000);
        }

        function test_dialog_role_and_names() {
            const dialog = openDialog();
            compare(dialog.contentItem.Accessible.role, Accessible.Dialog);
            compare(dialog.contentItem.Accessible.name, dialog.title);
            const bad = LayoutCheck.check(dialog.contentItem).filter(v => v.startsWith("unnamed"));
            compare(bad.join("\n"), "");
            compare(LayoutCheck.check(dialog.contentItem, {timers: true}).filter(v => v.startsWith("timer") || v.startsWith("animation")).join("\n"), "");
            dialog.close();
        }

        function test_quick_panel_focus() {
            const panel = createTemporaryObject(panelComponent, root);
            verify(panel);
            barButton.forceActiveFocus();
            panel.open();
            tryCompare(panel, "opened", true, 2000);
            compare(panel.width, 320);
            // Left of its button, inside the window.
            const at = panel.contentItem.mapToItem(root, 0, 0);
            verify(at.x + panel.contentItem.width <= barButton.x, at.x);
            verify(at.x >= 0);
            const toggle = find(panel.contentItem, "panelSwitch");
            tryVerify(() => toggle.activeFocus, 2000);
            compare(panel.contentItem.Accessible.role, Accessible.Dialog);
            keyClick(Qt.Key_Escape);
            tryCompare(panel, "visible", false, 2000);
            tryVerify(() => barButton.activeFocus, 2000);
            // A click outside closes it too, and the focus still goes back.
            panel.open();
            tryCompare(panel, "opened", true, 2000);
            mouseClick(root, 400, 500);
            tryCompare(panel, "visible", false, 2000);
            tryVerify(() => barButton.activeFocus, 2000);
        }
    }
}
