import QtQuick
import QtQuick.Controls as Controls
import QtTest
import Velia
import "Tree.js" as Tree

// The feature controls: they show what they are given and only ask.
Item {
    id: root

    width: 600
    height: 600

    Component {
        id: secretComponent

        SecretField {
            width: 300
            label: "Password"
        }
    }

    Component {
        id: statusComponent

        StatusLine {
            width: 300
        }
    }

    Component {
        id: toggleComponent

        ToggleRow {
            width: 400
            title: "Allow LAN connections"
            description: "Reach printers and other devices of the local network"
        }
    }

    Component {
        id: choiceComponent

        ChoiceGroup {
            width: 400
            title: "Kill switch"
            current: "off"
            model: [{value: "off", text: "Off"}, {value: "standard", text: "Standard"},
                {value: "advanced", text: "Advanced"}]
        }
    }

    Component {
        id: listComponent

        EditableList {
            width: 400
            placeholder: "10.0.0.0/8"
            fieldName: "Network"
            validator: value => Validate.cidr(value)
        }
    }

    TestCase {
        name: "Components5"
        when: windowShown

        function spy(target, signal) {
            const s = createTemporaryQmlObject("import QtTest; SignalSpy {}", root);
            s.target = target;
            s.signalName = signal;
            return s;
        }

        function type(text) {
            for (let i = 0; i < text.length; ++i)
                keyClick(text[i]);
        }

        function test_secret_field_take_clears() {
            const field = createTemporaryObject(secretComponent, root);
            field.forceActiveFocus();
            type("s3cret");
            compare(field.text, "s3cret");
            compare(field.echoMode, TextInput.Password);
            verify((field.inputMethodHints & Qt.ImhSensitiveData) !== 0);
            const button = Tree.find(field, "showPasswordButton");
            verify(button);
            compare(button.Accessible.name, "Show password");
            mouseClick(button);
            verify(field.showing);
            compare(field.echoMode, TextInput.Normal);
            compare(field.take(), "s3cret");
            compare(field.text, "");
            verify(!field.showing);
            compare(field.take(), "");
        }

        function test_show_password_resets_when_hidden() {
            const field = createTemporaryObject(secretComponent, root);
            mouseClick(Tree.find(field, "showPasswordButton"));
            verify(field.showing);
            field.visible = false;
            verify(!field.showing);
            field.visible = true;
            compare(field.echoMode, TextInput.Password);
        }

        function test_status_line_texts_and_roles_data() {
            return [
                {tag: "in-effect", status: "in-effect", reason: "", text: "", role: Accessible.StaticText},
                {tag: "applying", status: "applying", reason: "", text: "Applying…", role: Accessible.StaticText},
                {tag: "pending", status: "pending", reason: "", text: "Reconnect to apply.", role: Accessible.StaticText},
                {tag: "not-in-effect", status: "not-in-effect", reason: "not-authorized",
                 text: "Saved, but not in effect: the change was not authorized", role: Accessible.AlertMessage},
                {tag: "helper-missing", status: "not-in-effect", reason: "helper-missing",
                 text: "Saved, but not in effect: the Velia system service is not installed or not running", role: Accessible.AlertMessage},
                {tag: "helper-failed", status: "not-in-effect", reason: "helper-failed",
                 text: "Saved, but not in effect: the Velia system service failed", role: Accessible.AlertMessage},
                {tag: "not-applied", status: "not-in-effect", reason: "not-applied",
                 text: "Saved, but not in effect: the system service is not holding it", role: Accessible.AlertMessage},
                {tag: "locked", status: "locked", reason: "", text: "Requires a paid plan", role: Accessible.StaticText}
            ];
        }

        function test_status_line_texts_and_roles(data) {
            const line = createTemporaryObject(statusComponent, root, {status: data.status, reason: data.reason});
            compare(line.text, data.text);
            compare(line.visible, data.text !== "");
            compare(line.Accessible.role, data.role);
            compare(line.Accessible.name, data.text);
            compare(line.textFormat, Text.PlainText);
            // The daemon's message takes the reason's place, as plain text.
            if (data.status === "not-in-effect") {
                line.message = "<b>refused</b>";
                compare(line.text, "Saved, but not in effect: <b>refused</b>");
            }
        }

        function test_toggle_does_not_flip_by_itself() {
            const row = createTemporaryObject(toggleComponent, root, {checked: false});
            const toggle = Tree.find(row, "toggle");
            verify(toggle);
            compare(toggle.Accessible.name, "Allow LAN connections");
            const asked = spy(row, "toggled");
            mouseClick(toggle);
            compare(asked.count, 1);
            compare(asked.signalArguments[0][0], true);
            verify(!toggle.checked);
            row.checked = true;
            verify(toggle.checked);
            row.busy = true;
            verify(!toggle.enabled);
            mouseClick(toggle);
            compare(asked.count, 1);
            verify(Tree.find(row, "busy").running);
            row.busy = false;
            verify(!Tree.find(row, "busy").running);
        }

        function test_choice_group_keys() {
            const group = createTemporaryObject(choiceComponent, root);
            const off = Tree.find(group, "choice-off");
            const standard = Tree.find(group, "choice-standard");
            verify(off && standard);
            verify(off.checked);
            const chosen = spy(group, "chosen");
            off.forceActiveFocus();
            keyClick(Qt.Key_Down);
            verify(standard.activeFocus);
            compare(chosen.count, 0);
            keyClick(Qt.Key_Space);
            compare(chosen.count, 1);
            compare(chosen.signalArguments[0][0], "standard");
            // The choice waits for the daemon.
            verify(off.checked);
            verify(!standard.checked);
            keyClick(Qt.Key_Up);
            verify(off.activeFocus);
            group.current = "standard";
            verify(standard.checked && !off.checked);
            group.busyValue = "advanced";
            verify(!standard.enabled);
            mouseClick(Tree.find(group, "choice-off"));
            compare(chosen.count, 1);
        }

        function test_editable_list_validates() {
            const list = createTemporaryObject(listComponent, root, {model: ["192.168.0.0/16"]});
            const field = Tree.find(list, "addField");
            const add = Tree.find(list, "addButton");
            verify(field && add);
            const added = spy(list, "added");
            const removed = spy(list, "removed");
            field.forceActiveFocus();
            type("10.0.0.1");
            verify(!add.enabled);
            field.clear();
            type("192.168.0.0/16");
            verify(!add.enabled, "already in the list");
            field.clear();
            type("10.0.0.0/8");
            verify(add.enabled);
            mouseClick(add);
            compare(added.count, 1);
            compare(added.signalArguments[0][0], "10.0.0.0/8");
            compare(field.text, "");
            // The list shows its model only.
            compare(list.model.length, 1);
            const remove = Tree.find(list, "remove");
            verify(remove);
            compare(remove.Accessible.name, "Remove 192.168.0.0/16");
            mouseClick(remove);
            compare(removed.signalArguments[0][0], "192.168.0.0/16");
        }
    }
}
