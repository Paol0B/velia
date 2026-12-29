import QtQuick
import QtQuick.Controls as Controls
import QtTest
import "LayoutCheck.js" as LayoutCheck

// TestCase is not visible: the checked items go under this Item.
Item {
    id: root

    width: 400
    height: 300

    TestCase {
        name: "LayoutCheck"
        when: windowShown

        Component {
            id: cleanLayout

            Item {
                objectName: "clean"
                anchors.fill: parent

                Column {
                    spacing: 8

                    Controls.Label {
                        objectName: "title"
                        text: "Velia"
                    }

                    Controls.Label {
                        objectName: "elided"
                        property bool elideAllowed: true
                        width: 30
                        elide: Text.ElideRight
                        text: "a text far longer than thirty pixels"
                    }

                    Controls.Button {
                        objectName: "connect"
                        text: "Connect"
                        Accessible.name: "Connect"
                    }

                    Controls.Button {
                        objectName: "disconnect"
                        text: "Disconnect"
                        Accessible.name: "Disconnect"
                    }
                }

                // Covers the whole page, like a click catcher behind a popup.
                Controls.Button {
                    objectName: "ignored"
                    property bool layoutCheckIgnore: true
                    anchors.fill: parent
                    text: "Ignored"
                    Accessible.name: "Ignored"
                    opacity: 0.1
                }

                Timer {
                    interval: 1000
                    running: false
                }

                Controls.Button {
                    objectName: "hidden"
                    visible: false
                    x: -500
                }
            }
        }

        Component {
            id: truncatedLabel

            Item {
                anchors.fill: parent

                Controls.Label {
                    objectName: "cut"
                    width: 30
                    text: "a text far longer than thirty pixels"
                    elide: Text.ElideRight
                }
            }
        }

        Component {
            id: overlappingButtons

            Item {
                anchors.fill: parent

                Controls.Button {
                    objectName: "first"
                    text: "First"
                    Accessible.name: "First"
                }

                Controls.Button {
                    objectName: "second"
                    x: 10
                    y: 5
                    text: "Second"
                    Accessible.name: "Second"
                }
            }
        }

        // A row scrolled out of a clipping list (or kept below its edge by the cache)
        // is not on screen: it is not outside the window, and a row cut at the edge of
        // the list only counts for what is left. The same button in an
        // item that does not clip is outside.
        Component {
            id: scrolledOutRows

            Item {
                anchors.fill: parent

                Item {
                    objectName: "clipping"
                    width: 200
                    height: 100
                    clip: true

                    Controls.Button {
                        objectName: "row-below"
                        y: 500
                        text: "Below"
                        Accessible.name: "Below"
                    }

                    // Cut at the edge of the list: what is left does not touch the neighbour.
                    Controls.Button {
                        objectName: "row-at-the-edge"
                        y: 80
                        height: 40
                        text: "Edge"
                        Accessible.name: "Edge"
                    }
                }

                Controls.Button {
                    objectName: "neighbour"
                    y: 100
                    text: "Neighbour"
                    Accessible.name: "Neighbour"
                }

                Item {
                    objectName: "not-clipping"
                    x: 200
                    width: 200
                    height: 100

                    Controls.Button {
                        objectName: "button-below"
                        y: 500
                        text: "Below"
                        Accessible.name: "Below"
                    }
                }
            }
        }

        // A button under a disabled container (a page under a modal sheet) cannot be
        // activated: it does not overlap the sheet. A disabled button on its own does.
        Component {
            id: coveredByModalSheet

            Item {
                anchors.fill: parent

                Item {
                    objectName: "page"
                    anchors.fill: parent
                    enabled: false

                    Controls.Button {
                        objectName: "under"
                        text: "Under"
                        Accessible.name: "Under"
                    }
                }

                Controls.Button {
                    objectName: "sheet"
                    x: 10
                    y: 5
                    text: "Sheet"
                    Accessible.name: "Sheet"
                }
            }
        }

        Component {
            id: disabledButtonOverlaps

            Item {
                anchors.fill: parent

                Controls.Button {
                    objectName: "first"
                    enabled: false
                    text: "First"
                    Accessible.name: "First"
                }

                Controls.Button {
                    objectName: "second"
                    x: 10
                    y: 5
                    text: "Second"
                    Accessible.name: "Second"
                }
            }
        }

        Component {
            id: buttonOutside

            Item {
                anchors.fill: parent

                Controls.Button {
                    objectName: "away"
                    x: 380
                    text: "Away"
                    Accessible.name: "Away"
                }
            }
        }

        Component {
            id: unnamedButton

            Item {
                anchors.fill: parent

                Controls.Button {
                    objectName: "mute"
                    icon.name: "go-next"
                }
            }
        }

        Component {
            id: runningTimer

            Item {
                anchors.fill: parent

                Timer {
                    objectName: "tick"
                    interval: 1000
                    repeat: true
                    running: true
                }

                Rectangle {
                    id: spinner

                    objectName: "spinner"
                    width: 10
                    height: 10
                }

                RotationAnimation {
                    objectName: "spin"
                    target: spinner
                    from: 0
                    to: 360
                    loops: Animation.Infinite
                    running: true
                }
            }
        }

        // The forms of a timer or an endless animation that are not in the
        // `resources` of a visible item: the C++ helper finds them.
        Component {
            id: valueSourceAnimation

            Item {
                anchors.fill: parent

                Rectangle {
                    width: 10
                    height: 10

                    NumberAnimation on opacity {
                        objectName: "pulse"
                        from: 0
                        to: 1
                        loops: Animation.Infinite
                    }
                }
            }
        }

        Component {
            id: behaviorAnimation

            Item {
                anchors.fill: parent

                Rectangle {
                    width: 10
                    height: 10
                    Component.onCompleted: x = 50

                    Behavior on x {
                        NumberAnimation {
                            objectName: "slide"
                            duration: 1000
                            loops: Animation.Infinite
                        }
                    }
                }
            }
        }

        Component {
            id: transitionAnimation

            Item {
                id: switcher

                anchors.fill: parent
                states: State {
                    name: "on"
                }
                transitions: Transition {
                    NumberAnimation {
                        objectName: "fade"
                        target: switcher
                        property: "opacity"
                        from: 0
                        to: 1
                        duration: 1000
                        loops: Animation.Infinite
                    }
                }
                Component.onCompleted: state = "on"
            }
        }

        Component {
            id: hiddenTimer

            Item {
                anchors.fill: parent

                Item {
                    visible: false

                    Timer {
                        objectName: "hiddenTick"
                        interval: 1000
                        repeat: true
                        running: true
                    }
                }
            }
        }

        Component {
            id: popupTimer

            Item {
                anchors.fill: parent

                Controls.Popup {
                    Timer {
                        objectName: "popupTick"
                        interval: 1000
                        repeat: true
                        running: true
                    }
                }
            }
        }

        Component {
            id: objectTimer

            Item {
                anchors.fill: parent

                QtObject {
                    property Timer tick: Timer {
                        objectName: "objectTick"
                        interval: 1000
                        repeat: true
                        running: true
                    }
                }
            }
        }

        function violations(component, options) {
            const item = createTemporaryObject(component, root);
            verify(item);
            waitForRendering(item);
            return LayoutCheck.check(item, options);
        }

        function startsWith(list, prefix) {
            return list.filter(v => v.indexOf(prefix) === 0);
        }

        function test_clean_layout_has_no_violation() {
            compare(violations(cleanLayout, {timers: true}), []);
        }

        function test_truncated_label() {
            const found = violations(truncatedLabel);
            compare(found.length, 1, found.join("\n"));
            verify(found[0].indexOf("truncated: ") === 0, found[0]);
            verify(found[0].indexOf("cut") > 0, found[0]);
        }

        function test_overlapping_buttons() {
            const found = violations(overlappingButtons);
            compare(found.length, 1, found.join("\n"));
            verify(found[0].indexOf("overlap: ") === 0, found[0]);
            verify(found[0].indexOf("first") > 0 && found[0].indexOf("second") > 0, found[0]);
        }

        function test_control_under_a_disabled_container_does_not_overlap() {
            compare(violations(coveredByModalSheet), []);
            const found = violations(disabledButtonOverlaps);
            compare(found.length, 1, found.join("\n"));
            verify(found[0].indexOf("overlap: ") === 0, found[0]);
        }

        function test_button_outside() {
            const found = violations(buttonOutside);
            compare(found.length, 1, found.join("\n"));
            verify(found[0].indexOf("outside: ") === 0, found[0]);
            verify(found[0].indexOf("away") > 0, found[0]);
        }

        function test_row_clipped_away_is_not_outside() {
            const found = violations(scrolledOutRows);
            compare(found.length, 1, found.join("\n"));
            verify(found[0].indexOf("button-below") > 0, found[0]);
        }

        function test_unnamed_button() {
            const found = violations(unnamedButton);
            compare(found.length, 1, found.join("\n"));
            verify(found[0].indexOf("unnamed: ") === 0, found[0]);
            verify(found[0].indexOf("mute") > 0, found[0]);
        }

        function test_running_timer_and_animation() {
            compare(violations(runningTimer), []);
            const found = violations(runningTimer, {timers: true});
            compare(startsWith(found, "timer: ").length, 1, found.join("\n"));
            compare(startsWith(found, "animation: ").length, 1, found.join("\n"));
            compare(found.length, 2, found.join("\n"));
        }

        function only(component, kind, name) {
            const found = violations(component, {timers: true});
            compare(found.length, 1, found.join("\n"));
            verify(found[0].indexOf(kind + ": ") === 0, found[0]);
            verify(found[0].indexOf(name) > 0, found[0]);
        }

        function test_value_source_animation() {
            only(valueSourceAnimation, "animation", "pulse");
        }

        function test_behavior_animation() {
            only(behaviorAnimation, "animation", "slide");
        }

        function test_transition_animation() {
            only(transitionAnimation, "animation", "fade");
        }

        function test_timer_in_hidden_item() {
            only(hiddenTimer, "timer", "hiddenTick");
        }

        function test_timer_in_popup() {
            only(popupTimer, "timer", "popupTick");
        }

        function test_timer_in_plain_object() {
            only(objectTimer, "timer", "objectTick");
        }
    }
}
