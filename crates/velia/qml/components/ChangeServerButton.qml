pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import org.kde.ki18n
import "../logic/Format.js" as Format

// "Change server" of the free plan: waits until `changeServerAt` (Unix
// seconds), counting down as M:SS, then clicks. The timer runs only while it
// waits and the button is visible.
Controls.Button {
    id: root

    property real changeServerAt: 0

    property real now: Date.now() / 1000
    readonly property real remaining: changeServerAt - now
    readonly property bool waiting: remaining > 0

    text: waiting ? KI18n.i18n("Change server in %1", Format.countdown(remaining)) : KI18n.i18n("Change server")
    enabled: !waiting
    Accessible.name: KI18n.i18n("Change server")
    Accessible.description: waiting ? KI18n.i18n("Available in %1", Format.countdown(remaining)) : ""

    // Qt has no change signal for the clock: a second is all the countdown shows.
    Timer {
        objectName: "countdown"
        interval: 1000
        repeat: true
        running: root.waiting && root.visible
        onTriggered: root.now = Date.now() / 1000
    }

    onChangeServerAtChanged: now = Date.now() / 1000
    onVisibleChanged: if (visible) now = Date.now() / 1000
}
