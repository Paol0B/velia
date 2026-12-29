pragma ComponentBehavior: Bound
import QtQuick
import org.kde.kirigami as Kirigami
import Velia

// The main window. It shows `AppView`, remembers its size when it closes, and
// opens the compact window on `velia --compact` and on the tray's request.
// Closing the window ends the app; the VPN does not change.
Kirigami.ApplicationWindow {
    id: root

    title: "Velia"
    minimumWidth: 566
    minimumHeight: 609
    width: 1016
    height: 659
    visible: !AppController.compactRequested

    // The compact window while it exists.
    readonly property var compactWindow: compactLoader.item

    pageStack.globalToolBar.style: Kirigami.ApplicationHeaderStyle.None
    pageStack.initialPage: Kirigami.Page {
        padding: 0
        globalToolBarStyle: Kirigami.ApplicationHeaderStyle.None

        AppView {
            anchors.fill: parent
        }
    }

    function showMain(): void {
        compactLoader.active = false;
        root.show();
        root.raise();
        root.requestActivate();
    }

    function showCompact(): void {
        compactLoader.active = true;
        const compact = compactLoader.item as CompactWindow;
        if (compact) {
            compact.show();
            compact.raise();
            compact.requestActivate();
        }
    }

    // The size of the last session; the sidebar's own state is saved by the page.
    Component.onCompleted: {
        const saved = AppController.windowState;
        if (saved.width > 0 && saved.height > 0) {
            root.width = Math.max(root.minimumWidth, saved.width);
            root.height = Math.max(root.minimumHeight, saved.height);
        }
        if (AppController.compactRequested)
            showCompact();
    }

    onClosing: AppController.saveWindowState({width: root.width, height: root.height})

    // App1 from the tray: Activate shows a window, Quit ends the app.
    Connections {
        target: AppController

        function onActivateRequested(mode: string): void {
            if (mode === "compact")
                root.showCompact();
            else
                root.showMain();
        }

        function onQuitRequested(): void {
            Qt.quit();
        }
    }

    Loader {
        id: compactLoader

        active: false
        sourceComponent: CompactWindow {
            visible: true
            onOpenMainRequested: root.showMain()
            onClosing: Qt.callLater(() => compactLoader.active = false)
        }
    }
}
