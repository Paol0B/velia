import QtQuick
import QtTest
import Velia

// Renders one QML page to a PNG; driven by tools/qml/render.sh (not a test
// of the suite: the runner only collects tst_*.qml).
//   VELIA_RENDER_SOURCE    the page: a file: or qrc: URL
//   VELIA_RENDER_OUT       the PNG to write
//   VELIA_RENDER_WIDTH, VELIA_RENDER_HEIGHT   logical size (1016 x 659)
//   VELIA_RENDER_SCENARIO  a FakeControl scenario (logged-out when empty)
//   VELIA_RENDER_DELAY     ms to wait once loaded (300)
Item {
    id: root

    width: Number(FakeControl.environment("VELIA_RENDER_WIDTH")) || 1016
    height: Number(FakeControl.environment("VELIA_RENDER_HEIGHT")) || 659

    Loader {
        id: page

        anchors.fill: parent
        active: false
        source: FakeControl.environment("VELIA_RENDER_SOURCE")
    }

    TestCase {
        name: "Render"
        when: windowShown

        function test_render() {
            const scenario = FakeControl.environment("VELIA_RENDER_SCENARIO");
            if (scenario.length > 0)
                FakeControl.setScenario(scenario);
            page.active = true;
            tryCompare(page, "status", Loader.Ready, 10000);
            wait(Number(FakeControl.environment("VELIA_RENDER_DELAY")) || 300);
            waitForRendering(root);
            grabImage(root).save(FakeControl.environment("VELIA_RENDER_OUT"));
        }
    }
}
