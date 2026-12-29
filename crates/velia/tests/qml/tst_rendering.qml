import QtQuick
import QtTest
import org.kde.kirigami as Kirigami

// The test windows render as the app does: OpenGL (Mesa's llvmpipe on the
// private Xvfb), so the shader that tints a Kirigami.Icon mask draws.
Rectangle {
    id: root

    width: 120
    height: 60
    color: "#202020"

    Kirigami.Icon {
        id: icon

        x: 10
        y: 10
        width: 40
        height: 40
        source: "qrc:/velia/icons/bolt.svg"
        isMask: true
        color: "#ff3030"
    }

    TestCase {
        name: "Rendering"
        when: windowShown

        function test_opengl() {
            waitForRendering(root);
            compare(root.GraphicsInfo.api, GraphicsInfo.OpenGL);
        }

        function test_mask_icon_is_tinted() {
            waitForRendering(root);
            const image = grabImage(icon);
            let red = 0;
            let black = 0;
            for (let x = 0; x < image.width; ++x) {
                for (let y = 0; y < image.height; ++y) {
                    const c = image.pixel(x, y);
                    if (c.r > 0.8 && c.g < 0.4 && c.b < 0.4)
                        ++red;
                    else if (c.r < 0.05 && c.g < 0.05 && c.b < 0.05)
                        ++black;
                }
            }
            verify(red > 20, "tinted pixels: " + red);
            compare(black, 0);
        }
    }
}
