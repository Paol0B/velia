import QtQuick
import QtTest
import "../../qml/logic/Format.js" as Format

Item {
    width: 100
    height: 100

    TestCase {
        name: "Format"

        function test_duration() {
            compare(Format.duration(0), "00:00:00");
            compare(Format.duration(3723), "01:02:03");
            compare(Format.duration(90061), "25:01:01");
            compare(Format.duration(-5), "00:00:00");
        }

        function test_data_size() {
            compare(Format.dataSize(0), Qt.locale().formattedDataSize(0));
            compare(Format.dataSize(1536), Qt.locale().formattedDataSize(1536));
            compare(Format.speed(1536), Qt.locale().formattedDataSize(1536) + "/s");
        }

        function test_load_level() {
            compare(Format.loadLevel(0), "low");
            compare(Format.loadLevel(75), "low");
            compare(Format.loadLevel(76), "medium");
            compare(Format.loadLevel(90), "medium");
            compare(Format.loadLevel(91), "high");
            compare(Format.loadLevel(100), "high");
        }
    }
}
