pragma ComponentBehavior: Bound
import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Shapes
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia
import "../logic/Format.js" as Format

// The last 60 seconds of traffic: download (green) and upload (red) as two
// lines. `history` is a list of points, x the download and y the upload in
// bytes per second, oldest first.
Item {
    id: root

    property var history: []

    readonly property int samples: 60
    readonly property real peak: {
        let top = 1024;
        for (let i = 0; i < history.length; ++i)
            top = Math.max(top, history[i].x, history[i].y);
        return top;
    }
    readonly property bool empty: history.length < 2

    // The plot: inside the frame, under the peak label.
    readonly property real plotTop: Theme.fontCaption + Theme.space3
    readonly property real inset: Theme.space2

    function line(key: string): var {
        const w = plot.width;
        const h = plot.height - 2;
        const step = w / (samples - 1);
        const first = samples - history.length;
        const points = [];
        for (let i = 0; i < history.length; ++i)
            points.push(Qt.point((first + i) * step, 1 + h - history[i][key] / peak * h));
        return points;
    }

    function area(key: string): var {
        const points = line(key);
        if (points.length === 0)
            return points;
        points.unshift(Qt.point(points[0].x, plot.height));
        points.push(Qt.point(points[points.length - 1].x, plot.height));
        return points;
    }

    implicitWidth: Kirigami.Units.gridUnit * 16
    implicitHeight: Kirigami.Units.gridUnit * 6
    Accessible.role: Accessible.Chart
    Accessible.name: KI18n.i18n("Speed over the last minute")
    Accessible.description: empty ? KI18n.i18n("No data yet")
        : KI18n.i18n("Download %1, upload %2", Format.speed(history[history.length - 1].x), Format.speed(history[history.length - 1].y))

    Rectangle {
        anchors.fill: parent
        radius: Theme.radius
        color: "transparent"
        border.width: 1
        border.color: Theme.borderWeak
    }

    Shape {
        id: plot

        anchors.fill: parent
        anchors.leftMargin: root.inset
        anchors.rightMargin: root.inset
        anchors.topMargin: root.plotTop
        anchors.bottomMargin: root.inset
        visible: !root.empty
        preferredRendererType: Shape.CurveRenderer

        ShapePath {
            strokeWidth: 0
            fillGradient: LinearGradient {
                y1: 0
                y2: plot.height
                GradientStop {
                    position: 0
                    color: Theme.gradientDownloadSpeedChartStart
                }
                GradientStop {
                    position: 1
                    color: Theme.gradientDownloadSpeedChartEnd
                }
            }
            PathPolyline {
                path: root.area("x")
            }
        }

        ShapePath {
            strokeWidth: 0
            fillGradient: LinearGradient {
                y1: 0
                y2: plot.height
                GradientStop {
                    position: 0
                    color: Theme.gradientUploadSpeedChartStart
                }
                GradientStop {
                    position: 1
                    color: Theme.gradientUploadSpeedChartEnd
                }
            }
            PathPolyline {
                path: root.area("y")
            }
        }

        ShapePath {
            strokeWidth: 2
            strokeColor: Theme.successText
            fillColor: "transparent"
            joinStyle: ShapePath.RoundJoin
            capStyle: ShapePath.RoundCap
            PathPolyline {
                path: root.line("x")
            }
        }

        ShapePath {
            strokeWidth: 2
            strokeColor: Theme.dangerText
            fillColor: "transparent"
            joinStyle: ShapePath.RoundJoin
            capStyle: ShapePath.RoundCap
            PathPolyline {
                path: root.line("y")
            }
        }
    }

    Controls.Label {
        anchors.centerIn: parent
        visible: root.empty
        text: KI18n.i18n("No data yet")
        color: Theme.textHint
        font.pixelSize: Theme.fontBody
    }

    Controls.Label {
        anchors.left: parent.left
        anchors.top: parent.top
        anchors.margins: Theme.space2
        visible: !root.empty
        text: Format.speed(root.peak)
        color: Theme.textHint
        font.pixelSize: Theme.fontCaption
    }
}
