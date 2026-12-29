pragma ComponentBehavior: Bound
import QtQuick
import Velia

// The colored wash behind the status header: Theme.gradient<Name>Start fading to End.
Item {
    id: root

    // "unprotected", "connecting", "protected" or "warning".
    property string gradient: "unprotected"

    readonly property color startColor: {
        switch (gradient) {
        case "connecting": return Theme.gradientConnectingStart;
        case "protected": return Theme.gradientProtectedStart;
        case "warning": return Theme.gradientWarningStart;
        default: return Theme.gradientUnprotectedStart;
        }
    }
    readonly property color endColor: {
        switch (gradient) {
        case "connecting": return Theme.gradientConnectingEnd;
        case "protected": return Theme.gradientProtectedEnd;
        case "warning": return Theme.gradientWarningEnd;
        default: return Theme.gradientUnprotectedEnd;
        }
    }

    implicitHeight: Theme.statusGradientHeight
    Accessible.ignored: true

    Rectangle {
        anchors.fill: parent

        gradient: Gradient {
            GradientStop {
                position: 0
                color: root.startColor
            }
            GradientStop {
                position: 1
                color: root.endColor
            }
        }
    }
}
