pragma ComponentBehavior: Bound
import QtQuick
import org.kde.kirigami as Kirigami

// One of the app's own monochrome icons (assets/icons), painted in `color`.
Kirigami.Icon {
    id: root

    // The file name of the icon without ".svg".
    property string name

    implicitWidth: Kirigami.Units.iconSizes.small
    implicitHeight: Kirigami.Units.iconSizes.small
    source: root.name === "" ? "" : "qrc:/velia/icons/" + root.name + ".svg"
    isMask: true
    color: Kirigami.Theme.textColor
    Accessible.ignored: true
}
