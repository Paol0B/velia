import QtQuick
import org.kde.kirigami as Kirigami
import Velia

// `velia --gallery`: every component in every state, without a daemon.
Kirigami.ApplicationWindow {
    title: "Velia components"
    minimumWidth: 566
    minimumHeight: 609
    width: 1016
    height: 659
    visible: true

    pageStack.initialPage: GalleryPage {}
}
