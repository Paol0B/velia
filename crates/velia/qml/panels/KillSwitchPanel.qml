import QtQuick
import QtQuick.Layouts
import org.kde.ki18n
import Velia

QuickPanel {
    id: root

    objectName: "killSwitchPanel"
    title: KI18n.i18n("Kill switch")

    onAboutToShow: control.forgetRefusals()

    KillSwitchControl {
        id: control

        Layout.fillWidth: true
    }

    OpenSettingsLink {
        onClicked: {
            root.close();
            Navigation.open("settings", "kill-switch");
        }
    }
}
