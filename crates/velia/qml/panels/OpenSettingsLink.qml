import QtQuick
import QtQuick.Controls as Controls
import org.kde.ki18n
import Velia

// The "Open settings" row at the bottom of a quick panel.
Controls.Button {
    objectName: "openSettings"
    flat: true
    icon.name: "configure"
    text: KI18n.i18n("Open settings")
    Accessible.name: text
}
