pragma ComponentBehavior: Bound
import QtQuick
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// "About Velia": the KAboutData of the app (name, version, description,
// license and the sentence that says the app is not affiliated with Proton
// AG). Kirigami's AboutPage and AboutItem are not used: they need the
// window's page stack, and their cards have no Accessible.name.
Kirigami.ScrollablePage {
    id: root

    objectName: "aboutPage"

    title: KI18n.i18n("About Velia")
    globalToolBarStyle: Kirigami.ApplicationHeaderStyle.None

    AboutContent {
    }
}
