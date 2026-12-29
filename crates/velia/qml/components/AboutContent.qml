import QtQuick
import QtQuick.Controls as Controls
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.kde.ki18n
import Velia

// What "About Velia" says, from the KAboutData of the app: name, version,
// description, license, the site, the address for reports, the authors and
// the sentence that says the app is not affiliated with Proton AG. Used by
// the About page and by the About section of the settings.
ColumnLayout {
    id: root

    objectName: "aboutContent"
    spacing: Theme.space2

    // A link: its name in the link color, underlined under the mouse; the address in the tooltip.
    component LinkButton: Controls.AbstractButton {
        id: link

        required property string address
        property real limit: 0

        Layout.alignment: Qt.AlignHCenter
        Layout.maximumWidth: limit
        visible: address !== ""
        padding: Theme.space1
        Accessible.role: Accessible.Link
        Accessible.name: text
        Controls.ToolTip.visible: hovered
        Controls.ToolTip.text: address
        Controls.ToolTip.delay: Kirigami.Units.toolTipDelay
        HoverHandler {
            cursorShape: Qt.PointingHandCursor
        }
        contentItem: Controls.Label {
            text: link.text
            textFormat: Text.PlainText
            elide: Text.ElideRight
            color: Kirigami.Theme.linkColor
            font.underline: link.hovered || link.visualFocus
        }
        onClicked: Qt.openUrlExternally(address)
    }

    Kirigami.Icon {
        Layout.alignment: Qt.AlignHCenter
        Layout.topMargin: Theme.space6
        Layout.preferredWidth: Kirigami.Units.iconSizes.enormous
        Layout.preferredHeight: Kirigami.Units.iconSizes.enormous
        source: "qrc:/velia/app/io.github.paol0b.Velia.svg"
        Accessible.ignored: true
    }

    Kirigami.Heading {
        Layout.fillWidth: true
        Layout.topMargin: Theme.space2
        horizontalAlignment: Text.AlignHCenter
        level: 1
        type: Kirigami.Heading.Type.Primary
        text: AppInfo.about("displayName")
        textFormat: Text.PlainText
        wrapMode: Text.Wrap
    }

    Controls.Label {
        Layout.fillWidth: true
        horizontalAlignment: Text.AlignHCenter
        text: KI18n.i18n("Version %1", AppInfo.about("version"))
        textFormat: Text.PlainText
        color: Theme.textWeak
    }

    Controls.Label {
        Layout.fillWidth: true
        Layout.topMargin: Theme.space3
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.Wrap
        text: AppInfo.about("shortDescription")
        textFormat: Text.PlainText
        font.pixelSize: Theme.fontBodyMedium
    }

    Controls.Label {
        Layout.fillWidth: true
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.Wrap
        visible: text !== ""
        text: AppInfo.about("license") === "" ? "" : KI18n.i18n("License: %1", AppInfo.about("license"))
        textFormat: Text.PlainText
        color: Theme.textWeak
    }

    LinkButton {
        objectName: "aboutSite"
        limit: root.width
        text: KI18n.i18n("Source code")
        address: AppInfo.about("homepage")
        Accessible.description: KI18n.i18n("Opens the website of Velia in the browser")
    }

    LinkButton {
        objectName: "aboutReports"
        limit: root.width
        text: KI18n.i18n("Report a problem")
        address: AppInfo.about("bugAddress")
        Accessible.description: KI18n.i18n("Opens the page where problems are reported, in the browser")
    }

    Controls.Label {
        objectName: "aboutAuthors"
        Layout.fillWidth: true
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.Wrap
        visible: text !== ""
        text: AppInfo.about("authors") === "" ? "" : KI18n.i18n("Authors: %1", AppInfo.about("authors").split("\n").join(", "))
        textFormat: Text.PlainText
        color: Theme.textWeak
    }

    Controls.Label {
        objectName: "disclaimer"
        Layout.fillWidth: true
        Layout.topMargin: Theme.space4
        Layout.bottomMargin: Theme.space6
        horizontalAlignment: Text.AlignHCenter
        wrapMode: Text.Wrap
        text: AppInfo.about("otherText")
        textFormat: Text.PlainText
        color: Theme.textWeak
    }
}
