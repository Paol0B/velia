import QtQuick
import QtQuick.Controls as Controls
import QtCore
import QtQuick.Dialogs
import QtQuick.Layouts
import org.kde.ki18n
import Velia

// Support: the page to report a problem, and the log of the last 24 hours
// without personal data, saved where the user chooses. Nothing is sent.
ColumnLayout {
    id: root

    objectName: "section-support"
    spacing: Theme.space4

    // The last result of the export: "" until one ends.
    property string result
    property bool failed: false

    function exportTo(url: url): void {
        result = "";
        LogExport.exportTo(url);
    }

    Connections {
        target: LogExport

        function onFinished(ok: bool, message: string): void {
            root.failed = !ok;
            root.result = ok ? KI18n.i18n("Logs saved.") : KI18n.i18n("Could not save the logs: %1", message);
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        spacing: Theme.space2

        Controls.Label {
            Layout.fillWidth: true
            text: KI18n.i18n("Report an issue")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textNorm
        }

        Controls.Button {
            objectName: "reportIssue"
            text: KI18n.i18n("Report an issue")
            Accessible.name: text
            Accessible.description: KI18n.i18n("Opens the page where problems are reported, in the browser")
            onClicked: Qt.openUrlExternally(AppInfo.reportIssueUrl)
        }
    }

    ColumnLayout {
        Layout.fillWidth: true
        spacing: Theme.space2

        Controls.Label {
            Layout.fillWidth: true
            text: KI18n.i18n("Export logs")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textNorm
        }

        Controls.Label {
            Layout.fillWidth: true
            text: KI18n.i18n("Saves the log of the last 24 hours to a file. IP addresses, e-mail addresses, your account and Wi-Fi names are removed. Nothing is sent.")
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: Theme.textWeak
            font.pixelSize: Theme.fontCaption
        }

        Controls.Button {
            objectName: "exportLogs"
            enabled: !LogExport.busy
            text: KI18n.i18n("Export logs")
            Accessible.name: text
            onClicked: {
                dialogLoader.active = true;
                (dialogLoader.item as FileDialog).open();
            }
        }

        Controls.Label {
            objectName: "exportResult"
            Layout.fillWidth: true
            visible: root.result !== ""
            text: root.result
            textFormat: Text.PlainText
            wrapMode: Text.Wrap
            color: root.failed ? Theme.dangerText : Theme.textWeak
            Accessible.role: root.failed ? Accessible.AlertMessage : Accessible.StaticText
            Accessible.name: text
        }
    }

    Connections {
        target: dialogLoader.item

        function onAccepted(): void {
            root.exportTo((dialogLoader.item as FileDialog).selectedFile);
        }
    }

    // The dialog is made when first needed.
    Loader {
        id: dialogLoader

        active: false
        sourceComponent: FileDialog {
            fileMode: FileDialog.SaveFile
            nameFilters: [KI18n.i18n("Text files (*.txt)")]
            defaultSuffix: "txt"
            currentFolder: StandardPaths.writableLocation(StandardPaths.DocumentsLocation)
        }
    }
}
