pragma Singleton
import QtQuick
import org.kde.kirigami as Kirigami

QtObject {
    readonly property bool dark: Kirigami.Theme.backgroundColor.hslLightness < 0.5
    readonly property color accent: Kirigami.Theme.highlightColor
    // One line per Colors.xaml key, in the key order of the file, this exact shape (tests/theme.rs parses it):
    //   readonly property color <name>: dark ? "#RRGGBB" : "#RRGGBB"      (or "#AARRGGBB")
    // <name>: the key without the trailing "Color", first letter lower case (TextNormColor -> textNorm).
    // Accent keys (list below) are expressions on `accent` instead of literals.
    readonly property color primary: dark ? Qt.lighter(accent, 1.25) : accent
    readonly property color linkNorm: accent
    readonly property color linkHover: Qt.lighter(accent, 1.1)
    readonly property color linkActive: Qt.darker(accent, 1.1)
    readonly property color interactionNorm: accent
    readonly property color interactionNormHover: Qt.lighter(accent, 1.1)
    readonly property color interactionNormActive: Qt.darker(accent, 1.1)
    readonly property color interactionWeak: dark ? "#4A4658" : "#FFFFFF"
    readonly property color interactionWeakHover: dark ? "#5C5969" : "#ECECEC"
    readonly property color interactionWeakActive: dark ? "#6E6B79" : "#D8D8D9"
    readonly property color interactionDefaultEmpty: dark ? "#00FFFFFF" : "#000C0C14"
    readonly property color interactionDefault: dark ? "#0DFFFFFF" : "#0A0C0C14"
    readonly property color interactionDefaultHover: dark ? "#1AFFFFFF" : "#140C0C14"
    readonly property color interactionDefaultActive: dark ? "#33FFFFFF" : "#1F0C0C14"
    readonly property color interactionException: dark ? "#4A4658" : "#FFFFFF"
    readonly property color interactionExceptionHover: dark ? "#5C5969" : "#F3F2F2"
    readonly property color interactionExceptionActive: dark ? "#6E6B79" : "#EAE9E8"
    readonly property color textNorm: dark ? "#FFFFFFFF" : "#FF0C0C14"
    readonly property color textWeak: dark ? "#B3FFFFFF" : "#B30C0C14"
    readonly property color textHint: dark ? "#80FFFFFF" : "#800C0C14"
    readonly property color textDisabled: dark ? "#4DFFFFFF" : "#4D0C0C14"
    readonly property color textInvert: dark ? "#1C1B24" : "#FFFFFF"
    readonly property color textOnPrimary: dark ? "#FFFFFFFF" : "#FFFFFF"
    readonly property color backgroundNorm: dark ? "#16141C" : "#FFFFFF"
    readonly property color backgroundWeak: dark ? "#292733" : "#F5F4F2"
    readonly property color backgroundStrong: dark ? "#3F3B4C" : "#E5E4E1"
    readonly property color backgroundInvert: dark ? "#FFFFFF" : "#0C0C14"
    readonly property color borderNorm: dark ? "#33FFFFFF" : "#290C0C14"
    readonly property color borderWeak: dark ? "#1AFFFFFF" : "#140C0C14"
    readonly property color borderFocus: accent
    readonly property color borderFocusRing: Qt.rgba(accent.r, accent.g, accent.b, dark ? 0.302 : 0.2)
    readonly property color mapNorm: dark ? "#3E3A4A" : "#E5E5E6"
    readonly property color mapHighlight: dark ? "#676278" : "#BCBCC3"
    readonly property color signalDanger: dark ? "#F7607B" : "#B71432"
    readonly property color signalWarning: dark ? "#FFAD33" : "#FF9900"
    readonly property color signalSuccess: dark ? "#4BB99D" : "#1EA885"
    readonly property color backdropNorm: dark ? "#7A000000" : "#520C0C14"
    readonly property color vpnGreen: dark ? "#2CFFCC" : "#1C9C7C"
    readonly property color gradientFadingStart: dark ? "#FF16141C" : "#FFFFFFFF"
    readonly property color gradientFadingMiddle: dark ? "#F016141C" : "#F0FFFFFF"
    readonly property color gradientFadingEnd: dark ? "#0016141C" : "#00FFFFFF"
    readonly property color gradientUnprotectedStart: dark ? "#80F7607B" : "#80F7607B"
    readonly property color gradientUnprotectedEnd: dark ? "#00F7607B" : "#00F7607B"
    readonly property color gradientConnectingStart: dark ? "#80FFFFFF" : "#80FFFFFF"
    readonly property color gradientConnectingEnd: dark ? "#00FFFFFF" : "#00FFFFFF"
    readonly property color gradientProtectedStart: dark ? "#802CFFCC" : "#802CFFCC"
    readonly property color gradientProtectedEnd: dark ? "#002CFFCC" : "#002CFFCC"
    readonly property color gradientWarningStart: dark ? "#80FFAD33" : "#50FFAD33"
    readonly property color gradientWarningEnd: dark ? "#00FFAD33" : "#00FFAD33"
    readonly property color gradientConnectionLineStart: accent
    readonly property color gradientConnectionLineEnd: dark ? "#2CFFCC" : "#1C9C7C"
    readonly property color gradientDisconnectedPinStop1: dark ? "#00F7607B" : "#00B71432"
    readonly property color gradientDisconnectedPinStop2: dark ? "#80F7607B" : "#80B71432"
    readonly property color gradientDisconnectedPinStop3: dark ? "#FFF7607B" : "#FFB71432"
    readonly property color gradientConnectedPinStop1: dark ? "#004BB99D" : "#001C9C7C"
    readonly property color gradientConnectedPinStop2: dark ? "#804BB99D" : "#801C9C7C"
    readonly property color gradientConnectedPinStop3: dark ? "#FF4BB99D" : "#FF1C9C7C"
    readonly property color gradientUpsellBackgroundStart: dark ? "#FF11D8CC" : "#FF11D8CC"
    readonly property color gradientUpsellBackgroundEnd: dark ? "#006E4BFF" : "#006E4BFF"
    readonly property color gradientDownloadSpeedChartStart: dark ? "#404BB99D" : "#401EA885"
    readonly property color gradientDownloadSpeedChartEnd: dark ? "#004BB99D" : "#001EA885"
    readonly property color gradientUploadSpeedChartStart: dark ? "#40F7607B" : "#40B71432"
    readonly property color gradientUploadSpeedChartEnd: dark ? "#00F7607B" : "#00B71432"
    readonly property color backgroundNormHover: dark ? "#2E2C33" : "#ECECED"
    readonly property color backgroundNormActive: dark ? "#454349" : "#E1E1E2"
    readonly property color backgroundWeakHover: dark ? "#3F3D48" : "#E3E2E1"
    readonly property color backgroundWeakActive: dark ? "#54525C" : "#D8D7D7"
    readonly property color backgroundStrongHover: dark ? "#534F5E" : "#D4D3D1"
    readonly property color backgroundStrongActive: dark ? "#656270" : "#CAC9C8"
    readonly property color interactionWeakDangerHover: dark ? "#995B70" : "#E1C1C7"
    readonly property color interactionWeakDangerActive: dark ? "#A4667A" : "#D1B1B8"
    readonly property color danger: "#F7607B"       // fixed: gradients, and icons and borders in the dark theme
    readonly property color warning: "#FFAD33"
    readonly property color success: "#4BB99D"
    readonly property color protectedColor: "#2CFFCC"
    readonly property color dangerText: dark ? "#F7607B" : "#D20B2E"   // >= 4.5:1, also icons and borders in the light theme
    readonly property color warningText: dark ? "#FFAD33" : "#995C00"
    readonly property color successText: dark ? "#4BB99D" : "#2F7966"
    readonly property color protectedText: dark ? "#2CFFCC" : "#007358"
    // The main window's glass design: always dark, so the light value equals the dark one.
    readonly property color glassFill: dark ? "#9E181B24" : "#9E181B24"
    readonly property color glassBorder: dark ? "#14FFFFFF" : "#14FFFFFF"
    readonly property color glassHighlight: dark ? "#0FFFFFFF" : "#0FFFFFFF"
    readonly property color mainBackground: dark ? "#0E1016" : "#0E1016"
    readonly property color mapLand: dark ? "#1D212B" : "#1D212B"
    readonly property color mapBorder: dark ? "#2E3442" : "#2E3442"
    readonly property color mapPin: dark ? "#5B6478" : "#5B6478"
    readonly property color glassText: dark ? "#F1F3F7" : "#F1F3F7"
    readonly property color glassTextWeak: dark ? "#A0A7B5" : "#A0A7B5"
    readonly property color glassDanger: dark ? "#F7607B" : "#F7607B"
    readonly property color glassWarning: dark ? "#FFAD33" : "#FFAD33"
    readonly property color stateProtected: dark ? "#3DD68C" : "#3DD68C"
    // Tor's purple, light enough for the dark glass, where Tor servers show.
    readonly property color glassTor: "#B48CF2"
    readonly property color stateOnProtected: dark ? "#06281A" : "#06281A"
    readonly property color stateUnprotected: dark ? "#FF7A6B" : "#FF7A6B"
    readonly property color stateSelected: dark ? "#8C9BFF" : "#8C9BFF"
    readonly property color loadHigh: dark ? "#F2B64C" : "#F2B64C"
    // Manrope once its file is loaded, else the system font.
    readonly property string fontFamily: manrope.status === FontLoader.Ready ? manrope.name : Qt.application.font.family
    readonly property FontLoader manropeLoader: FontLoader {
        id: manrope

        source: "qrc:/velia/fonts/Manrope.ttf"
    }
    readonly property int fontTitleLarge: 40; readonly property int fontTitle: 28; readonly property int fontSubtitle: 20
    readonly property int fontBodyLarge: 18;  readonly property int fontBodyMedium: 16; readonly property int fontBody: 14
    readonly property int fontCaption: 12
    readonly property int space1: 4; readonly property int space2: 8; readonly property int space3: 12; readonly property int space4: 16
    readonly property int space6: 24; readonly property int space8: 32
    readonly property int radius: 8
    // Profile colors: the six values the XAML that instantiates ProfileColorToBrushConverter gives
    // (grep -rn ProfileColorToBrushConverter --include=*.xaml), same in both themes.
    readonly property color profileBlue: "#0E7AD2"; readonly property color profilePurple: "#C857E7"
    readonly property color profileGreen: "#4DC73D"; readonly property color profileRed: "#C93333"
    readonly property color profileOrange: "#F08C00"; readonly property color profileYellow: "#E2CC19"
    readonly property int sidebarWidth: 320; readonly property int railWidth: 56
    readonly property int statusGradientHeight: 332; readonly property int contentMaxWidth: 856; readonly property int loginWidth: 328
}
