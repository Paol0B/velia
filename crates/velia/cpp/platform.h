// What has no Rust bridge: KDE localization and about data, country names.
#pragma once

#include <QtCore/QString>
#include <QtQml/QQmlApplicationEngine>

#include <cstdint>

#include "rust/cxx.h"

// The application object of the app: a QApplication, because the
// org.kde.desktop style draws with QStyle, as in the QML tests. `args` are
// the process arguments, the program first; they are kept for the
// lifetime of the process.
void velia_create_application(const rust::Vec<rust::String> &args);

// QApplication::exec() of the application made above.
int velia_exec_application();

// The CAPTCHA window (velia --captcha-window <qml file> -- <url file>): a
// QGuiApplication of its own that only loads the QML file, as the `qml`
// program would, with the shared OpenGL contexts QtWebEngine needs. `args`
// are the process arguments, the program first. Returns the exit code.
int velia_run_captcha_window(const rust::Vec<rust::String> &args);

// i18n() for QML with the domain "velia" (its catalogs in `localeDir` when
// not empty), the about data of the app and its window icon. Call once,
// after the application object exists.
void velia_platform_init(QQmlApplicationEngine &engine, const QString &localeDir);

// VELIA_TRACE_STARTUP: at the first frame of the first window, prints
// "velia: first frame after <n> ms" on stderr; `startNs` is the start of the
// process in nanoseconds of CLOCK_BOOTTIME.
void velia_trace_first_frame(QQmlApplicationEngine &engine, std::uint64_t startNs);

// The KAboutData of the app (the About page reads it).
void velia_set_about_data();

// One field of the KAboutData of the app: displayName, version,
// shortDescription, license (short name), otherText, homepage, bugAddress
// or authors (one name per line); empty otherwise.
QString velia_about_field(const QString &name);

// The localized name of an ISO 3166-1 alpha-2 code; the code itself when
// KCountry does not know it.
QString velia_country_name(const QString &alpha2);

// Puts `text` on the clipboard.
void velia_copy_text(const QString &text);
