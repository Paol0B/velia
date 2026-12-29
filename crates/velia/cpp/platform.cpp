#include "velia/cpp/platform.h"

#include <KAboutData>
#include <KCountry>
#include <KLocalizedQmlContext>
#include <KLocalizedString>
#include <QtCore/QUrl>
#include <QtGui/QClipboard>
#include <QtGui/QGuiApplication>
#include <QtGui/QIcon>
#include <QtQuick/QQuickWindow>
#include <QtWidgets/QApplication>

#include <cstdio>
#include <ctime>
#include <memory>
#include <string>
#include <vector>

namespace
{
// QApplication keeps a reference to argc and the argv pointers.
std::vector<std::string> arguments;
std::vector<char *> argumentPointers;
int argumentCount = 0;
std::unique_ptr<QApplication> application;
}

void velia_create_application(const rust::Vec<rust::String> &args)
{
    for (const rust::String &arg : args) {
        arguments.emplace_back(arg.data(), arg.size());
    }
    for (std::string &arg : arguments) {
        argumentPointers.push_back(arg.data());
    }
    argumentPointers.push_back(nullptr);
    argumentCount = static_cast<int>(arguments.size());
    application = std::make_unique<QApplication>(argumentCount, argumentPointers.data());
}

int velia_exec_application()
{
    return application ? QApplication::exec() : 1;
}

int velia_run_captcha_window(const rust::Vec<rust::String> &args)
{
    for (const rust::String &arg : args) {
        arguments.emplace_back(arg.data(), arg.size());
    }
    for (std::string &arg : arguments) {
        argumentPointers.push_back(arg.data());
    }
    argumentPointers.push_back(nullptr);
    argumentCount = static_cast<int>(arguments.size());
    if (argumentCount < 3) {
        return 2;
    }
    // QtWebEngine, loaded as a QML plugin, needs this before the application.
    QCoreApplication::setAttribute(Qt::AA_ShareOpenGLContexts);
    QGuiApplication window(argumentCount, argumentPointers.data());
    QQmlApplicationEngine engine;
    engine.load(QUrl::fromLocalFile(QString::fromStdString(arguments[2])));
    if (engine.rootObjects().isEmpty()) {
        return 1;
    }
    return QGuiApplication::exec();
}

void velia_set_about_data()
{
    KAboutData about(QStringLiteral("velia"),
                     QStringLiteral("Velia"),
                     QStringLiteral(VELIA_VERSION),
                     i18n("Unofficial client for Proton VPN"),
                     KAboutLicense::GPL_V3);
    about.setOtherText(i18n("Velia is an unofficial client and is not affiliated with Proton AG."));
    about.setDesktopFileName(QStringLiteral("io.github.paol0b.Velia"));
    about.setHomepage(QStringLiteral("https://github.com/Paol0B/velia"));
    about.setBugAddress(QByteArrayLiteral("https://github.com/Paol0B/velia/issues/new"));
    about.addAuthor(QStringLiteral("The Velia contributors"));
    KAboutData::setApplicationData(about);
}

void velia_platform_init(QQmlApplicationEngine &engine, const QString &localeDir)
{
    KLocalizedString::setApplicationDomain("velia");
    if (!localeDir.isEmpty()) {
        KLocalizedString::addDomainLocaleDir("velia", localeDir);
    }
    KLocalization::setupLocalizedContext(&engine);

    velia_set_about_data();
    QGuiApplication::setWindowIcon(QIcon::fromTheme(QStringLiteral("io.github.paol0b.Velia")));
}

void velia_trace_first_frame(QQmlApplicationEngine &engine, std::uint64_t startNs)
{
    for (QObject *root : engine.rootObjects()) {
        auto *window = qobject_cast<QQuickWindow *>(root);
        if (!window) {
            continue;
        }
        QObject::connect(
            window,
            &QQuickWindow::frameSwapped,
            window,
            [startNs]() {
                timespec now{};
                clock_gettime(CLOCK_BOOTTIME, &now);
                const std::uint64_t nowNs = static_cast<std::uint64_t>(now.tv_sec) * 1000000000ULL + static_cast<std::uint64_t>(now.tv_nsec);
                std::fprintf(stderr, "velia: first frame after %llu ms\n", static_cast<unsigned long long>((nowNs - startNs) / 1000000ULL));
            },
            Qt::SingleShotConnection);
        return;
    }
}

QString velia_about_field(const QString &name)
{
    const KAboutData about = KAboutData::applicationData();
    if (name == QLatin1StringView("displayName")) {
        return about.displayName();
    }
    if (name == QLatin1StringView("version")) {
        return about.version();
    }
    if (name == QLatin1StringView("shortDescription")) {
        return about.shortDescription();
    }
    if (name == QLatin1StringView("otherText")) {
        return about.otherText();
    }
    if (name == QLatin1StringView("homepage")) {
        return about.homepage();
    }
    if (name == QLatin1StringView("bugAddress")) {
        return about.bugAddress();
    }
    if (name == QLatin1StringView("authors")) {
        QStringList names;
        const QList<KAboutPerson> authors = about.authors();
        for (const KAboutPerson &author : authors) {
            names.append(author.name());
        }
        return names.join(QLatin1Char('\n'));
    }
    if (name == QLatin1StringView("license")) {
        const QList<KAboutLicense> licenses = about.licenses();
        return licenses.isEmpty() ? QString() : licenses.first().name(KAboutLicense::ShortName);
    }
    return QString();
}

QString velia_country_name(const QString &alpha2)
{
    const KCountry country = KCountry::fromAlpha2(alpha2);
    return country.isValid() ? country.name() : alpha2;
}

void velia_copy_text(const QString &text)
{
    if (QClipboard *clipboard = QGuiApplication::clipboard()) {
        clipboard->setText(text);
    }
}
