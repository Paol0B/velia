#include "velia/cpp/quicktest.h"
#include "velia/cpp/platform.h"

#include <KLocalizedQmlContext>
#include <KLocalizedString>
#include <QtCore/QMutex>
#include <QtCore/QSet>
#include <QtQuick/QQuickItem>
#include <QtCore/QStringList>
#include <QtQuickTest/quicktest.h>
#include <QtWidgets/QApplication>

#include <cstdio>

namespace
{
QMutex warningsLock;
QStringList warnings;
QtMessageHandler previousHandler = nullptr;
bool handlerInstalled = false;

bool isQmlWarning(const QMessageLogContext &context, const QString &message)
{
    const QLatin1StringView category(context.category ? context.category : "");
    return category == QLatin1StringView("qml") || category == QLatin1StringView("js")
        || message.contains(QLatin1StringView("qrc:")) || message.contains(QLatin1StringView("file:"));
}

void recordWarnings(QtMsgType type, const QMessageLogContext &context, const QString &message)
{
    if (type != QtDebugMsg && type != QtInfoMsg && isQmlWarning(context, message)) {
        QMutexLocker locker(&warningsLock);
        warnings.append(message);
    }
    if (previousHandler) {
        previousHandler(type, context, message);
    }
}
}

void VeliaQuickTestSetup::qmlEngineAvailable(QQmlEngine *engine)
{
    // Qt Quick Test installs its own handler when it starts logging, before
    // the first engine: this one goes on top of it and passes every message on.
    if (!handlerInstalled) {
        previousHandler = qInstallMessageHandler(recordWarnings);
        handlerInstalled = true;
    }
    KLocalization::setupLocalizedContext(engine);
    velia_set_about_data();
}

namespace
{
QString nameOf(const QObject *object)
{
    if (!object->objectName().isEmpty()) {
        return object->objectName();
    }
    QString name = QString::fromLatin1(object->metaObject()->className());
    const qsizetype cut = name.indexOf(QLatin1StringView("_QML"));
    return cut > 0 ? name.left(cut) : name;
}

QString pathOf(const QObject *object)
{
    QStringList parts;
    for (const QObject *o = object; o; o = o->parent()) {
        parts.prepend(nameOf(o));
    }
    return parts.join(QLatin1Char('/'));
}

// Every object under root: its QObject children, and the visual children
// of every item (hidden ones too), whose QObject parent may be elsewhere,
// as for the delegates of a Repeater or a ListView.
void collect(QObject *object, QSet<QObject *> &seen, QList<QObject *> &objects)
{
    if (!object || seen.contains(object)) {
        return;
    }
    seen.insert(object);
    objects.append(object);
    const QList<QObject *> children = object->children();
    for (QObject *child : children) {
        collect(child, seen, objects);
    }
    if (auto *item = qobject_cast<QQuickItem *>(object)) {
        const QList<QQuickItem *> visual = item->childItems();
        for (QQuickItem *child : visual) {
            collect(child, seen, objects);
        }
    }
}

bool endless(const QObject *animation)
{
    // Animation.Infinite is -2; an animation keeps any negative count as -1.
    return animation->inherits("QQuickAbstractAnimation") && animation->property("loops").toInt() < 0;
}
}

QStringList velia_running_at_rest(QObject *root)
{
    QStringList found;
    QSet<QObject *> seen;
    QList<QObject *> objects;
    collect(root, seen, objects);
    for (QObject *object : std::as_const(objects)) {
        if (!object->property("running").toBool()) {
            continue;
        }
        if (object->inherits("QQmlTimer")) {
            found.append(QStringLiteral("timer: ") + pathOf(object));
        } else if (object->inherits("QQuickTransition")) {
            // The animations of a running Transition do not say `running`.
            const QList<QObject *> animations = object->findChildren<QObject *>();
            for (QObject *animation : animations) {
                if (endless(animation)) {
                    found.append(QStringLiteral("animation: ") + pathOf(animation));
                }
            }
        } else if (endless(object)) {
            found.append(QStringLiteral("animation: ") + pathOf(object));
        }
    }
    return found;
}

int velia_run_quick_tests(int argc, char **argv, const QString &sourceDir)
{
    // The org.kde.desktop style draws with QStyle: it needs a QApplication.
    QApplication app(argc, argv);
    KLocalizedString::setApplicationDomain("velia");
    const QString locale = qEnvironmentVariable("VELIA_LOCALE_DIR");
    if (!locale.isEmpty()) {
        KLocalizedString::addDomainLocaleDir("velia", locale);
    }
    VeliaQuickTestSetup setup;
    const QByteArray dir = sourceDir.toLocal8Bit();
    int result = quick_test_main_with_setup(argc, argv, "velia", dir.constData(), &setup);
    if (handlerInstalled) {
        qInstallMessageHandler(previousHandler);
        handlerInstalled = false;
    }
    QMutexLocker locker(&warningsLock);
    if (!warnings.isEmpty()) {
        std::fprintf(stderr, "\nFAIL: %lld QML warning(s) during the tests:\n", static_cast<long long>(warnings.size()));
        for (const QString &warning : std::as_const(warnings)) {
            std::fprintf(stderr, "  %s\n", qPrintable(warning));
        }
        if (result == 0) {
            result = 1;
        }
    }
    return result;
}
