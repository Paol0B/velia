// The Qt Quick Test runner of the headless QML tests (feature qml-tests).
#pragma once

#include <QtCore/QObject>
#include <QtCore/QString>
#include <QtCore/QStringList>
#include <QtQml/QQmlEngine>

// Gives every test engine what the app's engine has: i18n() and the KDE
// localized context.
class VeliaQuickTestSetup : public QObject
{
    Q_OBJECT

public:
    using QObject::QObject;

public Q_SLOTS:
    void qmlEngineAvailable(QQmlEngine *engine);
};

// Runs the tst_*.qml files of sourceDir. A warning or error of category qml
// or js, or one naming a qrc: or file: path, fails the run: the list is
// printed at the end.
int velia_run_quick_tests(int argc, char **argv, const QString &sourceDir);

// What runs at rest under root, through the whole QObject tree (value
// sources, behaviors, transitions, popups, hidden items, plain objects):
// "timer: <path>" for every running Timer, "animation: <path>" for every
// running animation with infinite loops. The path is the chain of
// objectName (or class name) from the top object down.
QStringList velia_running_at_rest(QObject *root);
