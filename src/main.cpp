#include <QApplication>
#include <QCoreApplication>

#ifdef Q_OS_WIN
#include <cstdio>
#include <windows.h>
#endif

#include "cli.h"
#include "mainwindow.h"

int main(int argc, char* argv[]) {
    if (uartdrop::isCliInvocation(argc, argv)) {
#ifdef Q_OS_WIN
        // Attach to parent console when running CLI subcommands from cmd/PowerShell.
        if (AttachConsole(ATTACH_PARENT_PROCESS)) {
            FILE* dummy = nullptr;
            freopen_s(&dummy, "CONOUT$", "w", stdout);
            freopen_s(&dummy, "CONOUT$", "w", stderr);
        }
#endif
        QCoreApplication app(argc, argv);
        QCoreApplication::setApplicationName(QStringLiteral("uartdrop"));
        QCoreApplication::setApplicationVersion(QStringLiteral("0.1.0"));
        return uartdrop::runCli(QCoreApplication::arguments());
    }

    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("uartdrop"));
    QApplication::setApplicationVersion(QStringLiteral("0.1.0"));

    MainWindow window;
    window.show();
    return app.exec();
}
