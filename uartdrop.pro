QT       += core gui widgets serialport

TARGET = uartdrop
TEMPLATE = app

CONFIG += c++17

DEFINES += QT_DEPRECATED_WARNINGS

INCLUDEPATH += $$PWD/src

SOURCES += \
    src/main.cpp \
    src/cli.cpp \
    src/protocol.cpp \
    src/serial_io.cpp \
    src/transfer.cpp \
    src/mainwindow.cpp

HEADERS += \
    src/cli.h \
    src/protocol.h \
    src/serial_io.h \
    src/transfer.h \
    src/mainwindow.h

FORMS += \
    src/mainwindow.ui

win32 {
    # Embed asInvoker + PerMonitorV2 DPI manifest (no UAC elevation prompt)
    CONFIG -= embed_manifest_exe
    RC_FILE += app.rc
}
