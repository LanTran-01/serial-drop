#pragma once

#include <QStringList>

namespace uartdrop {

/// Returns true if command-line arguments request headless CLI mode (ports/send/recv/help/version).
bool isCliInvocation(int argc, char* argv[]);

/// Execute headless CLI subcommand (ports, send, recv, --help, --version).
int runCli(const QStringList& args);

} // namespace uartdrop
