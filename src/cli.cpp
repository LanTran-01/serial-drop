#include "cli.h"

#include <atomic>
#include <csignal>
#include <cstdio>
#include <iostream>

#include <QDir>
#include <QString>

#include "protocol.h"
#include "serial_io.h"
#include "transfer.h"

namespace uartdrop {

namespace {

std::atomic<bool> gCliCancel{false};

void handleSignal(int) {
    gCliCancel.store(true, std::memory_order_relaxed);
}

void printUsage() {
    std::cout
        << "uartdrop 0.1.0\n"
        << "Lightweight, portable point-to-point file transfer strictly over standard OS serial/COM ports\n\n"
        << "Usage:\n"
        << "  uartdrop                             Launch the Qt desktop GUI\n"
        << "  uartdrop ports                       List available OS serial/COM ports\n"
        << "  uartdrop send [OPTIONS] <FILE>       Send a file over a serial/COM port\n"
        << "  uartdrop recv [OPTIONS]              Receive a file over a serial/COM port\n\n"
        << "Send options:\n"
        << "  -p, --port <PORT>            Serial/COM port name (e.g. COM3, /dev/ttyUSB0)\n"
        << "  -b, --baud <RATE>            Baud rate (default: 921600)\n"
        << "  -c, --chunk-size <BYTES>     Chunk size 64..16384 (default: 4096)\n"
        << "  -r, --retries <COUNT>        Max retries per chunk (default: 5)\n"
        << "      --no-flow-control        Disable RTS/CTS hardware flow control\n\n"
        << "Recv options:\n"
        << "  -p, --port <PORT>            Serial/COM port name (e.g. COM3, /dev/ttyUSB0)\n"
        << "  -b, --baud <RATE>            Baud rate (default: 921600)\n"
        << "  -o, --out <DIR>              Destination directory (default: .)\n"
        << "      --no-flow-control        Disable RTS/CTS hardware flow control\n";
}

bool takeOptionValue(const QStringList& args, int& idx, QString& outValue, const char* optName) {
    if (idx + 1 >= args.size()) {
        std::cerr << "Missing value for " << optName << "\n";
        return false;
    }
    outValue = args[++idx];
    return true;
}

int runPortsCli() {
    const auto ports = listPorts();
    if (ports.empty()) {
        std::cout << "No serial/COM ports found.\n";
        return 0;
    }
    for (const auto& entry : ports) {
        std::cout << entry.label.toStdString() << "\n";
    }
    return 0;
}

int runSendCli(const QStringList& args) {
    QString portName;
    uint32_t baudRate = kDefaultBaudRate;
    uint16_t chunkSize = kDefaultChunkSize;
    uint32_t maxRetries = kDefaultMaxRetries;
    bool rtsCts = true;
    QString filePath;

    for (int i = 2; i < args.size(); ++i) {
        const QString& a = args[i];
        QString val;
        if (a == QLatin1String("-p") || a == QLatin1String("--port")) {
            if (!takeOptionValue(args, i, val, "--port")) return 1;
            portName = val;
        } else if (a == QLatin1String("-b") || a == QLatin1String("--baud")) {
            if (!takeOptionValue(args, i, val, "--baud")) return 1;
            bool ok = false;
            baudRate = val.toUInt(&ok);
            if (!ok || baudRate == 0) {
                std::cerr << "Invalid baud rate: " << val.toStdString() << "\n";
                return 1;
            }
        } else if (a == QLatin1String("-c") || a == QLatin1String("--chunk-size")) {
            if (!takeOptionValue(args, i, val, "--chunk-size")) return 1;
            bool ok = false;
            const uint32_t parsed = val.toUInt(&ok);
            if (!ok || parsed < kMinChunkSize || parsed > kMaxChunkSize) {
                std::cerr << "Invalid chunk size " << val.toStdString()
                          << ": must be between " << kMinChunkSize << " and " << kMaxChunkSize << ".\n";
                return 1;
            }
            chunkSize = static_cast<uint16_t>(parsed);
        } else if (a == QLatin1String("-r") || a == QLatin1String("--retries")) {
            if (!takeOptionValue(args, i, val, "--retries")) return 1;
            bool ok = false;
            maxRetries = val.toUInt(&ok);
            if (!ok) {
                std::cerr << "Invalid retries value: " << val.toStdString() << "\n";
                return 1;
            }
        } else if (a == QLatin1String("--no-flow-control")) {
            rtsCts = false;
        } else if (a == QLatin1String("-h") || a == QLatin1String("--help")) {
            printUsage();
            return 0;
        } else if (!a.startsWith(QLatin1Char('-')) && filePath.isEmpty()) {
            filePath = a;
        } else {
            std::cerr << "Unknown or unexpected argument: " << a.toStdString() << "\n";
            return 1;
        }
    }

    if (portName.isEmpty() || filePath.isEmpty()) {
        std::cerr << "Usage: uartdrop send --port <PORT> [OPTIONS] <FILE>\n";
        return 1;
    }

    SerialConfig serialCfg;
    serialCfg.portName = portName;
    serialCfg.baudRate = baudRate;
    serialCfg.rtsCts = rtsCts;

    SerialTransport transport;
    QString openErr;
    if (!transport.open(serialCfg, openErr)) {
        std::cerr << "Failed to open " << portName.toStdString() << ": "
                  << openErr.toStdString() << "\n";
        return 1;
    }

    TransferConfig transferCfg;
    transferCfg.chunkSize = chunkSize;
    transferCfg.maxRetries = maxRetries;

    gCliCancel.store(false, std::memory_order_relaxed);
    std::signal(SIGINT, handleSignal);

    bool printedProgress = false;
    auto onEvent = [&](const TransferEvent& ev) {
        switch (ev.kind) {
        case TransferEvent::Kind::Progress: {
            const double pct = ev.totalBytes > 0
                                   ? (static_cast<double>(ev.bytesTransferred) /
                                      static_cast<double>(ev.totalBytes)) * 100.0
                                   : 100.0;
            const double speed = ev.elapsedSecs > 0.001
                                     ? (static_cast<double>(ev.bytesTransferred) / 1024.0) /
                                           ev.elapsedSecs
                                     : 0.0;
            std::fprintf(stderr, "\rProgress: %5.1f%% (%s / %s) | %6.1f KB/s | retries: %u   ",
                         pct,
                         formatBytes(ev.bytesTransferred).toStdString().c_str(),
                         formatBytes(ev.totalBytes).toStdString().c_str(),
                         speed,
                         ev.retries);
            std::fflush(stderr);
            printedProgress = true;
            break;
        }
        case TransferEvent::Kind::Log:
            if (printedProgress) {
                std::fprintf(stderr, "\n");
                printedProgress = false;
            }
            std::cerr << ev.message.toStdString() << "\n";
            break;
        case TransferEvent::Kind::Completed:
        case TransferEvent::Kind::Cancelled:
        case TransferEvent::Kind::Failed:
            if (printedProgress) {
                std::fprintf(stderr, "\n");
                printedProgress = false;
            }
            break;
        default:
            break;
        }
    };

    TransferSummary summary;
    const TransferError err = sendFile(transport, filePath, transferCfg, onEvent, gCliCancel, summary);
    if (printedProgress) {
        std::fprintf(stderr, "\n");
    }

    if (err.ok()) {
        const double speed = summary.elapsedSecs > 0.001
                                 ? (static_cast<double>(summary.bytesTransferred) / 1024.0) /
                                       summary.elapsedSecs
                                 : 0.0;
        std::printf("OK: sent '%s' (%s) in %.2fs (%.1f KB/s, %u retries) SHA-256=%s\n",
                    summary.filename.toStdString().c_str(),
                    formatBytes(summary.bytesTransferred).toStdString().c_str(),
                    summary.elapsedSecs,
                    speed,
                    summary.retries,
                    formatSha256(summary.sha256).c_str());
        return 0;
    }

    std::cerr << "ERROR: " << err.toString().toStdString() << "\n";
    return 1;
}

int runRecvCli(const QStringList& args) {
    QString portName;
    uint32_t baudRate = kDefaultBaudRate;
    QString outDir = QStringLiteral(".");
    bool rtsCts = true;

    for (int i = 2; i < args.size(); ++i) {
        const QString& a = args[i];
        QString val;
        if (a == QLatin1String("-p") || a == QLatin1String("--port")) {
            if (!takeOptionValue(args, i, val, "--port")) return 1;
            portName = val;
        } else if (a == QLatin1String("-b") || a == QLatin1String("--baud")) {
            if (!takeOptionValue(args, i, val, "--baud")) return 1;
            bool ok = false;
            baudRate = val.toUInt(&ok);
            if (!ok || baudRate == 0) {
                std::cerr << "Invalid baud rate: " << val.toStdString() << "\n";
                return 1;
            }
        } else if (a == QLatin1String("-o") || a == QLatin1String("--out")) {
            if (!takeOptionValue(args, i, val, "--out")) return 1;
            outDir = val;
        } else if (a == QLatin1String("--no-flow-control")) {
            rtsCts = false;
        } else if (a == QLatin1String("-h") || a == QLatin1String("--help")) {
            printUsage();
            return 0;
        } else {
            std::cerr << "Unknown or unexpected argument: " << a.toStdString() << "\n";
            return 1;
        }
    }

    if (portName.isEmpty()) {
        std::cerr << "Usage: uartdrop recv --port <PORT> [OPTIONS]\n";
        return 1;
    }

    SerialConfig serialCfg;
    serialCfg.portName = portName;
    serialCfg.baudRate = baudRate;
    serialCfg.rtsCts = rtsCts;

    SerialTransport transport;
    QString openErr;
    if (!transport.open(serialCfg, openErr)) {
        std::cerr << "Failed to open " << portName.toStdString() << ": "
                  << openErr.toStdString() << "\n";
        return 1;
    }

    const TransferConfig transferCfg;
    gCliCancel.store(false, std::memory_order_relaxed);
    std::signal(SIGINT, handleSignal);

    bool printedProgress = false;
    auto onEvent = [&](const TransferEvent& ev) {
        switch (ev.kind) {
        case TransferEvent::Kind::Progress: {
            const double pct = ev.totalBytes > 0
                                   ? (static_cast<double>(ev.bytesTransferred) /
                                      static_cast<double>(ev.totalBytes)) * 100.0
                                   : 100.0;
            const double speed = ev.elapsedSecs > 0.001
                                     ? (static_cast<double>(ev.bytesTransferred) / 1024.0) /
                                           ev.elapsedSecs
                                     : 0.0;
            std::fprintf(stderr, "\rProgress: %5.1f%% (%s / %s) | %6.1f KB/s | retries: %u   ",
                         pct,
                         formatBytes(ev.bytesTransferred).toStdString().c_str(),
                         formatBytes(ev.totalBytes).toStdString().c_str(),
                         speed,
                         ev.retries);
            std::fflush(stderr);
            printedProgress = true;
            break;
        }
        case TransferEvent::Kind::Log:
            if (printedProgress) {
                std::fprintf(stderr, "\n");
                printedProgress = false;
            }
            std::cerr << ev.message.toStdString() << "\n";
            break;
        case TransferEvent::Kind::Completed:
        case TransferEvent::Kind::Cancelled:
        case TransferEvent::Kind::Failed:
            if (printedProgress) {
                std::fprintf(stderr, "\n");
                printedProgress = false;
            }
            break;
        default:
            break;
        }
    };

    TransferSummary summary;
    const TransferError err =
        receiveFile(transport, outDir, transferCfg, onEvent, gCliCancel, summary);
    if (printedProgress) {
        std::fprintf(stderr, "\n");
    }

    if (err.ok()) {
        const double speed = summary.elapsedSecs > 0.001
                                 ? (static_cast<double>(summary.bytesTransferred) / 1024.0) /
                                       summary.elapsedSecs
                                 : 0.0;
        std::printf(
            "OK: received '%s' -> '%s' (%s) in %.2fs (%.1f KB/s, %u retries) SHA-256=%s [VERIFIED]\n",
            summary.filename.toStdString().c_str(),
            QDir::toNativeSeparators(summary.path).toStdString().c_str(),
            formatBytes(summary.bytesTransferred).toStdString().c_str(),
            summary.elapsedSecs,
            speed,
            summary.retries,
            formatSha256(summary.sha256).c_str());
        return 0;
    }

    std::cerr << "ERROR: " << err.toString().toStdString() << "\n";
    return 1;
}

} // namespace

bool isCliInvocation(int argc, char* argv[]) {
    if (argc < 2) {
        return false;
    }
    const QString cmd = QString::fromLocal8Bit(argv[1]);
    return cmd == QLatin1String("ports") ||
           cmd == QLatin1String("send") ||
           cmd == QLatin1String("recv") ||
           cmd == QLatin1String("-h") ||
           cmd == QLatin1String("--help") ||
           cmd == QLatin1String("-v") ||
           cmd == QLatin1String("--version");
}

int runCli(const QStringList& args) {
    if (args.size() < 2) {
        printUsage();
        return 0;
    }

    const QString& cmd = args[1];
    if (cmd == QLatin1String("-h") || cmd == QLatin1String("--help")) {
        printUsage();
        return 0;
    }
    if (cmd == QLatin1String("-v") || cmd == QLatin1String("--version")) {
        std::cout << "uartdrop 0.1.0\n";
        return 0;
    }
    if (cmd == QLatin1String("ports")) {
        return runPortsCli();
    }
    if (cmd == QLatin1String("send")) {
        return runSendCli(args);
    }
    if (cmd == QLatin1String("recv")) {
        return runRecvCli(args);
    }

    std::cerr << "Unknown command: " << cmd.toStdString() << "\n";
    printUsage();
    return 1;
}

} // namespace uartdrop
