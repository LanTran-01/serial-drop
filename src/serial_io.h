#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <QSerialPort>
#include <QString>

#include "protocol.h"

namespace uartdrop {

/// Standard baud rate presets shown in the UI and supported by the CLI.
constexpr std::array<uint32_t, 5> kBaudRates = {115200, 460800, 921600, 1500000, 3000000};

/// Default baud rate for transfers.
constexpr uint32_t kDefaultBaudRate = 921600;

/// Short per-read timeout so background loops check cancellation flags responsively.
constexpr int kDefaultPortReadTimeoutMs = 100;

/// Discovered OS serial/COM port entry.
struct PortEntry {
    /// OS device identifier passed to QSerialPort (e.g. "COM3", "/dev/ttyUSB0").
    QString name;
    /// Human-friendly display label for dropdowns and CLI output.
    QString label;
};

/// Configuration for opening a standard OS serial/COM port (8N1).
struct SerialConfig {
    QString portName;
    uint32_t baudRate = kDefaultBaudRate;
    bool rtsCts = true;
    int readTimeoutMs = kDefaultPortReadTimeoutMs;
};

/// Enumerate standard OS serial/COM ports via QSerialPortInfo::availablePorts().
std::vector<PortEntry> listPorts();

/// ITransport implementation backed by QSerialPort.
/// Must be constructed and used on the same thread (e.g. a dedicated transfer worker thread).
class SerialTransport final : public ITransport {
public:
    SerialTransport() = default;
    ~SerialTransport() override;

    SerialTransport(const SerialTransport&) = delete;
    SerialTransport& operator=(const SerialTransport&) = delete;

    /// Open and configure a standard OS serial/COM port (8N1, optional RTS/CTS).
    bool open(const SerialConfig& cfg, QString& errorOut);

    void close();

    int readSome(uint8_t* buf, size_t maxBytes, int timeoutMs, std::string& errorOut) override;
    bool writeAll(const uint8_t* data, size_t len, std::string& errorOut) override;
    bool flush(std::string& errorOut) override;

private:
    QSerialPort m_port;
    int m_defaultReadTimeoutMs = kDefaultPortReadTimeoutMs;
};

} // namespace uartdrop
