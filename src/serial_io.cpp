#include "serial_io.h"

#include <algorithm>
#include <chrono>

#include <QSerialPortInfo>

namespace uartdrop {

std::vector<PortEntry> listPorts() {
    auto infos = QSerialPortInfo::availablePorts();
    std::sort(infos.begin(), infos.end(), [](const QSerialPortInfo& a, const QSerialPortInfo& b) {
        return a.portName() < b.portName();
    });

    std::vector<PortEntry> entries;
    entries.reserve(static_cast<size_t>(infos.size()));

    for (const QSerialPortInfo& info : infos) {
#ifdef Q_OS_WIN
        const QString devName = info.portName();
#else
        const QString devName =
            info.systemLocation().isEmpty() ? info.portName() : info.systemLocation();
#endif
        const QString mfg = info.manufacturer().trimmed();
        const QString desc = info.description().trimmed();

        QString detail;
        if (!mfg.isEmpty() && !desc.isEmpty() && !desc.contains(mfg, Qt::CaseInsensitive)) {
            detail = mfg + QLatin1Char(' ') + desc;
        } else if (!desc.isEmpty()) {
            detail = desc;
        } else if (!mfg.isEmpty()) {
            detail = mfg;
        }

        const QString label = detail.isEmpty()
                                  ? devName
                                  : QStringLiteral("%1 — %2").arg(devName, detail);

        entries.push_back(PortEntry{devName, label});
    }

    return entries;
}

SerialTransport::~SerialTransport() {
    close();
}

bool SerialTransport::open(const SerialConfig& cfg, QString& errorOut) {
    close();

    m_defaultReadTimeoutMs = cfg.readTimeoutMs > 0 ? cfg.readTimeoutMs : kDefaultPortReadTimeoutMs;

    m_port.setPortName(cfg.portName);
    if (!m_port.open(QIODevice::ReadWrite)) {
        errorOut = m_port.errorString();
        return false;
    }

    if (!m_port.setBaudRate(static_cast<qint32>(cfg.baudRate)) ||
        !m_port.setDataBits(QSerialPort::Data8) ||
        !m_port.setParity(QSerialPort::NoParity) ||
        !m_port.setStopBits(QSerialPort::OneStop) ||
        !m_port.setFlowControl(cfg.rtsCts ? QSerialPort::HardwareControl
                                          : QSerialPort::NoFlowControl)) {
        errorOut = m_port.errorString();
        m_port.close();
        return false;
    }

    // Flush any stale bytes lingering in OS UART buffers (ignore if unsupported).
    m_port.clear(QSerialPort::AllDirections);
    return true;
}

void SerialTransport::close() {
    if (m_port.isOpen()) {
        m_port.close();
    }
}

int SerialTransport::readSome(uint8_t* buf, size_t maxBytes, int timeoutMs, std::string& errorOut) {
    if (!m_port.isOpen()) {
        errorOut = "serial port is not open";
        return -2;
    }

    if (m_port.bytesAvailable() == 0) {
        const int waitMs = timeoutMs >= 0 ? timeoutMs : m_defaultReadTimeoutMs;
        if (!m_port.waitForReadyRead(waitMs)) {
            const auto err = m_port.error();
            if (err == QSerialPort::TimeoutError || err == QSerialPort::NoError) {
                m_port.clearError();
                return -1;
            }
            errorOut = m_port.errorString().toStdString();
            return -2;
        }
    }

    const qint64 n = m_port.read(reinterpret_cast<char*>(buf), static_cast<qint64>(maxBytes));
    if (n < 0) {
        errorOut = m_port.errorString().toStdString();
        return -2;
    }
    if (n == 0) {
        return -1;
    }
    return static_cast<int>(n);
}

bool SerialTransport::writeAll(const uint8_t* data, size_t len, std::string& errorOut) {
    if (!m_port.isOpen()) {
        errorOut = "serial port is not open";
        return false;
    }

    size_t offset = 0;
    while (offset < len) {
        const qint64 written = m_port.write(
            reinterpret_cast<const char*>(data + offset),
            static_cast<qint64>(len - offset));
        if (written < 0) {
            errorOut = m_port.errorString().toStdString();
            return false;
        }
        offset += static_cast<size_t>(written);

        if (m_port.bytesToWrite() > 0 && !m_port.waitForBytesWritten(5000)) {
            errorOut = m_port.errorString().toStdString();
            return false;
        }
    }
    return true;
}

bool SerialTransport::flush(std::string& errorOut) {
    if (!m_port.isOpen()) {
        errorOut = "serial port is not open";
        return false;
    }
    m_port.flush();
    while (m_port.bytesToWrite() > 0) {
        if (!m_port.waitForBytesWritten(5000)) {
            errorOut = m_port.errorString().toStdString();
            return false;
        }
    }
    return true;
}

} // namespace uartdrop
