#include "protocol.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <limits>
#include <set>

#include <QByteArray>

namespace uartdrop {

namespace {

std::array<uint32_t, 256> makeCrc32Table() {
    std::array<uint32_t, 256> table{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) {
            c = (c & 1U) ? (0xEDB88320U ^ (c >> 1U)) : (c >> 1U);
        }
        table[i] = c;
    }
    return table;
}

const std::array<uint32_t, 256> kCrc32Table = makeCrc32Table();

void appendU16LE(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFFU));
    buf.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
}

void appendU32LE(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFFU));
    buf.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
    buf.push_back(static_cast<uint8_t>((v >> 16U) & 0xFFU));
    buf.push_back(static_cast<uint8_t>((v >> 24U) & 0xFFU));
}

void appendU64LE(std::vector<uint8_t>& buf, uint64_t v) {
    for (unsigned shift = 0; shift < 64; shift += 8) {
        buf.push_back(static_cast<uint8_t>((v >> shift) & 0xFFU));
    }
}

uint16_t readU16LE(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8U);
}

uint32_t readU32LE(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8U) |
           (static_cast<uint32_t>(p[2]) << 16U) |
           (static_cast<uint32_t>(p[3]) << 24U);
}

uint64_t readU64LE(const uint8_t* p) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(p[i]) << (8U * i);
    }
    return v;
}

bool packetTypeFromByte(uint8_t value, PacketType& out) {
    switch (value) {
    case 0x01: out = PacketType::Meta; return true;
    case 0x02: out = PacketType::Data; return true;
    case 0x03: out = PacketType::Ack; return true;
    case 0x04: out = PacketType::Nack; return true;
    case 0x05: out = PacketType::Eof; return true;
    case 0x06: out = PacketType::Cancel; return true;
    case 0x07: out = PacketType::Error; return true;
    default: return false;
    }
}

bool isValidUtf8(const uint8_t* bytes, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint8_t b0 = bytes[i];
        if (b0 <= 0x7F) {
            ++i;
        } else if (b0 >= 0xC2 && b0 <= 0xDF) {
            if (i + 1 >= len || (bytes[i + 1] & 0xC0) != 0x80) return false;
            i += 2;
        } else if (b0 >= 0xE0 && b0 <= 0xEF) {
            if (i + 2 >= len) return false;
            uint8_t b1 = bytes[i + 1];
            uint8_t b2 = bytes[i + 2];
            if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80) return false;
            if (b0 == 0xE0 && b1 < 0xA0) return false; // overlong
            if (b0 == 0xED && b1 >= 0xA0) return false; // surrogate
            i += 3;
        } else if (b0 >= 0xF0 && b0 <= 0xF4) {
            if (i + 3 >= len) return false;
            uint8_t b1 = bytes[i + 1];
            uint8_t b2 = bytes[i + 2];
            uint8_t b3 = bytes[i + 3];
            if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) return false;
            if (b0 == 0xF0 && b1 < 0x90) return false; // overlong
            if (b0 == 0xF4 && b1 > 0x8F) return false; // > U+10FFFF
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

bool isWindowsDrivePrefix(const QString& seg) {
    return seg.size() == 2 && seg[0].unicode() < 128 &&
           ((seg[0] >= QLatin1Char('A') && seg[0] <= QLatin1Char('Z')) ||
            (seg[0] >= QLatin1Char('a') && seg[0] <= QLatin1Char('z'))) &&
           seg[1] == QLatin1Char(':');
}

bool isWindowsReservedName(const QString& name) {
    const int dotIdx = name.indexOf(QLatin1Char('.'));
    const QString stem = (dotIdx >= 0 ? name.left(dotIdx) : name).toUpper();
    static const std::set<QString> kReserved = {
        QStringLiteral("CON"),  QStringLiteral("PRN"),  QStringLiteral("AUX"),
        QStringLiteral("NUL"),  QStringLiteral("COM1"), QStringLiteral("COM2"),
        QStringLiteral("COM3"), QStringLiteral("COM4"), QStringLiteral("COM5"),
        QStringLiteral("COM6"), QStringLiteral("COM7"), QStringLiteral("COM8"),
        QStringLiteral("COM9"), QStringLiteral("LPT1"), QStringLiteral("LPT2"),
        QStringLiteral("LPT3"), QStringLiteral("LPT4"), QStringLiteral("LPT5"),
        QStringLiteral("LPT6"), QStringLiteral("LPT7"), QStringLiteral("LPT8"),
        QStringLiteral("LPT9"),
    };
    return kReserved.find(stem) != kReserved.end();
}

bool isForbiddenChar(QChar c) {
    if (c.category() == QChar::Other_Control) {
        return true;
    }
    switch (c.unicode()) {
    case '<':
    case '>':
    case ':':
    case '"':
    case '/':
    case '\\':
    case '|':
    case '?':
    case '*':
        return true;
    default:
        return false;
    }
}

} // namespace

std::string ProtocolError::toString() const {
    switch (code) {
    case ProtocolErrorCode::None:
        return "ok";
    case ProtocolErrorCode::CorruptFrame:
        return "corrupt frame: " + message;
    case ProtocolErrorCode::InvalidPayload:
        return "invalid payload: " + message;
    case ProtocolErrorCode::Timeout:
        return "timed out waiting for packet";
    case ProtocolErrorCode::FrameTimeout:
        return "incomplete frame timed out";
    case ProtocolErrorCode::Cancelled:
        return "operation cancelled";
    case ProtocolErrorCode::Eof:
        return "unexpected end of stream";
    case ProtocolErrorCode::Io:
        return "I/O error: " + message;
    }
    return "unknown protocol error";
}

uint32_t crc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; ++i) {
        crc = kCrc32Table[(crc ^ data[i]) & 0xFFU] ^ (crc >> 8U);
    }
    return crc ^ 0xFFFFFFFFU;
}

std::vector<uint8_t> cobsEncode(const uint8_t* data, size_t len) {
    if (len == 0) {
        return {};
    }
    std::vector<uint8_t> out;
    out.reserve(maxCobsEncodingLength(len));

    size_t codeIdx = 0;
    out.push_back(0); // placeholder for first code byte
    uint8_t code = 1;

    for (size_t i = 0; i < len; ++i) {
        if (data[i] == 0x00) {
            out[codeIdx] = code;
            codeIdx = out.size();
            out.push_back(0);
            code = 1;
        } else {
            out.push_back(data[i]);
            ++code;
            if (code == 0xFF) {
                out[codeIdx] = code;
                if (i + 1 < len) {
                    codeIdx = out.size();
                    out.push_back(0);
                    code = 1;
                } else {
                    return out;
                }
            }
        }
    }
    out[codeIdx] = code;
    return out;
}

bool cobsDecode(const uint8_t* data, size_t len, std::vector<uint8_t>& out, std::string& errorOut) {
    out.clear();
    if (len == 0) {
        errorOut = "empty COBS frame";
        return false;
    }
    out.reserve(len);

    size_t idx = 0;
    while (idx < len) {
        const uint8_t code = data[idx++];
        if (code == 0x00) {
            errorOut = "unexpected 0x00 byte inside COBS frame";
            return false;
        }
        const size_t copyLen = static_cast<size_t>(code - 1);
        if (idx + copyLen > len) {
            errorOut = "COBS block extends past end of frame";
            return false;
        }
        for (size_t j = 0; j < copyLen; ++j) {
            const uint8_t b = data[idx++];
            if (b == 0x00) {
                errorOut = "unexpected 0x00 byte inside COBS data";
                return false;
            }
            out.push_back(b);
        }
        if (code < 0xFF && idx < len) {
            out.push_back(0x00);
        }
    }
    return true;
}

Packet Packet::make(PacketType type, uint32_t seq, std::vector<uint8_t> payload) {
    Packet p;
    p.type = type;
    p.seq = seq;
    p.payload = std::move(payload);
    return p;
}

Packet Packet::ack(uint32_t seq) {
    return make(PacketType::Ack, seq);
}

Packet Packet::nack(uint32_t seq, const std::string& reason) {
    return make(PacketType::Nack, seq, std::vector<uint8_t>(reason.begin(), reason.end()));
}

Packet Packet::eof(uint32_t seq) {
    return make(PacketType::Eof, seq);
}

Packet Packet::cancel(uint32_t seq) {
    return make(PacketType::Cancel, seq);
}

Packet Packet::error(uint32_t seq, const std::string& reason) {
    return make(PacketType::Error, seq, std::vector<uint8_t>(reason.begin(), reason.end()));
}

std::string Packet::payloadAsString() const {
    return QString::fromUtf8(reinterpret_cast<const char*>(payload.data()),
                             static_cast<int>(payload.size()))
        .toStdString();
}

ProtocolError Packet::encodeRaw(std::vector<uint8_t>& out) const {
    if (payload.size() > kMaxPayloadSize) {
        return ProtocolError::invalidPayload(
            "payload length " + std::to_string(payload.size()) + " exceeds maximum " +
            std::to_string(kMaxPayloadSize));
    }

    out.clear();
    out.reserve(kHeaderSize + payload.size() + kCrcSize);
    out.push_back(static_cast<uint8_t>(type));
    appendU32LE(out, seq);
    appendU16LE(out, static_cast<uint16_t>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());

    const uint32_t checksum = crc32(out);
    appendU32LE(out, checksum);
    return ProtocolError::none();
}

ProtocolError Packet::decodeRaw(const uint8_t* raw, size_t len, Packet& out) {
    if (len < kHeaderSize + kCrcSize) {
        return ProtocolError::corruptFrame("packet too short: " + std::to_string(len) + " bytes");
    }

    PacketType packetType{};
    if (!packetTypeFromByte(raw[0], packetType)) {
        char hexBuf[16];
        std::snprintf(hexBuf, sizeof(hexBuf), "0x%02x", raw[0]);
        return ProtocolError::corruptFrame(std::string("unknown packet type ") + hexBuf);
    }

    const uint32_t seq = readU32LE(raw + 1);
    const size_t payloadLen = readU16LE(raw + 5);

    if (payloadLen > kMaxPayloadSize) {
        return ProtocolError::corruptFrame(
            "declared payload length " + std::to_string(payloadLen) + " exceeds maximum " +
            std::to_string(kMaxPayloadSize));
    }

    const size_t expectedTotal = kHeaderSize + payloadLen + kCrcSize;
    if (len != expectedTotal) {
        return ProtocolError::corruptFrame(
            "packet length mismatch: got " + std::to_string(len) + " bytes, expected " +
            std::to_string(expectedTotal));
    }

    const size_t bodyEnd = kHeaderSize + payloadLen;
    const uint32_t expectedCrc = crc32(raw, bodyEnd);
    const uint32_t wireCrc = readU32LE(raw + bodyEnd);
    if (expectedCrc != wireCrc) {
        char msgBuf[96];
        std::snprintf(msgBuf, sizeof(msgBuf),
                      "CRC-32 mismatch: computed 0x%08x, wire 0x%08x",
                      expectedCrc, wireCrc);
        return ProtocolError::corruptFrame(msgBuf);
    }

    out.type = packetType;
    out.seq = seq;
    out.payload.assign(raw + kHeaderSize, raw + bodyEnd);
    return ProtocolError::none();
}

ProtocolError Packet::encodeFrame(std::vector<uint8_t>& out) const {
    std::vector<uint8_t> raw;
    ProtocolError err = encodeRaw(raw);
    if (!err.ok()) {
        return err;
    }

    out = cobsEncode(raw.data(), raw.size());
    out.push_back(kFrameDelimiter);
    return ProtocolError::none();
}

ProtocolError Packet::decodeFrame(const uint8_t* encoded, size_t len, Packet& out) {
    if (len == 0) {
        return ProtocolError::corruptFrame("empty COBS frame");
    }
    std::vector<uint8_t> decoded;
    std::string errMsg;
    if (!cobsDecode(encoded, len, decoded, errMsg)) {
        return ProtocolError::corruptFrame("COBS decode failed: " + errMsg);
    }
    return decodeRaw(decoded.data(), decoded.size(), out);
}

ProtocolError MetaPayload::encode(std::vector<uint8_t>& out) const {
    if (chunkSize < kMinChunkSize || chunkSize > kMaxChunkSize) {
        return ProtocolError::invalidPayload(
            "chunk_size " + std::to_string(chunkSize) + " must be between " +
            std::to_string(kMinChunkSize) + " and " + std::to_string(kMaxChunkSize));
    }

    const std::string safeName = sanitizeFilename(filename);
    if (safeName.size() > std::numeric_limits<uint16_t>::max()) {
        return ProtocolError::invalidPayload("filename too long");
    }

    out.clear();
    out.reserve(kFixedSize + safeName.size());
    appendU64LE(out, fileSize);
    appendU16LE(out, chunkSize);
    out.insert(out.end(), sha256.begin(), sha256.end());
    appendU16LE(out, static_cast<uint16_t>(safeName.size()));
    out.insert(out.end(), safeName.begin(), safeName.end());
    return ProtocolError::none();
}

ProtocolError MetaPayload::decode(const uint8_t* bytes, size_t len, MetaPayload& out) {
    if (len < kFixedSize) {
        return ProtocolError::invalidPayload(
            "META payload too short: " + std::to_string(len) + " bytes");
    }

    const uint64_t fileSize = readU64LE(bytes);
    const uint16_t chunkSize = readU16LE(bytes + 8);
    if (chunkSize < kMinChunkSize || chunkSize > kMaxChunkSize) {
        return ProtocolError::invalidPayload(
            "invalid chunk_size " + std::to_string(chunkSize) + " in META");
    }

    Sha256Digest sha{};
    std::copy(bytes + 10, bytes + 42, sha.begin());

    const size_t nameLen = readU16LE(bytes + 42);
    if (len != kFixedSize + nameLen) {
        return ProtocolError::invalidPayload(
            "META filename length mismatch: declared " + std::to_string(nameLen) +
            ", remaining " + std::to_string(len - kFixedSize));
    }

    if (!isValidUtf8(bytes + 44, nameLen)) {
        return ProtocolError::invalidPayload("invalid UTF-8 filename");
    }

    const std::string rawName(reinterpret_cast<const char*>(bytes + 44), nameLen);
    out.filename = sanitizeFilename(rawName);
    out.fileSize = fileSize;
    out.chunkSize = chunkSize;
    out.sha256 = sha;
    return ProtocolError::none();
}

uint32_t MetaPayload::totalChunks() const {
    if (fileSize == 0) {
        return 0;
    }
    const uint64_t chunk = chunkSize;
    const uint64_t count = (fileSize + chunk - 1) / chunk;
    if (count > std::numeric_limits<uint32_t>::max()) {
        return std::numeric_limits<uint32_t>::max();
    }
    return static_cast<uint32_t>(count);
}

std::string sanitizeFilename(const std::string& raw) {
    // Strip NUL bytes first.
    std::string noNul;
    noNul.reserve(raw.size());
    for (char c : raw) {
        if (c != '\0') {
            noNul.push_back(c);
        }
    }

    const QString qRaw = QString::fromUtf8(noNul.data(), static_cast<int>(noNul.size()));

    // Split across both POSIX ('/') and Windows ('\') separators and pick the last
    // non-traversal component.
    QString candidate;
    int end = qRaw.size();
    while (end > 0) {
        int sep = end - 1;
        while (sep >= 0 && qRaw[sep] != QLatin1Char('/') && qRaw[sep] != QLatin1Char('\\')) {
            --sep;
        }
        const QString seg = qRaw.mid(sep + 1, end - sep - 1);
        if (!seg.isEmpty() && seg != QLatin1String(".") && seg != QLatin1String("..") &&
            !isWindowsDrivePrefix(seg)) {
            candidate = seg;
            break;
        }
        end = sep;
    }

    // Remove control characters and Windows-forbidden filename characters.
    QString cleaned;
    cleaned.reserve(candidate.size());
    for (QChar c : candidate) {
        if (!isForbiddenChar(c)) {
            cleaned.append(c);
        }
    }

    // Trim surrounding whitespace and trailing dots.
    cleaned = cleaned.trimmed();
    while (cleaned.endsWith(QLatin1Char('.'))) {
        cleaned.chop(1);
    }
    cleaned = cleaned.trimmed();

    bool allDots = !cleaned.isEmpty();
    for (QChar c : cleaned) {
        if (c != QLatin1Char('.')) {
            allDots = false;
            break;
        }
    }
    if (cleaned.isEmpty() || allDots) {
        return "unnamed_file";
    }

    // Prefix reserved Windows device names (CON, NUL, COM1, LPT1, con.txt, etc.).
    if (isWindowsReservedName(cleaned)) {
        cleaned.prepend(QLatin1Char('_'));
    }

    // Clamp to 255 UTF-8 bytes without splitting a UTF-8 sequence.
    QByteArray utf8 = cleaned.toUtf8();
    if (utf8.size() > 255) {
        while (cleaned.toUtf8().size() > 255 && !cleaned.isEmpty()) {
            cleaned.chop(1);
        }
        while (cleaned.endsWith(QLatin1Char('.')) || cleaned.endsWith(QLatin1Char(' '))) {
            cleaned.chop(1);
        }
        if (cleaned.isEmpty()) {
            return "unnamed_file";
        }
        utf8 = cleaned.toUtf8();
    }

    return std::string(utf8.constData(), static_cast<size_t>(utf8.size()));
}

std::string formatSha256(const Sha256Digest& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint8_t b : digest) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

QString formatBytes(uint64_t bytes) {
    constexpr double kKiB = 1024.0;
    constexpr double kMiB = 1024.0 * 1024.0;
    constexpr double kGiB = 1024.0 * 1024.0 * 1024.0;

    const double b = static_cast<double>(bytes);
    if (b >= kGiB) {
        return QStringLiteral("%1 GiB").arg(b / kGiB, 0, 'f', 2);
    }
    if (b >= kMiB) {
        return QStringLiteral("%1 MiB").arg(b / kMiB, 0, 'f', 2);
    }
    if (b >= kKiB) {
        return QStringLiteral("%1 KiB").arg(b / kKiB, 0, 'f', 1);
    }
    return QStringLiteral("%1 B").arg(bytes);
}

QString formatEta(double seconds) {
    const uint64_t total = static_cast<uint64_t>(std::max(0.0, std::round(seconds)));
    const uint64_t mins = total / 60;
    const uint64_t secs = total % 60;
    if (mins >= 60) {
        const uint64_t hrs = mins / 60;
        const uint64_t remMins = mins % 60;
        return QStringLiteral("%1h %2m %3s")
            .arg(hrs)
            .arg(remMins, 2, 10, QLatin1Char('0'))
            .arg(secs, 2, 10, QLatin1Char('0'));
    }
    if (mins > 0) {
        return QStringLiteral("%1m %2s")
            .arg(mins)
            .arg(secs, 2, 10, QLatin1Char('0'));
    }
    return QStringLiteral("%1s").arg(secs);
}

ProtocolError writePacket(ITransport& transport, const Packet& packet, bool prependSync) {
    std::vector<uint8_t> frame;
    ProtocolError err = packet.encodeFrame(frame);
    if (!err.ok()) {
        return err;
    }

    std::string ioErr;
    if (prependSync) {
        const uint8_t delim = kFrameDelimiter;
        if (!transport.writeAll(&delim, 1, ioErr)) {
            return ProtocolError::io(ioErr);
        }
    }
    if (!transport.writeAll(frame.data(), frame.size(), ioErr)) {
        return ProtocolError::io(ioErr);
    }
    if (!transport.flush(ioErr)) {
        return ProtocolError::io(ioErr);
    }
    return ProtocolError::none();
}

FrameReader::FrameReader(ITransport& transport)
    : m_transport(transport) {
    m_rxBuf.reserve(8192);
    m_frameBuf.reserve(std::min<size_t>(kMaxCobsFrameSize, 8192));
}

void FrameReader::clearPartialFrame() {
    m_frameBuf.clear();
    m_frameOverflow = false;
}

void FrameReader::compactRxBuf() {
    if (m_rxPos >= m_rxBuf.size()) {
        m_rxBuf.clear();
        m_rxPos = 0;
    } else if (m_rxPos > 4096) {
        m_rxBuf.erase(m_rxBuf.begin(),
                      m_rxBuf.begin() + static_cast<std::ptrdiff_t>(m_rxPos));
        m_rxPos = 0;
    }
}

bool FrameReader::tryPopBufferedFrame(Packet& outPacket, ProtocolError& errOut) {
    while (m_rxPos < m_rxBuf.size()) {
        const uint8_t b = m_rxBuf[m_rxPos++];
        if (b == kFrameDelimiter) {
            if (m_frameOverflow) {
                m_frameBuf.clear();
                m_frameOverflow = false;
                compactRxBuf();
                errOut = ProtocolError::corruptFrame("frame exceeded maximum COBS length");
                return true;
            }
            if (m_frameBuf.empty()) {
                // Empty frame between consecutive 0x00 sync delimiters; skip.
                continue;
            }
            errOut = Packet::decodeFrame(m_frameBuf.data(), m_frameBuf.size(), outPacket);
            m_frameBuf.clear();
            compactRxBuf();
            return true;
        }

        if (!m_frameOverflow) {
            if (m_frameBuf.size() < kMaxCobsFrameSize) {
                m_frameBuf.push_back(b);
            } else {
                m_frameOverflow = true;
            }
        }
    }
    compactRxBuf();
    return false;
}

ProtocolError FrameReader::readPacket(
    Packet& outPacket,
    int overallTimeoutMs,
    int inactivityTimeoutMs,
    const std::atomic<bool>& cancel) {
    using Clock = std::chrono::steady_clock;

    const auto start = Clock::now();
    std::optional<Clock::time_point> lastByteAt;
    if (!m_frameBuf.empty() || m_frameOverflow) {
        lastByteAt = start;
    }

    uint8_t tmp[4096];

    while (true) {
        ProtocolError popErr;
        if (tryPopBufferedFrame(outPacket, popErr)) {
            return popErr;
        }

        if (cancel.load(std::memory_order_relaxed)) {
            return ProtocolError::cancelled();
        }

        const auto now = Clock::now();
        int pollTimeoutMs = 50;

        if (overallTimeoutMs >= 0) {
            const auto elapsedMs =
                std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count();
            if (elapsedMs >= overallTimeoutMs) {
                clearPartialFrame();
                return ProtocolError::timeout();
            }
            const int remaining = static_cast<int>(overallTimeoutMs - elapsedMs);
            pollTimeoutMs = std::min(pollTimeoutMs, std::max(1, remaining));
        }

        if (inactivityTimeoutMs >= 0 && lastByteAt.has_value() &&
            (!m_frameBuf.empty() || m_frameOverflow)) {
            const auto idleMs =
                std::chrono::duration_cast<std::chrono::milliseconds>(now - *lastByteAt).count();
            if (idleMs >= inactivityTimeoutMs) {
                clearPartialFrame();
                return ProtocolError::frameTimeout();
            }
            const int remaining = static_cast<int>(inactivityTimeoutMs - idleMs);
            pollTimeoutMs = std::min(pollTimeoutMs, std::max(1, remaining));
        }

        std::string ioErr;
        const int n = m_transport.readSome(tmp, sizeof(tmp), pollTimeoutMs, ioErr);
        if (n > 0) {
            m_rxBuf.insert(m_rxBuf.end(), tmp, tmp + n);
            lastByteAt = Clock::now();
        } else if (n == 0) {
            return ProtocolError::eof();
        } else if (n == -1) {
            // Timeout / would block; loop back to check cancellation & deadlines.
            continue;
        } else {
            return ProtocolError::io(ioErr);
        }
    }
}

} // namespace uartdrop
