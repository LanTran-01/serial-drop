#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <QString>

namespace uartdrop {

/// Default chunk payload size in bytes (4 KiB).
constexpr uint16_t kDefaultChunkSize = 4096;
/// Minimum allowed chunk payload size in bytes.
constexpr uint16_t kMinChunkSize = 64;
/// Maximum allowed chunk payload size in bytes (16 KiB).
constexpr uint16_t kMaxChunkSize = 16384;

/// Pre-COBS header size: type (1) + seq (4) + len (2).
constexpr size_t kHeaderSize = 7;
/// Pre-COBS trailer size: crc32 (4).
constexpr size_t kCrcSize = 4;
/// Maximum pre-COBS payload size in bytes.
constexpr size_t kMaxPayloadSize = kMaxChunkSize;
/// Maximum pre-COBS raw packet size in bytes.
constexpr size_t kMaxRawPacketSize = kHeaderSize + kMaxPayloadSize + kCrcSize;
/// Maximum COBS-encoded frame size (excluding the 0x00 delimiter).
constexpr size_t maxCobsEncodingLength(size_t sourceLen) {
    return sourceLen + (sourceLen / 254) + 1;
}
constexpr size_t kMaxCobsFrameSize = maxCobsEncodingLength(kMaxRawPacketSize);
/// COBS frame delimiter byte on the wire.
constexpr uint8_t kFrameDelimiter = 0x00;

using Sha256Digest = std::array<uint8_t, 32>;

/// Wire packet type identifier.
enum class PacketType : uint8_t {
    Meta = 0x01,
    Data = 0x02,
    Ack = 0x03,
    Nack = 0x04,
    Eof = 0x05,
    Cancel = 0x06,
    Error = 0x07,
};

enum class ProtocolErrorCode {
    None = 0,
    CorruptFrame,
    InvalidPayload,
    Timeout,
    FrameTimeout,
    Cancelled,
    Eof,
    Io,
};

struct ProtocolError {
    ProtocolErrorCode code = ProtocolErrorCode::None;
    std::string message;

    bool ok() const { return code == ProtocolErrorCode::None; }
    std::string toString() const;

    static ProtocolError none() { return {}; }
    static ProtocolError corruptFrame(std::string msg) {
        return {ProtocolErrorCode::CorruptFrame, std::move(msg)};
    }
    static ProtocolError invalidPayload(std::string msg) {
        return {ProtocolErrorCode::InvalidPayload, std::move(msg)};
    }
    static ProtocolError timeout() { return {ProtocolErrorCode::Timeout, {}}; }
    static ProtocolError frameTimeout() { return {ProtocolErrorCode::FrameTimeout, {}}; }
    static ProtocolError cancelled() { return {ProtocolErrorCode::Cancelled, {}}; }
    static ProtocolError eof() { return {ProtocolErrorCode::Eof, {}}; }
    static ProtocolError io(std::string msg) { return {ProtocolErrorCode::Io, std::move(msg)}; }
};

/// Compute standard IEEE 802.3 CRC-32.
uint32_t crc32(const uint8_t* data, size_t len);
inline uint32_t crc32(const std::vector<uint8_t>& data) {
    return crc32(data.data(), data.size());
}

/// Encode bytes with COBS (output contains no 0x00 bytes; does not append delimiter).
std::vector<uint8_t> cobsEncode(const uint8_t* data, size_t len);

/// Decode COBS bytes (without trailing 0x00 delimiter).
bool cobsDecode(const uint8_t* data, size_t len, std::vector<uint8_t>& out, std::string& errorOut);

/// A framed wire packet before COBS encoding / after COBS decoding.
struct Packet {
    PacketType type = PacketType::Data;
    uint32_t seq = 0;
    std::vector<uint8_t> payload;

    static Packet make(PacketType type, uint32_t seq, std::vector<uint8_t> payload = {});
    static Packet ack(uint32_t seq);
    static Packet nack(uint32_t seq, const std::string& reason);
    static Packet eof(uint32_t seq);
    static Packet cancel(uint32_t seq);
    static Packet error(uint32_t seq, const std::string& reason);

    std::string payloadAsString() const;

    /// Serialize to pre-COBS binary layout:
    /// [type: 1][seq: 4 LE][len: 2 LE][payload: len][crc32: 4 LE].
    ProtocolError encodeRaw(std::vector<uint8_t>& out) const;

    /// Deserialize and verify CRC-32 from a pre-COBS byte slice.
    static ProtocolError decodeRaw(const uint8_t* raw, size_t len, Packet& out);

    /// Encode this packet into a COBS frame terminated with 0x00.
    ProtocolError encodeFrame(std::vector<uint8_t>& out) const;

    /// Decode a COBS-encoded frame (without the trailing 0x00 delimiter).
    static ProtocolError decodeFrame(const uint8_t* encoded, size_t len, Packet& out);

    bool operator==(const Packet& other) const {
        return type == other.type && seq == other.seq && payload == other.payload;
    }
    bool operator!=(const Packet& other) const { return !(*this == other); }
};

/// Payload carried inside PacketType::Meta (seq = 0).
struct MetaPayload {
    std::string filename;
    uint64_t fileSize = 0;
    uint16_t chunkSize = kDefaultChunkSize;
    Sha256Digest sha256{};

    static constexpr size_t kFixedSize = 8 + 2 + 32 + 2;

    /// Serialize metadata into bytes, sanitizing the filename before encoding.
    ProtocolError encode(std::vector<uint8_t>& out) const;

    /// Deserialize metadata and enforce strict filename sanitization.
    static ProtocolError decode(const uint8_t* bytes, size_t len, MetaPayload& out);

    /// Total number of DATA chunks expected for fileSize and chunkSize.
    uint32_t totalChunks() const;

    bool operator==(const MetaPayload& other) const {
        return filename == other.filename && fileSize == other.fileSize &&
               chunkSize == other.chunkSize && sha256 == other.sha256;
    }
    bool operator!=(const MetaPayload& other) const { return !(*this == other); }
};

/// Sanitize a filename received from an untrusted peer or filesystem path so it can
/// never escape the destination directory on Linux, macOS, or Windows.
std::string sanitizeFilename(const std::string& raw);

/// Format a 32-byte SHA-256 digest as lowercase hexadecimal.
std::string formatSha256(const Sha256Digest& digest);

/// Human-readable byte formatting (B, KiB, MiB, GiB).
QString formatBytes(uint64_t bytes);

/// Human-readable ETA formatting (e.g. "1m 23s").
QString formatEta(double seconds);

/// Transport abstraction used by FrameReader and the Sender/Receiver engines.
class ITransport {
public:
    virtual ~ITransport() = default;

    /// Read up to maxBytes into buf waiting up to timeoutMs.
    /// Returns:
    ///   > 0 : number of bytes read
    ///     0 : end of stream (EOF)
    ///    -1 : read timeout / would block (retryable)
    ///    -2 : fatal I/O error (details written to errorOut)
    virtual int readSome(uint8_t* buf, size_t maxBytes, int timeoutMs, std::string& errorOut) = 0;

    /// Write all len bytes to the transport. Returns false on I/O error (sets errorOut).
    virtual bool writeAll(const uint8_t* data, size_t len, std::string& errorOut) = 0;

    /// Flush buffered outgoing bytes. Returns false on I/O error (sets errorOut).
    virtual bool flush(std::string& errorOut) = 0;
};

/// Write a COBS-framed packet to transport and flush.
/// If prependSync is true, emits a leading 0x00 delimiter first to flush any stale partial frame.
ProtocolError writePacket(ITransport& transport, const Packet& packet, bool prependSync);

/// Stateful COBS frame reader over any ITransport.
/// Preserves unread bytes across frame boundaries so bulk reads never drop trailing bytes.
class FrameReader {
public:
    explicit FrameReader(ITransport& transport);

    ITransport& transport() { return m_transport; }

    /// Clear any partially accumulated frame bytes (e.g. after a frame timeout).
    void clearPartialFrame();

    /// Read the next COBS-framed packet.
    /// - overallTimeoutMs: < 0 waits indefinitely; >= 0 returns Timeout when exceeded.
    /// - inactivityTimeoutMs: < 0 disables mid-frame timeout; >= 0 returns FrameTimeout if
    ///   a partial frame stalls without receiving more bytes.
    /// - cancel: checked between reads so cancellation is responsive.
    ProtocolError readPacket(
        Packet& outPacket,
        int overallTimeoutMs,
        int inactivityTimeoutMs,
        const std::atomic<bool>& cancel);

private:
    bool tryPopBufferedFrame(Packet& outPacket, ProtocolError& errOut);
    void compactRxBuf();

    ITransport& m_transport;
    std::vector<uint8_t> m_rxBuf;
    size_t m_rxPos = 0;
    std::vector<uint8_t> m_frameBuf;
    bool m_frameOverflow = false;
};

} // namespace uartdrop
