#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>

#include <QMetaType>
#include <QString>

#include "protocol.h"

namespace uartdrop {

/// Default maximum retries per packet before aborting cleanly.
constexpr uint32_t kDefaultMaxRetries = 5;

/// Tunable transfer parameters.
struct TransferConfig {
    /// Data chunk size in bytes (64..=16384, default 4096).
    uint16_t chunkSize = kDefaultChunkSize;
    /// Maximum retries per frame before aborting (default 5).
    uint32_t maxRetries = kDefaultMaxRetries;
    /// Timeout waiting for ACK/NACK on each META/DATA attempt (ms).
    int ackTimeoutMs = 2000;
    /// Timeout waiting for EOF ACK while receiver hashes the full .part file (ms).
    int eofTimeoutMs = 30000;
    /// Max silence mid-frame before receiver discards partial frame and sends NACK (ms).
    int frameInactivityTimeoutMs = 750;
    /// Max total silence during an active receive before aborting and removing .part (ms).
    int receiverIdleTimeoutMs = 20000;
};

/// Summary returned upon successful transfer completion.
struct TransferSummary {
    QString filename;
    QString path;
    uint64_t bytesTransferred = 0;
    Sha256Digest sha256{};
    double elapsedSecs = 0.0;
    uint32_t retries = 0;
};

/// Progress and lifecycle events emitted by Sender and Receiver engines.
struct TransferEvent {
    enum class Kind {
        HashingFile,
        MetadataReady,
        Listening,
        MetadataReceived,
        Progress,
        Retry,
        VerifyingHash,
        Log,
        Completed,
        Cancelled,
        Failed,
    };

    Kind kind = Kind::Log;
    QString filename;
    uint64_t fileSize = 0;
    uint16_t chunkSize = 0;
    Sha256Digest sha256{};
    uint64_t bytesTransferred = 0;
    uint64_t totalBytes = 0;
    double elapsedSecs = 0.0;
    uint32_t retries = 0;
    uint32_t seq = 0;
    uint32_t attempt = 0;
    uint32_t maxRetries = 0;
    QString message;
    TransferSummary summary;
};

enum class TransferErrorCode {
    None = 0,
    InvalidConfig,
    Protocol,
    Io,
    Cancelled,
    RemoteCancelled,
    RemoteError,
    MaxRetriesExceeded,
    HashMismatch,
};

struct TransferError {
    TransferErrorCode code = TransferErrorCode::None;
    QString message;
    uint32_t seq = 0;
    uint32_t retries = 0;

    bool ok() const { return code == TransferErrorCode::None; }
    QString toString() const;

    static TransferError none() { return {}; }
    static TransferError invalidConfig(const QString& msg) {
        return {TransferErrorCode::InvalidConfig, msg, 0, 0};
    }
    static TransferError fromProtocol(const ProtocolError& err);
    static TransferError io(const QString& msg) { return {TransferErrorCode::Io, msg, 0, 0}; }
    static TransferError cancelled() { return {TransferErrorCode::Cancelled, {}, 0, 0}; }
    static TransferError remoteCancelled() { return {TransferErrorCode::RemoteCancelled, {}, 0, 0}; }
    static TransferError remoteError(const QString& msg) {
        return {TransferErrorCode::RemoteError, msg, 0, 0};
    }
    static TransferError maxRetriesExceeded(uint32_t seq, uint32_t retries) {
        return {TransferErrorCode::MaxRetriesExceeded, {}, seq, retries};
    }
    static TransferError hashMismatch(const QString& expected, const QString& actual) {
        return {TransferErrorCode::HashMismatch,
                QStringLiteral("expected %1, got %2").arg(expected, actual), 0, 0};
    }
};

using EventCallback = std::function<void(const TransferEvent&)>;

/// Stream a file from disk and compute its exact byte length and SHA-256 digest.
TransferError computeFileSha256(
    const QString& path,
    const std::atomic<bool>& cancel,
    uint64_t& outSize,
    Sha256Digest& outDigest);

/// Send a single file over any ITransport using the uartdrop protocol.
TransferError sendFile(
    ITransport& transport,
    const QString& filePath,
    const TransferConfig& config,
    const EventCallback& onEvent,
    const std::atomic<bool>& cancel,
    TransferSummary& outSummary);

/// Listen for and receive a single file over any ITransport into destDir.
/// Writes incoming bytes to <destDir>/<sanitized_filename>.part, verifies SHA-256 upon EOF,
/// and only then atomically renames to <destDir>/<sanitized_filename>.
/// On any error, mismatch, or cancellation, the .part file is removed automatically.
TransferError receiveFile(
    ITransport& transport,
    const QString& destDir,
    const TransferConfig& config,
    const EventCallback& onEvent,
    const std::atomic<bool>& cancel,
    TransferSummary& outSummary);

} // namespace uartdrop

Q_DECLARE_METATYPE(uartdrop::TransferEvent)
Q_DECLARE_METATYPE(uartdrop::Sha256Digest)
