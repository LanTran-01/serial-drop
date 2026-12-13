#include "transfer.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <vector>

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>

#ifdef Q_OS_WIN
#include <windows.h>
#include <io.h>
#else
#include <cerrno>
#include <cstring>
#include <unistd.h>
#endif

namespace uartdrop {

namespace {

using Clock = std::chrono::steady_clock;

double elapsedSeconds(Clock::time_point start) {
    return std::chrono::duration<double>(Clock::now() - start).count();
}

void emitEvent(const EventCallback& cb, const TransferEvent& ev) {
    if (cb) {
        cb(ev);
    }
}

void emitLog(const EventCallback& cb, const QString& line) {
    TransferEvent ev;
    ev.kind = TransferEvent::Kind::Log;
    ev.message = line;
    emitEvent(cb, ev);
}

void emitTerminalError(const EventCallback& cb, const TransferError& err) {
    TransferEvent ev;
    if (err.code == TransferErrorCode::Cancelled ||
        err.code == TransferErrorCode::RemoteCancelled) {
        ev.kind = TransferEvent::Kind::Cancelled;
    } else {
        ev.kind = TransferEvent::Kind::Failed;
        ev.message = err.toString();
    }
    emitEvent(cb, ev);
}

/// RAII guard that removes the .part file on destruction unless disarmed after atomic rename.
class PartFileGuard {
public:
    explicit PartFileGuard(QString path) : m_path(std::move(path)), m_armed(true) {}
    ~PartFileGuard() { cleanupNow(); }

    PartFileGuard(const PartFileGuard&) = delete;
    PartFileGuard& operator=(const PartFileGuard&) = delete;

    void disarm() { m_armed = false; }

    void cleanupNow() {
        if (m_armed) {
            QFile::remove(m_path);
            m_armed = false;
        }
    }

private:
    QString m_path;
    bool m_armed = true;
};

bool syncOpenFile(QFile& file, QString& errorOut) {
    if (!file.flush()) {
        errorOut = file.errorString();
        return false;
    }
#ifdef Q_OS_WIN
    const int fd = file.handle();
    if (fd != -1) {
        HANDLE h = reinterpret_cast<HANDLE>(_get_osfhandle(fd));
        if (h != INVALID_HANDLE_VALUE) {
            FlushFileBuffers(h);
        }
    }
#else
    const int fd = file.handle();
    if (fd != -1) {
        if (::fsync(fd) != 0 && errno != EINVAL && errno != EROFS) {
            errorOut = QString::fromLocal8Bit(std::strerror(errno));
            return false;
        }
    }
#endif
    return true;
}

bool atomicRenameReplace(const QString& fromPath, const QString& toPath, QString& errorOut) {
#ifdef Q_OS_WIN
    const std::wstring src = QDir::toNativeSeparators(fromPath).toStdWString();
    const std::wstring dst = QDir::toNativeSeparators(toPath).toStdWString();
    if (!MoveFileExW(src.c_str(), dst.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        errorOut = QStringLiteral("MoveFileExW failed (error %1)").arg(GetLastError());
        return false;
    }
    return true;
#else
    const QByteArray src = QFile::encodeName(fromPath);
    const QByteArray dst = QFile::encodeName(toPath);
    if (::rename(src.constData(), dst.constData()) != 0) {
        errorOut = QString::fromLocal8Bit(std::strerror(errno));
        return false;
    }
    return true;
#endif
}

TransferError sendAndAwaitAck(
    FrameReader& reader,
    const Packet& packet,
    int ackTimeoutMs,
    uint32_t maxRetries,
    bool initialSync,
    uint32_t& totalRetries,
    const EventCallback& onEvent,
    const std::atomic<bool>& cancel) {
    QString lastReason;

    for (uint32_t attempt = 0; attempt <= maxRetries; ++attempt) {
        if (cancel.load(std::memory_order_relaxed)) {
            writePacket(reader.transport(), Packet::cancel(packet.seq), true);
            return TransferError::cancelled();
        }

        if (attempt > 0) {
            ++totalRetries;
            TransferEvent retryEv;
            retryEv.kind = TransferEvent::Kind::Retry;
            retryEv.seq = packet.seq;
            retryEv.attempt = attempt;
            retryEv.maxRetries = maxRetries;
            retryEv.message = lastReason;
            emitEvent(onEvent, retryEv);

            emitLog(onEvent, QStringLiteral("Retrying seq=%1 (%2/%3): %4")
                                 .arg(packet.seq)
                                 .arg(attempt)
                                 .arg(maxRetries)
                                 .arg(lastReason));
        }

        const bool prependSync = initialSync || attempt > 0;
        const ProtocolError writeErr = writePacket(reader.transport(), packet, prependSync);
        if (!writeErr.ok()) {
            return TransferError::fromProtocol(writeErr);
        }

        const auto deadline = Clock::now() + std::chrono::milliseconds(ackTimeoutMs);
        while (true) {
            const auto now = Clock::now();
            if (now >= deadline) {
                lastReason = QStringLiteral("ACK timeout");
                break;
            }
            const int remainingMs = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());

            Packet resp;
            const ProtocolError readErr = reader.readPacket(resp, std::max(1, remainingMs), -1, cancel);
            if (readErr.ok()) {
                if (resp.type == PacketType::Ack && resp.seq == packet.seq) {
                    return TransferError::none();
                }
                if (resp.type == PacketType::Ack && resp.seq < packet.seq) {
                    // Stale ACK from an earlier frame; keep waiting.
                    continue;
                }
                if (resp.type == PacketType::Nack && resp.seq == packet.seq) {
                    const QString detail = QString::fromStdString(resp.payloadAsString());
                    lastReason = detail.isEmpty()
                                     ? QStringLiteral("received NACK")
                                     : QStringLiteral("received NACK (%1)").arg(detail);
                    break;
                }
                if (resp.type == PacketType::Nack && resp.seq < packet.seq) {
                    // Stale NACK from an earlier frame; ignore.
                    continue;
                }
                if (resp.type == PacketType::Cancel) {
                    return TransferError::remoteCancelled();
                }
                if (resp.type == PacketType::Error) {
                    return TransferError::remoteError(QString::fromStdString(resp.payloadAsString()));
                }
                continue;
            }

            if (readErr.code == ProtocolErrorCode::CorruptFrame) {
                lastReason = QStringLiteral("corrupt response (%1)")
                                 .arg(QString::fromStdString(readErr.message));
                break;
            }
            if (readErr.code == ProtocolErrorCode::Timeout ||
                readErr.code == ProtocolErrorCode::FrameTimeout) {
                lastReason = QStringLiteral("ACK timeout");
                break;
            }
            if (readErr.code == ProtocolErrorCode::Cancelled) {
                writePacket(reader.transport(), Packet::cancel(packet.seq), true);
                return TransferError::cancelled();
            }
            return TransferError::fromProtocol(readErr);
        }
    }

    writePacket(reader.transport(), Packet::cancel(packet.seq), true);
    return TransferError::maxRetriesExceeded(packet.seq, maxRetries);
}

} // namespace

QString TransferError::toString() const {
    switch (code) {
    case TransferErrorCode::None:
        return QStringLiteral("ok");
    case TransferErrorCode::InvalidConfig:
        return QStringLiteral("invalid configuration: %1").arg(message);
    case TransferErrorCode::Protocol:
        return QStringLiteral("protocol error: %1").arg(message);
    case TransferErrorCode::Io:
        return QStringLiteral("I/O error: %1").arg(message);
    case TransferErrorCode::Cancelled:
        return QStringLiteral("transfer cancelled");
    case TransferErrorCode::RemoteCancelled:
        return QStringLiteral("transfer cancelled by remote peer");
    case TransferErrorCode::RemoteError:
        return QStringLiteral("remote peer error: %1").arg(message);
    case TransferErrorCode::MaxRetriesExceeded:
        return QStringLiteral("chunk seq=%1 failed after %2 retries").arg(seq).arg(retries);
    case TransferErrorCode::HashMismatch:
        return QStringLiteral("SHA-256 mismatch (%1)").arg(message);
    }
    return QStringLiteral("unknown transfer error");
}

TransferError TransferError::fromProtocol(const ProtocolError& err) {
    if (err.ok()) {
        return TransferError::none();
    }
    if (err.code == ProtocolErrorCode::Cancelled) {
        return TransferError::cancelled();
    }
    return {TransferErrorCode::Protocol, QString::fromStdString(err.toString()), 0, 0};
}

TransferError computeFileSha256(
    const QString& path,
    const std::atomic<bool>& cancel,
    uint64_t& outSize,
    Sha256Digest& outDigest) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return TransferError::io(
            QStringLiteral("failed to open '%1': %2").arg(path, file.errorString()));
    }

    QCryptographicHash hasher(QCryptographicHash::Sha256);
    std::vector<char> buf(64 * 1024);
    uint64_t total = 0;

    while (true) {
        if (cancel.load(std::memory_order_relaxed)) {
            return TransferError::cancelled();
        }
        const qint64 n = file.read(buf.data(), static_cast<qint64>(buf.size()));
        if (n < 0) {
            return TransferError::io(file.errorString());
        }
        if (n == 0) {
            break;
        }
#if QT_VERSION >= QT_VERSION_CHECK(6, 3, 0)
        hasher.addData(QByteArrayView(buf.data(), n));
#else
        hasher.addData(buf.data(), static_cast<int>(n));
#endif
        total += static_cast<uint64_t>(n);
    }

    const QByteArray digest = hasher.result();
    if (digest.size() != 32) {
        return TransferError::io(QStringLiteral("unexpected SHA-256 digest length"));
    }
    std::copy(digest.begin(), digest.end(), outDigest.begin());
    outSize = total;
    return TransferError::none();
}

TransferError sendFile(
    ITransport& transport,
    const QString& filePath,
    const TransferConfig& config,
    const EventCallback& onEvent,
    const std::atomic<bool>& cancel,
    TransferSummary& outSummary) {
    if (config.chunkSize < kMinChunkSize || config.chunkSize > kMaxChunkSize) {
        return TransferError::invalidConfig(
            QStringLiteral("chunk_size %1 must be between %2 and %3")
                .arg(config.chunkSize)
                .arg(kMinChunkSize)
                .arg(kMaxChunkSize));
    }

    const QFileInfo fi(filePath);
    if (!fi.exists() || !fi.isFile()) {
        return TransferError::io(QStringLiteral("file does not exist: %1").arg(filePath));
    }

    const std::string safeNameStd = sanitizeFilename(fi.fileName().toStdString());
    const QString filename = QString::fromStdString(safeNameStd);
    const uint64_t expectedSize = static_cast<uint64_t>(fi.size());

    {
        TransferEvent ev;
        ev.kind = TransferEvent::Kind::HashingFile;
        ev.filename = filename;
        ev.fileSize = expectedSize;
        emitEvent(onEvent, ev);
    }
    emitLog(onEvent, QStringLiteral("Computing SHA-256 for '%1'...").arg(filename));

    uint64_t fileSize = 0;
    Sha256Digest sha256{};
    const TransferError hashErr = computeFileSha256(filePath, cancel, fileSize, sha256);
    if (!hashErr.ok()) {
        emitTerminalError(onEvent, hashErr);
        return hashErr;
    }

    MetaPayload meta;
    meta.filename = safeNameStd;
    meta.fileSize = fileSize;
    meta.chunkSize = config.chunkSize;
    meta.sha256 = sha256;

    {
        TransferEvent ev;
        ev.kind = TransferEvent::Kind::MetadataReady;
        ev.filename = filename;
        ev.fileSize = fileSize;
        ev.chunkSize = config.chunkSize;
        ev.sha256 = sha256;
        emitEvent(onEvent, ev);
    }
    emitLog(onEvent, QStringLiteral("SHA-256: %1 (%2 bytes, %3 byte chunks)")
                         .arg(QString::fromStdString(formatSha256(sha256)))
                         .arg(fileSize)
                         .arg(config.chunkSize));

    FrameReader reader(transport);
    const auto started = Clock::now();
    uint32_t totalRetries = 0;

    // 1. Send META (seq = 0)
    std::vector<uint8_t> metaBytes;
    const ProtocolError metaEncErr = meta.encode(metaBytes);
    if (!metaEncErr.ok()) {
        const auto err = TransferError::fromProtocol(metaEncErr);
        emitTerminalError(onEvent, err);
        return err;
    }

    const Packet metaPkt = Packet::make(PacketType::Meta, 0, std::move(metaBytes));
    const TransferError metaAckErr = sendAndAwaitAck(
        reader, metaPkt, config.ackTimeoutMs, config.maxRetries,
        true, totalRetries, onEvent, cancel);
    if (!metaAckErr.ok()) {
        emitTerminalError(onEvent, metaAckErr);
        return metaAckErr;
    }

    emitLog(onEvent, QStringLiteral("META acknowledged by receiver. Streaming data..."));

    // 2. Stream DATA chunks (seq = 1..=N)
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly)) {
        const auto err = TransferError::io(file.errorString());
        emitTerminalError(onEvent, err);
        return err;
    }

    std::vector<uint8_t> chunkBuf(config.chunkSize);
    uint32_t seq = 1;
    uint64_t bytesSent = 0;

    while (bytesSent < fileSize) {
        if (cancel.load(std::memory_order_relaxed)) {
            writePacket(reader.transport(), Packet::cancel(seq), true);
            TransferEvent ev;
            ev.kind = TransferEvent::Kind::Cancelled;
            emitEvent(onEvent, ev);
            return TransferError::cancelled();
        }

        const size_t remaining = static_cast<size_t>(
            std::min<uint64_t>(fileSize - bytesSent, chunkBuf.size()));
        size_t got = 0;
        while (got < remaining) {
            const qint64 n = file.read(
                reinterpret_cast<char*>(chunkBuf.data() + got),
                static_cast<qint64>(remaining - got));
            if (n <= 0) {
                const auto err = TransferError::io(
                    n < 0 ? file.errorString() : QStringLiteral("unexpected EOF reading source file"));
                emitTerminalError(onEvent, err);
                return err;
            }
            got += static_cast<size_t>(n);
        }

        Packet dataPkt = Packet::make(
            PacketType::Data, seq,
            std::vector<uint8_t>(chunkBuf.begin(), chunkBuf.begin() + static_cast<std::ptrdiff_t>(remaining)));
        const TransferError dataAckErr = sendAndAwaitAck(
            reader, dataPkt, config.ackTimeoutMs, config.maxRetries,
            false, totalRetries, onEvent, cancel);
        if (!dataAckErr.ok()) {
            emitTerminalError(onEvent, dataAckErr);
            return dataAckErr;
        }

        bytesSent += remaining;
        ++seq;

        TransferEvent progEv;
        progEv.kind = TransferEvent::Kind::Progress;
        progEv.bytesTransferred = bytesSent;
        progEv.totalBytes = fileSize;
        progEv.elapsedSecs = elapsedSeconds(started);
        progEv.retries = totalRetries;
        emitEvent(onEvent, progEv);
    }

    // 3. Send EOF (seq = N + 1) and await final SHA-256 verification ACK
    {
        TransferEvent ev;
        ev.kind = TransferEvent::Kind::VerifyingHash;
        emitEvent(onEvent, ev);
    }
    emitLog(onEvent, QStringLiteral("Sent EOF; waiting for receiver SHA-256 verification..."));

    const Packet eofPkt = Packet::eof(seq);
    const TransferError eofAckErr = sendAndAwaitAck(
        reader, eofPkt, config.eofTimeoutMs, config.maxRetries,
        false, totalRetries, onEvent, cancel);
    if (!eofAckErr.ok()) {
        emitTerminalError(onEvent, eofAckErr);
        return eofAckErr;
    }

    outSummary.filename = filename;
    outSummary.path = filePath;
    outSummary.bytesTransferred = bytesSent;
    outSummary.sha256 = sha256;
    outSummary.elapsedSecs = elapsedSeconds(started);
    outSummary.retries = totalRetries;

    emitLog(onEvent, QStringLiteral("Transfer complete: %1 bytes verified (%2 retries).")
                         .arg(outSummary.bytesTransferred)
                         .arg(outSummary.retries));

    TransferEvent doneEv;
    doneEv.kind = TransferEvent::Kind::Completed;
    doneEv.summary = outSummary;
    emitEvent(onEvent, doneEv);
    return TransferError::none();
}

TransferError receiveFile(
    ITransport& transport,
    const QString& destDir,
    const TransferConfig& config,
    const EventCallback& onEvent,
    const std::atomic<bool>& cancel,
    TransferSummary& outSummary) {
    QDir dir(destDir);
    if (!dir.exists() && !dir.mkpath(QStringLiteral("."))) {
        const auto err = TransferError::io(
            QStringLiteral("failed to create destination directory: %1").arg(destDir));
        emitTerminalError(onEvent, err);
        return err;
    }

    FrameReader reader(transport);
    {
        TransferEvent ev;
        ev.kind = TransferEvent::Kind::Listening;
        emitEvent(onEvent, ev);
    }
    emitLog(onEvent, QStringLiteral("Listening for incoming transfer (destination: %1)...")
                         .arg(QDir::toNativeSeparators(destDir)));

    // 1. Wait indefinitely for META (seq = 0), ignoring stray line noise until META arrives.
    MetaPayload meta;
    while (true) {
        Packet pkt;
        const ProtocolError readErr =
            reader.readPacket(pkt, -1, config.frameInactivityTimeoutMs, cancel);
        if (readErr.ok()) {
            if (pkt.type == PacketType::Meta && pkt.seq == 0) {
                const ProtocolError decErr =
                    MetaPayload::decode(pkt.payload.data(), pkt.payload.size(), meta);
                if (decErr.ok()) {
                    break;
                }
                writePacket(reader.transport(),
                            Packet::error(0, "invalid META: " + decErr.toString()), false);
                const auto err = TransferError::fromProtocol(decErr);
                emitTerminalError(onEvent, err);
                return err;
            }
            continue;
        }

        if (readErr.code == ProtocolErrorCode::CorruptFrame ||
            readErr.code == ProtocolErrorCode::FrameTimeout) {
            // Ignore line noise while idle and waiting for a sender to begin.
            continue;
        }
        if (readErr.code == ProtocolErrorCode::Cancelled) {
            TransferEvent ev;
            ev.kind = TransferEvent::Kind::Cancelled;
            emitEvent(onEvent, ev);
            return TransferError::cancelled();
        }
        const auto err = TransferError::fromProtocol(readErr);
        emitTerminalError(onEvent, err);
        return err;
    }

    // Double-sanitize filename even though MetaPayload::decode already sanitizes it.
    const std::string safeNameStd = sanitizeFilename(meta.filename);
    const QString safeName = QString::fromStdString(safeNameStd);
    const QString partPath = dir.filePath(safeName + QStringLiteral(".part"));
    const QString finalPath = dir.filePath(safeName);

    QFile partFile(partPath);
    if (!partFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        const QString errMsg = partFile.errorString();
        writePacket(reader.transport(),
                    Packet::error(0, "failed to create .part file: " + errMsg.toStdString()), false);
        const auto err = TransferError::io(errMsg);
        emitTerminalError(onEvent, err);
        return err;
    }
    PartFileGuard partGuard(partPath);

    {
        TransferEvent ev;
        ev.kind = TransferEvent::Kind::MetadataReceived;
        ev.filename = safeName;
        ev.fileSize = meta.fileSize;
        ev.chunkSize = meta.chunkSize;
        ev.sha256 = meta.sha256;
        emitEvent(onEvent, ev);
    }
    emitLog(onEvent, QStringLiteral("Receiving '%1' (%2 bytes, SHA-256: %3)")
                         .arg(safeName)
                         .arg(meta.fileSize)
                         .arg(QString::fromStdString(formatSha256(meta.sha256))));

    {
        const ProtocolError ackErr = writePacket(reader.transport(), Packet::ack(0), false);
        if (!ackErr.ok()) {
            partFile.close();
            const auto err = TransferError::fromProtocol(ackErr);
            emitTerminalError(onEvent, err);
            return err;
        }
    }

    // 2. Receive DATA chunks (seq = 1..=N) and EOF (seq = N + 1)
    const auto started = Clock::now();
    auto lastActivity = Clock::now();
    uint32_t expectedSeq = 1;
    const uint32_t totalChunks = meta.totalChunks();
    const uint32_t eofSeq = (totalChunks == std::numeric_limits<uint32_t>::max())
                                ? totalChunks
                                : totalChunks + 1;
    uint64_t bytesWritten = 0;
    uint32_t retries = 0;

    while (true) {
        if (cancel.load(std::memory_order_relaxed)) {
            partFile.close();
            writePacket(reader.transport(), Packet::cancel(expectedSeq), true);
            TransferEvent ev;
            ev.kind = TransferEvent::Kind::Cancelled;
            emitEvent(onEvent, ev);
            return TransferError::cancelled();
        }

        const auto idleElapsedMs =
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - lastActivity).count();
        const int remainingIdleMs = config.receiverIdleTimeoutMs - static_cast<int>(idleElapsedMs);
        if (remainingIdleMs <= 0) {
            partFile.close();
            const auto err = TransferError::fromProtocol(ProtocolError::timeout());
            emitTerminalError(onEvent, err);
            return err;
        }

        Packet pkt;
        const ProtocolError readErr = reader.readPacket(
            pkt, remainingIdleMs, config.frameInactivityTimeoutMs, cancel);

        if (readErr.ok()) {
            if (pkt.type == PacketType::Meta && pkt.seq == 0 && expectedSeq == 1) {
                // Sender missed ACK(0); verify identical META and re-ACK.
                MetaPayload dupMeta;
                if (MetaPayload::decode(pkt.payload.data(), pkt.payload.size(), dupMeta).ok() &&
                    dupMeta == meta) {
                    ++retries;
                    lastActivity = Clock::now();
                    const ProtocolError wErr = writePacket(reader.transport(), Packet::ack(0), false);
                    if (!wErr.ok()) {
                        partFile.close();
                        const auto err = TransferError::fromProtocol(wErr);
                        emitTerminalError(onEvent, err);
                        return err;
                    }
                }
            } else if (pkt.type == PacketType::Data) {
                if (pkt.seq == expectedSeq && pkt.seq < eofSeq) {
                    const uint64_t newTotal = bytesWritten + pkt.payload.size();
                    if (newTotal > meta.fileSize) {
                        partFile.close();
                        const std::string msg =
                            "received data exceeds declared file size (" +
                            std::to_string(newTotal) + " > " + std::to_string(meta.fileSize) + ")";
                        writePacket(reader.transport(), Packet::error(pkt.seq, msg), false);
                        const auto err =
                            TransferError::fromProtocol(ProtocolError::invalidPayload(msg));
                        emitTerminalError(onEvent, err);
                        return err;
                    }

                    if (!pkt.payload.empty()) {
                        const qint64 written = partFile.write(
                            reinterpret_cast<const char*>(pkt.payload.data()),
                            static_cast<qint64>(pkt.payload.size()));
                        if (written != static_cast<qint64>(pkt.payload.size())) {
                            const QString ioMsg = partFile.errorString();
                            partFile.close();
                            const auto err = TransferError::io(ioMsg);
                            emitTerminalError(onEvent, err);
                            return err;
                        }
                    }

                    bytesWritten = newTotal;
                    ++expectedSeq;
                    lastActivity = Clock::now();

                    const ProtocolError ackErr =
                        writePacket(reader.transport(), Packet::ack(pkt.seq), false);
                    if (!ackErr.ok()) {
                        partFile.close();
                        const auto err = TransferError::fromProtocol(ackErr);
                        emitTerminalError(onEvent, err);
                        return err;
                    }

                    TransferEvent progEv;
                    progEv.kind = TransferEvent::Kind::Progress;
                    progEv.bytesTransferred = bytesWritten;
                    progEv.totalBytes = meta.fileSize;
                    progEv.elapsedSecs = elapsedSeconds(started);
                    progEv.retries = retries;
                    emitEvent(onEvent, progEv);
                } else if (pkt.seq > 0 && pkt.seq < expectedSeq) {
                    // Duplicate chunk (previous ACK was lost); re-ACK without rewriting.
                    ++retries;
                    lastActivity = Clock::now();
                    TransferEvent retryEv;
                    retryEv.kind = TransferEvent::Kind::Retry;
                    retryEv.seq = pkt.seq;
                    retryEv.attempt = retries;
                    retryEv.maxRetries = config.maxRetries;
                    retryEv.message = QStringLiteral("duplicate chunk re-ACK");
                    emitEvent(onEvent, retryEv);

                    const ProtocolError ackErr =
                        writePacket(reader.transport(), Packet::ack(pkt.seq), false);
                    if (!ackErr.ok()) {
                        partFile.close();
                        const auto err = TransferError::fromProtocol(ackErr);
                        emitTerminalError(onEvent, err);
                        return err;
                    }
                } else {
                    ++retries;
                    const ProtocolError nackErr = writePacket(
                        reader.transport(),
                        Packet::nack(expectedSeq, "unexpected sequence number"),
                        false);
                    if (!nackErr.ok()) {
                        partFile.close();
                        const auto err = TransferError::fromProtocol(nackErr);
                        emitTerminalError(onEvent, err);
                        return err;
                    }
                }
            } else if (pkt.type == PacketType::Eof) {
                if (pkt.seq == eofSeq && expectedSeq == eofSeq && bytesWritten == meta.fileSize) {
                    {
                        TransferEvent ev;
                        ev.kind = TransferEvent::Kind::VerifyingHash;
                        emitEvent(onEvent, ev);
                    }
                    emitLog(onEvent,
                            QStringLiteral("EOF received; verifying SHA-256 of .part file..."));

                    // Flush, sync, and close .part before hashing & renaming (critical on Windows).
                    QString syncErr;
                    if (!syncOpenFile(partFile, syncErr)) {
                        partFile.close();
                        const auto err = TransferError::io(syncErr);
                        emitTerminalError(onEvent, err);
                        return err;
                    }
                    partFile.close();

                    uint64_t diskSize = 0;
                    Sha256Digest actualSha256{};
                    const TransferError hashErr =
                        computeFileSha256(partPath, cancel, diskSize, actualSha256);
                    if (!hashErr.ok()) {
                        emitTerminalError(onEvent, hashErr);
                        return hashErr;
                    }

                    if (diskSize == meta.fileSize && actualSha256 == meta.sha256) {
                        QString renameErr;
                        if (!atomicRenameReplace(partPath, finalPath, renameErr)) {
                            const auto err = TransferError::io(
                                QStringLiteral("failed to rename .part file: %1").arg(renameErr));
                            emitTerminalError(onEvent, err);
                            return err;
                        }
                        partGuard.disarm();

                        const ProtocolError ackErr =
                            writePacket(reader.transport(), Packet::ack(eofSeq), false);
                        if (!ackErr.ok()) {
                            const auto err = TransferError::fromProtocol(ackErr);
                            emitTerminalError(onEvent, err);
                            return err;
                        }

                        outSummary.filename = safeName;
                        outSummary.path = finalPath;
                        outSummary.bytesTransferred = bytesWritten;
                        outSummary.sha256 = actualSha256;
                        outSummary.elapsedSecs = elapsedSeconds(started);
                        outSummary.retries = retries;

                        emitLog(onEvent,
                                QStringLiteral("SHA-256 verified! Saved to '%1'.")
                                    .arg(QDir::toNativeSeparators(outSummary.path)));

                        TransferEvent doneEv;
                        doneEv.kind = TransferEvent::Kind::Completed;
                        doneEv.summary = outSummary;
                        emitEvent(onEvent, doneEv);
                        return TransferError::none();
                    } else {
                        const QString expectedHex = QString::fromStdString(formatSha256(meta.sha256));
                        const QString actualHex = QString::fromStdString(formatSha256(actualSha256));
                        partGuard.cleanupNow();
                        writePacket(reader.transport(),
                                    Packet::error(eofSeq, "SHA-256 mismatch"), false);
                        const auto err = TransferError::hashMismatch(expectedHex, actualHex);
                        emitTerminalError(onEvent, err);
                        return err;
                    }
                } else {
                    ++retries;
                    const ProtocolError nackErr = writePacket(
                        reader.transport(),
                        Packet::nack(expectedSeq, "premature EOF"),
                        false);
                    if (!nackErr.ok()) {
                        partFile.close();
                        const auto err = TransferError::fromProtocol(nackErr);
                        emitTerminalError(onEvent, err);
                        return err;
                    }
                }
            } else if (pkt.type == PacketType::Cancel) {
                partFile.close();
                TransferEvent ev;
                ev.kind = TransferEvent::Kind::Cancelled;
                emitEvent(onEvent, ev);
                return TransferError::remoteCancelled();
            } else if (pkt.type == PacketType::Error) {
                partFile.close();
                const auto err =
                    TransferError::remoteError(QString::fromStdString(pkt.payloadAsString()));
                emitTerminalError(onEvent, err);
                return err;
            }
        } else if (readErr.code == ProtocolErrorCode::CorruptFrame) {
            ++retries;
            const QString reason = QString::fromStdString(readErr.message);
            TransferEvent retryEv;
            retryEv.kind = TransferEvent::Kind::Retry;
            retryEv.seq = expectedSeq;
            retryEv.attempt = retries;
            retryEv.maxRetries = config.maxRetries;
            retryEv.message = reason;
            emitEvent(onEvent, retryEv);

            emitLog(onEvent, QStringLiteral("Corrupt frame for seq=%1 (%2); sending NACK")
                                 .arg(expectedSeq)
                                 .arg(reason));
            const ProtocolError nackErr = writePacket(
                reader.transport(), Packet::nack(expectedSeq, readErr.message), false);
            if (!nackErr.ok()) {
                partFile.close();
                const auto err = TransferError::fromProtocol(nackErr);
                emitTerminalError(onEvent, err);
                return err;
            }
        } else if (readErr.code == ProtocolErrorCode::FrameTimeout) {
            ++retries;
            const QString reason = QStringLiteral("incomplete frame timed out");
            TransferEvent retryEv;
            retryEv.kind = TransferEvent::Kind::Retry;
            retryEv.seq = expectedSeq;
            retryEv.attempt = retries;
            retryEv.maxRetries = config.maxRetries;
            retryEv.message = reason;
            emitEvent(onEvent, retryEv);

            emitLog(onEvent,
                    QStringLiteral("Incomplete frame timed out for seq=%1; sending NACK")
                        .arg(expectedSeq));
            const ProtocolError nackErr = writePacket(
                reader.transport(), Packet::nack(expectedSeq, reason.toStdString()), false);
            if (!nackErr.ok()) {
                partFile.close();
                const auto err = TransferError::fromProtocol(nackErr);
                emitTerminalError(onEvent, err);
                return err;
            }
        } else if (readErr.code == ProtocolErrorCode::Timeout) {
            // Loop top checks idle timeout and aborts cleanly.
            continue;
        } else if (readErr.code == ProtocolErrorCode::Cancelled) {
            partFile.close();
            writePacket(reader.transport(), Packet::cancel(expectedSeq), true);
            TransferEvent ev;
            ev.kind = TransferEvent::Kind::Cancelled;
            emitEvent(onEvent, ev);
            return TransferError::cancelled();
        } else {
            partFile.close();
            const auto err = TransferError::fromProtocol(readErr);
            emitTerminalError(onEvent, err);
            return err;
        }
    }
}

} // namespace uartdrop
