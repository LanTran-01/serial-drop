#include <QtTest/QtTest>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>

#include "protocol.h"
#include "transfer.h"

using namespace uartdrop;

namespace {

using FaultInjector = std::function<void(const uint8_t*, size_t, std::vector<uint8_t>&)>;

/// Fault-injecting unidirectional in-memory byte queue with read timeout & chunked read simulation.
struct SharedHalf {
    std::mutex mutex;
    std::condition_variable ready;
    std::deque<uint8_t> buf;
    bool closed = false;
    size_t maxReadChunk = 4096;
    FaultInjector fault;

    SharedHalf(size_t chunk, FaultInjector injector)
        : maxReadChunk(chunk), fault(std::move(injector)) {}
};

class PipeEnd final : public ITransport {
public:
    PipeEnd(std::shared_ptr<SharedHalf> rx, std::shared_ptr<SharedHalf> tx, int readTimeoutMs = 20)
        : m_rx(std::move(rx)), m_tx(std::move(tx)), m_readTimeoutMs(readTimeoutMs) {}

    ~PipeEnd() override {
        std::lock_guard<std::mutex> lock(m_tx->mutex);
        m_tx->closed = true;
        m_tx->ready.notify_all();
    }

    int readSome(uint8_t* out, size_t maxBytes, int timeoutMs, std::string& /*errorOut*/) override {
        const int waitMs = (timeoutMs >= 0) ? std::min(timeoutMs, m_readTimeoutMs) : m_readTimeoutMs;
        std::unique_lock<std::mutex> lock(m_rx->mutex);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(waitMs);

        while (m_rx->buf.empty()) {
            if (m_rx->closed) {
                return 0;
            }
            if (m_rx->ready.wait_until(lock, deadline) == std::cv_status::timeout) {
                if (m_rx->buf.empty() && !m_rx->closed) {
                    return -1;
                }
            }
        }

        const size_t n = std::min({maxBytes, m_rx->maxReadChunk, m_rx->buf.size()});
        for (size_t i = 0; i < n; ++i) {
            out[i] = m_rx->buf.front();
            m_rx->buf.pop_front();
        }
        return static_cast<int>(n);
    }

    bool writeAll(const uint8_t* data, size_t len, std::string& errorOut) override {
        std::lock_guard<std::mutex> lock(m_tx->mutex);
        if (m_tx->closed) {
            errorOut = "pipe closed";
            return false;
        }
        std::vector<uint8_t> transformed;
        transformed.reserve(len);
        if (m_tx->fault) {
            m_tx->fault(data, len, transformed);
        } else {
            transformed.insert(transformed.end(), data, data + len);
        }
        m_tx->buf.insert(m_tx->buf.end(), transformed.begin(), transformed.end());
        m_tx->ready.notify_all();
        return true;
    }

    bool flush(std::string& /*errorOut*/) override { return true; }

private:
    std::shared_ptr<SharedHalf> m_rx;
    std::shared_ptr<SharedHalf> m_tx;
    int m_readTimeoutMs = 20;
};

std::pair<std::unique_ptr<PipeEnd>, std::unique_ptr<PipeEnd>> makePipePair(
    size_t aToBChunk,
    size_t bToAChunk,
    FaultInjector aToBFault = nullptr,
    FaultInjector bToAFault = nullptr) {
    auto aToB = std::make_shared<SharedHalf>(aToBChunk, std::move(aToBFault));
    auto bToA = std::make_shared<SharedHalf>(bToAChunk, std::move(bToAFault));
    return {
        std::make_unique<PipeEnd>(bToA, aToB, 20),
        std::make_unique<PipeEnd>(aToB, bToA, 20),
    };
}

class ChunkyBufferTransport final : public ITransport {
public:
    ChunkyBufferTransport(std::vector<uint8_t> data, size_t step)
        : m_data(std::move(data)), m_step(step) {}

    int readSome(uint8_t* buf, size_t maxBytes, int /*timeoutMs*/, std::string& /*errorOut*/) override {
        if (m_pos >= m_data.size()) {
            return 0;
        }
        const size_t n = std::min({maxBytes, m_step, m_data.size() - m_pos});
        std::copy(m_data.begin() + static_cast<std::ptrdiff_t>(m_pos),
                  m_data.begin() + static_cast<std::ptrdiff_t>(m_pos + n),
                  buf);
        m_pos += n;
        return static_cast<int>(n);
    }

    bool writeAll(const uint8_t*, size_t, std::string&) override { return true; }
    bool flush(std::string&) override { return true; }

private:
    std::vector<uint8_t> m_data;
    size_t m_pos = 0;
    size_t m_step = 1;
};

TransferConfig fastTestConfig() {
    TransferConfig cfg;
    cfg.chunkSize = kDefaultChunkSize;
    cfg.maxRetries = 5;
    cfg.ackTimeoutMs = 250;
    cfg.eofTimeoutMs = 5000;
    cfg.frameInactivityTimeoutMs = 80;
    cfg.receiverIdleTimeoutMs = 5000;
    return cfg;
}

std::vector<uint8_t> deterministicRandomBytes(size_t len, uint64_t seed) {
    uint64_t x = seed;
    std::vector<uint8_t> out;
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        x ^= x << 13U;
        x ^= x >> 7U;
        x ^= x << 17U;
        out.push_back(static_cast<uint8_t>(x & 0xFFU));
    }
    return out;
}

bool writeAllFile(const QString& path, const std::vector<uint8_t>& data) {
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return false;
    }
    if (!data.empty()) {
        const qint64 n = f.write(reinterpret_cast<const char*>(data.data()),
                                 static_cast<qint64>(data.size()));
        if (n != static_cast<qint64>(data.size())) {
            return false;
        }
    }
    return f.flush();
}

std::vector<uint8_t> readAllFile(const QString& path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    const QByteArray bytes = f.readAll();
    return std::vector<uint8_t>(
        reinterpret_cast<const uint8_t*>(bytes.constData()),
        reinterpret_cast<const uint8_t*>(bytes.constData() + bytes.size()));
}

void runCleanTransferCase(const QString& filename, const std::vector<uint8_t>& payload, uint16_t chunkSize) {
    QTemporaryDir srcDir;
    QTemporaryDir dstDir;
    QVERIFY(srcDir.isValid());
    QVERIFY(dstDir.isValid());

    const QString srcFile = srcDir.filePath(filename);
    QVERIFY(writeAllFile(srcFile, payload));

    auto [senderPipe, receiverPipe] = makePipePair(4096, 4096);
    TransferConfig cfg = fastTestConfig();
    cfg.chunkSize = chunkSize;

    std::atomic<bool> cancelS{false};
    std::atomic<bool> cancelR{false};

    TransferSummary recvSummary;
    TransferError recvErr;
    std::thread recvThread([&]() {
        recvErr = receiveFile(*receiverPipe, dstDir.path(), cfg, nullptr, cancelR, recvSummary);
    });

    TransferSummary sendSummary;
    const TransferError sendErr = sendFile(*senderPipe, srcFile, cfg, nullptr, cancelS, sendSummary);
    recvThread.join();

    QVERIFY2(sendErr.ok(), qPrintable(sendErr.toString()));
    QVERIFY2(recvErr.ok(), qPrintable(recvErr.toString()));
    QCOMPARE(sendSummary.sha256, recvSummary.sha256);
    QCOMPARE(sendSummary.bytesTransferred, static_cast<uint64_t>(payload.size()));
    QCOMPARE(recvSummary.bytesTransferred, static_cast<uint64_t>(payload.size()));
    QCOMPARE(recvSummary.retries, 0U);
    QCOMPARE(sendSummary.retries, 0U);

    QCOMPARE(readAllFile(recvSummary.path), payload);
    QVERIFY(!QFile::exists(dstDir.filePath(filename + QStringLiteral(".part"))));
}

} // namespace

class TestUartDrop : public QObject {
    Q_OBJECT

private slots:
    void crc32StandardVector() {
        const char* check = "123456789";
        QCOMPARE(crc32(reinterpret_cast<const uint8_t*>(check), 9), 0xCBF43926U);
    }

    void cobsEdgeCases() {
        const std::vector<std::vector<uint8_t>> cases = {
            {0x00},
            {0x00, 0x00},
            {0x11, 0x22, 0x00, 0x33},
            std::vector<uint8_t>(254, 0x42),
            []() {
                std::vector<uint8_t> v(255, 0x42);
                v[254] = 0x00;
                return v;
            }(),
            std::vector<uint8_t>(512, 0xAB),
            deterministicRandomBytes(1024, 0xCAFEBABE12345678ULL),
        };

        for (const auto& input : cases) {
            const auto encoded = cobsEncode(input.data(), input.size());
            QVERIFY(std::find(encoded.begin(), encoded.end(), 0x00) == encoded.end());
            std::vector<uint8_t> decoded;
            std::string err;
            QVERIFY2(cobsDecode(encoded.data(), encoded.size(), decoded, err), err.c_str());
            QCOMPARE(decoded, input);
        }
    }

    void packetRoundtripAllTypes() {
        const std::array<PacketType, 7> types = {
            PacketType::Meta, PacketType::Data, PacketType::Ack, PacketType::Nack,
            PacketType::Eof, PacketType::Cancel, PacketType::Error,
        };

        for (size_t idx = 0; idx < types.size(); ++idx) {
            std::vector<uint8_t> payload = {0x00, 0x01, 0xFF, 0x00, static_cast<uint8_t>(idx), 0x42};
            Packet pkt = Packet::make(types[idx], static_cast<uint32_t>(idx * 17), payload);
            std::vector<uint8_t> frame;
            QVERIFY(pkt.encodeFrame(frame).ok());
            QCOMPARE(frame.back(), kFrameDelimiter);
            QVERIFY(std::find(frame.begin(), frame.end() - 1, kFrameDelimiter) == frame.end() - 1);

            Packet decoded;
            QVERIFY(Packet::decodeFrame(frame.data(), frame.size() - 1, decoded).ok());
            QCOMPARE(decoded, pkt);
        }
    }

    void crc32DetectsSingleBitCorruption() {
        const std::string text = "hello serial world";
        Packet pkt = Packet::make(PacketType::Data, 42,
                                  std::vector<uint8_t>(text.begin(), text.end()));
        std::vector<uint8_t> raw;
        QVERIFY(pkt.encodeRaw(raw).ok());
        raw[kHeaderSize + 3] ^= 0x04;
        Packet decoded;
        const ProtocolError err = Packet::decodeRaw(raw.data(), raw.size(), decoded);
        QCOMPARE(err.code, ProtocolErrorCode::CorruptFrame);
    }

    void metaPayloadRoundtripAndSanitization() {
        MetaPayload meta;
        meta.filename = "../../etc/evil.txt";
        meta.fileSize = 123456;
        meta.chunkSize = kDefaultChunkSize;
        meta.sha256.fill(0xAB);

        std::vector<uint8_t> bytes;
        QVERIFY(meta.encode(bytes).ok());

        MetaPayload decoded;
        QVERIFY(MetaPayload::decode(bytes.data(), bytes.size(), decoded).ok());
        QCOMPARE(decoded.filename, std::string("evil.txt"));
        QCOMPARE(decoded.fileSize, uint64_t{123456});
        QCOMPARE(decoded.chunkSize, kDefaultChunkSize);
        QCOMPARE(decoded.sha256, meta.sha256);
    }

    void sanitizeFilenameBlocksTraversalAndReservedNames() {
        QCOMPARE(sanitizeFilename("../../evil.txt"), std::string("evil.txt"));
        QCOMPARE(sanitizeFilename(R"(C:\Windows\System32\..\cmd.exe)"), std::string("cmd.exe"));
        QCOMPARE(sanitizeFilename("/etc/passwd"), std::string("passwd"));
        QCOMPARE(sanitizeFilename(".."), std::string("unnamed_file"));
        QCOMPARE(sanitizeFilename("../../"), std::string("unnamed_file"));
        QCOMPARE(sanitizeFilename("   ...  "), std::string("unnamed_file"));
        QCOMPARE(sanitizeFilename("CON.txt"), std::string("_CON.txt"));
        QCOMPARE(sanitizeFilename("com1"), std::string("_com1"));
        QCOMPARE(sanitizeFilename("my:bad*file?.bin"), std::string("mybadfile.bin"));
        QCOMPARE(sanitizeFilename("good-file_01.tar.gz"), std::string("good-file_01.tar.gz"));
    }

    void frameReaderHandlesPartialReadsAndCoalescedFrames() {
        const std::string s1 = "first chunk";
        const std::string s2 = "second chunk";
        Packet p1 = Packet::make(PacketType::Data, 1, std::vector<uint8_t>(s1.begin(), s1.end()));
        Packet p2 = Packet::make(PacketType::Data, 2, std::vector<uint8_t>(s2.begin(), s2.end()));

        std::vector<uint8_t> f1;
        std::vector<uint8_t> f2;
        QVERIFY(p1.encodeFrame(f1).ok());
        QVERIFY(p2.encodeFrame(f2).ok());

        std::vector<uint8_t> wire = {0x00, 0x00};
        wire.insert(wire.end(), f1.begin(), f1.end());
        wire.insert(wire.end(), f2.begin(), f2.end());

        ChunkyBufferTransport transport(wire, 3);
        FrameReader reader(transport);
        std::atomic<bool> cancel{false};

        Packet r1;
        Packet r2;
        QVERIFY(reader.readPacket(r1, 1000, -1, cancel).ok());
        QVERIFY(reader.readPacket(r2, 1000, -1, cancel).ok());
        QCOMPARE(r1, p1);
        QCOMPARE(r2, p2);
    }

    void formatSha256MatchesExpectedHex() {
        Sha256Digest digest{};
        digest[0] = 0x01;
        digest[1] = 0xAB;
        digest[31] = 0xFF;
        const std::string hex = formatSha256(digest);
        QCOMPARE(hex.size(), size_t{64});
        QVERIFY(hex.rfind("01ab", 0) == 0);
        QVERIFY(hex.substr(hex.size() - 2) == "ff");
    }

    void cleanTransferZeroByteFile() {
        runCleanTransferCase(QStringLiteral("empty.bin"), {}, 4096);
    }

    void cleanTransferSmallTextFile() {
        const std::string s = "Hello over UART!\nLine 2 with UTF-8: \xc3\xa9\xe2\x9c\x93\n";
        runCleanTransferCase(QStringLiteral("hello.txt"),
                             std::vector<uint8_t>(s.begin(), s.end()), 4096);
    }

    void cleanTransferMultiMegabyteBinaryFile() {
        auto data = deterministicRandomBytes(2621440 + 137, 0xDEADBEEFCAFEBABEULL);
        runCleanTransferCase(QStringLiteral("firmware_image.bin"), data, 16384);
    }

    void corruptedByteInjectionTriggersNackAndRecovers() {
        QTemporaryDir srcDir;
        QTemporaryDir dstDir;
        const auto payload = deterministicRandomBytes(40000, 0x123456789ABCDEF0ULL);
        const QString srcFile = srcDir.filePath(QStringLiteral("corrupt_test.bin"));
        QVERIFY(writeAllFile(srcFile, payload));

        size_t writeCalls = 0;
        FaultInjector corruptSender = [writeCalls](const uint8_t* in, size_t len,
                                                   std::vector<uint8_t>& out) mutable {
            out.insert(out.end(), in, in + len);
            if (len > 10) {
                ++writeCalls;
                if (writeCalls == 3 || writeCalls == 7) {
                    const size_t idx = out.size() / 2;
                    out[idx] = (out[idx] == 0x01) ? 0x02 : static_cast<uint8_t>(out[idx] ^ 0x01);
                }
            }
        };

        auto [senderPipe, receiverPipe] = makePipePair(512, 512, corruptSender, nullptr);
        const TransferConfig cfg = fastTestConfig();
        std::atomic<bool> cancelS{false};
        std::atomic<bool> cancelR{false};

        TransferSummary recvSummary;
        TransferError recvErr;
        std::thread recvThread([&]() {
            recvErr = receiveFile(*receiverPipe, dstDir.path(), cfg, nullptr, cancelR, recvSummary);
        });

        bool sawNackRetry = false;
        auto onSendEvent = [&](const TransferEvent& ev) {
            if (ev.kind == TransferEvent::Kind::Retry &&
                ev.message.contains(QStringLiteral("NACK"))) {
                sawNackRetry = true;
            }
        };

        TransferSummary sendSummary;
        const TransferError sendErr =
            sendFile(*senderPipe, srcFile, cfg, onSendEvent, cancelS, sendSummary);
        recvThread.join();

        QVERIFY2(sendErr.ok(), qPrintable(sendErr.toString()));
        QVERIFY2(recvErr.ok(), qPrintable(recvErr.toString()));
        QCOMPARE(sendSummary.sha256, recvSummary.sha256);
        QVERIFY(sendSummary.retries >= 2);
        QCOMPARE(readAllFile(recvSummary.path), payload);
        QVERIFY(sawNackRetry);
    }

    void droppedBytesAndPartialReadsRecoverViaTimeoutRetry() {
        QTemporaryDir srcDir;
        QTemporaryDir dstDir;
        const auto payload = deterministicRandomBytes(25000, 0xFEEDFACE11223344ULL);
        const QString srcFile = srcDir.filePath(QStringLiteral("drop_test.bin"));
        QVERIFY(writeAllFile(srcFile, payload));

        size_t frameNum = 0;
        FaultInjector dropFault = [frameNum](const uint8_t* in, size_t len,
                                             std::vector<uint8_t>& out) mutable {
            if (len > 10) {
                ++frameNum;
                if (frameNum == 2) {
                    out.insert(out.end(), in, in + (len / 2));
                    return;
                }
                if (frameNum == 5) {
                    return;
                }
            }
            out.insert(out.end(), in, in + len);
        };

        auto [senderPipe, receiverPipe] = makePipePair(19, 7, dropFault, nullptr);
        const TransferConfig cfg = fastTestConfig();
        std::atomic<bool> cancelS{false};
        std::atomic<bool> cancelR{false};

        TransferSummary recvSummary;
        TransferError recvErr;
        std::thread recvThread([&]() {
            recvErr = receiveFile(*receiverPipe, dstDir.path(), cfg, nullptr, cancelR, recvSummary);
        });

        TransferSummary sendSummary;
        const TransferError sendErr = sendFile(*senderPipe, srcFile, cfg, nullptr, cancelS, sendSummary);
        recvThread.join();

        QVERIFY2(sendErr.ok(), qPrintable(sendErr.toString()));
        QVERIFY2(recvErr.ok(), qPrintable(recvErr.toString()));
        QCOMPARE(sendSummary.sha256, recvSummary.sha256);
        QVERIFY(sendSummary.retries >= 2);
        QCOMPARE(readAllFile(recvSummary.path), payload);
    }

    void pathTraversalInRawMetaIsSanitizedInsideDestDir() {
        QTemporaryDir outerDir;
        const QString destDir = outerDir.filePath(QStringLiteral("inbox"));
        QVERIFY(QDir().mkpath(destDir));

        auto [senderPipe, receiverPipe] = makePipePair(1024, 1024);
        const TransferConfig cfg = fastTestConfig();
        std::atomic<bool> cancelR{false};

        TransferSummary recvSummary;
        TransferError recvErr;
        std::thread recvThread([&]() {
            recvErr = receiveFile(*receiverPipe, destDir, cfg, nullptr, cancelR, recvSummary);
        });

        const std::string content = "safe content despite malicious filename";
        const QByteArray digestBytes = QCryptographicHash::hash(
            QByteArray(content.data(), static_cast<int>(content.size())),
            QCryptographicHash::Sha256);
        const std::string evilName = "../../evil.txt";

        std::vector<uint8_t> rawMeta;
        const uint64_t fsz = content.size();
        for (unsigned i = 0; i < 8; ++i) rawMeta.push_back(static_cast<uint8_t>((fsz >> (8U * i)) & 0xFFU));
        rawMeta.push_back(0x00);
        rawMeta.push_back(0x10); // 4096 LE
        for (int i = 0; i < 32; ++i) rawMeta.push_back(static_cast<uint8_t>(digestBytes[i]));
        rawMeta.push_back(static_cast<uint8_t>(evilName.size() & 0xFFU));
        rawMeta.push_back(static_cast<uint8_t>((evilName.size() >> 8U) & 0xFFU));
        rawMeta.insert(rawMeta.end(), evilName.begin(), evilName.end());

        FrameReader fr(*senderPipe);
        std::atomic<bool> cancelS{false};

        QVERIFY(writePacket(fr.transport(), Packet::make(PacketType::Meta, 0, rawMeta), true).ok());
        Packet ack0;
        QVERIFY(fr.readPacket(ack0, 2000, -1, cancelS).ok());
        QCOMPARE(ack0.type, PacketType::Ack);
        QCOMPARE(ack0.seq, 0U);

        QVERIFY(writePacket(fr.transport(),
                            Packet::make(PacketType::Data, 1,
                                         std::vector<uint8_t>(content.begin(), content.end())),
                            false).ok());
        Packet ack1;
        QVERIFY(fr.readPacket(ack1, 2000, -1, cancelS).ok());
        QCOMPARE(ack1.type, PacketType::Ack);
        QCOMPARE(ack1.seq, 1U);

        QVERIFY(writePacket(fr.transport(), Packet::eof(2), false).ok());
        Packet ack2;
        QVERIFY(fr.readPacket(ack2, 2000, -1, cancelS).ok());
        QCOMPARE(ack2.type, PacketType::Ack);
        QCOMPARE(ack2.seq, 2U);

        recvThread.join();
        QVERIFY2(recvErr.ok(), qPrintable(recvErr.toString()));
        QCOMPARE(recvSummary.filename, QStringLiteral("evil.txt"));
        QCOMPARE(recvSummary.path, QDir(destDir).filePath(QStringLiteral("evil.txt")));
        QVERIFY(QFile::exists(QDir(destDir).filePath(QStringLiteral("evil.txt"))));
        QVERIFY(!QFile::exists(outerDir.filePath(QStringLiteral("evil.txt"))));
        QCOMPARE(readAllFile(recvSummary.path),
                 std::vector<uint8_t>(content.begin(), content.end()));
    }

    void midTransferCancellationCleansUpPartFile() {
        QTemporaryDir srcDir;
        QTemporaryDir dstDir;
        const auto payload = deterministicRandomBytes(200000, 0x9988776655443322ULL);
        const QString srcFile = srcDir.filePath(QStringLiteral("cancel_me.bin"));
        QVERIFY(writeAllFile(srcFile, payload));

        auto [senderPipe, receiverPipe] = makePipePair(4096, 4096);
        TransferConfig cfg = fastTestConfig();
        cfg.chunkSize = 2048;

        std::atomic<bool> cancelS{false};
        std::atomic<bool> cancelR{false};

        TransferSummary recvSummary;
        TransferError recvErr;
        std::thread recvThread([&]() {
            recvErr = receiveFile(*receiverPipe, dstDir.path(), cfg, nullptr, cancelR, recvSummary);
        });

        auto onSendEvent = [&](const TransferEvent& ev) {
            if (ev.kind == TransferEvent::Kind::Progress && ev.bytesTransferred >= 8192) {
                cancelS.store(true, std::memory_order_relaxed);
            }
        };

        TransferSummary sendSummary;
        const TransferError sendErr =
            sendFile(*senderPipe, srcFile, cfg, onSendEvent, cancelS, sendSummary);
        recvThread.join();

        QCOMPARE(sendErr.code, TransferErrorCode::Cancelled);
        QCOMPARE(recvErr.code, TransferErrorCode::RemoteCancelled);

        const QStringList entries = QDir(dstDir.path()).entryList(QDir::NoDotAndDotDot | QDir::AllEntries);
        QVERIFY2(entries.isEmpty(), qPrintable(entries.join(QStringLiteral(", "))));
    }

    void sha256MismatchDeletesPartFileAndReturnsError() {
        QTemporaryDir dstDir;
        auto [senderPipe, receiverPipe] = makePipePair(1024, 1024);
        const TransferConfig cfg = fastTestConfig();
        std::atomic<bool> cancelR{false};

        TransferSummary recvSummary;
        TransferError recvErr;
        std::thread recvThread([&]() {
            recvErr = receiveFile(*receiverPipe, dstDir.path(), cfg, nullptr, cancelR, recvSummary);
        });

        const std::string data = "actual data";
        MetaPayload meta;
        meta.filename = "badhash.bin";
        meta.fileSize = data.size();
        meta.chunkSize = 4096;
        meta.sha256.fill(0x11);

        std::vector<uint8_t> metaBytes;
        QVERIFY(meta.encode(metaBytes).ok());

        FrameReader fr(*senderPipe);
        std::atomic<bool> cancelS{false};
        Packet resp;

        QVERIFY(writePacket(fr.transport(), Packet::make(PacketType::Meta, 0, metaBytes), true).ok());
        QVERIFY(fr.readPacket(resp, 2000, -1, cancelS).ok());

        QVERIFY(writePacket(fr.transport(),
                            Packet::make(PacketType::Data, 1,
                                         std::vector<uint8_t>(data.begin(), data.end())),
                            false).ok());
        QVERIFY(fr.readPacket(resp, 2000, -1, cancelS).ok());

        QVERIFY(writePacket(fr.transport(), Packet::eof(2), false).ok());
        QVERIFY(fr.readPacket(resp, 2000, -1, cancelS).ok());
        QCOMPARE(resp.type, PacketType::Error);
        QVERIFY(resp.payloadAsString().find("SHA-256") != std::string::npos);

        recvThread.join();
        QCOMPARE(recvErr.code, TransferErrorCode::HashMismatch);
        QVERIFY(!QFile::exists(dstDir.filePath(QStringLiteral("badhash.bin"))));
        QVERIFY(!QFile::exists(dstDir.filePath(QStringLiteral("badhash.bin.part"))));
    }

    void lostAckTriggersDuplicateChunkRecoveryWithoutCorruption() {
        QTemporaryDir srcDir;
        QTemporaryDir dstDir;
        const auto payload = deterministicRandomBytes(32000, 0xAAAABBBBCCCCDDDDULL);
        const QString srcFile = srcDir.filePath(QStringLiteral("lost_ack.bin"));
        QVERIFY(writeAllFile(srcFile, payload));

        size_t ackWrites = 0;
        FaultInjector dropAck = [ackWrites](const uint8_t* in, size_t len,
                                            std::vector<uint8_t>& out) mutable {
            ++ackWrites;
            if (ackWrites == 3) {
                return;
            }
            out.insert(out.end(), in, in + len);
        };

        auto [senderPipe, receiverPipe] = makePipePair(1024, 1024, nullptr, dropAck);
        const TransferConfig cfg = fastTestConfig();
        std::atomic<bool> cancelS{false};
        std::atomic<bool> cancelR{false};

        TransferSummary recvSummary;
        TransferError recvErr;
        std::thread recvThread([&]() {
            recvErr = receiveFile(*receiverPipe, dstDir.path(), cfg, nullptr, cancelR, recvSummary);
        });

        TransferSummary sendSummary;
        const TransferError sendErr = sendFile(*senderPipe, srcFile, cfg, nullptr, cancelS, sendSummary);
        recvThread.join();

        QVERIFY2(sendErr.ok(), qPrintable(sendErr.toString()));
        QVERIFY2(recvErr.ok(), qPrintable(recvErr.toString()));
        QCOMPARE(sendSummary.sha256, recvSummary.sha256);
        QVERIFY(sendSummary.retries >= 1);
        QVERIFY(recvSummary.retries >= 1);
        QCOMPARE(readAllFile(recvSummary.path), payload);
    }

    void maxRetriesExceededAbortsCleanlyAndCleansPartFile() {
        QTemporaryDir srcDir;
        QTemporaryDir dstDir;
        const auto payload = deterministicRandomBytes(16384, 0x13572468ACE0BDF1ULL);
        const QString srcFile = srcDir.filePath(QStringLiteral("always_corrupt.bin"));
        QVERIFY(writeAllFile(srcFile, payload));

        size_t frames = 0;
        FaultInjector permanentCorrupt = [frames](const uint8_t* in, size_t len,
                                                  std::vector<uint8_t>& out) mutable {
            out.insert(out.end(), in, in + len);
            if (len > 10) {
                ++frames;
                if (frames >= 2) {
                    const size_t idx = out.size() / 2;
                    out[idx] = (out[idx] == 0x01) ? 0x02 : static_cast<uint8_t>(out[idx] ^ 0x01);
                }
            }
        };

        auto [senderPipe, receiverPipe] = makePipePair(2048, 2048, permanentCorrupt, nullptr);
        const TransferConfig cfg = fastTestConfig();
        std::atomic<bool> cancelS{false};
        std::atomic<bool> cancelR{false};

        TransferSummary recvSummary;
        TransferError recvErr;
        std::thread recvThread([&]() {
            recvErr = receiveFile(*receiverPipe, dstDir.path(), cfg, nullptr, cancelR, recvSummary);
        });

        TransferSummary sendSummary;
        const TransferError sendErr = sendFile(*senderPipe, srcFile, cfg, nullptr, cancelS, sendSummary);
        recvThread.join();

        QCOMPARE(sendErr.code, TransferErrorCode::MaxRetriesExceeded);
        QCOMPARE(sendErr.seq, 1U);
        QCOMPARE(sendErr.retries, 5U);
        QVERIFY(recvErr.code == TransferErrorCode::RemoteCancelled ||
                recvErr.code == TransferErrorCode::Protocol);
        QVERIFY(!QFile::exists(dstDir.filePath(QStringLiteral("always_corrupt.bin"))));
        QVERIFY(!QFile::exists(dstDir.filePath(QStringLiteral("always_corrupt.bin.part"))));
    }

    void receiverSideCancellationCleansUpPartFile() {
        QTemporaryDir srcDir;
        QTemporaryDir dstDir;
        const auto payload = deterministicRandomBytes(100000, 0x0102030405060708ULL);
        const QString srcFile = srcDir.filePath(QStringLiteral("recv_cancel.bin"));
        QVERIFY(writeAllFile(srcFile, payload));

        auto [senderPipe, receiverPipe] = makePipePair(4096, 4096);
        TransferConfig cfg = fastTestConfig();
        cfg.chunkSize = 2048;

        std::atomic<bool> cancelS{false};
        std::atomic<bool> cancelR{false};

        auto onRecvEvent = [&](const TransferEvent& ev) {
            if (ev.kind == TransferEvent::Kind::Progress && ev.bytesTransferred >= 8192) {
                cancelR.store(true, std::memory_order_relaxed);
            }
        };

        TransferSummary recvSummary;
        TransferError recvErr;
        std::thread recvThread([&]() {
            recvErr = receiveFile(*receiverPipe, dstDir.path(), cfg, onRecvEvent, cancelR, recvSummary);
        });

        TransferSummary sendSummary;
        const TransferError sendErr = sendFile(*senderPipe, srcFile, cfg, nullptr, cancelS, sendSummary);
        recvThread.join();

        QCOMPARE(recvErr.code, TransferErrorCode::Cancelled);
        QCOMPARE(sendErr.code, TransferErrorCode::RemoteCancelled);
        QVERIFY(!QFile::exists(dstDir.filePath(QStringLiteral("recv_cancel.bin"))));
        QVERIFY(!QFile::exists(dstDir.filePath(QStringLiteral("recv_cancel.bin.part"))));
    }
};

QTEST_MAIN(TestUartDrop)
#include "test_uartdrop.moc"
