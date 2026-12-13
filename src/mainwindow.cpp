#include "mainwindow.h"
#include "ui_mainwindow.h"

#include <algorithm>
#include <array>

#include <QButtonGroup>
#include <QCloseEvent>
#include <QDir>
#include <QDragEnterEvent>
#include <QDragLeaveEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QMetaObject>
#include <QMimeData>
#include <QUrl>

namespace {

constexpr std::array<uint16_t, 3> kChunkSizeOptions = {4096, 8192, 16384};

} // namespace

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent),
      ui(new Ui::MainWindow),
      m_previewCancel(std::make_shared<std::atomic<bool>>(false)),
      m_destDir(QDir::currentPath()),
      m_transferCancel(std::make_shared<std::atomic<bool>>(false)) {
    qRegisterMetaType<uartdrop::TransferEvent>("uartdrop::TransferEvent");
    qRegisterMetaType<uartdrop::Sha256Digest>("uartdrop::Sha256Digest");

    ui->setupUi(this);

    // Apply fixed-pitch font to monospace telemetry/hash/log fields.
    const QFont monoFont = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    ui->sendFileSizeValue->setFont(monoFont);
    ui->sendSha256Value->setFont(monoFont);
    ui->destDirEdit->setFont(monoFont);
    ui->incomingSizeValue->setFont(monoFont);
    ui->incomingSha256Value->setFont(monoFont);
    ui->savedPathValue->setFont(monoFont);
    ui->logTextEdit->setFont(monoFont);

    QFont boldFont = ui->dropTitleLabel->font();
    boldFont.setBold(true);
    ui->incomingFileValue->setFont(boldFont);

    // Style cancel/stop buttons as prominent destructive actions.
    const QString dangerBtnStyle = QStringLiteral(
        "QPushButton { background-color: #af2d2d; color: #ffffff; font-weight: bold; "
        "padding: 4px 12px; border-radius: 4px; }"
        "QPushButton:hover { background-color: #c73838; }"
        "QPushButton:pressed { background-color: #8f2323; }");
    ui->cancelSendButton->setStyleSheet(dangerBtnStyle);
    ui->stopReceiveButton->setStyleSheet(dangerBtnStyle);

    setDropZoneHighlighted(false);

    // Populate baud rate presets.
    int defaultBaudIdx = 0;
    for (size_t i = 0; i < uartdrop::kBaudRates.size(); ++i) {
        const uint32_t baud = uartdrop::kBaudRates[i];
        ui->baudComboBox->addItem(QString::number(baud), QVariant::fromValue<quint32>(baud));
        if (baud == uartdrop::kDefaultBaudRate) {
            defaultBaudIdx = static_cast<int>(i);
        }
    }
    ui->baudComboBox->setCurrentIndex(defaultBaudIdx);

    // Populate chunk size presets.
    int defaultChunkIdx = 0;
    for (size_t i = 0; i < kChunkSizeOptions.size(); ++i) {
        const uint16_t sz = kChunkSizeOptions[i];
        ui->chunkSizeComboBox->addItem(
            QStringLiteral("%1 bytes").arg(sz), QVariant::fromValue<quint16>(sz));
        if (sz == uartdrop::kDefaultChunkSize) {
            defaultChunkIdx = static_cast<int>(i);
        }
    }
    ui->chunkSizeComboBox->setCurrentIndex(defaultChunkIdx);

    // Exclusive Send / Receive mode toggle group.
    m_modeGroup = new QButtonGroup(this);
    m_modeGroup->setExclusive(true);
    m_modeGroup->addButton(ui->sendModeButton, static_cast<int>(AppMode::Send));
    m_modeGroup->addButton(ui->receiveModeButton, static_cast<int>(AppMode::Receive));

    ui->destDirEdit->setText(QDir::toNativeSeparators(m_destDir));

    connect(ui->refreshPortsButton, &QPushButton::clicked, this, &MainWindow::refreshPorts);
    connect(ui->portComboBox, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int) { updateUiState(); });
    connect(m_modeGroup, QOverload<int>::of(&QButtonGroup::idClicked),
            this, &MainWindow::onModeChanged);
    connect(ui->browseFileButton, &QPushButton::clicked, this, &MainWindow::onBrowseFile);
    connect(ui->chooseFolderButton, &QPushButton::clicked, this, &MainWindow::onChooseFolder);
    connect(ui->startSendButton, &QPushButton::clicked, this, &MainWindow::onStartSend);
    connect(ui->cancelSendButton, &QPushButton::clicked, this, &MainWindow::onCancelTransfer);
    connect(ui->startReceiveButton, &QPushButton::clicked, this, &MainWindow::onStartReceive);
    connect(ui->stopReceiveButton, &QPushButton::clicked, this, &MainWindow::onCancelTransfer);
    connect(ui->clearLogButton, &QPushButton::clicked, this, &MainWindow::onClearLog);

    refreshPorts();
    updateUiState();
    updateProgressDisplay();
}

MainWindow::~MainWindow() {
    m_previewCancel->store(true, std::memory_order_relaxed);
    m_transferCancel->store(true, std::memory_order_relaxed);
    joinPreviewThread();
    joinWorkerThread();
    delete ui;
}

void MainWindow::joinPreviewThread() {
    if (m_previewThread.joinable()) {
        m_previewThread.join();
    }
}

void MainWindow::joinWorkerThread() {
    if (m_workerThread.joinable()) {
        m_workerThread.join();
    }
}

void MainWindow::closeEvent(QCloseEvent* event) {
    m_previewCancel->store(true, std::memory_order_relaxed);
    m_transferCancel->store(true, std::memory_order_relaxed);
    joinPreviewThread();
    joinWorkerThread();
    QMainWindow::closeEvent(event);
}

void MainWindow::dragEnterEvent(QDragEnterEvent* event) {
    if (!m_workerActive && m_mode == AppMode::Send && event->mimeData()->hasUrls()) {
        for (const QUrl& url : event->mimeData()->urls()) {
            if (url.isLocalFile()) {
                event->acceptProposedAction();
                setDropZoneHighlighted(true);
                return;
            }
        }
    }
    event->ignore();
}

void MainWindow::dragLeaveEvent(QDragLeaveEvent* event) {
    setDropZoneHighlighted(false);
    QMainWindow::dragLeaveEvent(event);
}

void MainWindow::dropEvent(QDropEvent* event) {
    setDropZoneHighlighted(false);
    if (m_workerActive || m_mode != AppMode::Send || !event->mimeData()->hasUrls()) {
        event->ignore();
        return;
    }

    for (const QUrl& url : event->mimeData()->urls()) {
        if (url.isLocalFile()) {
            const QString localPath = url.toLocalFile();
            if (QFileInfo(localPath).isFile()) {
                selectSendFile(localPath);
            } else {
                appendLog(QStringLiteral("Dropped item is not a regular file."));
            }
            event->acceptProposedAction();
            return;
        }
    }
    event->ignore();
}

void MainWindow::setDropZoneHighlighted(bool highlighted) {
    if (highlighted) {
        ui->dropZoneFrame->setStyleSheet(QStringLiteral(
            "QFrame#dropZoneFrame { border: 2px dashed #50b4ff; border-radius: 6px; }"));
        ui->dropTitleLabel->setText(QStringLiteral("Drop file to select for serial transfer"));
    } else {
        ui->dropZoneFrame->setStyleSheet(QStringLiteral(
            "QFrame#dropZoneFrame { border: 1px dashed palette(mid); border-radius: 6px; }"));
        if (m_selectedFile.isEmpty()) {
            ui->dropTitleLabel->setText(
                QStringLiteral("Drag and drop a file here, or click Browse"));
            ui->dropPathLabel->clear();
        } else {
            const QFileInfo fi(m_selectedFile);
            ui->dropTitleLabel->setText(fi.fileName());
            ui->dropPathLabel->setText(QDir::toNativeSeparators(m_selectedFile));
        }
    }
}

void MainWindow::appendLog(const QString& line) {
    ui->logTextEdit->appendPlainText(line);
}

QString MainWindow::selectedPortName() const {
    return ui->portComboBox->currentData().toString();
}

uint32_t MainWindow::selectedBaudRate() const {
    return ui->baudComboBox->currentData().toUInt();
}

uint16_t MainWindow::selectedChunkSize() const {
    return static_cast<uint16_t>(ui->chunkSizeComboBox->currentData().toUInt());
}

void MainWindow::refreshPorts() {
    const QString prevPort = selectedPortName();
    m_ports = uartdrop::listPorts();

    ui->portComboBox->blockSignals(true);
    ui->portComboBox->clear();

    if (m_ports.empty()) {
        ui->portComboBox->addItem(QStringLiteral("No COM ports found"), QString());
        appendLog(QStringLiteral("Port scan: no serial/COM ports detected."));
    } else {
        int restoreIdx = 0;
        for (size_t i = 0; i < m_ports.size(); ++i) {
            ui->portComboBox->addItem(m_ports[i].label, m_ports[i].name);
            if (!prevPort.isEmpty() && m_ports[i].name == prevPort) {
                restoreIdx = static_cast<int>(i);
            }
        }
        ui->portComboBox->setCurrentIndex(restoreIdx);
        appendLog(QStringLiteral("Port scan: detected %1 serial port(s).").arg(m_ports.size()));
    }

    ui->portComboBox->blockSignals(false);
    updateUiState();
}

void MainWindow::onModeChanged(int id) {
    if (m_workerActive) {
        return;
    }
    m_mode = (id == static_cast<int>(AppMode::Receive)) ? AppMode::Receive : AppMode::Send;
    ui->modeStack->setCurrentIndex(static_cast<int>(m_mode));
    updateUiState();
}

void MainWindow::onBrowseFile() {
    if (m_workerActive) {
        return;
    }
    const QString startDir = m_selectedFile.isEmpty()
                                 ? QDir::currentPath()
                                 : QFileInfo(m_selectedFile).absolutePath();
    const QString path = QFileDialog::getOpenFileName(
        this, QStringLiteral("Select File to Send"), startDir);
    if (!path.isEmpty()) {
        selectSendFile(path);
    }
}

void MainWindow::onChooseFolder() {
    if (m_workerActive) {
        return;
    }
    const QString folder = QFileDialog::getExistingDirectory(
        this, QStringLiteral("Select Destination Folder"), m_destDir);
    if (!folder.isEmpty()) {
        m_destDir = folder;
        ui->destDirEdit->setText(QDir::toNativeSeparators(m_destDir));
        appendLog(QStringLiteral("Destination folder set to: %1")
                      .arg(QDir::toNativeSeparators(m_destDir)));
    }
}

void MainWindow::selectSendFile(const QString& path) {
    // Cancel and join any in-flight preview hash for a previously chosen file.
    m_previewCancel->store(true, std::memory_order_relaxed);
    joinPreviewThread();

    m_previewCancel = std::make_shared<std::atomic<bool>>(false);
    const auto cancel = m_previewCancel;

    m_selectedFile = path;
    const QFileInfo fi(path);
    m_hasSelectedFileSize = fi.exists();
    m_selectedFileSize = m_hasSelectedFileSize ? static_cast<uint64_t>(fi.size()) : 0;
    m_selectedFileSha256.clear();
    m_hashingPreview = true;

    resetTelemetry();
    setDropZoneHighlighted(false);

    if (m_hasSelectedFileSize) {
        ui->sendFileSizeValue->setText(
            QStringLiteral("%1 (%2 bytes)")
                .arg(uartdrop::formatBytes(m_selectedFileSize))
                .arg(m_selectedFileSize));
    } else {
        ui->sendFileSizeValue->setText(QStringLiteral("—"));
    }
    ui->sendSha256Value->setText(QStringLiteral("Computing SHA-256..."));

    appendLog(QStringLiteral("Selected file: %1").arg(QDir::toNativeSeparators(path)));
    updateUiState();
    updateProgressDisplay();

    m_previewThread = std::thread([this, path, cancel]() {
        uint64_t size = 0;
        uartdrop::Sha256Digest digest{};
        const uartdrop::TransferError err = uartdrop::computeFileSha256(path, *cancel, size, digest);
        if (err.ok()) {
            const QString hex = QString::fromStdString(uartdrop::formatSha256(digest));
            QMetaObject::invokeMethod(
                this, "onPreviewHashReady", Qt::QueuedConnection,
                Q_ARG(QString, path), Q_ARG(quint64, static_cast<quint64>(size)),
                Q_ARG(QString, hex));
        } else if (err.code != uartdrop::TransferErrorCode::Cancelled) {
            QMetaObject::invokeMethod(
                this, "onPreviewHashFailed", Qt::QueuedConnection,
                Q_ARG(QString, path), Q_ARG(QString, err.toString()));
        }
    });
}

void MainWindow::onPreviewHashReady(const QString& path, quint64 size, const QString& sha256Hex) {
    if (m_selectedFile != path) {
        return;
    }
    m_hasSelectedFileSize = true;
    m_selectedFileSize = static_cast<uint64_t>(size);
    m_selectedFileSha256 = sha256Hex;
    m_hashingPreview = false;

    ui->sendFileSizeValue->setText(
        QStringLiteral("%1 (%2 bytes)")
            .arg(uartdrop::formatBytes(m_selectedFileSize))
            .arg(m_selectedFileSize));
    ui->sendSha256Value->setText(m_selectedFileSha256);
}

void MainWindow::onPreviewHashFailed(const QString& path, const QString& error) {
    if (m_selectedFile != path) {
        return;
    }
    m_hashingPreview = false;
    ui->sendSha256Value->setText(QStringLiteral("—"));
    appendLog(QStringLiteral("Hash preview error: %1").arg(error));
}

void MainWindow::resetTelemetry() {
    m_bytesTransferred = 0;
    m_totalBytes = 0;
    m_elapsedSecs = 0.0;
    m_retries = 0;
    m_badge = IntegrityBadge::None;
    m_badgeFailureReason.clear();
    m_listening = false;

    ui->incomingFileValue->setText(QStringLiteral("—"));
    ui->incomingSizeValue->setText(QStringLiteral("—"));
    ui->incomingSha256Value->setText(QStringLiteral("—"));
    ui->savedPathValue->setText(QStringLiteral("—"));
}

void MainWindow::onStartSend() {
    const QString portName = selectedPortName();
    if (portName.isEmpty() || m_selectedFile.isEmpty() || m_workerActive) {
        return;
    }

    joinWorkerThread();
    resetTelemetry();

    m_workerActive = true;
    m_transferCancel = std::make_shared<std::atomic<bool>>(false);
    const auto cancel = m_transferCancel;

    uartdrop::SerialConfig serialCfg;
    serialCfg.portName = portName;
    serialCfg.baudRate = selectedBaudRate();
    serialCfg.rtsCts = ui->rtsCtsCheckBox->isChecked();

    uartdrop::TransferConfig transferCfg;
    transferCfg.chunkSize = selectedChunkSize();

    const QString filePath = m_selectedFile;

    appendLog(QStringLiteral("Opening %1 at %2 baud (8N1, RTS/CTS: %3)...")
                  .arg(serialCfg.portName)
                  .arg(serialCfg.baudRate)
                  .arg(serialCfg.rtsCts ? QStringLiteral("ON") : QStringLiteral("OFF")));

    updateUiState();
    updateProgressDisplay();

    m_workerThread = std::thread([this, serialCfg, transferCfg, filePath, cancel]() {
        uartdrop::SerialTransport transport;
        QString openErr;
        if (!transport.open(serialCfg, openErr)) {
            uartdrop::TransferEvent ev;
            ev.kind = uartdrop::TransferEvent::Kind::Failed;
            ev.message = QStringLiteral("Failed to open %1: %2").arg(serialCfg.portName, openErr);
            QMetaObject::invokeMethod(
                this, "onTransferEvent", Qt::QueuedConnection,
                Q_ARG(uartdrop::TransferEvent, ev));
            QMetaObject::invokeMethod(this, "onWorkerFinished", Qt::QueuedConnection);
            return;
        }

        auto emitCb = [this](const uartdrop::TransferEvent& ev) {
            QMetaObject::invokeMethod(
                this, "onTransferEvent", Qt::QueuedConnection,
                Q_ARG(uartdrop::TransferEvent, ev));
        };

        uartdrop::TransferSummary summary;
        uartdrop::sendFile(transport, filePath, transferCfg, emitCb, *cancel, summary);
        transport.close();

        QMetaObject::invokeMethod(this, "onWorkerFinished", Qt::QueuedConnection);
    });
}

void MainWindow::onStartReceive() {
    const QString portName = selectedPortName();
    if (portName.isEmpty() || m_workerActive) {
        return;
    }

    joinWorkerThread();
    resetTelemetry();

    m_workerActive = true;
    m_listening = true;
    m_transferCancel = std::make_shared<std::atomic<bool>>(false);
    const auto cancel = m_transferCancel;

    uartdrop::SerialConfig serialCfg;
    serialCfg.portName = portName;
    serialCfg.baudRate = selectedBaudRate();
    serialCfg.rtsCts = ui->rtsCtsCheckBox->isChecked();

    const uartdrop::TransferConfig transferCfg;
    const QString destDir = m_destDir;

    appendLog(QStringLiteral("Opening %1 at %2 baud (8N1, RTS/CTS: %3) for receiving...")
                  .arg(serialCfg.portName)
                  .arg(serialCfg.baudRate)
                  .arg(serialCfg.rtsCts ? QStringLiteral("ON") : QStringLiteral("OFF")));

    updateUiState();
    updateProgressDisplay();

    m_workerThread = std::thread([this, serialCfg, transferCfg, destDir, cancel]() {
        uartdrop::SerialTransport transport;
        QString openErr;
        if (!transport.open(serialCfg, openErr)) {
            uartdrop::TransferEvent ev;
            ev.kind = uartdrop::TransferEvent::Kind::Failed;
            ev.message = QStringLiteral("Failed to open %1: %2").arg(serialCfg.portName, openErr);
            QMetaObject::invokeMethod(
                this, "onTransferEvent", Qt::QueuedConnection,
                Q_ARG(uartdrop::TransferEvent, ev));
            QMetaObject::invokeMethod(this, "onWorkerFinished", Qt::QueuedConnection);
            return;
        }

        auto emitCb = [this](const uartdrop::TransferEvent& ev) {
            QMetaObject::invokeMethod(
                this, "onTransferEvent", Qt::QueuedConnection,
                Q_ARG(uartdrop::TransferEvent, ev));
        };

        uartdrop::TransferSummary summary;
        uartdrop::receiveFile(transport, destDir, transferCfg, emitCb, *cancel, summary);
        transport.close();

        QMetaObject::invokeMethod(this, "onWorkerFinished", Qt::QueuedConnection);
    });
}

void MainWindow::onCancelTransfer() {
    if (m_workerActive) {
        m_transferCancel->store(true, std::memory_order_relaxed);
        appendLog(QStringLiteral("Cancellation requested..."));
    }
}

void MainWindow::onClearLog() {
    ui->logTextEdit->clear();
}

void MainWindow::onTransferEvent(const uartdrop::TransferEvent& event) {
    using Kind = uartdrop::TransferEvent::Kind;

    switch (event.kind) {
    case Kind::HashingFile:
        m_totalBytes = event.fileSize;
        appendLog(QStringLiteral("Preparing '%1' (%2)...")
                      .arg(event.filename, uartdrop::formatBytes(event.fileSize)));
        break;
    case Kind::MetadataReady:
        m_hasSelectedFileSize = true;
        m_selectedFileSize = event.fileSize;
        m_selectedFileSha256 = QString::fromStdString(uartdrop::formatSha256(event.sha256));
        m_totalBytes = event.fileSize;
        ui->sendFileSizeValue->setText(
            QStringLiteral("%1 (%2 bytes)")
                .arg(uartdrop::formatBytes(event.fileSize))
                .arg(event.fileSize));
        ui->sendSha256Value->setText(m_selectedFileSha256);
        appendLog(QStringLiteral("Ready to send '%1' (%2, %3-byte chunks).")
                      .arg(event.filename, uartdrop::formatBytes(event.fileSize))
                      .arg(event.chunkSize));
        break;
    case Kind::Listening:
        m_listening = true;
        break;
    case Kind::MetadataReceived:
        m_listening = false;
        m_totalBytes = event.fileSize;
        m_bytesTransferred = 0;
        ui->incomingFileValue->setText(event.filename);
        ui->incomingSizeValue->setText(
            QStringLiteral("%1 (%2 bytes)")
                .arg(uartdrop::formatBytes(event.fileSize))
                .arg(event.fileSize));
        ui->incomingSha256Value->setText(
            QString::fromStdString(uartdrop::formatSha256(event.sha256)));
        appendLog(QStringLiteral("Accepted metadata for '%1' (%2-byte chunks).")
                      .arg(event.filename)
                      .arg(event.chunkSize));
        break;
    case Kind::Progress:
        m_bytesTransferred = event.bytesTransferred;
        m_totalBytes = event.totalBytes;
        m_elapsedSecs = event.elapsedSecs;
        m_retries = event.retries;
        break;
    case Kind::Retry:
        m_retries = std::max(m_retries, event.attempt);
        appendLog(QStringLiteral("Retry seq=%1 (%2/%3): %4")
                      .arg(event.seq)
                      .arg(event.attempt)
                      .arg(event.maxRetries)
                      .arg(event.message));
        break;
    case Kind::VerifyingHash:
        m_badge = IntegrityBadge::Verifying;
        break;
    case Kind::Log:
        appendLog(event.message);
        break;
    case Kind::Completed:
        m_bytesTransferred = event.summary.bytesTransferred;
        m_totalBytes = event.summary.bytesTransferred;
        m_elapsedSecs = event.summary.elapsedSecs;
        m_retries = event.summary.retries;
        m_badge = IntegrityBadge::Verified;
        ui->savedPathValue->setText(QDir::toNativeSeparators(event.summary.path));
        break;
    case Kind::Cancelled:
        m_badge = IntegrityBadge::Cancelled;
        appendLog(QStringLiteral("Transfer cancelled."));
        break;
    case Kind::Failed:
        m_badge = IntegrityBadge::Failed;
        m_badgeFailureReason = event.message;
        appendLog(QStringLiteral("Transfer failed: %1").arg(event.message));
        break;
    }

    updateUiState();
    updateProgressDisplay();
}

void MainWindow::onWorkerFinished() {
    m_workerActive = false;
    m_listening = false;
    updateUiState();
    updateProgressDisplay();
}

void MainWindow::updateUiState() {
    const bool idle = !m_workerActive;
    const bool hasPort = !selectedPortName().isEmpty();
    const bool hasFile = !m_selectedFile.isEmpty();

    // Top bar controls disabled while transfer is active.
    ui->portComboBox->setEnabled(idle);
    ui->refreshPortsButton->setEnabled(idle);
    ui->baudComboBox->setEnabled(idle);
    ui->rtsCtsCheckBox->setEnabled(idle);
    ui->sendModeButton->setEnabled(idle);
    ui->receiveModeButton->setEnabled(idle);

    // Send page controls.
    ui->browseFileButton->setEnabled(idle);
    ui->chunkSizeComboBox->setEnabled(idle);
    ui->startSendButton->setVisible(idle);
    ui->startSendButton->setEnabled(idle && hasPort && hasFile);
    ui->cancelSendButton->setVisible(!idle);

    if (!idle) {
        ui->sendStatusLabel->setText(QStringLiteral("Sending..."));
    } else if (!hasPort) {
        ui->sendStatusLabel->setText(QStringLiteral("Select a COM port to begin."));
    } else if (!hasFile) {
        ui->sendStatusLabel->setText(QStringLiteral("Select or drop a file to send."));
    } else {
        ui->sendStatusLabel->setText(QStringLiteral("Ready to send."));
    }

    // Receive page controls.
    ui->chooseFolderButton->setEnabled(idle);
    ui->startReceiveButton->setVisible(idle);
    ui->startReceiveButton->setEnabled(idle && hasPort);
    ui->stopReceiveButton->setVisible(!idle);

    if (!idle) {
        ui->receiveStatusLabel->setText(
            m_listening ? QStringLiteral("Listening for incoming sender...")
                        : QStringLiteral("Receiving file..."));
    } else if (!hasPort) {
        ui->receiveStatusLabel->setText(QStringLiteral("Select a COM port to listen."));
    } else {
        ui->receiveStatusLabel->setText(QStringLiteral("Ready to listen."));
    }
}

void MainWindow::updateProgressDisplay() {
    double fraction = 0.0;
    if (m_totalBytes > 0) {
        fraction = std::clamp(
            static_cast<double>(m_bytesTransferred) / static_cast<double>(m_totalBytes),
            0.0, 1.0);
    } else if (m_badge == IntegrityBadge::Verified) {
        fraction = 1.0;
    }

    QString progressText;
    if (m_totalBytes > 0) {
        progressText = QStringLiteral("%1%  (%2 / %3)")
                           .arg(fraction * 100.0, 0, 'f', 1)
                           .arg(uartdrop::formatBytes(m_bytesTransferred),
                                uartdrop::formatBytes(m_totalBytes));
    } else if (m_badge == IntegrityBadge::Verified) {
        progressText = QStringLiteral("100.0%  (0 B)");
    } else {
        progressText = QStringLiteral("0.0%");
    }

    ui->progressBar->setValue(static_cast<int>(std::round(fraction * 1000.0)));
    ui->progressBar->setFormat(progressText);

    const double speedKbs = (m_elapsedSecs > 0.001 && m_bytesTransferred > 0)
                                ? (static_cast<double>(m_bytesTransferred) / 1024.0) / m_elapsedSecs
                                : 0.0;

    QString etaStr = QStringLiteral("—");
    if (m_workerActive && speedKbs > 0.01 && m_totalBytes > m_bytesTransferred) {
        const double remKb = static_cast<double>(m_totalBytes - m_bytesTransferred) / 1024.0;
        etaStr = uartdrop::formatEta(remKb / speedKbs);
    }

    ui->throughputLabel->setText(
        QStringLiteral("Throughput: %1 KB/s").arg(speedKbs, 0, 'f', 1));
    ui->etaLabel->setText(QStringLiteral("ETA: %1").arg(etaStr));
    ui->retriesLabel->setText(QStringLiteral("Retries: %1").arg(m_retries));

    switch (m_badge) {
    case IntegrityBadge::None:
        ui->integrityBadgeLabel->clear();
        ui->integrityBadgeLabel->setStyleSheet(QString());
        break;
    case IntegrityBadge::Verifying:
        ui->integrityBadgeLabel->setText(QStringLiteral("Verifying SHA-256..."));
        ui->integrityBadgeLabel->setStyleSheet(
            QStringLiteral("color: #e6be3c; font-weight: bold;"));
        break;
    case IntegrityBadge::Verified:
        ui->integrityBadgeLabel->setText(QStringLiteral("● SHA-256 Verified"));
        ui->integrityBadgeLabel->setStyleSheet(
            QStringLiteral("color: #46c86e; font-weight: bold;"));
        break;
    case IntegrityBadge::Cancelled:
        ui->integrityBadgeLabel->setText(QStringLiteral("● Cancelled"));
        ui->integrityBadgeLabel->setStyleSheet(
            QStringLiteral("color: #dca03c; font-weight: bold;"));
        break;
    case IntegrityBadge::Failed:
        ui->integrityBadgeLabel->setText(
            QStringLiteral("● Failed: %1").arg(m_badgeFailureReason));
        ui->integrityBadgeLabel->setStyleSheet(
            QStringLiteral("color: #e65050; font-weight: bold;"));
        break;
    }
}
