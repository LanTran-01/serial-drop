#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <thread>
#include <vector>

#include <QMainWindow>
#include <QString>

#include "serial_io.h"
#include "transfer.h"

QT_BEGIN_NAMESPACE
namespace Ui {
class MainWindow;
}
class QButtonGroup;
class QCloseEvent;
class QDragEnterEvent;
class QDragLeaveEvent;
class QDropEvent;
QT_END_NAMESPACE

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

protected:
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dragLeaveEvent(QDragLeaveEvent* event) override;
    void dropEvent(QDropEvent* event) override;
    void closeEvent(QCloseEvent* event) override;

private slots:
    void refreshPorts();
    void onModeChanged(int id);
    void onBrowseFile();
    void onChooseFolder();
    void onStartSend();
    void onStartReceive();
    void onCancelTransfer();
    void onClearLog();

    void onPreviewHashReady(const QString& path, quint64 size, const QString& sha256Hex);
    void onPreviewHashFailed(const QString& path, const QString& error);
    void onTransferEvent(const uartdrop::TransferEvent& event);
    void onWorkerFinished();

private:
    enum class AppMode {
        Send = 0,
        Receive = 1,
    };

    enum class IntegrityBadge {
        None,
        Verifying,
        Verified,
        Failed,
        Cancelled,
    };

    void selectSendFile(const QString& path);
    void resetTelemetry();
    void updateUiState();
    void updateProgressDisplay();
    void setDropZoneHighlighted(bool highlighted);
    void appendLog(const QString& line);
    void joinPreviewThread();
    void joinWorkerThread();
    QString selectedPortName() const;
    uint32_t selectedBaudRate() const;
    uint16_t selectedChunkSize() const;

    Ui::MainWindow* ui = nullptr;
    QButtonGroup* m_modeGroup = nullptr;

    // Port & connection settings
    std::vector<uartdrop::PortEntry> m_ports;
    AppMode m_mode = AppMode::Send;

    // Send state
    QString m_selectedFile;
    bool m_hasSelectedFileSize = false;
    uint64_t m_selectedFileSize = 0;
    QString m_selectedFileSha256;
    bool m_hashingPreview = false;
    std::shared_ptr<std::atomic<bool>> m_previewCancel;
    std::thread m_previewThread;

    // Receive state
    QString m_destDir;

    // Shared active transfer telemetry
    bool m_workerActive = false;
    bool m_listening = false;
    std::shared_ptr<std::atomic<bool>> m_transferCancel;
    std::thread m_workerThread;

    uint64_t m_bytesTransferred = 0;
    uint64_t m_totalBytes = 0;
    double m_elapsedSecs = 0.0;
    uint32_t m_retries = 0;
    IntegrityBadge m_badge = IntegrityBadge::None;
    QString m_badgeFailureReason;
};
