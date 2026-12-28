use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use eframe::egui;

use crate::protocol::format_sha256;
use crate::serial_io::{list_ports, open_port, PortEntry, SerialConfig, BAUD_RATES, DEFAULT_BAUD_RATE};
use crate::transfer::{
    compute_file_sha256, receive_file, send_file, TransferConfig, TransferEvent,
};

const MAX_LOG_LINES: usize = 500;
const DEFAULT_GUI_CHUNK_SIZE: u16 = 1024;
const CHUNK_SIZE_OPTIONS: &[u16] = &[128, 256, 512, 1024, 2048, 4096, 8192, 16384];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppMode {
    Send,
    Receive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IntegrityBadge {
    None,
    Verifying,
    Verified,
    Failed(String),
    Cancelled,
}

enum GuiMessage {
    PreviewHashReady {
        path: PathBuf,
        size: u64,
        sha256: [u8; 32],
    },
    PreviewHashFailed {
        path: PathBuf,
        error: String,
    },
    Transfer(TransferEvent),
    WorkerFinished,
}

pub fn run_gui() -> eframe::Result {
    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(concat!(
                "uartdrop v",
                env!("CARGO_PKG_VERSION"),
                " — Serial / COM Port File Transfer"
            ))
            .with_inner_size([760.0, 620.0])
            .with_min_inner_size([660.0, 520.0]),
        centered: true,
        ..Default::default()
    };

    #[cfg(windows)]
    configure_windows_renderer(&mut options);

    eframe::run_native(
        "uartdrop",
        options,
        Box::new(|cc| Ok(Box::new(UartDropApp::new(cc)))),
    )
}

#[cfg(windows)]
fn configure_windows_renderer(options: &mut eframe::NativeOptions) {
    let force_glow = std::env::var("UARTDROP_RENDERER")
        .map(|v| v.eq_ignore_ascii_case("glow") || v.eq_ignore_ascii_case("opengl"))
        .unwrap_or(false);

    if force_glow {
        options.renderer = eframe::Renderer::Glow;
        return;
    }

    // Use DirectX 12 via wgpu on Windows 10/11 (built into the OS, no OpenGL ICD needed)
    // with automatic fallback to Microsoft WARP software rendering on VMs/RDP/basic GPUs.
    options.renderer = eframe::Renderer::Wgpu;
    options.wgpu_options.wgpu_setup = eframe::egui_wgpu::WgpuSetup::CreateNew(
        eframe::egui_wgpu::WgpuSetupCreateNew {
            instance_descriptor: eframe::wgpu::InstanceDescriptor {
                backends: eframe::wgpu::Backends::from_env()
                    .unwrap_or(eframe::wgpu::Backends::DX12),
                flags: eframe::wgpu::InstanceFlags::from_build_config().with_env(),
                backend_options: eframe::wgpu::BackendOptions::from_env_or_default(),
            },
            native_adapter_selector: Some(Arc::new(select_windows_wgpu_adapter)),
            device_descriptor: Arc::new(|adapter| eframe::wgpu::DeviceDescriptor {
                label: Some("uartdrop wgpu device"),
                required_features: eframe::wgpu::Features::default(),
                required_limits: eframe::wgpu::Limits::downlevel_defaults()
                    .using_resolution(adapter.limits()),
                memory_hints: eframe::wgpu::MemoryHints::default(),
            }),
            ..Default::default()
        },
    );
}

#[cfg(windows)]
fn select_windows_wgpu_adapter(
    adapters: &[eframe::wgpu::Adapter],
    surface: Option<&eframe::wgpu::Surface<'_>>,
) -> Result<eframe::wgpu::Adapter, String> {
    let mut compatible: Vec<&eframe::wgpu::Adapter> = adapters
        .iter()
        .filter(|a| surface.is_none_or(|s| a.is_surface_supported(s)))
        .collect();

    if compatible.is_empty() {
        return Err(format!(
            "No surface-compatible DirectX 12 graphics adapter found among {} adapter(s).",
            adapters.len()
        ));
    }

    // Prefer hardware GPUs, then virtual GPUs, then CPU (Microsoft WARP software rasterizer).
    compatible.sort_by_key(|a| match a.get_info().device_type {
        eframe::wgpu::DeviceType::IntegratedGpu => 0,
        eframe::wgpu::DeviceType::DiscreteGpu => 1,
        eframe::wgpu::DeviceType::VirtualGpu => 2,
        eframe::wgpu::DeviceType::Other => 3,
        eframe::wgpu::DeviceType::Cpu => 4,
    });

    Ok(compatible[0].clone())
}

struct UartDropApp {
    // Port & connection settings
    ports: Vec<PortEntry>,
    selected_port: String,
    baud_rate: u32,
    rts_cts: bool,
    mode: AppMode,

    // Send state
    selected_file: Option<PathBuf>,
    selected_file_size: Option<u64>,
    selected_file_sha256: Option<String>,
    hashing_preview: bool,
    preview_cancel: Arc<AtomicBool>,
    chunk_size: u16,

    // Receive state
    dest_dir: PathBuf,
    incoming_filename: Option<String>,
    incoming_size: Option<u64>,
    incoming_sha256: Option<String>,
    saved_path: Option<PathBuf>,

    // Shared active transfer telemetry
    worker_active: bool,
    listening: bool,
    transfer_cancel: Arc<AtomicBool>,
    bytes_transferred: u64,
    total_bytes: u64,
    elapsed: Duration,
    retries: u32,
    badge: IntegrityBadge,

    // Log pane
    logs: VecDeque<String>,

    // Background worker -> UI message channel
    msg_tx: Sender<GuiMessage>,
    msg_rx: Receiver<GuiMessage>,
}

impl UartDropApp {
    fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        let (msg_tx, msg_rx) = mpsc::channel();
        let default_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

        let mut app = Self {
            ports: Vec::new(),
            selected_port: String::new(),
            baud_rate: DEFAULT_BAUD_RATE,
            rts_cts: false,
            mode: AppMode::Send,

            selected_file: None,
            selected_file_size: None,
            selected_file_sha256: None,
            hashing_preview: false,
            preview_cancel: Arc::new(AtomicBool::new(false)),
            chunk_size: DEFAULT_GUI_CHUNK_SIZE,

            dest_dir: default_dir,
            incoming_filename: None,
            incoming_size: None,
            incoming_sha256: None,
            saved_path: None,

            worker_active: false,
            listening: false,
            transfer_cancel: Arc::new(AtomicBool::new(false)),
            bytes_transferred: 0,
            total_bytes: 0,
            elapsed: Duration::ZERO,
            retries: 0,
            badge: IntegrityBadge::None,

            logs: VecDeque::with_capacity(MAX_LOG_LINES),
            msg_tx,
            msg_rx,
        };

        app.refresh_ports();
        app
    }

    fn push_log(&mut self, line: impl Into<String>) {
        if self.logs.len() >= MAX_LOG_LINES {
            self.logs.pop_front();
        }
        self.logs.push_back(line.into());
    }

    fn refresh_ports(&mut self) {
        match list_ports() {
            Ok(ports) => {
                let count = ports.len();
                self.ports = ports;
                if self.ports.is_empty() {
                    self.selected_port.clear();
                    self.push_log("Port scan: no serial/COM ports detected.");
                } else {
                    let still_exists = self.ports.iter().any(|p| p.name == self.selected_port);
                    if !still_exists {
                        self.selected_port = self.ports[0].name.clone();
                    }
                    self.push_log(format!("Port scan: detected {count} serial port(s)."));
                }
            }
            Err(err) => {
                self.ports.clear();
                self.selected_port.clear();
                self.push_log(format!("Port scan error: {err}"));
            }
        }
    }

    fn select_send_file(&mut self, path: PathBuf, ctx: &egui::Context) {
        // Cancel any in-flight preview hash for a previously chosen file.
        self.preview_cancel.store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        self.preview_cancel = Arc::clone(&cancel);

        self.selected_file = Some(path.clone());
        self.selected_file_size = std::fs::metadata(&path).ok().map(|m| m.len());
        self.selected_file_sha256 = None;
        self.hashing_preview = true;
        self.reset_telemetry();
        self.push_log(format!("Selected file: {}", path.display()));

        let tx = self.msg_tx.clone();
        let ctx_clone = ctx.clone();
        thread::spawn(move || {
            let msg = match compute_file_sha256(&path, &cancel) {
                Ok((size, sha256)) => GuiMessage::PreviewHashReady { path, size, sha256 },
                Err(err) => GuiMessage::PreviewHashFailed {
                    path,
                    error: err.to_string(),
                },
            };
            let _ = tx.send(msg);
            ctx_clone.request_repaint();
        });
    }

    fn reset_telemetry(&mut self) {
        self.bytes_transferred = 0;
        self.total_bytes = 0;
        self.elapsed = Duration::ZERO;
        self.retries = 0;
        self.badge = IntegrityBadge::None;
        self.listening = false;
        self.incoming_filename = None;
        self.incoming_size = None;
        self.incoming_sha256 = None;
        self.saved_path = None;
    }

    fn start_send(&mut self, ctx: &egui::Context) {
        let Some(file_path) = self.selected_file.clone() else {
            return;
        };
        if self.selected_port.is_empty() || self.worker_active {
            return;
        }

        self.reset_telemetry();
        self.worker_active = true;
        let cancel = Arc::new(AtomicBool::new(false));
        self.transfer_cancel = Arc::clone(&cancel);

        let serial_cfg = SerialConfig::new(self.selected_port.clone(), self.baud_rate, self.rts_cts);
        let transfer_cfg = TransferConfig {
            chunk_size: self.chunk_size,
            ..TransferConfig::default()
        };

        self.push_log(format!(
            "Opening {} at {} baud (8N1, RTS/CTS: {})...",
            serial_cfg.port_name,
            serial_cfg.baud_rate,
            if serial_cfg.rts_cts { "ON" } else { "OFF" }
        ));

        let ui_tx = self.msg_tx.clone();
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let port = match open_port(&serial_cfg) {
                Ok(p) => p,
                Err(err) => {
                    let _ = ui_tx.send(GuiMessage::Transfer(TransferEvent::Failed(format!(
                        "Failed to open {}: {err}",
                        serial_cfg.port_name
                    ))));
                    let _ = ui_tx.send(GuiMessage::WorkerFinished);
                    ctx_clone.request_repaint();
                    return;
                }
            };

            let (eng_tx, eng_rx) = mpsc::channel();
            let relay_ui_tx = ui_tx.clone();
            let relay_ctx = ctx_clone.clone();
            let relay = thread::spawn(move || {
                for ev in eng_rx {
                    let _ = relay_ui_tx.send(GuiMessage::Transfer(ev));
                    relay_ctx.request_repaint();
                }
            });

            let _ = send_file(port, &file_path, &transfer_cfg, &eng_tx, &cancel);
            drop(eng_tx);
            let _ = relay.join();

            let _ = ui_tx.send(GuiMessage::WorkerFinished);
            ctx_clone.request_repaint();
        });
    }

    fn start_receive(&mut self, ctx: &egui::Context) {
        if self.selected_port.is_empty() || self.worker_active {
            return;
        }

        self.reset_telemetry();
        self.worker_active = true;
        self.listening = true;
        let cancel = Arc::new(AtomicBool::new(false));
        self.transfer_cancel = Arc::clone(&cancel);

        let serial_cfg = SerialConfig::new(self.selected_port.clone(), self.baud_rate, self.rts_cts);
        let transfer_cfg = TransferConfig::default();
        let dest_dir = self.dest_dir.clone();

        self.push_log(format!(
            "Opening {} at {} baud (8N1, RTS/CTS: {}) for receiving...",
            serial_cfg.port_name,
            serial_cfg.baud_rate,
            if serial_cfg.rts_cts { "ON" } else { "OFF" }
        ));

        let ui_tx = self.msg_tx.clone();
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let port = match open_port(&serial_cfg) {
                Ok(p) => p,
                Err(err) => {
                    let _ = ui_tx.send(GuiMessage::Transfer(TransferEvent::Failed(format!(
                        "Failed to open {}: {err}",
                        serial_cfg.port_name
                    ))));
                    let _ = ui_tx.send(GuiMessage::WorkerFinished);
                    ctx_clone.request_repaint();
                    return;
                }
            };

            let (eng_tx, eng_rx) = mpsc::channel();
            let relay_ui_tx = ui_tx.clone();
            let relay_ctx = ctx_clone.clone();
            let relay = thread::spawn(move || {
                for ev in eng_rx {
                    let _ = relay_ui_tx.send(GuiMessage::Transfer(ev));
                    relay_ctx.request_repaint();
                }
            });

            let _ = receive_file(port, &dest_dir, &transfer_cfg, &eng_tx, &cancel);
            drop(eng_tx);
            let _ = relay.join();

            let _ = ui_tx.send(GuiMessage::WorkerFinished);
            ctx_clone.request_repaint();
        });
    }

    fn cancel_active_worker(&mut self) {
        if self.worker_active {
            self.transfer_cancel.store(true, Ordering::Relaxed);
            self.push_log("Cancellation requested...");
        }
    }

    fn drain_messages(&mut self) {
        while let Ok(msg) = self.msg_rx.try_recv() {
            match msg {
                GuiMessage::PreviewHashReady { path, size, sha256 } => {
                    if self.selected_file.as_ref() == Some(&path) {
                        self.selected_file_size = Some(size);
                        self.selected_file_sha256 = Some(format_sha256(&sha256));
                        self.hashing_preview = false;
                    }
                }
                GuiMessage::PreviewHashFailed { path, error } => {
                    if self.selected_file.as_ref() == Some(&path) {
                        self.hashing_preview = false;
                        self.push_log(format!("Hash preview error: {error}"));
                    }
                }
                GuiMessage::Transfer(event) => self.handle_transfer_event(event),
                GuiMessage::WorkerFinished => {
                    self.worker_active = false;
                    self.listening = false;
                }
            }
        }
    }

    fn handle_transfer_event(&mut self, event: TransferEvent) {
        match event {
            TransferEvent::HashingFile {
                filename,
                file_size,
            } => {
                self.total_bytes = file_size;
                self.push_log(format!(
                    "Preparing '{}' ({})...",
                    filename,
                    format_bytes(file_size)
                ));
            }
            TransferEvent::MetadataReady {
                filename,
                file_size,
                chunk_size,
                sha256,
            } => {
                self.selected_file_size = Some(file_size);
                self.selected_file_sha256 = Some(format_sha256(&sha256));
                self.total_bytes = file_size;
                self.push_log(format!(
                    "Ready to send '{filename}' ({}, {chunk_size}-byte chunks).",
                    format_bytes(file_size)
                ));
            }
            TransferEvent::Listening => {
                self.listening = true;
            }
            TransferEvent::MetadataReceived {
                filename,
                file_size,
                chunk_size,
                sha256,
            } => {
                self.listening = false;
                self.incoming_filename = Some(filename.clone());
                self.incoming_size = Some(file_size);
                self.incoming_sha256 = Some(format_sha256(&sha256));
                self.total_bytes = file_size;
                self.bytes_transferred = 0;
                self.push_log(format!(
                    "Accepted metadata for '{filename}' ({chunk_size}-byte chunks)."
                ));
            }
            TransferEvent::Progress {
                bytes_transferred,
                total_bytes,
                elapsed,
                retries,
            } => {
                self.bytes_transferred = bytes_transferred;
                self.total_bytes = total_bytes;
                self.elapsed = elapsed;
                self.retries = retries;
            }
            TransferEvent::Retry {
                seq,
                attempt,
                max_retries,
                reason,
            } => {
                self.retries = self.retries.max(attempt);
                self.push_log(format!(
                    "Retry seq={seq} ({attempt}/{max_retries}): {reason}"
                ));
            }
            TransferEvent::VerifyingHash => {
                self.badge = IntegrityBadge::Verifying;
            }
            TransferEvent::Log(line) => {
                self.push_log(line);
            }
            TransferEvent::Completed(summary) => {
                self.bytes_transferred = summary.bytes_transferred;
                self.total_bytes = summary.bytes_transferred;
                self.elapsed = summary.elapsed;
                self.retries = summary.retries;
                self.saved_path = Some(summary.path);
                self.badge = IntegrityBadge::Verified;
            }
            TransferEvent::Cancelled => {
                self.badge = IntegrityBadge::Cancelled;
                self.push_log("Transfer cancelled.");
            }
            TransferEvent::Failed(reason) => {
                self.badge = IntegrityBadge::Failed(reason.clone());
                self.push_log(format!("Transfer failed: {reason}"));
            }
        }
    }

    fn render_top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            if self.worker_active {
                ui.disable();
            }

            ui.label("COM Port:");
            let selected_label = self
                .ports
                .iter()
                .find(|p| p.name == self.selected_port)
                .map(|p| p.label.as_str())
                .unwrap_or(if self.ports.is_empty() {
                    "No COM ports found"
                } else {
                    self.selected_port.as_str()
                });

            egui::ComboBox::from_id_salt("com_port_combo")
                .width(210.0)
                .selected_text(selected_label)
                .show_ui(ui, |ui| {
                    if self.ports.is_empty() {
                        ui.label("No serial/COM ports found");
                    } else {
                        for port in &self.ports {
                            ui.selectable_value(
                                &mut self.selected_port,
                                port.name.clone(),
                                &port.label,
                            );
                        }
                    }
                });

            if ui.button("Refresh").clicked() {
                self.refresh_ports();
            }

            ui.separator();

            ui.label("Baud:");
            egui::ComboBox::from_id_salt("baud_rate_combo")
                .width(95.0)
                .selected_text(self.baud_rate.to_string())
                .show_ui(ui, |ui| {
                    for &baud in BAUD_RATES {
                        ui.selectable_value(&mut self.baud_rate, baud, baud.to_string());
                    }
                });

            ui.checkbox(&mut self.rts_cts, "RTS/CTS")
                .on_hover_text("Enable hardware RTS/CTS flow control (only for 5-wire cables with RTS/CTS connected; keep OFF for 3-wire TX/RX/GND adapters)");

            ui.separator();

            ui.selectable_value(&mut self.mode, AppMode::Send, "Send");
            ui.selectable_value(&mut self.mode, AppMode::Receive, "Receive");
        });
    }

    fn render_send_view(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        // Handle drag-and-drop onto the window when idle in Send mode.
        if !self.worker_active {
            let dropped: Vec<PathBuf> = ctx.input(|i| {
                i.raw
                    .dropped_files
                    .iter()
                    .filter_map(|f| f.path.clone())
                    .collect()
            });
            if let Some(first_path) = dropped.into_iter().next() {
                if first_path.is_file() {
                    self.select_send_file(first_path, ctx);
                } else {
                    self.push_log("Dropped item is not a regular file.");
                }
            }
        }

        let hovering_file = !self.worker_active
            && ctx.input(|i| !i.raw.hovered_files.is_empty());

        let stroke_color = if hovering_file {
            egui::Color32::from_rgb(80, 180, 255)
        } else {
            ui.visuals().widgets.noninteractive.bg_stroke.color
        };

        egui::Frame::group(ui.style())
            .stroke(egui::Stroke::new(
                if hovering_file { 2.0_f32 } else { 1.0_f32 },
                stroke_color,
            ))
            .inner_margin(egui::Margin::same(14))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    if hovering_file {
                        ui.strong("Drop file to select for serial transfer");
                    } else if let Some(ref path) = self.selected_file {
                        let name = path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("file");
                        ui.strong(name);
                        ui.weak(path.display().to_string());
                    } else {
                        ui.label("Drag and drop a file here, or click Browse");
                    }

                    ui.add_space(8.0);
                    ui.add_enabled_ui(!self.worker_active, |ui| {
                        if ui.button("Browse File...").clicked() {
                            if let Some(path) = rfd::FileDialog::new().pick_file() {
                                self.select_send_file(path, ctx);
                            }
                        }
                    });
                });
            });

        ui.add_space(8.0);

        egui::Grid::new("send_meta_grid")
            .num_columns(2)
            .spacing([12.0, 6.0])
            .show(ui, |ui| {
                ui.label("File Size:");
                if let Some(size) = self.selected_file_size {
                    ui.monospace(format!("{} ({} bytes)", format_bytes(size), size));
                } else {
                    ui.weak("—");
                }
                ui.end_row();

                ui.label("SHA-256:");
                if self.hashing_preview {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Computing SHA-256...");
                    });
                } else if let Some(ref hash) = self.selected_file_sha256 {
                    ui.monospace(hash);
                } else {
                    ui.weak("—");
                }
                ui.end_row();

                ui.label("Chunk Size:");
                ui.add_enabled_ui(!self.worker_active, |ui| {
                    egui::ComboBox::from_id_salt("chunk_size_combo")
                        .width(120.0)
                        .selected_text(format!("{} bytes", self.chunk_size))
                        .show_ui(ui, |ui| {
                            for &sz in CHUNK_SIZE_OPTIONS {
                                ui.selectable_value(
                                    &mut self.chunk_size,
                                    sz,
                                    format!("{sz} bytes"),
                                );
                            }
                        });
                });
                ui.end_row();
            });

        ui.add_space(10.0);

        ui.horizontal(|ui| {
            if self.worker_active {
                let cancel_btn = egui::Button::new("Cancel Transfer")
                    .fill(egui::Color32::from_rgb(175, 45, 45));
                if ui.add(cancel_btn).clicked() {
                    self.cancel_active_worker();
                }
                ui.spinner();
                ui.label("Sending...");
            } else {
                let ready = !self.selected_port.is_empty() && self.selected_file.is_some();
                if ui
                    .add_enabled(ready, egui::Button::new("Start Transfer"))
                    .clicked()
                {
                    self.start_send(ctx);
                }
                if self.selected_port.is_empty() {
                    ui.weak("Select a COM port to begin.");
                } else if self.selected_file.is_none() {
                    ui.weak("Select or drop a file to send.");
                }
            }
        });

        ui.add_space(10.0);
        self.render_progress_panel(ui);
    }

    fn render_receive_view(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Destination Folder:");
            ui.monospace(self.dest_dir.display().to_string());
            ui.add_enabled_ui(!self.worker_active, |ui| {
                if ui.button("Choose Folder...").clicked() {
                    if let Some(folder) = rfd::FileDialog::new()
                        .set_directory(&self.dest_dir)
                        .pick_folder()
                    {
                        self.dest_dir = folder;
                        self.push_log(format!(
                            "Destination folder set to: {}",
                            self.dest_dir.display()
                        ));
                    }
                }
            });
        });

        ui.add_space(10.0);

        ui.horizontal(|ui| {
            if self.worker_active {
                let stop_btn = egui::Button::new("Stop Listening")
                    .fill(egui::Color32::from_rgb(175, 45, 45));
                if ui.add(stop_btn).clicked() {
                    self.cancel_active_worker();
                }
                ui.spinner();
                if self.listening {
                    ui.label("Listening for incoming sender...");
                } else {
                    ui.label("Receiving file...");
                }
            } else {
                let ready = !self.selected_port.is_empty();
                if ui
                    .add_enabled(ready, egui::Button::new("Start Listening"))
                    .clicked()
                {
                    self.start_receive(ctx);
                }
                if self.selected_port.is_empty() {
                    ui.weak("Select a COM port to listen.");
                }
            }
        });

        ui.add_space(10.0);

        egui::Grid::new("recv_meta_grid")
            .num_columns(2)
            .spacing([12.0, 6.0])
            .show(ui, |ui| {
                ui.label("Incoming File:");
                if let Some(ref name) = self.incoming_filename {
                    ui.strong(name);
                } else {
                    ui.weak("—");
                }
                ui.end_row();

                ui.label("Declared Size:");
                if let Some(size) = self.incoming_size {
                    ui.monospace(format!("{} ({} bytes)", format_bytes(size), size));
                } else {
                    ui.weak("—");
                }
                ui.end_row();

                ui.label("Expected SHA-256:");
                if let Some(ref hash) = self.incoming_sha256 {
                    ui.monospace(hash);
                } else {
                    ui.weak("—");
                }
                ui.end_row();

                if let Some(ref path) = self.saved_path {
                    ui.label("Saved Path:");
                    ui.monospace(path.display().to_string());
                    ui.end_row();
                }
            });

        ui.add_space(10.0);
        self.render_progress_panel(ui);
    }

    fn render_progress_panel(&self, ui: &mut egui::Ui) {
        let fraction = if self.total_bytes > 0 {
            (self.bytes_transferred as f32 / self.total_bytes as f32).clamp(0.0, 1.0)
        } else if matches!(self.badge, IntegrityBadge::Verified) {
            1.0
        } else {
            0.0
        };

        let progress_text = if self.total_bytes > 0 {
            format!(
                "{:.1}%  ({} / {})",
                fraction * 100.0,
                format_bytes(self.bytes_transferred),
                format_bytes(self.total_bytes)
            )
        } else if matches!(self.badge, IntegrityBadge::Verified) {
            "100.0%  (0 B)".to_string()
        } else {
            "0.0%".to_string()
        };

        ui.add(
            egui::ProgressBar::new(fraction)
                .text(progress_text)
                .animate(self.worker_active && !self.listening),
        );

        ui.add_space(6.0);

        let secs = self.elapsed.as_secs_f64();
        let speed_kbs = if secs > 0.001 && self.bytes_transferred > 0 {
            (self.bytes_transferred as f64 / 1024.0) / secs
        } else {
            0.0
        };
        let eta_str = if self.worker_active
            && speed_kbs > 0.01
            && self.total_bytes > self.bytes_transferred
        {
            let rem_kb = (self.total_bytes - self.bytes_transferred) as f64 / 1024.0;
            format_eta(rem_kb / speed_kbs)
        } else {
            "—".to_string()
        };

        ui.horizontal_wrapped(|ui| {
            ui.label(format!("Throughput: {speed_kbs:.1} KB/s"));
            ui.separator();
            ui.label(format!("ETA: {eta_str}"));
            ui.separator();
            ui.label(format!("Retries: {}", self.retries));
            ui.separator();

            match &self.badge {
                IntegrityBadge::None => {}
                IntegrityBadge::Verifying => {
                    ui.colored_label(
                        egui::Color32::from_rgb(230, 190, 60),
                        "Verifying SHA-256...",
                    );
                }
                IntegrityBadge::Verified => {
                    ui.colored_label(
                        egui::Color32::from_rgb(70, 200, 110),
                        "● SHA-256 Verified",
                    );
                }
                IntegrityBadge::Cancelled => {
                    ui.colored_label(
                        egui::Color32::from_rgb(220, 160, 60),
                        "● Cancelled",
                    );
                }
                IntegrityBadge::Failed(reason) => {
                    ui.colored_label(
                        egui::Color32::from_rgb(230, 80, 80),
                        format!("● Failed: {reason}"),
                    );
                }
            }
        });
    }

    fn render_log_pane(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.strong("Transfer Log");
            if ui.small_button("Clear").clicked() {
                self.logs.clear();
            }
        });
        ui.add_space(4.0);

        egui::Frame::group(ui.style())
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        if self.logs.is_empty() {
                            ui.weak("Ready.");
                        } else {
                            for line in &self.logs {
                                ui.monospace(line);
                            }
                        }
                    });
            });
    }
}

impl eframe::App for UartDropApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_messages();

        egui::TopBottomPanel::top("top_bar")
            .frame(egui::Frame::side_top_panel(&ctx.style()).inner_margin(egui::Margin::same(10)))
            .show(ctx, |ui| {
                self.render_top_bar(ui);
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            match self.mode {
                AppMode::Send => self.render_send_view(ctx, ui),
                AppMode::Receive => self.render_receive_view(ctx, ui),
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(6.0);
            self.render_log_pane(ui);
        });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.preview_cancel.store(true, Ordering::Relaxed);
        self.transfer_cancel.store(true, Ordering::Relaxed);
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_eta(seconds: f64) -> String {
    let total = seconds.round().max(0.0) as u64;
    let mins = total / 60;
    let secs = total % 60;
    if mins >= 60 {
        let hrs = mins / 60;
        let rem_mins = mins % 60;
        format!("{hrs}h {rem_mins:02}m {secs:02}s")
    } else if mins > 0 {
        format!("{mins}m {secs:02}s")
    } else {
        format!("{secs}s")
    }
}
