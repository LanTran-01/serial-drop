use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Vec2};

use crate::protocol::{format_sha256, TxPacing};
use crate::serial_io::{
    list_ports, open_port, PortEntry, SerialConfig, BAUD_RATES, DEFAULT_BAUD_RATE,
};
use crate::transfer::{
    compute_file_sha256, receive_file, send_file, TransferConfig, TransferEvent,
};

const MAX_LOG_LINES: usize = 500;
const DEFAULT_GUI_CHUNK_SIZE: u16 = 512;
const CHUNK_SIZE_OPTIONS: &[u16] = &[128, 256, 512, 1024, 2048, 4096, 8192, 16384];

mod theme {
    use super::Color32;

    pub const BG_CANVAS: Color32 = Color32::from_rgb(20, 21, 24);
    pub const BG_CARD: Color32 = Color32::from_rgb(28, 30, 36);
    pub const BG_WELL: Color32 = Color32::from_rgb(17, 18, 22);
    pub const BG_CONTROL: Color32 = Color32::from_rgb(38, 41, 49);
    pub const BG_CONTROL_HOVER: Color32 = Color32::from_rgb(48, 52, 62);

    pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(44, 47, 56);
    pub const BORDER_STRONG: Color32 = Color32::from_rgb(64, 68, 82);

    pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(242, 244, 248);
    pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(142, 149, 166);
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(96, 103, 120);

    pub const ACCENT_BLUE: Color32 = Color32::from_rgb(10, 132, 255);
    pub const ACCENT_BLUE_SOFT: Color32 = Color32::from_rgba_premultiplied(10, 132, 255, 26);
    pub const ACCENT_CYAN: Color32 = Color32::from_rgb(100, 210, 255);

    pub const SUCCESS: Color32 = Color32::from_rgb(48, 209, 88);
    pub const SUCCESS_BG: Color32 = Color32::from_rgb(19, 43, 29);

    pub const WARN: Color32 = Color32::from_rgb(255, 214, 10);
    pub const WARN_BG: Color32 = Color32::from_rgb(44, 38, 18);

    pub const DANGER: Color32 = Color32::from_rgb(255, 69, 58);
    pub const DANGER_BG: Color32 = Color32::from_rgb(52, 23, 25);
}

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
            .with_inner_size([740.0, 650.0])
            .with_min_inner_size([640.0, 560.0]),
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

fn configure_macos_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = theme::BG_CANVAS;
    visuals.panel_fill = theme::BG_CANVAS;
    visuals.extreme_bg_color = theme::BG_WELL;
    visuals.faint_bg_color = theme::BG_CARD;
    visuals.code_bg_color = theme::BG_WELL;
    visuals.override_text_color = Some(theme::TEXT_PRIMARY);

    visuals.selection.bg_fill = theme::ACCENT_BLUE;
    visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);

    visuals.widgets.noninteractive.bg_fill = theme::BG_CARD;
    visuals.widgets.noninteractive.weak_bg_fill = theme::BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, theme::BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, theme::TEXT_SECONDARY);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(7);

    visuals.widgets.inactive.bg_fill = theme::BG_CONTROL;
    visuals.widgets.inactive.weak_bg_fill = theme::BG_CONTROL;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, theme::BORDER_SUBTLE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, theme::TEXT_PRIMARY);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(7);

    visuals.widgets.hovered.bg_fill = theme::BG_CONTROL_HOVER;
    visuals.widgets.hovered.weak_bg_fill = theme::BG_CONTROL_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, theme::BORDER_STRONG);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(7);

    visuals.widgets.active.bg_fill = theme::ACCENT_BLUE;
    visuals.widgets.active.weak_bg_fill = theme::ACCENT_BLUE;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, theme::ACCENT_BLUE);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.corner_radius = CornerRadius::same(7);

    visuals.widgets.open.bg_fill = theme::BG_CONTROL_HOVER;
    visuals.widgets.open.weak_bg_fill = theme::BG_CONTROL_HOVER;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, theme::ACCENT_BLUE);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.open.corner_radius = CornerRadius::same(7);

    visuals.popup_shadow = egui::epaint::Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: Color32::from_black_alpha(120),
    };

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.combo_height = 240.0;
    style.spacing.interact_size.y = 28.0;
    ctx.set_style(style);
}

struct UartDropApp {
    // Port & connection settings
    ports: Vec<PortEntry>,
    selected_port: String,
    baud_rate: u32,
    rts_cts: bool,
    tx_pace: bool,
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
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_macos_dark_theme(&cc.egui_ctx);

        let (msg_tx, msg_rx) = mpsc::channel();
        let default_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

        let mut app = Self {
            ports: Vec::new(),
            selected_port: String::new(),
            baud_rate: DEFAULT_BAUD_RATE,
            rts_cts: false,
            tx_pace: true,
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
        let tx_pacing = if self.tx_pace && !self.rts_cts {
            TxPacing::for_baud(self.baud_rate)
        } else {
            TxPacing::default()
        };
        let transfer_cfg = TransferConfig {
            chunk_size: self.chunk_size,
            tx_pacing,
            ..TransferConfig::default()
        };

        let pace_label = if tx_pacing.is_enabled() {
            format!(
                "ON ({}B / {:.1}ms)",
                tx_pacing.burst_bytes,
                tx_pacing.burst_delay.as_secs_f64() * 1000.0
            )
        } else {
            "OFF".to_string()
        };

        self.push_log(format!(
            "Opening {} at {} baud (8N1, RTS/CTS: {}, TX Pace: {pace_label})...",
            serial_cfg.port_name,
            serial_cfg.baud_rate,
            if serial_cfg.rts_cts { "ON" } else { "OFF" },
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
                self.retries = self.retries.saturating_add(1);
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

    fn card_frame() -> egui::Frame {
        egui::Frame::NONE
            .fill(theme::BG_CARD)
            .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(11))
            .inner_margin(Margin::symmetric(14, 12))
    }

    fn render_header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            // Subtle live accent dot
            let dot_color = match &self.badge {
                IntegrityBadge::Verified => theme::SUCCESS,
                IntegrityBadge::Failed(_) => theme::DANGER,
                IntegrityBadge::Verifying | IntegrityBadge::Cancelled => theme::WARN,
                IntegrityBadge::None if self.worker_active => theme::ACCENT_CYAN,
                IntegrityBadge::None => theme::ACCENT_BLUE,
            };
            let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), egui::Sense::hover());
            ui.painter()
                .circle_filled(dot_rect.center(), 4.5, dot_color);

            ui.label(
                RichText::new("uartdrop")
                    .size(16.0)
                    .strong()
                    .color(theme::TEXT_PRIMARY),
            );

            egui::Frame::NONE
                .fill(theme::BG_CONTROL)
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(7, 2))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(concat!("v", env!("CARGO_PKG_VERSION")))
                            .size(11.0)
                            .color(theme::TEXT_SECONDARY),
                    );
                });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // macOS-style segmented control for Send / Receive
                egui::Frame::NONE
                    .fill(theme::BG_WELL)
                    .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(3))
                    .show(ui, |ui| {
                        ui.add_enabled_ui(!self.worker_active, |ui| {
                            ui.spacing_mut().item_spacing.x = 2.0;
                            self.render_segment_button(ui, AppMode::Receive, "Receive");
                            self.render_segment_button(ui, AppMode::Send, "Send");
                        });
                    });
            });
        });
    }

    fn render_segment_button(&mut self, ui: &mut egui::Ui, target: AppMode, label: &str) {
        let active = self.mode == target;
        let fill = if active {
            theme::ACCENT_BLUE
        } else {
            Color32::TRANSPARENT
        };
        let text_color = if active {
            Color32::WHITE
        } else {
            theme::TEXT_SECONDARY
        };
        let btn = egui::Button::new(RichText::new(label).size(12.5).strong().color(text_color))
            .fill(fill)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(6))
            .min_size(Vec2::new(78.0, 24.0));

        if ui.add(btn).clicked() {
            self.mode = target;
        }
    }

    fn render_connection_card(&mut self, ui: &mut egui::Ui) {
        Self::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add_enabled_ui(!self.worker_active, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Port").size(12.0).color(theme::TEXT_SECONDARY));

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
                                ui.label(
                                    RichText::new("No serial/COM ports found")
                                        .color(theme::TEXT_MUTED),
                                );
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

                    ui.add_space(6.0);
                    ui.label(RichText::new("Baud").size(12.0).color(theme::TEXT_SECONDARY));

                    egui::ComboBox::from_id_salt("baud_rate_combo")
                        .width(96.0)
                        .selected_text(self.baud_rate.to_string())
                        .show_ui(ui, |ui| {
                            for &baud in BAUD_RATES {
                                ui.selectable_value(&mut self.baud_rate, baud, baud.to_string());
                            }
                        });

                    ui.add_space(6.0);

                    if ui
                        .checkbox(&mut self.rts_cts, "RTS/CTS")
                        .on_hover_text(
                            "Hardware RTS/CTS flow control (5-wire cables only; keep OFF for 3-wire TX/RX/GND adapters)",
                        )
                        .changed()
                    {
                        // Auto-toggle software TX pacing inversely with hardware flow control.
                        self.tx_pace = !self.rts_cts;
                    }

                    ui.add_enabled_ui(!self.rts_cts, |ui| {
                        ui.checkbox(&mut self.tx_pace, "TX Pace")
                            .on_hover_text(
                                "Baud-aware 62-byte burst pacing with a 3 ms drain gap so small USB-UART silicon RX FIFOs (e.g. FTDI 128 B) flush cleanly on 3-wire cables",
                            );
                    });
                });
            });
        });
    }

    fn render_send_card(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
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

        let hovering_file = !self.worker_active && ctx.input(|i| !i.raw.hovered_files.is_empty());

        Self::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());

            // Minimalist Drop Zone well
            let drop_fill = if hovering_file {
                theme::ACCENT_BLUE_SOFT
            } else {
                theme::BG_WELL
            };
            let drop_stroke = if hovering_file {
                Stroke::new(1.5_f32, theme::ACCENT_BLUE)
            } else {
                Stroke::new(1.0_f32, theme::BORDER_SUBTLE)
            };

            egui::Frame::NONE
                .fill(drop_fill)
                .stroke(drop_stroke)
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(16, 16))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        if hovering_file {
                            ui.label(
                                RichText::new("Release to select file")
                                    .size(14.5)
                                    .strong()
                                    .color(theme::ACCENT_BLUE),
                            );
                        } else if let Some(ref path) = self.selected_file {
                            let name = path
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("file");
                            ui.label(
                                RichText::new(name)
                                    .size(14.5)
                                    .strong()
                                    .color(theme::TEXT_PRIMARY),
                            );
                            ui.label(
                                RichText::new(path.display().to_string())
                                    .size(11.5)
                                    .color(theme::TEXT_MUTED),
                            );
                        } else {
                            ui.label(
                                RichText::new("Drop a file here to send")
                                    .size(14.0)
                                    .strong()
                                    .color(theme::TEXT_PRIMARY),
                            );
                            ui.label(
                                RichText::new("or pick one from your computer")
                                    .size(12.0)
                                    .color(theme::TEXT_MUTED),
                            );
                        }

                        ui.add_space(10.0);
                        ui.add_enabled_ui(!self.worker_active, |ui| {
                            let browse_label = if self.selected_file.is_some() {
                                "Change File..."
                            } else {
                                "Browse File..."
                            };
                            if ui.button(browse_label).clicked() {
                                if let Some(path) = rfd::FileDialog::new().pick_file() {
                                    self.select_send_file(path, ctx);
                                }
                            }
                        });
                    });
                });

            ui.add_space(10.0);

            // Metadata & Chunk Size grid
            egui::Grid::new("send_meta_grid")
                .num_columns(2)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Size").size(12.0).color(theme::TEXT_SECONDARY));
                    if let Some(size) = self.selected_file_size {
                        ui.label(
                            RichText::new(format!("{}  ({} bytes)", format_bytes(size), size))
                                .monospace()
                                .size(12.0)
                                .color(theme::TEXT_PRIMARY),
                        );
                    } else {
                        ui.label(RichText::new("—").color(theme::TEXT_MUTED));
                    }
                    ui.end_row();

                    ui.label(RichText::new("SHA-256").size(12.0).color(theme::TEXT_SECONDARY));
                    if self.hashing_preview {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new("Computing digest...")
                                    .size(12.0)
                                    .color(theme::TEXT_SECONDARY),
                            );
                        });
                    } else if let Some(ref hash) = self.selected_file_sha256 {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(hash)
                                    .monospace()
                                    .size(11.5)
                                    .color(theme::TEXT_PRIMARY),
                            );
                        });
                    } else {
                        ui.label(RichText::new("—").color(theme::TEXT_MUTED));
                    }
                    ui.end_row();

                    ui.label(RichText::new("Chunk").size(12.0).color(theme::TEXT_SECONDARY));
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

            ui.add_space(12.0);

            // Action row
            ui.horizontal(|ui| {
                if self.worker_active {
                    let cancel_btn = egui::Button::new(
                        RichText::new("Cancel Transfer").strong().color(Color32::WHITE),
                    )
                    .fill(theme::DANGER)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(7))
                    .min_size(Vec2::new(136.0, 30.0));
                    if ui.add(cancel_btn).clicked() {
                        self.cancel_active_worker();
                    }
                    ui.add_space(4.0);
                    ui.spinner();
                    ui.label(
                        RichText::new("Transferring...")
                            .size(12.5)
                            .color(theme::ACCENT_CYAN),
                    );
                } else {
                    let ready = !self.selected_port.is_empty() && self.selected_file.is_some();
                    let start_btn = egui::Button::new(
                        RichText::new("Start Transfer").strong().color(if ready {
                            Color32::WHITE
                        } else {
                            theme::TEXT_MUTED
                        }),
                    )
                    .fill(if ready {
                        theme::ACCENT_BLUE
                    } else {
                        theme::BG_CONTROL
                    })
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(7))
                    .min_size(Vec2::new(136.0, 30.0));

                    if ui.add_enabled(ready, start_btn).clicked() {
                        self.start_send(ctx);
                    }
                    if self.selected_port.is_empty() {
                        ui.label(
                            RichText::new("Select a COM port to begin")
                                .size(12.0)
                                .color(theme::TEXT_MUTED),
                        );
                    } else if self.selected_file.is_none() {
                        ui.label(
                            RichText::new("Select or drop a file above")
                                .size(12.0)
                                .color(theme::TEXT_MUTED),
                        );
                    }
                }
            });
        });
    }

    fn render_receive_card(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        Self::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());

            // Destination well
            ui.label(
                RichText::new("Destination Folder")
                    .size(12.0)
                    .color(theme::TEXT_SECONDARY),
            );
            ui.add_space(2.0);
            egui::Frame::NONE
                .fill(theme::BG_WELL)
                .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(self.dest_dir.display().to_string())
                                .monospace()
                                .size(12.0)
                                .color(theme::TEXT_PRIMARY),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.add_enabled_ui(!self.worker_active, |ui| {
                                if ui.button("Choose...").clicked() {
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
                    });
                });

            ui.add_space(10.0);

            // Incoming file metadata
            egui::Grid::new("recv_meta_grid")
                .num_columns(2)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("Incoming File")
                            .size(12.0)
                            .color(theme::TEXT_SECONDARY),
                    );
                    if let Some(ref name) = self.incoming_filename {
                        ui.label(
                            RichText::new(name)
                                .strong()
                                .size(12.5)
                                .color(theme::TEXT_PRIMARY),
                        );
                    } else {
                        ui.label(RichText::new("—").color(theme::TEXT_MUTED));
                    }
                    ui.end_row();

                    ui.label(RichText::new("Size").size(12.0).color(theme::TEXT_SECONDARY));
                    if let Some(size) = self.incoming_size {
                        ui.label(
                            RichText::new(format!("{}  ({} bytes)", format_bytes(size), size))
                                .monospace()
                                .size(12.0)
                                .color(theme::TEXT_PRIMARY),
                        );
                    } else {
                        ui.label(RichText::new("—").color(theme::TEXT_MUTED));
                    }
                    ui.end_row();

                    ui.label(
                        RichText::new("SHA-256")
                            .size(12.0)
                            .color(theme::TEXT_SECONDARY),
                    );
                    if let Some(ref hash) = self.incoming_sha256 {
                        ui.label(
                            RichText::new(hash)
                                .monospace()
                                .size(11.5)
                                .color(theme::TEXT_PRIMARY),
                        );
                    } else {
                        ui.label(RichText::new("—").color(theme::TEXT_MUTED));
                    }
                    ui.end_row();

                    if let Some(ref path) = self.saved_path {
                        ui.label(
                            RichText::new("Saved To")
                                .size(12.0)
                                .color(theme::TEXT_SECONDARY),
                        );
                        ui.label(
                            RichText::new(path.display().to_string())
                                .monospace()
                                .size(11.5)
                                .color(theme::SUCCESS),
                        );
                        ui.end_row();
                    }
                });

            ui.add_space(12.0);

            // Action row
            ui.horizontal(|ui| {
                if self.worker_active {
                    let stop_btn = egui::Button::new(
                        RichText::new("Stop Listening").strong().color(Color32::WHITE),
                    )
                    .fill(theme::DANGER)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(7))
                    .min_size(Vec2::new(136.0, 30.0));
                    if ui.add(stop_btn).clicked() {
                        self.cancel_active_worker();
                    }
                    ui.add_space(4.0);
                    ui.spinner();
                    let status_text = if self.listening {
                        "Listening for incoming sender..."
                    } else {
                        "Receiving file..."
                    };
                    ui.label(
                        RichText::new(status_text)
                            .size(12.5)
                            .color(theme::ACCENT_CYAN),
                    );
                } else {
                    let ready = !self.selected_port.is_empty();
                    let start_btn = egui::Button::new(
                        RichText::new("Start Listening").strong().color(if ready {
                            Color32::WHITE
                        } else {
                            theme::TEXT_MUTED
                        }),
                    )
                    .fill(if ready {
                        theme::ACCENT_BLUE
                    } else {
                        theme::BG_CONTROL
                    })
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(7))
                    .min_size(Vec2::new(136.0, 30.0));

                    if ui.add_enabled(ready, start_btn).clicked() {
                        self.start_receive(ctx);
                    }
                    if self.selected_port.is_empty() {
                        ui.label(
                            RichText::new("Select a COM port to listen")
                                .size(12.0)
                                .color(theme::TEXT_MUTED),
                        );
                    }
                }
            });
        });
    }

    fn render_progress_card(&self, ui: &mut egui::Ui) {
        let fraction = if self.total_bytes > 0 {
            (self.bytes_transferred as f32 / self.total_bytes as f32).clamp(0.0, 1.0)
        } else if matches!(self.badge, IntegrityBadge::Verified) {
            1.0
        } else {
            0.0
        };

        let progress_label = if self.total_bytes > 0 {
            format!(
                "{:.1}%  ·  {} / {}",
                fraction * 100.0,
                format_bytes(self.bytes_transferred),
                format_bytes(self.total_bytes)
            )
        } else if matches!(self.badge, IntegrityBadge::Verified) {
            "100.0%  ·  0 B".to_string()
        } else {
            "Idle".to_string()
        };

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

        Self::card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());

            // Top row: progress summary + status pill
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(progress_label)
                        .size(12.5)
                        .strong()
                        .color(theme::TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    match &self.badge {
                        IntegrityBadge::None => {}
                        IntegrityBadge::Verifying => {
                            render_status_pill(ui, "Verifying SHA-256...", theme::WARN, theme::WARN_BG);
                        }
                        IntegrityBadge::Verified => {
                            render_status_pill(
                                ui,
                                "● SHA-256 Verified",
                                theme::SUCCESS,
                                theme::SUCCESS_BG,
                            );
                        }
                        IntegrityBadge::Cancelled => {
                            render_status_pill(ui, "● Cancelled", theme::WARN, theme::WARN_BG);
                        }
                        IntegrityBadge::Failed(reason) => {
                            render_status_pill(
                                ui,
                                &format!("● Failed: {reason}"),
                                theme::DANGER,
                                theme::DANGER_BG,
                            );
                        }
                    }
                });
            });

            ui.add_space(6.0);

            // Slim macOS-style pill progress bar
            let bar_height = 7.0;
            let (rect, _) = ui.allocate_exact_size(
                Vec2::new(ui.available_width(), bar_height),
                egui::Sense::hover(),
            );
            let painter = ui.painter();
            let radius = CornerRadius::same(4);
            painter.rect_filled(rect, radius, theme::BG_WELL);

            if fraction > 0.0 {
                let fill_w = (rect.width() * fraction).max(bar_height);
                let fill_rect =
                    egui::Rect::from_min_size(rect.min, Vec2::new(fill_w.min(rect.width()), bar_height));
                let bar_color = match &self.badge {
                    IntegrityBadge::Verified => theme::SUCCESS,
                    IntegrityBadge::Failed(_) => theme::DANGER,
                    IntegrityBadge::Cancelled => theme::WARN,
                    _ => theme::ACCENT_BLUE,
                };
                painter.rect_filled(fill_rect, radius, bar_color);
            }

            ui.add_space(6.0);

            // Clean micro telemetry row
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Speed").size(11.5).color(theme::TEXT_MUTED));
                ui.label(
                    RichText::new(format!("{speed_kbs:.1} KB/s"))
                        .monospace()
                        .size(12.0)
                        .color(if speed_kbs > 0.0 {
                            theme::ACCENT_CYAN
                        } else {
                            theme::TEXT_SECONDARY
                        }),
                );

                ui.add_space(12.0);
                ui.label(RichText::new("ETA").size(11.5).color(theme::TEXT_MUTED));
                ui.label(
                    RichText::new(eta_str)
                        .monospace()
                        .size(12.0)
                        .color(theme::TEXT_SECONDARY),
                );

                ui.add_space(12.0);
                ui.label(RichText::new("Retries").size(11.5).color(theme::TEXT_MUTED));
                ui.label(
                    RichText::new(self.retries.to_string())
                        .monospace()
                        .size(12.0)
                        .color(if self.retries > 0 {
                            theme::WARN
                        } else {
                            theme::TEXT_SECONDARY
                        }),
                );
            });
        });
    }

    fn render_log_card(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("ACTIVITY")
                    .size(11.0)
                    .strong()
                    .color(theme::TEXT_MUTED),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let clear_btn = egui::Button::new(
                    RichText::new("Clear").size(11.5).color(theme::TEXT_SECONDARY),
                )
                .fill(Color32::TRANSPARENT)
                .stroke(Stroke::NONE);
                if ui.add(clear_btn).clicked() {
                    self.logs.clear();
                }
            });
        });

        egui::Frame::NONE
            .fill(theme::BG_WELL)
            .stroke(Stroke::new(1.0_f32, theme::BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        if self.logs.is_empty() {
                            ui.label(
                                RichText::new("Ready.")
                                    .monospace()
                                    .size(11.5)
                                    .color(theme::TEXT_MUTED),
                            );
                        } else {
                            for line in &self.logs {
                                let color = classify_log_color(line);
                                ui.label(RichText::new(line).monospace().size(11.5).color(color));
                            }
                        }
                    });
            });
    }
}

fn render_status_pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    egui::Frame::NONE
        .fill(bg)
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).strong().color(fg));
        });
}

fn classify_log_color(line: &str) -> Color32 {
    if line.contains("verified") || line.contains("Transfer complete") {
        theme::SUCCESS
    } else if line.contains("failed") || line.contains("error") || line.contains("ERROR") {
        theme::DANGER
    } else if line.contains("Retry") || line.contains("cancelled") || line.contains("Cancellation")
    {
        theme::WARN
    } else {
        theme::TEXT_SECONDARY
    }
}

impl eframe::App for UartDropApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_messages();

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(theme::BG_CANVAS)
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, |ui| {
                self.render_header(ui);
                ui.add_space(12.0);
                self.render_connection_card(ui);
                ui.add_space(10.0);

                match self.mode {
                    AppMode::Send => self.render_send_card(ctx, ui),
                    AppMode::Receive => self.render_receive_card(ctx, ui),
                }

                ui.add_space(10.0);
                self.render_progress_card(ui);
                ui.add_space(10.0);
                self.render_log_card(ui);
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
