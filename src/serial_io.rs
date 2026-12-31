use std::time::Duration;

use serialport::{ClearBuffer, DataBits, FlowControl, Parity, SerialPort, SerialPortType, StopBits};

/// Standard baud rate presets shown in the UI and supported by the CLI.
pub const BAUD_RATES: &[u32] = &[57_600, 115_200, 230_400, 460_800, 921_600, 1_500_000, 3_000_000];

/// Default baud rate for transfers (universally reliable across USB-UART adapters).
pub const DEFAULT_BAUD_RATE: u32 = 115_200;

/// Short per-read timeout so background loops check cancellation flags and drain noise responsively.
pub const DEFAULT_PORT_READ_TIMEOUT: Duration = Duration::from_millis(25);

/// Write timeout on Windows COM ports (long enough for max-size chunks even at 115200 baud).
#[cfg(windows)]
const WINDOWS_WRITE_TIMEOUT_MS: u32 = 5_000;

/// OS driver RX/TX queue size requested on Windows COM ports (prevents FIFO/driver overruns).
#[cfg(windows)]
const WINDOWS_COMM_QUEUE_BYTES: u32 = 65_536;

/// Discovered OS serial/COM port entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortEntry {
    /// OS device identifier passed to `serialport::new` (e.g. `COM3`, `/dev/ttyUSB0`).
    pub name: String,
    /// Human-friendly display label for dropdowns and CLI output.
    pub label: String,
}

/// Configuration for opening a standard OS serial/COM port (8N1).
#[derive(Debug, Clone)]
pub struct SerialConfig {
    pub port_name: String,
    pub baud_rate: u32,
    pub rts_cts: bool,
    pub read_timeout: Duration,
}

impl SerialConfig {
    pub fn new(port_name: impl Into<String>, baud_rate: u32, rts_cts: bool) -> Self {
        Self {
            port_name: port_name.into(),
            baud_rate,
            rts_cts,
            read_timeout: DEFAULT_PORT_READ_TIMEOUT,
        }
    }
}

/// Enumerate standard OS serial/COM ports via `serialport::available_ports`.
pub fn list_ports() -> Result<Vec<PortEntry>, serialport::Error> {
    let mut ports = serialport::available_ports()?;
    ports.sort_by(|a, b| a.port_name.cmp(&b.port_name));

    let entries = ports
        .into_iter()
        .map(|info| {
            let desc = match info.port_type {
                SerialPortType::UsbPort(usb) => {
                    match (usb.manufacturer, usb.product) {
                        (Some(m), Some(p)) if !p.is_empty() && !m.is_empty() => {
                            format!("{m} {p}")
                        }
                        (_, Some(p)) if !p.is_empty() => p,
                        (Some(m), _) if !m.is_empty() => m,
                        _ => "USB Serial".to_string(),
                    }
                }
                SerialPortType::PciPort => "PCI Serial".to_string(),
                SerialPortType::BluetoothPort => "Bluetooth Serial".to_string(),
                SerialPortType::Unknown => String::new(),
            };

            let label = if desc.is_empty() {
                info.port_name.clone()
            } else {
                format!("{} — {}", info.port_name, desc)
            };

            PortEntry {
                name: info.port_name,
                label,
            }
        })
        .collect();

    Ok(entries)
}

/// Open a standard OS serial/COM port configured as 8N1 with optional RTS/CTS hardware flow control.
pub fn open_port(cfg: &SerialConfig) -> Result<Box<dyn SerialPort>, serialport::Error> {
    let flow = if cfg.rts_cts {
        FlowControl::Hardware
    } else {
        FlowControl::None
    };

    let builder = serialport::new(&cfg.port_name, cfg.baud_rate)
        .data_bits(DataBits::Eight)
        .parity(Parity::None)
        .stop_bits(StopBits::One)
        .flow_control(flow)
        .timeout(cfg.read_timeout);

    #[cfg(windows)]
    let mut port: Box<dyn SerialPort> = {
        let native = builder.open_native()?;
        configure_windows_comm_buffers(&native, cfg.read_timeout);
        Box::new(native)
    };

    #[cfg(not(windows))]
    let mut port = builder.open()?;

    // Assert DTR (and RTS when hardware flow control is off) to match standard terminal
    // apps (TeraTerm/PuTTY) — required by many USB-CDC and isolated serial bridges.
    let _ = port.write_data_terminal_ready(true);
    if !cfg.rts_cts {
        let _ = port.write_request_to_send(true);
    }

    // Flush any stale bytes lingering in OS UART buffers (ignore if unsupported).
    let _ = port.clear(ClearBuffer::All);

    Ok(port)
}

#[cfg(windows)]
fn configure_windows_comm_buffers(port: &serialport::COMPort, read_timeout: Duration) {
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct CommTimeouts {
        ReadIntervalTimeout: u32,
        ReadTotalTimeoutMultiplier: u32,
        ReadTotalTimeoutConstant: u32,
        WriteTotalTimeoutMultiplier: u32,
        WriteTotalTimeoutConstant: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn SetupComm(h_file: *mut core::ffi::c_void, dw_in_queue: u32, dw_out_queue: u32) -> i32;
        fn SetCommTimeouts(h_file: *mut core::ffi::c_void, timeouts: *const CommTimeouts) -> i32;
    }

    let handle = port.as_raw_handle();
    let read_ms = read_timeout.as_millis().clamp(1, u32::MAX as u128) as u32;

    // Best-effort: expand OS RX/TX driver queues to 64 KiB to prevent buffer overruns
    // on asymmetric USB-UART adapters and set a generous 5s write timeout while keeping
    // the short 100ms read timeout for responsive cancellation.
    // SAFETY: `handle` is an open Win32 COM port HANDLE owned by `port`.
    unsafe {
        SetupComm(handle, WINDOWS_COMM_QUEUE_BYTES, WINDOWS_COMM_QUEUE_BYTES);
        let timeouts = CommTimeouts {
            ReadIntervalTimeout: u32::MAX,
            ReadTotalTimeoutMultiplier: u32::MAX,
            ReadTotalTimeoutConstant: read_ms,
            WriteTotalTimeoutMultiplier: 0,
            WriteTotalTimeoutConstant: WINDOWS_WRITE_TIMEOUT_MS,
        };
        SetCommTimeouts(handle, &timeouts);
    }
}
