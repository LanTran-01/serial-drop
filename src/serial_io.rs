use std::time::Duration;

use serialport::{ClearBuffer, DataBits, FlowControl, Parity, SerialPort, SerialPortType, StopBits};

/// Standard baud rate presets shown in the UI and supported by the CLI.
pub const BAUD_RATES: &[u32] = &[115_200, 460_800, 921_600, 1_500_000, 3_000_000];

/// Default baud rate for transfers.
pub const DEFAULT_BAUD_RATE: u32 = 921_600;

/// Short per-read timeout so background loops check cancellation flags responsively.
pub const DEFAULT_PORT_READ_TIMEOUT: Duration = Duration::from_millis(100);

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

    let port = serialport::new(&cfg.port_name, cfg.baud_rate)
        .data_bits(DataBits::Eight)
        .parity(Parity::None)
        .stop_bits(StopBits::One)
        .flow_control(flow)
        .timeout(cfg.read_timeout)
        .open()?;

    // Flush any stale bytes lingering in OS UART buffers (ignore if unsupported).
    let _ = port.clear(ClearBuffer::All);

    Ok(port)
}
