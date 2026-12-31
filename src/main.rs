mod gui;
mod protocol;
mod serial_io;
mod transfer;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};
use std::thread;

use clap::{Parser, Subcommand};

use crate::gui::format_bytes;
use crate::protocol::{format_sha256, TxPacing, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE};
use crate::serial_io::{list_ports, open_port, SerialConfig, DEFAULT_BAUD_RATE};
use crate::transfer::{receive_file, send_file, TransferConfig, TransferEvent, DEFAULT_MAX_RETRIES};

#[derive(Parser)]
#[command(
    name = "uartdrop",
    version,
    about = "Lightweight, portable point-to-point file transfer strictly over standard OS serial/COM ports"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// List available OS serial/COM ports
    Ports,
    /// Send a file over a serial/COM port (headless CLI mode)
    Send {
        /// Serial/COM port name (e.g. COM3, /dev/ttyUSB0)
        #[arg(short, long)]
        port: String,
        /// Baud rate (default: 115200)
        #[arg(short, long, default_value_t = DEFAULT_BAUD_RATE)]
        baud: u32,
        /// Chunk size in bytes (64..=16384, default: 4096)
        #[arg(short, long, default_value_t = DEFAULT_CHUNK_SIZE)]
        chunk_size: u16,
        /// Maximum retries per chunk before aborting (default: 10)
        #[arg(short, long, default_value_t = DEFAULT_MAX_RETRIES)]
        retries: u32,
        /// Disable RTS/CTS hardware flow control (for 3-wire TX/RX/GND links)
        #[arg(long)]
        no_flow_control: bool,
        /// Disable baud-aware TX burst pacing when flow control is off
        #[arg(long)]
        no_pacing: bool,
        /// Path to the file to send
        file: PathBuf,
    },
    /// Receive a file over a serial/COM port (headless CLI mode)
    Recv {
        /// Serial/COM port name (e.g. COM3, /dev/ttyUSB0)
        #[arg(short, long)]
        port: String,
        /// Baud rate (default: 115200)
        #[arg(short, long, default_value_t = DEFAULT_BAUD_RATE)]
        baud: u32,
        /// Destination directory (defaults to current working directory)
        #[arg(short, long, default_value = ".")]
        out: PathBuf,
        /// Disable RTS/CTS hardware flow control (for 3-wire TX/RX/GND links)
        #[arg(long)]
        no_flow_control: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        None => {
            #[cfg(windows)]
            {
                win_ui::detach_standalone_console();
                win_ui::install_gui_panic_hook();
            }

            match gui::run_gui() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    let msg = format!(
                        "Failed to start uartdrop GUI:\n\n{err}\n\n\
                         Tip: You can also try launching with UARTDROP_RENDERER=glow \
                         or use the CLI commands (uartdrop ports / send / recv)."
                    );
                    eprintln!("GUI error: {err}");
                    #[cfg(windows)]
                    win_ui::show_error_dialog("uartdrop — Startup Error", &msg);
                    #[cfg(not(windows))]
                    let _ = msg;
                    ExitCode::FAILURE
                }
            }
        }
        Some(Command::Ports) => run_ports_cli(),
        Some(Command::Send {
            port,
            baud,
            chunk_size,
            retries,
            no_flow_control,
            no_pacing,
            file,
        }) => run_send_cli(
            port,
            baud,
            chunk_size,
            retries,
            !no_flow_control,
            !no_pacing,
            file,
        ),
        Some(Command::Recv {
            port,
            baud,
            out,
            no_flow_control,
        }) => run_recv_cli(port, baud, out, !no_flow_control),
    }
}

#[cfg(windows)]
mod win_ui {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    const MB_OK: u32 = 0x0000_0000;
    const MB_ICONERROR: u32 = 0x0000_0010;

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(hwnd: *mut core::ffi::c_void, text: *const u16, caption: *const u16, u_type: u32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleProcessList(process_list: *mut u32, process_count: u32) -> u32;
        fn FreeConsole() -> i32;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// If Windows created a brand-new console window solely because the user double-clicked
    /// the executable in Explorer, detach it so no blank terminal lingers behind the GUI.
    pub fn detach_standalone_console() {
        let mut pids = [0u32; 2];
        // SAFETY: Valid mutable buffer of length 2 passed to Win32 GetConsoleProcessList.
        let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
        if count == 1 {
            // SAFETY: Detaching the process's own standalone console.
            unsafe {
                FreeConsole();
            }
        }
    }

    pub fn show_error_dialog(title: &str, message: &str) {
        let wide_title = to_wide_null(title);
        let wide_msg = to_wide_null(message);
        // SAFETY: Both strings are valid NUL-terminated UTF-16 buffers.
        unsafe {
            MessageBoxW(
                ptr::null_mut(),
                wide_msg.as_ptr(),
                wide_title.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
        }
    }

    pub fn install_gui_panic_hook() {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            prev(info);
            show_error_dialog(
                "uartdrop — Unexpected Error",
                &format!("uartdrop encountered an unexpected error and must close:\n\n{info}"),
            );
        }));
    }
}

fn run_ports_cli() -> ExitCode {
    match list_ports() {
        Ok(ports) if ports.is_empty() => {
            println!("No serial/COM ports found.");
            ExitCode::SUCCESS
        }
        Ok(ports) => {
            for entry in ports {
                println!("{}", entry.label);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Failed to enumerate serial ports: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_send_cli(
    port_name: String,
    baud_rate: u32,
    chunk_size: u16,
    max_retries: u32,
    rts_cts: bool,
    tx_pace: bool,
    file_path: PathBuf,
) -> ExitCode {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        eprintln!("Invalid chunk size {chunk_size}: must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE}.");
        return ExitCode::FAILURE;
    }

    let serial_cfg = SerialConfig::new(port_name, baud_rate, rts_cts);
    let port = match open_port(&serial_cfg) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("Failed to open {}: {err}", serial_cfg.port_name);
            return ExitCode::FAILURE;
        }
    };

    let transfer_cfg = TransferConfig {
        chunk_size,
        max_retries,
        tx_pacing: if !rts_cts && tx_pace {
            TxPacing::for_baud(baud_rate)
        } else {
            TxPacing::default()
        },
        ..TransferConfig::default()
    };

    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let printer = spawn_cli_event_printer(rx);

    let result = send_file(port, &file_path, &transfer_cfg, &tx, &cancel);
    drop(tx);
    let _ = printer.join();

    match result {
        Ok(summary) => {
            let speed = if summary.elapsed.as_secs_f64() > 0.001 {
                (summary.bytes_transferred as f64 / 1024.0) / summary.elapsed.as_secs_f64()
            } else {
                0.0
            };
            println!(
                "OK: sent '{}' ({}) in {:.2}s ({speed:.1} KB/s, {} retries) SHA-256={}",
                summary.filename,
                format_bytes(summary.bytes_transferred),
                summary.elapsed.as_secs_f64(),
                summary.retries,
                format_sha256(&summary.sha256)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_recv_cli(port_name: String, baud_rate: u32, dest_dir: PathBuf, rts_cts: bool) -> ExitCode {
    let serial_cfg = SerialConfig::new(port_name, baud_rate, rts_cts);
    let port = match open_port(&serial_cfg) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("Failed to open {}: {err}", serial_cfg.port_name);
            return ExitCode::FAILURE;
        }
    };

    let transfer_cfg = TransferConfig::default();
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let printer = spawn_cli_event_printer(rx);

    let result = receive_file(port, &dest_dir, &transfer_cfg, &tx, &cancel);
    drop(tx);
    let _ = printer.join();

    match result {
        Ok(summary) => {
            let speed = if summary.elapsed.as_secs_f64() > 0.001 {
                (summary.bytes_transferred as f64 / 1024.0) / summary.elapsed.as_secs_f64()
            } else {
                0.0
            };
            println!(
                "OK: received '{}' -> '{}' ({}) in {:.2}s ({speed:.1} KB/s, {} retries) SHA-256={} [VERIFIED]",
                summary.filename,
                summary.path.display(),
                format_bytes(summary.bytes_transferred),
                summary.elapsed.as_secs_f64(),
                summary.retries,
                format_sha256(&summary.sha256)
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

fn spawn_cli_event_printer(rx: mpsc::Receiver<TransferEvent>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut printed_progress = false;
        for event in rx {
            match event {
                TransferEvent::Progress {
                    bytes_transferred,
                    total_bytes,
                    elapsed,
                    retries,
                } => {
                    let pct = if total_bytes > 0 {
                        (bytes_transferred as f64 / total_bytes as f64) * 100.0
                    } else {
                        100.0
                    };
                    let speed = if elapsed.as_secs_f64() > 0.001 {
                        (bytes_transferred as f64 / 1024.0) / elapsed.as_secs_f64()
                    } else {
                        0.0
                    };
                    eprint!(
                        "\rProgress: {pct:5.1}% ({} / {}) | {speed:6.1} KB/s | retries: {retries}   ",
                        format_bytes(bytes_transferred),
                        format_bytes(total_bytes)
                    );
                    let _ = io::stderr().flush();
                    printed_progress = true;
                }
                TransferEvent::Retry {
                    seq,
                    attempt,
                    max_retries,
                    reason,
                } => {
                    if printed_progress {
                        eprintln!();
                        printed_progress = false;
                    }
                    eprintln!("Retry seq={seq} ({attempt}/{max_retries}): {reason}");
                }
                TransferEvent::Log(line) => {
                    if printed_progress {
                        eprintln!();
                        printed_progress = false;
                    }
                    eprintln!("{line}");
                }
                TransferEvent::Completed(_)
                | TransferEvent::Cancelled
                | TransferEvent::Failed(_)
                    if printed_progress =>
                {
                    eprintln!();
                    printed_progress = false;
                }
                _ => {}
            }
        }
        if printed_progress {
            eprintln!();
        }
    })
}
