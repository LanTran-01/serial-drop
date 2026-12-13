# uartdrop

Lightweight, portable, cross-platform Rust desktop application for reliable point-to-point file transfer strictly over standard OS serial/COM ports.

## Design Guarantees
- **Standard OS Serial / COM Port APIs Only:** Uses `serialport` (`\\.\COMx` on Windows, `/dev/tty*` on Linux/macOS). Zero raw USB (`libusb`/`rusb`/`nusb`/`WinUSB`), HID, MTP/WPD, RNDIS, or USB Mass Storage APIs, and no bundled drivers.
- **Zero Admin / Zero Installer (Windows):** Runs as a single portable `uartdrop.exe` from any user-owned folder with an embedded `asInvoker` manifest (no UAC elevation prompt, no registry writes, no `Program Files` writes).
- **Reliable Framed Wire Protocol:** COBS-framed packets (`0x00` delimiter) with per-packet CRC-32, sequence-numbered ACK/NACK retransmission (up to 5 retries per chunk), path-traversal filename sanitization, atomic `.part` staging, and full-file SHA-256 verification before atomic rename.
- **Dual GUI + Headless CLI:** Launch with no arguments for the native `eframe`/`egui` GUI, or pass `send` / `recv` subcommands for scripted/headless transfers using the exact same engine.

## Quick Start

### GUI Mode
Launch `uartdrop` (or `uartdrop.exe`) with no arguments.

1. Select the serial/COM port and baud rate (`115200`, `460800`, `921600`, `1500000`, `3000000`) and optionally toggle `RTS/CTS` hardware flow control (enabled by default).
2. Switch between **Send** and **Receive** modes.
3. On the receiver, pick a destination folder and click **Start Listening**.
4. On the sender, drop or browse for a file and click **Start Transfer**.

### Headless CLI Mode

```bash
# List available serial/COM ports
uartdrop ports

# Receive files into ./received over COM3 at 921600 baud (RTS/CTS enabled by default)
uartdrop recv --port COM3 --baud 921600 --out ./received

# Send a file over /dev/ttyUSB0 at 921600 baud with custom chunk size
uartdrop send --port /dev/ttyUSB0 --baud 921600 --chunk-size 4096 ./firmware.bin

# Disable RTS/CTS hardware flow control (for 3-wire TX/RX/GND adapters)
uartdrop send --port COM4 --baud 115200 --no-flow-control ./data.bin
```

## Wire Protocol

All frames are COBS-encoded and terminated with `0x00`.

| Field | Size | Description |
| --- | --- | --- |
| `type` | 1 byte | `META=0x01`, `DATA=0x02`, `ACK=0x03`, `NACK=0x04`, `EOF=0x05`, `CANCEL=0x06`, `ERROR=0x07` |
| `seq` | 4 bytes (LE) | Monotonic `u32` sequence number (`META=0`, `DATA=1..N`, `EOF=N+1`) |
| `len` | 2 bytes (LE) | Payload length (`u16`, default chunk size `4096`, max `16384`) |
| `payload` | `len` bytes | Packet payload |
| `crc32` | 4 bytes (LE) | IEEE CRC-32 computed over `type + seq + len + payload` |

## Building from Source

```bash
cargo test
cargo build --release
```

On Linux, `libudev-dev` is required by `serialport`:
```bash
sudo apt-get install -y libudev-dev pkg-config
```

## Project Layout

```text
├── .github/workflows/release.yml  # CI tests & portable release builds (Windows, Linux, macOS)
├── Cargo.toml                     # Crate manifest & size-optimized release profile
├── app.manifest                   # Windows asInvoker manifest (no admin / UAC)
├── build.rs                       # Embeds app.manifest on Windows targets
└── src/
    ├── main.rs                    # Entry point (GUI by default; clap CLI for send/recv/ports)
    ├── protocol.rs                # Packet structs, COBS framing, CRC-32, filename sanitization
    ├── transfer.rs                # Transport-agnostic Sender & Receiver state machines
    ├── serial_io.rs               # Thin serialport wrapper (discovery, baud, 8N1, RTS/CTS)
    └── gui.rs                     # Single-window eframe/egui desktop UI
```