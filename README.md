# uartdrop (Qt Creator / C++17)

Lightweight, cross-platform Qt Widgets desktop application for reliable point-to-point file transfer strictly over standard OS serial/COM ports.

## Design Guarantees
- **Standard OS Serial / COM Port APIs Only:** Uses Qt's `QtSerialPort` (`QSerialPort` / `QSerialPortInfo` over `\\.\COMx` on Windows, `/dev/tty*` on Linux/macOS). Zero raw USB (`libusb`/`WinUSB`), HID, MTP/WPD, RNDIS, or USB Mass Storage APIs, and no bundled drivers.
- **Zero Admin / Zero Installer (Windows):** Embeds an `asInvoker` + `PerMonitorV2` DPI manifest (`app.manifest` / `app.rc`) so no UAC elevation prompt is triggered.
- **Reliable Framed Wire Protocol:** COBS-framed packets (`0x00` delimiter) with per-packet IEEE CRC-32, sequence-numbered ACK/NACK retransmission (up to 5 retries per chunk), path-traversal & Windows-reserved filename sanitization, atomic `.part` staging, and full-file SHA-256 verification (`QCryptographicHash::Sha256`) before atomic rename. 100% wire-compatible with the original `uartdrop` protocol.
- **Dual GUI + Headless CLI:** Launch with no arguments for the native Qt Widgets `QMainWindow` GUI (with visual `.ui` form editable in Qt Designer), or pass `ports` / `send` / `recv` subcommands for scripted/headless transfers using the exact same engine.

## Opening & Running in Qt Creator

### Prerequisites
- **Qt 6** (or **Qt 5.15+**) with the **Qt Serial Port** (`qtserialport`) component installed.
  - **Windows / macOS (Qt Online Installer):** In Qt Maintenance Tool, make sure **Additional Libraries → Qt Serial Port** is checked for your Qt version.
  - **Ubuntu / Debian:**
    ```bash
    sudo apt-get install -y qt6-base-dev qt6-serialport-dev cmake ninja-build
    ```

### Open in Qt Creator
1. Launch **Qt Creator**.
2. Click **File → Open File or Project...**
3. Select either:
   - `CMakeLists.txt` *(recommended — works with Qt 6 and Qt 5 CMake kits)*, or
   - `uartdrop.pro` *(for qmake kits)*.
4. Choose your Desktop Qt kit and click **Configure Project**.
5. Press **Ctrl+R** (or click the green **Run** button) to build and launch `uartdrop`.
6. Double-click `src/mainwindow.ui` inside Qt Creator to visually inspect or edit the window layout in **Qt Designer**.

## Quick Start

### GUI Mode
Launch `uartdrop` (or `uartdrop.exe`) with no arguments (or press **Run** in Qt Creator):

1. Select the serial/COM port and baud rate (`115200`, `460800`, `921600`, `1500000`, `3000000`) and optionally toggle `RTS/CTS` hardware flow control (enabled by default).
2. Switch between **Send** and **Receive** modes.
3. On the receiver, pick a destination folder and click **Start Listening**.
4. On the sender, drag-and-drop or browse for a file and click **Start Transfer**.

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
| `seq` | 4 bytes (LE) | Monotonic `uint32_t` sequence number (`META=0`, `DATA=1..N`, `EOF=N+1`) |
| `len` | 2 bytes (LE) | Payload length (`uint16_t`, default chunk size `4096`, max `16384`) |
| `payload` | `len` bytes | Packet payload |
| `crc32` | 4 bytes (LE) | IEEE CRC-32 computed over `type + seq + len + payload` |

## Building from Command Line

### CMake (Recommended)
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

### qmake
```bash
mkdir -p build && cd build
qmake6 ../uartdrop.pro
make -j$(nproc)
```

## Project Layout

```text
├── CMakeLists.txt                   # Qt Creator CMake project (Qt 6 & Qt 5)
├── uartdrop.pro                     # Qt Creator qmake project
├── app.manifest                     # Windows asInvoker + PerMonitorV2 DPI manifest
├── app.rc                           # Windows resource file embedding app.manifest
├── .github/workflows/release.yml    # CI build & test workflow
├── src/
│   ├── main.cpp                     # Entry point (Qt Widgets GUI by default; CLI when subcommands passed)
│   ├── cli.h / cli.cpp              # Headless CLI (ports, send, recv)
│   ├── protocol.h / protocol.cpp    # COBS framing, IEEE CRC-32, packets, filename sanitization, FrameReader
│   ├── serial_io.h / serial_io.cpp  # QSerialPort & QSerialPortInfo wrapper
│   ├── transfer.h / transfer.cpp    # Transport-agnostic Sender & Receiver state machines
│   ├── mainwindow.h / mainwindow.cpp# Single-window Qt Widgets desktop UI
│   └── mainwindow.ui                # Qt Designer form (editable in Qt Creator)
└── tests/
    ├── CMakeLists.txt               # Qt Test / CTest target
    └── test_uartdrop.cpp            # Protocol & transfer integration test suite
```