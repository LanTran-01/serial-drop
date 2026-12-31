use std::fmt;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Default chunk payload size in bytes (4 KiB).
pub const DEFAULT_CHUNK_SIZE: u16 = 4096;
/// Minimum allowed chunk payload size in bytes.
pub const MIN_CHUNK_SIZE: u16 = 64;
/// Maximum allowed chunk payload size in bytes (16 KiB).
pub const MAX_CHUNK_SIZE: u16 = 16384;

/// Pre-COBS header size: `type (1) + seq (4) + len (2)`.
pub const HEADER_SIZE: usize = 7;
/// Pre-COBS trailer size: `crc32 (4)`.
pub const CRC_SIZE: usize = 4;
/// Maximum pre-COBS payload size in bytes.
pub const MAX_PAYLOAD_SIZE: usize = MAX_CHUNK_SIZE as usize;
/// Maximum pre-COBS raw packet size in bytes.
pub const MAX_RAW_PACKET_SIZE: usize = HEADER_SIZE + MAX_PAYLOAD_SIZE + CRC_SIZE;
/// Maximum COBS-encoded frame size (excluding the `0x00` delimiter).
pub const MAX_COBS_FRAME_SIZE: usize = cobs::max_encoding_length(MAX_RAW_PACKET_SIZE);
/// COBS frame delimiter byte on the wire.
pub const FRAME_DELIMITER: u8 = 0x00;

/// Wire packet type identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    Meta = 0x01,
    Data = 0x02,
    Ack = 0x03,
    Nack = 0x04,
    Eof = 0x05,
    Cancel = 0x06,
    Error = 0x07,
}

impl TryFrom<u8> for PacketType {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, ProtocolError> {
        match value {
            0x01 => Ok(Self::Meta),
            0x02 => Ok(Self::Data),
            0x03 => Ok(Self::Ack),
            0x04 => Ok(Self::Nack),
            0x05 => Ok(Self::Eof),
            0x06 => Ok(Self::Cancel),
            0x07 => Ok(Self::Error),
            other => Err(ProtocolError::CorruptFrame(format!(
                "unknown packet type 0x{other:02x}"
            ))),
        }
    }
}

/// Errors produced during packet framing, decoding, or stream I/O.
#[derive(Debug)]
pub enum ProtocolError {
    /// Frame was corrupted on the wire (invalid COBS, bad length, unknown type, or CRC mismatch).
    CorruptFrame(String),
    /// Invalid metadata payload or local parameter validation failure.
    InvalidPayload(String),
    /// Overall read timeout expired before a complete frame arrived.
    Timeout,
    /// Partial frame stalled mid-transmission without completing.
    FrameTimeout,
    /// Operation was cancelled via the shared cancellation flag.
    Cancelled,
    /// Underlying stream reached EOF unexpectedly.
    Eof,
    /// Underlying I/O error.
    Io(io::Error),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CorruptFrame(msg) => write!(f, "corrupt frame: {msg}"),
            Self::InvalidPayload(msg) => write!(f, "invalid payload: {msg}"),
            Self::Timeout => write!(f, "timed out waiting for packet"),
            Self::FrameTimeout => write!(f, "incomplete frame timed out"),
            Self::Cancelled => write!(f, "operation cancelled"),
            Self::Eof => write!(f, "unexpected end of stream"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for ProtocolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ProtocolError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// A framed wire packet before COBS encoding / after COBS decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub packet_type: PacketType,
    pub seq: u32,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn new(packet_type: PacketType, seq: u32, payload: Vec<u8>) -> Self {
        Self {
            packet_type,
            seq,
            payload,
        }
    }

    pub fn ack(seq: u32) -> Self {
        Self::new(PacketType::Ack, seq, Vec::new())
    }

    pub fn nack(seq: u32, reason: impl Into<String>) -> Self {
        Self::new(PacketType::Nack, seq, reason.into().into_bytes())
    }

    pub fn eof(seq: u32) -> Self {
        Self::new(PacketType::Eof, seq, Vec::new())
    }

    pub fn cancel(seq: u32) -> Self {
        Self::new(PacketType::Cancel, seq, Vec::new())
    }

    pub fn error(seq: u32, reason: impl Into<String>) -> Self {
        Self::new(PacketType::Error, seq, reason.into().into_bytes())
    }

    pub fn payload_as_lossy_string(&self) -> String {
        String::from_utf8_lossy(&self.payload).into_owned()
    }

    /// Serialize to pre-COBS binary layout:
    /// `[type: 1][seq: 4 LE][len: 2 LE][payload: len][crc32: 4 LE]`.
    pub fn encode_raw(&self) -> Result<Vec<u8>, ProtocolError> {
        if self.payload.len() > MAX_PAYLOAD_SIZE {
            return Err(ProtocolError::InvalidPayload(format!(
                "payload length {} exceeds maximum {}",
                self.payload.len(),
                MAX_PAYLOAD_SIZE
            )));
        }
        let payload_len = u16::try_from(self.payload.len()).map_err(|_| {
            ProtocolError::InvalidPayload("payload length overflows u16".to_string())
        })?;

        let mut buf = Vec::with_capacity(HEADER_SIZE + self.payload.len() + CRC_SIZE);
        buf.push(self.packet_type as u8);
        buf.extend_from_slice(&self.seq.to_le_bytes());
        buf.extend_from_slice(&payload_len.to_le_bytes());
        buf.extend_from_slice(&self.payload);

        let crc = crc32fast::hash(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        Ok(buf)
    }

    /// Deserialize and verify CRC-32 from a pre-COBS byte slice.
    pub fn decode_raw(raw: &[u8]) -> Result<Self, ProtocolError> {
        if raw.len() < HEADER_SIZE + CRC_SIZE {
            return Err(ProtocolError::CorruptFrame(format!(
                "packet too short: {} bytes",
                raw.len()
            )));
        }

        let packet_type = PacketType::try_from(raw[0])?;
        let seq = u32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]);
        let len = u16::from_le_bytes([raw[5], raw[6]]) as usize;

        if len > MAX_PAYLOAD_SIZE {
            return Err(ProtocolError::CorruptFrame(format!(
                "declared payload length {len} exceeds maximum {MAX_PAYLOAD_SIZE}"
            )));
        }

        let expected_total = HEADER_SIZE + len + CRC_SIZE;
        if raw.len() != expected_total {
            return Err(ProtocolError::CorruptFrame(format!(
                "packet length mismatch: got {} bytes, expected {expected_total}",
                raw.len()
            )));
        }

        let body_end = HEADER_SIZE + len;
        let expected_crc = crc32fast::hash(&raw[..body_end]);
        let wire_crc = u32::from_le_bytes([
            raw[body_end],
            raw[body_end + 1],
            raw[body_end + 2],
            raw[body_end + 3],
        ]);
        if expected_crc != wire_crc {
            return Err(ProtocolError::CorruptFrame(format!(
                "CRC-32 mismatch: computed 0x{expected_crc:08x}, wire 0x{wire_crc:08x}"
            )));
        }

        Ok(Self {
            packet_type,
            seq,
            payload: raw[HEADER_SIZE..body_end].to_vec(),
        })
    }

    /// Encode this packet into a COBS frame terminated with `0x00`.
    pub fn encode_frame(&self) -> Result<Vec<u8>, ProtocolError> {
        let raw = self.encode_raw()?;
        let mut encoded = vec![0u8; cobs::max_encoding_length(raw.len()) + 1];
        let encoded_len = cobs::encode(&raw, &mut encoded);
        encoded[encoded_len] = FRAME_DELIMITER;
        encoded.truncate(encoded_len + 1);
        Ok(encoded)
    }

    /// Decode a COBS-encoded frame (without the trailing `0x00` delimiter).
    pub fn decode_frame(encoded: &[u8]) -> Result<Self, ProtocolError> {
        if encoded.is_empty() {
            return Err(ProtocolError::CorruptFrame("empty COBS frame".to_string()));
        }
        let decoded = cobs::decode_vec(encoded)
            .map_err(|err| ProtocolError::CorruptFrame(format!("COBS decode failed: {err:?}")))?;
        Self::decode_raw(&decoded)
    }
}

/// Payload carried inside `PacketType::Meta` (`seq = 0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaPayload {
    pub filename: String,
    pub file_size: u64,
    pub chunk_size: u16,
    pub sha256: [u8; 32],
}

impl MetaPayload {
    const FIXED_SIZE: usize = 8 + 2 + 32 + 2;

    /// Serialize metadata into bytes, sanitizing the filename before encoding.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&self.chunk_size) {
            return Err(ProtocolError::InvalidPayload(format!(
                "chunk_size {} must be between {} and {}",
                self.chunk_size, MIN_CHUNK_SIZE, MAX_CHUNK_SIZE
            )));
        }

        let safe_name = sanitize_filename(&self.filename);
        let name_bytes = safe_name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| ProtocolError::InvalidPayload("filename too long".to_string()))?;

        let mut buf = Vec::with_capacity(Self::FIXED_SIZE + name_bytes.len());
        buf.extend_from_slice(&self.file_size.to_le_bytes());
        buf.extend_from_slice(&self.chunk_size.to_le_bytes());
        buf.extend_from_slice(&self.sha256);
        buf.extend_from_slice(&name_len.to_le_bytes());
        buf.extend_from_slice(name_bytes);
        Ok(buf)
    }

    /// Deserialize metadata and enforce strict filename sanitization.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < Self::FIXED_SIZE {
            return Err(ProtocolError::InvalidPayload(format!(
                "META payload too short: {} bytes",
                bytes.len()
            )));
        }

        let file_size = u64::from_le_bytes(bytes[0..8].try_into().expect("slice length 8"));
        let chunk_size = u16::from_le_bytes([bytes[8], bytes[9]]);
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(ProtocolError::InvalidPayload(format!(
                "invalid chunk_size {chunk_size} in META"
            )));
        }

        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&bytes[10..42]);

        let name_len = u16::from_le_bytes([bytes[42], bytes[43]]) as usize;
        if bytes.len() != Self::FIXED_SIZE + name_len {
            return Err(ProtocolError::InvalidPayload(format!(
                "META filename length mismatch: declared {name_len}, remaining {}",
                bytes.len() - Self::FIXED_SIZE
            )));
        }

        let raw_name = std::str::from_utf8(&bytes[44..])
            .map_err(|err| ProtocolError::InvalidPayload(format!("invalid UTF-8 filename: {err}")))?;
        let filename = sanitize_filename(raw_name);

        Ok(Self {
            filename,
            file_size,
            chunk_size,
            sha256,
        })
    }

    /// Total number of `DATA` chunks expected for `file_size` and `chunk_size`.
    pub fn total_chunks(&self) -> u32 {
        if self.file_size == 0 {
            return 0;
        }
        let chunk = u64::from(self.chunk_size);
        let count = self.file_size.div_ceil(chunk);
        u32::try_from(count).unwrap_or(u32::MAX)
    }
}

/// Sanitize a filename received from an untrusted peer or filesystem path so it can
/// never escape the destination directory on Linux, macOS, or Windows.
pub fn sanitize_filename(raw: &str) -> String {
    // Strip any NUL bytes and extract only the last non-traversal path component across
    // both POSIX (`/`) and Windows (`\`) separators.
    let no_nul = raw.replace('\0', "");
    let candidate = no_nul
        .split(['/', '\\'])
        .rfind(|seg| {
            !seg.is_empty()
                && *seg != "."
                && *seg != ".."
                && !is_windows_drive_prefix(seg)
        })
        .unwrap_or("");

    // Remove control characters and Windows-forbidden filename characters.
    let mut cleaned: String = candidate
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
        .collect();

    // Trim surrounding whitespace and trailing dots (which Windows strips silently).
    cleaned = cleaned.trim().trim_end_matches('.').trim().to_string();

    // Prevent hidden-only dot names or empty results.
    if cleaned.is_empty() || cleaned.chars().all(|c| c == '.') {
        return "unnamed_file".to_string();
    }

    // Prefix reserved Windows device filenames (e.g., CON, NUL, COM1, LPT1, con.txt).
    if is_windows_reserved_name(&cleaned) {
        cleaned.insert(0, '_');
    }

    // Clamp to 255 UTF-8 bytes to stay within common filesystem limits.
    if cleaned.len() > 255 {
        let mut end = 255;
        while !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        cleaned.truncate(end);
        cleaned = cleaned.trim_end_matches(['.', ' ']).to_string();
        if cleaned.is_empty() {
            return "unnamed_file".to_string();
        }
    }

    cleaned
}

fn is_windows_drive_prefix(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Format a 32-byte SHA-256 digest as lowercase hexadecimal.
pub fn format_sha256(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Optional software TX pacing for 3-wire USB-UART adapters without RTS/CTS hardware flow control.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TxPacing {
    /// Maximum bytes written per burst before pausing (`0` disables pacing).
    pub burst_bytes: usize,
    /// Inter-burst interval (wire transmission time of `burst_bytes` + breathing gap) so small
    /// USB-UART silicon RX FIFOs (e.g. FTDI FT232R 128 B / 62 B USB packets) drain cleanly.
    pub burst_delay: Duration,
}

impl TxPacing {
    /// Burst size tuned to hit the exact 62-byte FTDI USB bulk IN packet threshold (64 B
    /// USB packet minus 2 modem status bytes) so the receiver's chip flushes immediately on
    /// the next 1 ms USB poll instead of holding bytes for its 16 ms latency timer.
    pub const SAFE_BURST_BYTES: usize = 62;

    /// Quiet breathing gap added on top of wire serialization time so USB Full-Speed
    /// polling (1 ms frames) drains the receiver's silicon FIFO to zero before the next burst.
    pub const SAFE_BREATHING_GAP_MICROS: u64 = 3_000;

    /// Compute baud-aware safe TX pacing for a 3-wire link (8N1 = 10 bits/byte).
    ///
    /// Because `WriteFile` returns immediately after copying into the OS TX buffer, waiting
    /// `wire_time(burst_bytes, baud) + 3 ms` guarantees the previous burst finishes shifting
    /// out on the copper wire and gives the receiver's USB-UART RX FIFO a real 3 ms drain
    /// window without calling `FlushFileBuffers` per burst.
    pub fn for_baud(baud_rate: u32) -> Self {
        let baud = u64::from(baud_rate.max(1_200));
        // 8N1 = 10 bits per byte -> microseconds = burst_bytes * 10 * 1_000_000 / baud
        let wire_us = (Self::SAFE_BURST_BYTES as u64)
            .saturating_mul(10_000_000)
            .div_ceil(baud);
        // Cap total inter-burst wait to 25 ms so even very low baud rates stay responsive.
        let total_us = (wire_us + Self::SAFE_BREATHING_GAP_MICROS).min(25_000);
        Self {
            burst_bytes: Self::SAFE_BURST_BYTES,
            burst_delay: Duration::from_micros(total_us),
        }
    }

    pub fn is_enabled(self) -> bool {
        self.burst_bytes > 0 && !self.burst_delay.is_zero()
    }
}

/// Write a COBS-framed packet to `writer` and flush.
///
/// If `prepend_sync` is true, a leading `0x00` delimiter is emitted first to flush any
/// stale partial frame or stray noise byte on the peer's receiver buffer.
pub fn write_packet<W: Write>(
    writer: &mut W,
    packet: &Packet,
    prepend_sync: bool,
) -> Result<(), ProtocolError> {
    let frame = packet.encode_frame()?;
    if prepend_sync {
        let mut wire = Vec::with_capacity(frame.len() + 1);
        wire.push(FRAME_DELIMITER);
        wire.extend_from_slice(&frame);
        writer.write_all(&wire)?;
    } else {
        writer.write_all(&frame)?;
    }
    writer.flush()?;
    Ok(())
}

/// Write a COBS-framed packet with optional baud-aware TX burst pacing.
///
/// Flushes only ONCE after the complete packet is queued (avoiding repeated Windows
/// `FlushFileBuffers` stalls on every 60-byte burst).
pub fn write_packet_paced<W: Write>(
    writer: &mut W,
    packet: &Packet,
    prepend_sync: bool,
    pacing: TxPacing,
    cancel: &AtomicBool,
) -> Result<(), ProtocolError> {
    if !pacing.is_enabled() {
        return write_packet(writer, packet, prepend_sync);
    }

    let frame = packet.encode_frame()?;
    let mut wire = Vec::with_capacity(frame.len() + usize::from(prepend_sync));
    if prepend_sync {
        wire.push(FRAME_DELIMITER);
    }
    wire.extend_from_slice(&frame);

    let mut chunks = wire.chunks(pacing.burst_bytes).peekable();
    while let Some(chunk) = chunks.next() {
        if cancel.load(Ordering::Relaxed) {
            return Err(ProtocolError::Cancelled);
        }
        let burst_start = Instant::now();
        writer.write_all(chunk)?;
        if chunks.peek().is_some() {
            let elapsed = burst_start.elapsed();
            if let Some(remaining) = pacing.burst_delay.checked_sub(elapsed) {
                wait_precise(remaining, cancel)?;
            }
        }
    }
    writer.flush()?;
    Ok(())
}

fn wait_precise(dur: Duration, cancel: &AtomicBool) -> Result<(), ProtocolError> {
    let target = Instant::now() + dur;
    // Spin-yield for short pacing intervals so Windows's 15.6 ms default sleep timer
    // granularity does not throttle throughput.
    while Instant::now() < target {
        if cancel.load(Ordering::Relaxed) {
            return Err(ProtocolError::Cancelled);
        }
        std::thread::yield_now();
    }
    Ok(())
}

/// Stateful COBS frame reader over any `std::io::Read` stream.
///
/// Preserves unread bytes across frame boundaries so bulk `read()` calls never drop
/// trailing bytes belonging to the next packet.
pub struct FrameReader<R> {
    inner: R,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    frame_buf: Vec<u8>,
    frame_overflow: bool,
}

impl<R> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            rx_buf: Vec::with_capacity(8192),
            rx_pos: 0,
            frame_buf: Vec::with_capacity(MAX_COBS_FRAME_SIZE.min(8192)),
            frame_overflow: false,
        }
    }

    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Clear any partially accumulated frame bytes (for example after a frame timeout).
    pub fn clear_partial_frame(&mut self) {
        self.frame_buf.clear();
        self.frame_overflow = false;
    }

    /// Discard all unread buffered bytes and partial frames (used before retransmitting
    /// so duplicate stale NACKs cannot trigger a retry storm).
    pub fn clear_all_buffers(&mut self) {
        self.rx_buf.clear();
        self.rx_pos = 0;
        self.frame_buf.clear();
        self.frame_overflow = false;
    }

    /// Try to extract and decode a complete `0x00`-delimited frame from already-buffered bytes.
    fn try_pop_buffered_frame(&mut self) -> Option<Result<Packet, ProtocolError>> {
        while self.rx_pos < self.rx_buf.len() {
            let b = self.rx_buf[self.rx_pos];
            self.rx_pos += 1;

            if b == FRAME_DELIMITER {
                if self.frame_overflow {
                    self.frame_buf.clear();
                    self.frame_overflow = false;
                    self.compact_rx_buf();
                    return Some(Err(ProtocolError::CorruptFrame(
                        "frame exceeded maximum COBS length".to_string(),
                    )));
                }
                if self.frame_buf.is_empty() {
                    // Empty frame between consecutive `0x00` delimiters (sync marker); skip.
                    continue;
                }
                let result = Packet::decode_frame(&self.frame_buf);
                self.frame_buf.clear();
                self.compact_rx_buf();
                return Some(result);
            }

            if !self.frame_overflow {
                if self.frame_buf.len() < MAX_COBS_FRAME_SIZE {
                    self.frame_buf.push(b);
                } else {
                    self.frame_overflow = true;
                }
            }
        }
        self.compact_rx_buf();
        None
    }

    fn compact_rx_buf(&mut self) {
        if self.rx_pos >= self.rx_buf.len() {
            self.rx_buf.clear();
            self.rx_pos = 0;
        } else if self.rx_pos > 4096 {
            self.rx_buf.drain(..self.rx_pos);
            self.rx_pos = 0;
        }
    }
}

impl<R: Read> FrameReader<R> {
    /// Read the next COBS-framed packet, respecting:
    /// - `overall_timeout`: maximum total wait time before returning `ProtocolError::Timeout`
    ///   (`None` waits indefinitely, e.g. while listening for incoming `META`).
    /// - `inactivity_timeout`: if bytes for a partial frame have started arriving and no
    ///   further bytes arrive for this duration, discard the partial frame and return
    ///   `ProtocolError::FrameTimeout`.
    /// - `cancel`: checked between reads so cancellation is responsive.
    pub fn read_packet(
        &mut self,
        overall_timeout: Option<Duration>,
        inactivity_timeout: Option<Duration>,
        cancel: &AtomicBool,
    ) -> Result<Packet, ProtocolError> {
        let start = Instant::now();
        let mut last_byte_at = if self.frame_buf.is_empty() {
            None
        } else {
            Some(start)
        };
        let mut tmp = [0u8; 4096];

        loop {
            if let Some(res) = self.try_pop_buffered_frame() {
                return res;
            }

            if cancel.load(Ordering::Relaxed) {
                return Err(ProtocolError::Cancelled);
            }

            if let Some(limit) = overall_timeout {
                if start.elapsed() >= limit {
                    self.clear_partial_frame();
                    return Err(ProtocolError::Timeout);
                }
            }

            if let (Some(inact), Some(last_rx)) = (inactivity_timeout, last_byte_at) {
                if (!self.frame_buf.is_empty() || self.frame_overflow)
                    && last_rx.elapsed() >= inact
                {
                    self.clear_partial_frame();
                    return Err(ProtocolError::FrameTimeout);
                }
            }

            match self.inner.read(&mut tmp) {
                Ok(0) => return Err(ProtocolError::Eof),
                Ok(n) => {
                    self.rx_buf.extend_from_slice(&tmp[..n]);
                    last_byte_at = Some(Instant::now());
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(ProtocolError::Io(err)),
            }
        }
    }

    /// Discard buffered and incoming stale bytes until the line stays quiet for `quiet_window`
    /// or `max_wait` elapses. Useful on sender retry to prevent stale duplicate NACK storms.
    pub fn drain_until_quiet(
        &mut self,
        quiet_window: Duration,
        max_wait: Duration,
        cancel: &AtomicBool,
    ) {
        self.clear_all_buffers();
        let start = Instant::now();
        let mut last_rx = start;
        let mut tmp = [0u8; 1024];

        while start.elapsed() < max_wait && !cancel.load(Ordering::Relaxed) {
            match self.inner.read(&mut tmp) {
                Ok(0) => break,
                Ok(_) => {
                    last_rx = Instant::now();
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if last_rx.elapsed() >= quiet_window {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    /// Returns `true` if unread bytes are already buffered or arrive on a single short read,
    /// non-destructively appending them to `rx_buf`.
    ///
    /// Used after a `CorruptFrame` so stray noise terminated by the leading `0x00` sync
    /// delimiter of a valid incoming packet does not trigger a premature NACK before the
    /// valid packet sitting right behind it is decoded.
    pub fn has_more_bytes_incoming(&mut self, cancel: &AtomicBool) -> bool {
        if self.rx_pos < self.rx_buf.len() {
            return true;
        }
        if cancel.load(Ordering::Relaxed) {
            return false;
        }
        let mut tmp = [0u8; 1024];
        match self.inner.read(&mut tmp) {
            Ok(n) if n > 0 => {
                self.rx_buf.extend_from_slice(&tmp[..n]);
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn packet_roundtrip_all_types() {
        let types = [
            PacketType::Meta,
            PacketType::Data,
            PacketType::Ack,
            PacketType::Nack,
            PacketType::Eof,
            PacketType::Cancel,
            PacketType::Error,
        ];

        for (idx, &ty) in types.iter().enumerate() {
            let payload = vec![0x00, 0x01, 0xff, 0x00, idx as u8, 0x42];
            let pkt = Packet::new(ty, idx as u32 * 17, payload);
            let frame = pkt.encode_frame().expect("encode_frame");
            assert_eq!(*frame.last().unwrap(), FRAME_DELIMITER);
            assert!(!frame[..frame.len() - 1].contains(&FRAME_DELIMITER));

            let decoded = Packet::decode_frame(&frame[..frame.len() - 1]).expect("decode_frame");
            assert_eq!(decoded, pkt);
        }
    }

    #[test]
    fn crc32_detects_single_bit_corruption() {
        let pkt = Packet::new(PacketType::Data, 42, b"hello serial world".to_vec());
        let mut raw = pkt.encode_raw().unwrap();
        // Flip one bit inside payload.
        raw[HEADER_SIZE + 3] ^= 0x04;
        let err = Packet::decode_raw(&raw).unwrap_err();
        assert!(matches!(err, ProtocolError::CorruptFrame(_)));
    }

    #[test]
    fn meta_payload_roundtrip_and_sanitization() {
        let meta = MetaPayload {
            filename: "../../etc/evil.txt".to_string(),
            file_size: 123_456,
            chunk_size: DEFAULT_CHUNK_SIZE,
            sha256: [0xab; 32],
        };
        let bytes = meta.encode().unwrap();
        let decoded = MetaPayload::decode(&bytes).unwrap();
        assert_eq!(decoded.filename, "evil.txt");
        assert_eq!(decoded.file_size, 123_456);
        assert_eq!(decoded.chunk_size, DEFAULT_CHUNK_SIZE);
        assert_eq!(decoded.sha256, [0xab; 32]);
    }

    #[test]
    fn sanitize_filename_blocks_traversal_and_reserved_names() {
        assert_eq!(sanitize_filename("../../evil.txt"), "evil.txt");
        assert_eq!(
            sanitize_filename(r"C:\Windows\System32\..\cmd.exe"),
            "cmd.exe"
        );
        assert_eq!(sanitize_filename("/etc/passwd"), "passwd");
        assert_eq!(sanitize_filename(".."), "unnamed_file");
        assert_eq!(sanitize_filename("../../"), "unnamed_file");
        assert_eq!(sanitize_filename("   ...  "), "unnamed_file");
        assert_eq!(sanitize_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_filename("com1"), "_com1");
        assert_eq!(sanitize_filename("my:bad*file?.bin"), "mybadfile.bin");
        assert_eq!(sanitize_filename("good-file_01.tar.gz"), "good-file_01.tar.gz");
    }

    #[test]
    fn frame_reader_handles_partial_reads_and_coalesced_frames() {
        let p1 = Packet::new(PacketType::Data, 1, b"first chunk".to_vec());
        let p2 = Packet::new(PacketType::Data, 2, b"second chunk".to_vec());

        let mut wire = vec![0x00, 0x00]; // Leading sync delimiters
        wire.extend_from_slice(&p1.encode_frame().unwrap());
        wire.extend_from_slice(&p2.encode_frame().unwrap());

        // Custom reader yielding 3 bytes at a time.
        struct ChunkyReader {
            cursor: Cursor<Vec<u8>>,
            step: usize,
        }
        impl Read for ChunkyReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let cap = buf.len().min(self.step);
                self.cursor.read(&mut buf[..cap])
            }
        }

        let cancel = AtomicBool::new(false);
        let mut reader = FrameReader::new(ChunkyReader {
            cursor: Cursor::new(wire),
            step: 3,
        });

        let r1 = reader
            .read_packet(Some(Duration::from_secs(1)), None, &cancel)
            .unwrap();
        let r2 = reader
            .read_packet(Some(Duration::from_secs(1)), None, &cancel)
            .unwrap();
        assert_eq!(r1, p1);
        assert_eq!(r2, p2);
    }

    #[test]
    fn format_sha256_matches_expected_hex() {
        let mut digest = [0u8; 32];
        digest[0] = 0x01;
        digest[1] = 0xab;
        digest[31] = 0xff;
        let hex = format_sha256(&digest);
        assert_eq!(hex.len(), 64);
        assert!(hex.starts_with("01ab"));
        assert!(hex.ends_with("ff"));
    }

    #[test]
    fn tx_pacing_for_baud_and_single_flush_per_packet() {
        let p_115k = TxPacing::for_baud(115_200);
        let p_921k = TxPacing::for_baud(921_600);
        assert_eq!(p_115k.burst_bytes, 62);
        assert_eq!(p_921k.burst_bytes, 62);
        // 62B @ 115200 (5.38ms) + 3ms gap = ~8.38ms; @ 921600 (0.67ms) + 3ms gap = ~3.67ms.
        assert!(p_115k.burst_delay >= Duration::from_micros(8_200));
        assert!(p_115k.burst_delay <= Duration::from_micros(8_600));
        assert!(p_921k.burst_delay >= Duration::from_micros(3_500));
        assert!(p_921k.burst_delay <= Duration::from_micros(3_900));

        struct CountingWriter {
            bytes: Vec<u8>,
            writes: usize,
            flushes: usize,
        }
        impl Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.writes += 1;
                self.bytes.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.flushes += 1;
                Ok(())
            }
        }

        let mut writer = CountingWriter {
            bytes: Vec::new(),
            writes: 0,
            flushes: 0,
        };
        let pkt = Packet::new(PacketType::Data, 7, vec![0x5a; 1024]);
        let cancel = AtomicBool::new(false);
        let fast_pace = TxPacing {
            burst_bytes: 60,
            burst_delay: Duration::from_micros(10),
        };
        write_packet_paced(&mut writer, &pkt, true, fast_pace, &cancel).unwrap();

        // Must split 1024B frame into 18 bursts, but call flush() ONLY ONCE at the end!
        assert!(writer.writes >= 17, "expected burst writes, got {}", writer.writes);
        assert_eq!(
            writer.flushes, 1,
            "write_packet_paced must flush once per packet to avoid Windows FlushFileBuffers stalls"
        );
        // Verify decoded frame is intact.
        let mut reader = FrameReader::new(Cursor::new(writer.bytes));
        let decoded = reader
            .read_packet(Some(Duration::from_secs(1)), None, &cancel)
            .unwrap();
        assert_eq!(decoded, pkt);
    }
}
