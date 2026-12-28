use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::protocol::{
    format_sha256, sanitize_filename, write_packet, write_packet_paced, FrameReader, MetaPayload,
    Packet, PacketType, ProtocolError, TxPacing, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE,
    MIN_CHUNK_SIZE,
};

/// Default maximum retries per packet before aborting cleanly.
pub const DEFAULT_MAX_RETRIES: u32 = 10;

/// Tunable transfer parameters.
#[derive(Debug, Clone)]
pub struct TransferConfig {
    /// Data chunk size in bytes (`64..=16384`, default `4096`).
    pub chunk_size: u16,
    /// Maximum retries per frame before aborting (default `10`).
    pub max_retries: u32,
    /// Timeout waiting for `ACK`/`NACK` on each `META`/`DATA` attempt.
    pub ack_timeout: Duration,
    /// Timeout waiting for `EOF` `ACK` (receiver hashes the full `.part` file on disk).
    pub eof_timeout: Duration,
    /// Max silence mid-frame before receiver discards the partial frame and sends `NACK`.
    pub frame_inactivity_timeout: Duration,
    /// Max total silence during an active receive before aborting and removing `.part`.
    pub receiver_idle_timeout: Duration,
    /// Optional software TX burst pacing for 3-wire USB-UART links without RTS/CTS.
    pub tx_pacing: TxPacing,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_retries: DEFAULT_MAX_RETRIES,
            ack_timeout: Duration::from_millis(2000),
            eof_timeout: Duration::from_secs(30),
            frame_inactivity_timeout: Duration::from_millis(750),
            receiver_idle_timeout: Duration::from_secs(20),
            tx_pacing: TxPacing::default(),
        }
    }
}

/// Summary returned upon successful transfer completion.
#[derive(Debug, Clone)]
pub struct TransferSummary {
    pub filename: String,
    pub path: PathBuf,
    pub bytes_transferred: u64,
    pub sha256: [u8; 32],
    pub elapsed: Duration,
    pub retries: u32,
}

/// Progress and lifecycle events emitted by Sender and Receiver engines.
#[derive(Debug, Clone)]
pub enum TransferEvent {
    HashingFile {
        filename: String,
        file_size: u64,
    },
    MetadataReady {
        filename: String,
        file_size: u64,
        chunk_size: u16,
        sha256: [u8; 32],
    },
    Listening,
    MetadataReceived {
        filename: String,
        file_size: u64,
        chunk_size: u16,
        sha256: [u8; 32],
    },
    Progress {
        bytes_transferred: u64,
        total_bytes: u64,
        elapsed: Duration,
        retries: u32,
    },
    Retry {
        seq: u32,
        attempt: u32,
        max_retries: u32,
        reason: String,
    },
    VerifyingHash,
    Log(String),
    Completed(TransferSummary),
    Cancelled,
    Failed(String),
}

/// Errors returned by `send_file` and `receive_file`.
#[derive(Debug)]
pub enum TransferError {
    InvalidConfig(String),
    Protocol(ProtocolError),
    Io(io::Error),
    Cancelled,
    RemoteCancelled,
    RemoteError(String),
    MaxRetriesExceeded { seq: u32, retries: u32 },
    HashMismatch { expected: String, actual: String },
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid configuration: {msg}"),
            Self::Protocol(err) => write!(f, "protocol error: {err}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Cancelled => write!(f, "transfer cancelled"),
            Self::RemoteCancelled => write!(f, "transfer cancelled by remote peer"),
            Self::RemoteError(msg) => write!(f, "remote peer error: {msg}"),
            Self::MaxRetriesExceeded { seq, retries } => {
                write!(f, "chunk seq={seq} failed after {retries} retries")
            }
            Self::HashMismatch { expected, actual } => {
                write!(f, "SHA-256 mismatch (expected {expected}, got {actual})")
            }
        }
    }
}

impl std::error::Error for TransferError {}

impl From<ProtocolError> for TransferError {
    fn from(err: ProtocolError) -> Self {
        match err {
            ProtocolError::Cancelled => Self::Cancelled,
            other => Self::Protocol(other),
        }
    }
}

impl From<io::Error> for TransferError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

fn emit(events: &Sender<TransferEvent>, event: TransferEvent) {
    let _ = events.send(event);
}

/// Stream a file from disk and compute its exact byte length and SHA-256 digest.
pub fn compute_file_sha256(
    path: &Path,
    cancel: &AtomicBool,
) -> Result<(u64, [u8; 32]), TransferError> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(TransferError::Cancelled);
        }
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }

    let digest: [u8; 32] = hasher.finalize().into();
    Ok((total, digest))
}

/// RAII guard that removes the `.part` file on drop unless explicitly disarmed after
/// atomic rename to the final path.
struct PartFileGuard {
    path: PathBuf,
    armed: bool,
}

impl PartFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Send a single file over any `Read + Write` stream using the uartdrop protocol.
pub fn send_file<T: Read + Write>(
    transport: T,
    file_path: &Path,
    config: &TransferConfig,
    events: &Sender<TransferEvent>,
    cancel: &Arc<AtomicBool>,
) -> Result<TransferSummary, TransferError> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&config.chunk_size) {
        return Err(TransferError::InvalidConfig(format!(
            "chunk_size {} must be between {} and {}",
            config.chunk_size, MIN_CHUNK_SIZE, MAX_CHUNK_SIZE
        )));
    }

    let raw_name = file_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unnamed_file");
    let filename = sanitize_filename(raw_name);
    let metadata = fs::metadata(file_path)?;
    let expected_size = metadata.len();

    emit(
        events,
        TransferEvent::HashingFile {
            filename: filename.clone(),
            file_size: expected_size,
        },
    );
    emit(
        events,
        TransferEvent::Log(format!("Computing SHA-256 for '{filename}'...")),
    );

    let (file_size, sha256) = compute_file_sha256(file_path, cancel)?;
    let meta = MetaPayload {
        filename: filename.clone(),
        file_size,
        chunk_size: config.chunk_size,
        sha256,
    };

    emit(
        events,
        TransferEvent::MetadataReady {
            filename: filename.clone(),
            file_size,
            chunk_size: config.chunk_size,
            sha256,
        },
    );
    emit(
        events,
        TransferEvent::Log(format!(
            "SHA-256: {} ({} bytes, {} byte chunks)",
            format_sha256(&sha256),
            file_size,
            config.chunk_size
        )),
    );

    let mut reader = FrameReader::new(transport);
    let started = Instant::now();
    let mut total_retries = 0u32;

    // 1. Send META (seq = 0)
    let meta_pkt = Packet::new(PacketType::Meta, 0, meta.encode()?);
    if let Err(err) = send_and_await_ack(
        &mut reader,
        &meta_pkt,
        config.ack_timeout,
        config.max_retries,
        true,
        config.tx_pacing,
        &mut total_retries,
        events,
        cancel,
    ) {
        emit_terminal_error(events, &err);
        return Err(err);
    }

    emit(
        events,
        TransferEvent::Log("META acknowledged by receiver. Streaming data...".to_string()),
    );

    // 2. Stream DATA chunks (seq = 1..=N)
    let file = File::open(file_path)?;
    let mut file_reader = BufReader::with_capacity(64 * 1024, file);
    let mut chunk_buf = vec![0u8; usize::from(config.chunk_size)];
    let mut seq = 1u32;
    let mut bytes_sent = 0u64;

    while bytes_sent < file_size {
        if cancel.load(Ordering::Relaxed) {
            let _ = write_packet(reader.get_mut(), &Packet::cancel(seq), true);
            emit(events, TransferEvent::Cancelled);
            return Err(TransferError::Cancelled);
        }

        let remaining = (file_size - bytes_sent) as usize;
        let to_read = remaining.min(chunk_buf.len());
        file_reader.read_exact(&mut chunk_buf[..to_read])?;

        let data_pkt = Packet::new(PacketType::Data, seq, chunk_buf[..to_read].to_vec());
        if let Err(err) = send_and_await_ack(
            &mut reader,
            &data_pkt,
            config.ack_timeout,
            config.max_retries,
            false,
            config.tx_pacing,
            &mut total_retries,
            events,
            cancel,
        ) {
            emit_terminal_error(events, &err);
            return Err(err);
        }

        bytes_sent += to_read as u64;
        seq += 1;

        emit(
            events,
            TransferEvent::Progress {
                bytes_transferred: bytes_sent,
                total_bytes: file_size,
                elapsed: started.elapsed(),
                retries: total_retries,
            },
        );
    }

    // 3. Send EOF (seq = N + 1) and await final SHA-256 verification ACK
    emit(events, TransferEvent::VerifyingHash);
    emit(
        events,
        TransferEvent::Log("Sent EOF; waiting for receiver SHA-256 verification...".to_string()),
    );
    let eof_pkt = Packet::eof(seq);
    if let Err(err) = send_and_await_ack(
        &mut reader,
        &eof_pkt,
        config.eof_timeout,
        config.max_retries,
        false,
        config.tx_pacing,
        &mut total_retries,
        events,
        cancel,
    ) {
        emit_terminal_error(events, &err);
        return Err(err);
    }

    let summary = TransferSummary {
        filename,
        path: file_path.to_path_buf(),
        bytes_transferred: bytes_sent,
        sha256,
        elapsed: started.elapsed(),
        retries: total_retries,
    };
    emit(
        events,
        TransferEvent::Log(format!(
            "Transfer complete: {} bytes verified ({} retries).",
            summary.bytes_transferred, summary.retries
        )),
    );
    emit(events, TransferEvent::Completed(summary.clone()));
    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
fn send_and_await_ack<T: Read + Write>(
    reader: &mut FrameReader<T>,
    packet: &Packet,
    ack_timeout: Duration,
    max_retries: u32,
    initial_sync: bool,
    tx_pacing: TxPacing,
    total_retries: &mut u32,
    events: &Sender<TransferEvent>,
    cancel: &AtomicBool,
) -> Result<(), TransferError> {
    let mut last_reason = String::new();

    for attempt in 0..=max_retries {
        if cancel.load(Ordering::Relaxed) {
            let _ = write_packet(reader.get_mut(), &Packet::cancel(packet.seq), true);
            return Err(TransferError::Cancelled);
        }

        if attempt > 0 {
            // Drain any stale duplicate NACKs / trailing line noise from the previous attempt
            // so back-to-back retries cannot collide on the wire.
            reader.drain_until_quiet(
                Duration::from_millis(25),
                Duration::from_millis(120),
                cancel,
            );
            if cancel.load(Ordering::Relaxed) {
                let _ = write_packet(reader.get_mut(), &Packet::cancel(packet.seq), true);
                return Err(TransferError::Cancelled);
            }

            *total_retries += 1;
            emit(
                events,
                TransferEvent::Retry {
                    seq: packet.seq,
                    attempt,
                    max_retries,
                    reason: last_reason.clone(),
                },
            );
        }

        let prepend_sync = initial_sync || attempt > 0;
        if let Err(err) = write_packet_paced(reader.get_mut(), packet, prepend_sync, tx_pacing, cancel)
        {
            if matches!(err, ProtocolError::Cancelled) {
                let _ = write_packet(reader.get_mut(), &Packet::cancel(packet.seq), true);
                return Err(TransferError::Cancelled);
            }
            return Err(TransferError::Protocol(err));
        }

        let deadline = Instant::now() + ack_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                last_reason = "ACK timeout".to_string();
                break;
            }

            match reader.read_packet(Some(remaining), None, cancel) {
                Ok(resp) => match resp.packet_type {
                    PacketType::Ack if resp.seq == packet.seq => return Ok(()),
                    PacketType::Ack if resp.seq < packet.seq => {
                        // Stale ACK from an earlier frame; keep waiting.
                        continue;
                    }
                    PacketType::Nack if resp.seq == packet.seq => {
                        let detail = resp.payload_as_lossy_string();
                        last_reason = if detail.is_empty() {
                            "received NACK".to_string()
                        } else {
                            format!("received NACK ({detail})")
                        };
                        break;
                    }
                    PacketType::Nack if resp.seq < packet.seq => {
                        // Stale NACK from an earlier frame; ignore.
                        continue;
                    }
                    PacketType::Cancel => return Err(TransferError::RemoteCancelled),
                    PacketType::Error => {
                        return Err(TransferError::RemoteError(resp.payload_as_lossy_string()));
                    }
                    _ => continue,
                },
                Err(ProtocolError::CorruptFrame(msg)) => {
                    last_reason = format!("corrupt response ({msg})");
                    break;
                }
                Err(ProtocolError::Timeout) | Err(ProtocolError::FrameTimeout) => {
                    last_reason = "ACK timeout".to_string();
                    break;
                }
                Err(ProtocolError::Cancelled) => {
                    let _ = write_packet(reader.get_mut(), &Packet::cancel(packet.seq), true);
                    return Err(TransferError::Cancelled);
                }
                Err(other) => return Err(TransferError::Protocol(other)),
            }
        }
    }

    let _ = write_packet(reader.get_mut(), &Packet::cancel(packet.seq), true);
    Err(TransferError::MaxRetriesExceeded {
        seq: packet.seq,
        retries: max_retries,
    })
}

/// Listen for and receive a single file over any `Read + Write` stream into `dest_dir`.
///
/// Writes incoming bytes to `<dest_dir>/<sanitized_filename>.part`, verifies the written
/// `.part` file's SHA-256 against `META` upon `EOF`, and only then atomically renames it
/// to `<dest_dir>/<sanitized_filename>`. On any error, mismatch, or cancellation, the
/// `.part` file is guaranteed to be removed.
pub fn receive_file<T: Read + Write>(
    transport: T,
    dest_dir: &Path,
    config: &TransferConfig,
    events: &Sender<TransferEvent>,
    cancel: &Arc<AtomicBool>,
) -> Result<TransferSummary, TransferError> {
    fs::create_dir_all(dest_dir)?;

    let mut reader = FrameReader::new(transport);
    emit(events, TransferEvent::Listening);
    emit(
        events,
        TransferEvent::Log(format!(
            "Listening for incoming transfer (destination: {})...",
            dest_dir.display()
        )),
    );

    // 1. Wait indefinitely for META (seq = 0), ignoring stray line noise until META arrives.
    let meta = loop {
        match reader.read_packet(None, Some(config.frame_inactivity_timeout), cancel) {
            Ok(pkt) if pkt.packet_type == PacketType::Meta && pkt.seq == 0 => {
                match MetaPayload::decode(&pkt.payload) {
                    Ok(meta) => break meta,
                    Err(err) => {
                        let _ = write_packet(
                            reader.get_mut(),
                            &Packet::error(0, format!("invalid META: {err}")),
                            false,
                        );
                        emit(events, TransferEvent::Failed(format!("Invalid META: {err}")));
                        return Err(TransferError::Protocol(err));
                    }
                }
            }
            Ok(_) => continue,
            Err(ProtocolError::CorruptFrame(_)) | Err(ProtocolError::FrameTimeout) => {
                // Ignore line noise while idle and waiting for a sender to begin.
                continue;
            }
            Err(ProtocolError::Cancelled) => {
                emit(events, TransferEvent::Cancelled);
                return Err(TransferError::Cancelled);
            }
            Err(err) => {
                let terror = TransferError::Protocol(err);
                emit_terminal_error(events, &terror);
                return Err(terror);
            }
        }
    };

    // Double-sanitize filename even though MetaPayload::decode already sanitizes it.
    let safe_name = sanitize_filename(&meta.filename);
    let part_path = dest_dir.join(format!("{safe_name}.part"));
    let final_path = dest_dir.join(&safe_name);

    let part_file = match File::create(&part_path) {
        Ok(f) => f,
        Err(err) => {
            let _ = write_packet(
                reader.get_mut(),
                &Packet::error(0, format!("failed to create .part file: {err}")),
                false,
            );
            let terror = TransferError::Io(err);
            emit_terminal_error(events, &terror);
            return Err(terror);
        }
    };
    let mut part_guard = PartFileGuard::new(part_path.clone());
    let mut writer = Some(BufWriter::with_capacity(64 * 1024, part_file));

    emit(
        events,
        TransferEvent::MetadataReceived {
            filename: safe_name.clone(),
            file_size: meta.file_size,
            chunk_size: meta.chunk_size,
            sha256: meta.sha256,
        },
    );
    emit(
        events,
        TransferEvent::Log(format!(
            "Receiving '{}' ({} bytes, SHA-256: {})",
            safe_name,
            meta.file_size,
            format_sha256(&meta.sha256)
        )),
    );

    write_packet(reader.get_mut(), &Packet::ack(0), false)?;

    // 2. Receive DATA chunks (seq = 1..=N) and EOF (seq = N + 1)
    let started = Instant::now();
    let mut last_activity = Instant::now();
    let mut expected_seq = 1u32;
    let eof_seq = meta.total_chunks().saturating_add(1);
    let mut bytes_written = 0u64;
    let mut retries = 0u32;
    let mut seq_retries = 0u32;
    let mut last_nack_sent: Option<(u32, Instant)> = None;
    let nack_cooldown = (config.frame_inactivity_timeout / 4).max(Duration::from_millis(20));

    loop {
        if cancel.load(Ordering::Relaxed) {
            drop(writer.take());
            let _ = write_packet(reader.get_mut(), &Packet::cancel(expected_seq), true);
            emit(events, TransferEvent::Cancelled);
            return Err(TransferError::Cancelled);
        }

        let remaining_idle = config
            .receiver_idle_timeout
            .saturating_sub(last_activity.elapsed());
        if remaining_idle.is_zero() {
            drop(writer.take());
            let err = TransferError::Protocol(ProtocolError::Timeout);
            emit_terminal_error(events, &err);
            return Err(err);
        }

        match reader.read_packet(
            Some(remaining_idle),
            Some(config.frame_inactivity_timeout),
            cancel,
        ) {
            Ok(pkt) => match pkt.packet_type {
                PacketType::Meta if pkt.seq == 0 && expected_seq == 1 => {
                    // Sender missed ACK(0); verify identical META and re-ACK.
                    if let Ok(dup_meta) = MetaPayload::decode(&pkt.payload) {
                        if dup_meta == meta {
                            retries += 1;
                            last_activity = Instant::now();
                            emit(
                                events,
                                TransferEvent::Log(
                                    "Received duplicate META (sender missed ACK 0); re-sending ACK(0)..."
                                        .to_string(),
                                ),
                            );
                            write_packet(reader.get_mut(), &Packet::ack(0), false)?;
                        }
                    }
                }
                PacketType::Data => {
                    if pkt.seq == expected_seq && pkt.seq < eof_seq {
                        let new_total = bytes_written.saturating_add(pkt.payload.len() as u64);
                        if new_total > meta.file_size {
                            drop(writer.take());
                            let msg = format!(
                                "received data exceeds declared file size ({new_total} > {})",
                                meta.file_size
                            );
                            let _ = write_packet(
                                reader.get_mut(),
                                &Packet::error(pkt.seq, msg.clone()),
                                false,
                            );
                            let err = TransferError::Protocol(ProtocolError::InvalidPayload(msg));
                            emit_terminal_error(events, &err);
                            return Err(err);
                        }

                        if let Some(ref mut w) = writer {
                            w.write_all(&pkt.payload)?;
                        }
                        bytes_written = new_total;
                        expected_seq += 1;
                        seq_retries = 0;
                        last_nack_sent = None;
                        last_activity = Instant::now();

                        write_packet(reader.get_mut(), &Packet::ack(pkt.seq), false)?;
                        emit(
                            events,
                            TransferEvent::Progress {
                                bytes_transferred: bytes_written,
                                total_bytes: meta.file_size,
                                elapsed: started.elapsed(),
                                retries,
                            },
                        );
                    } else if pkt.seq > 0 && pkt.seq < expected_seq {
                        // Duplicate chunk (previous ACK was lost); re-ACK without rewriting.
                        retries += 1;
                        last_activity = Instant::now();
                        emit(
                            events,
                            TransferEvent::Retry {
                                seq: pkt.seq,
                                attempt: retries,
                                max_retries: config.max_retries,
                                reason: "duplicate chunk re-ACK".to_string(),
                            },
                        );
                        write_packet(reader.get_mut(), &Packet::ack(pkt.seq), false)?;
                    } else {
                        retries += 1;
                        write_packet(
                            reader.get_mut(),
                            &Packet::nack(expected_seq, "unexpected sequence number"),
                            false,
                        )?;
                    }
                }
                PacketType::Eof => {
                    if pkt.seq == eof_seq
                        && expected_seq == eof_seq
                        && bytes_written == meta.file_size
                    {
                        emit(events, TransferEvent::VerifyingHash);
                        emit(
                            events,
                            TransferEvent::Log("EOF received; verifying SHA-256 of .part file...".to_string()),
                        );

                        // Flush, sync, and close `.part` before hashing & renaming (critical on Windows).
                        if let Some(mut w) = writer.take() {
                            w.flush()?;
                            let file = w.into_inner().map_err(io::Error::from)?;
                            file.sync_data()?;
                        }

                        let (disk_size, actual_sha256) = compute_file_sha256(&part_path, cancel)?;
                        if disk_size == meta.file_size && actual_sha256 == meta.sha256 {
                            fs::rename(&part_path, &final_path)?;
                            part_guard.disarm();
                            write_packet(reader.get_mut(), &Packet::ack(eof_seq), false)?;

                            let summary = TransferSummary {
                                filename: safe_name,
                                path: final_path,
                                bytes_transferred: bytes_written,
                                sha256: actual_sha256,
                                elapsed: started.elapsed(),
                                retries,
                            };
                            emit(
                                events,
                                TransferEvent::Log(format!(
                                    "SHA-256 verified! Saved to '{}'.",
                                    summary.path.display()
                                )),
                            );
                            emit(events, TransferEvent::Completed(summary.clone()));
                            return Ok(summary);
                        } else {
                            let expected_hex = format_sha256(&meta.sha256);
                            let actual_hex = format_sha256(&actual_sha256);
                            drop(part_guard);
                            let _ = write_packet(
                                reader.get_mut(),
                                &Packet::error(eof_seq, "SHA-256 mismatch"),
                                false,
                            );
                            let err = TransferError::HashMismatch {
                                expected: expected_hex,
                                actual: actual_hex,
                            };
                            emit_terminal_error(events, &err);
                            return Err(err);
                        }
                    } else {
                        retries += 1;
                        write_packet(
                            reader.get_mut(),
                            &Packet::nack(expected_seq, "premature EOF"),
                            false,
                        )?;
                    }
                }
                PacketType::Cancel => {
                    drop(writer.take());
                    emit(
                        events,
                        TransferEvent::Log(
                            "Remote peer cancelled the transfer (check sender log for details)."
                                .to_string(),
                        ),
                    );
                    emit(events, TransferEvent::Cancelled);
                    return Err(TransferError::RemoteCancelled);
                }
                PacketType::Error => {
                    drop(writer.take());
                    let err = TransferError::RemoteError(pkt.payload_as_lossy_string());
                    emit_terminal_error(events, &err);
                    return Err(err);
                }
                _ => {}
            },
            Err(ProtocolError::CorruptFrame(reason)) => {
                // If a single corrupted burst contained stray 0x00 bytes, FrameReader splits it
                // into several fragments arriving milliseconds apart. Suppress duplicate NACKs
                // during the cooldown window so we don't trigger a sender NACK storm.
                let recently_nacked = last_nack_sent
                    .is_some_and(|(seq, at)| seq == expected_seq && at.elapsed() < nack_cooldown);
                if recently_nacked {
                    continue;
                }

                retries += 1;
                seq_retries += 1;
                last_nack_sent = Some((expected_seq, Instant::now()));
                emit(
                    events,
                    TransferEvent::Retry {
                        seq: expected_seq,
                        attempt: seq_retries,
                        max_retries: config.max_retries,
                        reason: reason.clone(),
                    },
                );
                write_packet(reader.get_mut(), &Packet::nack(expected_seq, reason), false)?;
            }
            Err(ProtocolError::FrameTimeout) => {
                retries += 1;
                seq_retries += 1;
                last_nack_sent = Some((expected_seq, Instant::now()));
                let reason = "incomplete frame timed out".to_string();
                emit(
                    events,
                    TransferEvent::Retry {
                        seq: expected_seq,
                        attempt: seq_retries,
                        max_retries: config.max_retries,
                        reason: reason.clone(),
                    },
                );
                write_packet(reader.get_mut(), &Packet::nack(expected_seq, reason), false)?;
            }
            Err(ProtocolError::Timeout) => {
                // Loop top checks idle timeout and aborts cleanly.
                continue;
            }
            Err(ProtocolError::Cancelled) => {
                drop(writer.take());
                let _ = write_packet(reader.get_mut(), &Packet::cancel(expected_seq), true);
                emit(events, TransferEvent::Cancelled);
                return Err(TransferError::Cancelled);
            }
            Err(err) => {
                drop(writer.take());
                let terror = TransferError::Protocol(err);
                emit_terminal_error(events, &terror);
                return Err(terror);
            }
        }
    }
}

fn emit_terminal_error(events: &Sender<TransferEvent>, err: &TransferError) {
    match err {
        TransferError::Cancelled | TransferError::RemoteCancelled => {
            emit(events, TransferEvent::Cancelled);
        }
        other => {
            emit(events, TransferEvent::Failed(other.to_string()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::mpsc;
    use std::sync::{Condvar, Mutex};
    use std::thread;
    use tempfile::TempDir;

    type FaultInjector = Box<dyn FnMut(&[u8], &mut Vec<u8>) + Send>;

    /// Fault-injecting unidirectional in-memory byte queue with read timeout & chunked read simulation.
    struct HalfPipe {
        buf: VecDeque<u8>,
        closed: bool,
        max_read_chunk: usize,
        /// Optional fault injector invoked on each written slice.
        fault: Option<FaultInjector>,
    }

    struct SharedHalf {
        state: Mutex<HalfPipe>,
        ready: Condvar,
    }

    impl SharedHalf {
        fn new(max_read_chunk: usize, fault: Option<FaultInjector>) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(HalfPipe {
                    buf: VecDeque::new(),
                    closed: false,
                    max_read_chunk,
                    fault,
                }),
                ready: Condvar::new(),
            })
        }
    }

    struct PipeEnd {
        rx: Arc<SharedHalf>,
        tx: Arc<SharedHalf>,
        read_timeout: Duration,
    }

    impl Drop for PipeEnd {
        fn drop(&mut self) {
            let mut guard = self.tx.state.lock().unwrap();
            guard.closed = true;
            self.tx.ready.notify_all();
        }
    }

    impl Read for PipeEnd {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let mut guard = self.rx.state.lock().unwrap();
            let deadline = Instant::now() + self.read_timeout;
            while guard.buf.is_empty() {
                if guard.closed {
                    return Ok(0);
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "pipe read timed out"));
                }
                let (new_guard, wait_res) = self.rx.ready.wait_timeout(guard, rem).unwrap();
                guard = new_guard;
                if wait_res.timed_out() && guard.buf.is_empty() && !guard.closed {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "pipe read timed out"));
                }
            }
            let max_n = out.len().min(guard.max_read_chunk).min(guard.buf.len());
            for slot in out.iter_mut().take(max_n) {
                *slot = guard.buf.pop_front().unwrap();
            }
            Ok(max_n)
        }
    }

    impl Write for PipeEnd {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let mut guard = self.tx.state.lock().unwrap();
            if guard.closed {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"));
            }
            let mut transformed = Vec::with_capacity(data.len());
            if let Some(ref mut fault) = guard.fault {
                fault(data, &mut transformed);
            } else {
                transformed.extend_from_slice(data);
            }
            guard.buf.extend(transformed);
            self.tx.ready.notify_all();
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn make_pipe_pair(
        a_to_b_chunk: usize,
        b_to_a_chunk: usize,
        a_to_b_fault: Option<FaultInjector>,
        b_to_a_fault: Option<FaultInjector>,
    ) -> (PipeEnd, PipeEnd) {
        let a_to_b = SharedHalf::new(a_to_b_chunk, a_to_b_fault);
        let b_to_a = SharedHalf::new(b_to_a_chunk, b_to_a_fault);
        let end_a = PipeEnd {
            rx: Arc::clone(&b_to_a),
            tx: Arc::clone(&a_to_b),
            read_timeout: Duration::from_millis(20),
        };
        let end_b = PipeEnd {
            rx: a_to_b,
            tx: b_to_a,
            read_timeout: Duration::from_millis(20),
        };
        (end_a, end_b)
    }

    fn fast_test_config() -> TransferConfig {
        TransferConfig {
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_retries: 5,
            ack_timeout: Duration::from_millis(250),
            eof_timeout: Duration::from_secs(5),
            frame_inactivity_timeout: Duration::from_millis(80),
            receiver_idle_timeout: Duration::from_secs(5),
            tx_pacing: TxPacing::default(),
        }
    }

    fn deterministic_random_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.push((x & 0xff) as u8);
        }
        out
    }

    fn run_clean_transfer_case(filename: &str, payload: &[u8], chunk_size: u16) {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let src_file = src_dir.path().join(filename);
        fs::write(&src_file, payload).unwrap();

        let (sender_pipe, receiver_pipe) = make_pipe_pair(4096, 4096, None, None);
        let mut cfg = fast_test_config();
        cfg.chunk_size = chunk_size;

        let (tx_s, _rx_s) = mpsc::channel();
        let (tx_r, _rx_r) = mpsc::channel();
        let cancel_s = Arc::new(AtomicBool::new(false));
        let cancel_r = Arc::new(AtomicBool::new(false));

        let dst_path = dst_dir.path().to_path_buf();
        let cfg_r = cfg.clone();
        let recv_handle =
            thread::spawn(move || receive_file(receiver_pipe, &dst_path, &cfg_r, &tx_r, &cancel_r));

        let send_res = send_file(sender_pipe, &src_file, &cfg, &tx_s, &cancel_s).unwrap();
        let recv_res = recv_handle.join().unwrap().unwrap();

        assert_eq!(send_res.sha256, recv_res.sha256);
        assert_eq!(send_res.bytes_transferred, payload.len() as u64);
        assert_eq!(recv_res.bytes_transferred, payload.len() as u64);
        assert_eq!(recv_res.retries, 0);
        assert_eq!(send_res.retries, 0);

        let received_bytes = fs::read(&recv_res.path).unwrap();
        assert_eq!(received_bytes, payload);
        assert!(!dst_dir.path().join(format!("{filename}.part")).exists());
    }

    #[test]
    fn clean_transfer_zero_byte_file() {
        run_clean_transfer_case("empty.bin", &[], 4096);
    }

    #[test]
    fn clean_transfer_small_text_file() {
        run_clean_transfer_case(
            "hello.txt",
            b"Hello over UART!\nLine 2 with UTF-8: \xc3\xa9\xe2\x9c\x93\n",
            4096,
        );
    }

    #[test]
    fn clean_transfer_multi_megabyte_binary_file() {
        // 2.5 MiB deterministic binary payload with many 0x00 and 0xff bytes.
        let data = deterministic_random_bytes(2_621_440 + 137, 0xdead_beef_cafe_babe);
        run_clean_transfer_case("firmware_image.bin", &data, 16384);
    }

    #[test]
    fn corrupted_byte_injection_triggers_nack_and_recovers() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let payload = deterministic_random_bytes(40_000, 0x1234_5678_9abc_def0);
        let src_file = src_dir.path().join("corrupt_test.bin");
        fs::write(&src_file, &payload).unwrap();

        // Corrupt the 3rd and 7th frames written from sender -> receiver (1 bit flip each).
        let mut write_calls = 0usize;
        let corrupt_sender = Box::new(move |input: &[u8], out: &mut Vec<u8>| {
            out.extend_from_slice(input);
            // Only corrupt actual frames (len > 10), not standalone sync bytes.
            if input.len() > 10 {
                write_calls += 1;
                if write_calls == 3 || write_calls == 7 {
                    let idx = out.len() / 2;
                    // Ensure we flip a non-delimiter byte without introducing a 0x00 delimiter
                    // so CRC-32 catches it cleanly.
                    out[idx] = if out[idx] == 0x01 { 0x02 } else { out[idx] ^ 0x01 };
                }
            }
        });

        let (sender_pipe, receiver_pipe) = make_pipe_pair(512, 512, Some(corrupt_sender), None);
        let cfg = fast_test_config();
        let (tx_s, rx_s) = mpsc::channel();
        let (tx_r, _rx_r) = mpsc::channel();
        let cancel_s = Arc::new(AtomicBool::new(false));
        let cancel_r = Arc::new(AtomicBool::new(false));

        let dst_path = dst_dir.path().to_path_buf();
        let cfg_r = cfg.clone();
        let recv_handle =
            thread::spawn(move || receive_file(receiver_pipe, &dst_path, &cfg_r, &tx_r, &cancel_r));

        let send_res = send_file(sender_pipe, &src_file, &cfg, &tx_s, &cancel_s).unwrap();
        let recv_res = recv_handle.join().unwrap().unwrap();

        assert_eq!(send_res.sha256, recv_res.sha256);
        assert!(send_res.retries >= 2, "expected at least 2 retries, got {}", send_res.retries);
        assert_eq!(fs::read(&recv_res.path).unwrap(), payload);

        let saw_nack_retry = rx_s.try_iter().any(|ev| {
            matches!(ev, TransferEvent::Retry { reason, .. } if reason.contains("NACK"))
        });
        assert!(saw_nack_retry, "expected at least one NACK-triggered retry");
    }

    #[test]
    fn dropped_bytes_and_partial_reads_recover_via_timeout_retry() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let payload = deterministic_random_bytes(25_000, 0xfeed_face_1122_3344);
        let src_file = src_dir.path().join("drop_test.bin");
        fs::write(&src_file, &payload).unwrap();

        // Drop the entire tail (including 0x00 delimiter) of frame #2, and drop frame #5 completely!
        let mut frame_num = 0usize;
        let drop_fault = Box::new(move |input: &[u8], out: &mut Vec<u8>| {
            if input.len() > 10 {
                frame_num += 1;
                if frame_num == 2 {
                    // Truncate mid-frame (no trailing 0x00 -> triggers FrameTimeout / timeout retry).
                    out.extend_from_slice(&input[..input.len() / 2]);
                    return;
                }
                if frame_num == 5 {
                    // Drop entire frame silently (triggers sender ACK timeout).
                    return;
                }
            }
            out.extend_from_slice(input);
        });

        // Also force tiny partial reads (19 bytes at a time on receiver, 7 bytes on sender).
        let (sender_pipe, receiver_pipe) = make_pipe_pair(19, 7, Some(drop_fault), None);
        let cfg = fast_test_config();
        let (tx_s, _rx_s) = mpsc::channel();
        let (tx_r, _rx_r) = mpsc::channel();
        let cancel_s = Arc::new(AtomicBool::new(false));
        let cancel_r = Arc::new(AtomicBool::new(false));

        let dst_path = dst_dir.path().to_path_buf();
        let cfg_r = cfg.clone();
        let recv_handle =
            thread::spawn(move || receive_file(receiver_pipe, &dst_path, &cfg_r, &tx_r, &cancel_r));

        let send_res = send_file(sender_pipe, &src_file, &cfg, &tx_s, &cancel_s).unwrap();
        let recv_res = recv_handle.join().unwrap().unwrap();

        assert_eq!(send_res.sha256, recv_res.sha256);
        assert!(send_res.retries >= 2);
        assert_eq!(fs::read(&recv_res.path).unwrap(), payload);
    }

    #[test]
    fn path_traversal_in_raw_meta_is_sanitized_inside_dest_dir() {
        let outer_dir = TempDir::new().unwrap();
        let dest_dir = outer_dir.path().join("inbox");
        fs::create_dir_all(&dest_dir).unwrap();

        let (mut sender_pipe, receiver_pipe) = make_pipe_pair(1024, 1024, None, None);
        let cfg = fast_test_config();
        let (tx_r, _rx_r) = mpsc::channel();
        let cancel_r = Arc::new(AtomicBool::new(false));

        let dest_clone = dest_dir.clone();
        let recv_handle =
            thread::spawn(move || receive_file(receiver_pipe, &dest_clone, &cfg, &tx_r, &cancel_r));

        // Manually craft a malicious raw META payload bypassing sender-side sanitization!
        let file_bytes = b"safe content despite malicious filename";
        let sha256: [u8; 32] = Sha256::digest(file_bytes).into();
        let evil_name = b"../../evil.txt";
        let mut raw_meta = Vec::new();
        raw_meta.extend_from_slice(&(file_bytes.len() as u64).to_le_bytes());
        raw_meta.extend_from_slice(&4096u16.to_le_bytes());
        raw_meta.extend_from_slice(&sha256);
        raw_meta.extend_from_slice(&(evil_name.len() as u16).to_le_bytes());
        raw_meta.extend_from_slice(evil_name);

        let mut frame_reader = FrameReader::new(&mut sender_pipe);
        let cancel_s = AtomicBool::new(false);

        // Send malicious META
        write_packet(
            frame_reader.get_mut(),
            &Packet::new(PacketType::Meta, 0, raw_meta),
            true,
        )
        .unwrap();
        let ack0 = frame_reader
            .read_packet(Some(Duration::from_secs(2)), None, &cancel_s)
            .unwrap();
        assert_eq!(ack0.packet_type, PacketType::Ack);
        assert_eq!(ack0.seq, 0);

        // Send DATA
        write_packet(
            frame_reader.get_mut(),
            &Packet::new(PacketType::Data, 1, file_bytes.to_vec()),
            false,
        )
        .unwrap();
        let ack1 = frame_reader
            .read_packet(Some(Duration::from_secs(2)), None, &cancel_s)
            .unwrap();
        assert_eq!(ack1.packet_type, PacketType::Ack);
        assert_eq!(ack1.seq, 1);

        // Send EOF
        write_packet(frame_reader.get_mut(), &Packet::eof(2), false).unwrap();
        let ack2 = frame_reader
            .read_packet(Some(Duration::from_secs(2)), None, &cancel_s)
            .unwrap();
        assert_eq!(ack2.packet_type, PacketType::Ack);
        assert_eq!(ack2.seq, 2);

        let summary = recv_handle.join().unwrap().unwrap();
        assert_eq!(summary.filename, "evil.txt");
        assert_eq!(summary.path, dest_dir.join("evil.txt"));
        assert!(dest_dir.join("evil.txt").exists());
        assert!(!outer_dir.path().join("evil.txt").exists());
        assert_eq!(fs::read(dest_dir.join("evil.txt")).unwrap(), file_bytes);
    }

    #[test]
    fn mid_transfer_cancellation_cleans_up_part_file() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let payload = deterministic_random_bytes(200_000, 0x9988_7766_5544_3322);
        let src_file = src_dir.path().join("cancel_me.bin");
        fs::write(&src_file, &payload).unwrap();

        let (sender_pipe, receiver_pipe) = make_pipe_pair(4096, 4096, None, None);
        let mut cfg = fast_test_config();
        cfg.chunk_size = 2048;

        let (tx_s, rx_s) = mpsc::channel();
        let (tx_r, _rx_r) = mpsc::channel();
        let cancel_s = Arc::new(AtomicBool::new(false));
        let cancel_r = Arc::new(AtomicBool::new(false));

        let dst_path = dst_dir.path().to_path_buf();
        let cfg_r = cfg.clone();
        let recv_handle =
            thread::spawn(move || receive_file(receiver_pipe, &dst_path, &cfg_r, &tx_r, &cancel_r));

        // Monitor sender progress events and trigger cancellation after a few chunks.
        let cancel_trigger = Arc::clone(&cancel_s);
        let watcher = thread::spawn(move || {
            for ev in rx_s {
                if let TransferEvent::Progress {
                    bytes_transferred, ..
                } = ev
                {
                    if bytes_transferred >= 8192 {
                        cancel_trigger.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
        });

        let send_err = send_file(sender_pipe, &src_file, &cfg, &tx_s, &cancel_s).unwrap_err();
        drop(tx_s);
        watcher.join().unwrap();
        let recv_err = recv_handle.join().unwrap().unwrap_err();

        assert!(matches!(send_err, TransferError::Cancelled));
        assert!(matches!(recv_err, TransferError::RemoteCancelled));

        // Verify destination directory is completely clean (no `.part` and no final file).
        let entries: Vec<_> = fs::read_dir(dst_dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(entries.is_empty(), "expected empty dest_dir, found {entries:?}");
    }

    #[test]
    fn sha256_mismatch_deletes_part_file_and_returns_error() {
        let dest_dir = TempDir::new().unwrap();
        let (mut sender_pipe, receiver_pipe) = make_pipe_pair(1024, 1024, None, None);
        let cfg = fast_test_config();
        let (tx_r, _rx_r) = mpsc::channel();
        let cancel_r = Arc::new(AtomicBool::new(false));

        let dest_clone = dest_dir.path().to_path_buf();
        let recv_handle =
            thread::spawn(move || receive_file(receiver_pipe, &dest_clone, &cfg, &tx_r, &cancel_r));

        let file_bytes = b"actual data";
        let meta = MetaPayload {
            filename: "badhash.bin".to_string(),
            file_size: file_bytes.len() as u64,
            chunk_size: 4096,
            sha256: [0x11; 32], // Deliberately wrong hash
        };

        let mut frame_reader = FrameReader::new(&mut sender_pipe);
        let cancel_s = AtomicBool::new(false);

        write_packet(
            frame_reader.get_mut(),
            &Packet::new(PacketType::Meta, 0, meta.encode().unwrap()),
            true,
        )
        .unwrap();
        let _ = frame_reader
            .read_packet(Some(Duration::from_secs(2)), None, &cancel_s)
            .unwrap();

        write_packet(
            frame_reader.get_mut(),
            &Packet::new(PacketType::Data, 1, file_bytes.to_vec()),
            false,
        )
        .unwrap();
        let _ = frame_reader
            .read_packet(Some(Duration::from_secs(2)), None, &cancel_s)
            .unwrap();

        write_packet(frame_reader.get_mut(), &Packet::eof(2), false).unwrap();
        let resp = frame_reader
            .read_packet(Some(Duration::from_secs(2)), None, &cancel_s)
            .unwrap();
        assert_eq!(resp.packet_type, PacketType::Error);
        assert!(resp.payload_as_lossy_string().contains("SHA-256"));

        let recv_err = recv_handle.join().unwrap().unwrap_err();
        assert!(matches!(recv_err, TransferError::HashMismatch { .. }));
        assert!(!dest_dir.path().join("badhash.bin").exists());
        assert!(!dest_dir.path().join("badhash.bin.part").exists());
    }

    #[test]
    fn lost_ack_triggers_duplicate_chunk_recovery_without_corruption() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let payload = deterministic_random_bytes(32_000, 0xaaaa_bbbb_cccc_dddd);
        let src_file = src_dir.path().join("lost_ack.bin");
        fs::write(&src_file, &payload).unwrap();

        // Drop the 3rd ACK frame sent from receiver -> sender.
        let mut ack_writes = 0usize;
        let drop_ack = Box::new(move |input: &[u8], out: &mut Vec<u8>| {
            ack_writes += 1;
            if ack_writes == 3 {
                return;
            }
            out.extend_from_slice(input);
        });

        let (sender_pipe, receiver_pipe) = make_pipe_pair(1024, 1024, None, Some(drop_ack));
        let cfg = fast_test_config();
        let (tx_s, _rx_s) = mpsc::channel();
        let (tx_r, _rx_r) = mpsc::channel();
        let cancel_s = Arc::new(AtomicBool::new(false));
        let cancel_r = Arc::new(AtomicBool::new(false));

        let dst_path = dst_dir.path().to_path_buf();
        let cfg_r = cfg.clone();
        let recv_handle =
            thread::spawn(move || receive_file(receiver_pipe, &dst_path, &cfg_r, &tx_r, &cancel_r));

        let send_res = send_file(sender_pipe, &src_file, &cfg, &tx_s, &cancel_s).unwrap();
        let recv_res = recv_handle.join().unwrap().unwrap();

        assert_eq!(send_res.sha256, recv_res.sha256);
        assert!(send_res.retries >= 1);
        assert!(recv_res.retries >= 1);
        assert_eq!(fs::read(&recv_res.path).unwrap(), payload);
    }

    #[test]
    fn max_retries_exceeded_aborts_cleanly_and_cleans_part_file() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let payload = deterministic_random_bytes(16_384, 0x1357_2468_ace0_bdf1);
        let src_file = src_dir.path().join("always_corrupt.bin");
        fs::write(&src_file, &payload).unwrap();

        // Allow META (frame #1) through, then permanently corrupt every subsequent frame.
        let mut frames = 0usize;
        let permanent_corrupt = Box::new(move |input: &[u8], out: &mut Vec<u8>| {
            out.extend_from_slice(input);
            if input.len() > 10 {
                frames += 1;
                if frames >= 2 {
                    let idx = out.len() / 2;
                    out[idx] = if out[idx] == 0x01 { 0x02 } else { out[idx] ^ 0x01 };
                }
            }
        });

        let (sender_pipe, receiver_pipe) =
            make_pipe_pair(2048, 2048, Some(permanent_corrupt), None);
        let cfg = fast_test_config();
        let (tx_s, _rx_s) = mpsc::channel();
        let (tx_r, _rx_r) = mpsc::channel();
        let cancel_s = Arc::new(AtomicBool::new(false));
        let cancel_r = Arc::new(AtomicBool::new(false));

        let dst_path = dst_dir.path().to_path_buf();
        let cfg_r = cfg.clone();
        let recv_handle =
            thread::spawn(move || receive_file(receiver_pipe, &dst_path, &cfg_r, &tx_r, &cancel_r));

        let send_err = send_file(sender_pipe, &src_file, &cfg, &tx_s, &cancel_s).unwrap_err();
        let recv_err = recv_handle.join().unwrap().unwrap_err();

        assert!(matches!(
            send_err,
            TransferError::MaxRetriesExceeded { seq: 1, retries: 5 }
        ));
        assert!(matches!(
            recv_err,
            TransferError::RemoteCancelled | TransferError::Protocol(_)
        ));
        assert!(!dst_dir.path().join("always_corrupt.bin").exists());
        assert!(!dst_dir.path().join("always_corrupt.bin.part").exists());
    }

    #[test]
    fn receiver_side_cancellation_cleans_up_part_file() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let payload = deterministic_random_bytes(100_000, 0x0102_0304_0506_0708);
        let src_file = src_dir.path().join("recv_cancel.bin");
        fs::write(&src_file, &payload).unwrap();

        let (sender_pipe, receiver_pipe) = make_pipe_pair(4096, 4096, None, None);
        let mut cfg = fast_test_config();
        cfg.chunk_size = 2048;

        let (tx_s, _rx_s) = mpsc::channel();
        let (tx_r, rx_r) = mpsc::channel();
        let cancel_s = Arc::new(AtomicBool::new(false));
        let cancel_r = Arc::new(AtomicBool::new(false));

        let cancel_r_trigger = Arc::clone(&cancel_r);
        let watcher = thread::spawn(move || {
            for ev in rx_r {
                if let TransferEvent::Progress {
                    bytes_transferred, ..
                } = ev
                {
                    if bytes_transferred >= 8192 {
                        cancel_r_trigger.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
        });

        let dst_path = dst_dir.path().to_path_buf();
        let cfg_r = cfg.clone();
        let recv_handle =
            thread::spawn(move || receive_file(receiver_pipe, &dst_path, &cfg_r, &tx_r, &cancel_r));

        let send_err = send_file(sender_pipe, &src_file, &cfg, &tx_s, &cancel_s).unwrap_err();
        let recv_err = recv_handle.join().unwrap().unwrap_err();
        watcher.join().unwrap();

        assert!(matches!(recv_err, TransferError::Cancelled));
        assert!(matches!(send_err, TransferError::RemoteCancelled));
        assert!(!dst_dir.path().join("recv_cancel.bin").exists());
        assert!(!dst_dir.path().join("recv_cancel.bin.part").exists());
    }

    #[test]
    fn corrupt_burst_with_multiple_zero_delimiters_does_not_nack_storm() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let payload = deterministic_random_bytes(20_000, 0x55aa_1122_3344_7788);
        let src_file = src_dir.path().join("nack_storm_test.bin");
        fs::write(&src_file, &payload).unwrap();

        // Split the first DATA frame (frame #2) into 7 corrupt COBS fragments using stray
        // 0x00 bytes (simulating UART framing errors / RX FIFO overrun on a noisy link).
        let mut frame_num = 0usize;
        let split_fault = Box::new(move |input: &[u8], out: &mut Vec<u8>| {
            out.extend_from_slice(input);
            if input.len() > 100 {
                frame_num += 1;
                if frame_num == 2 {
                    for k in 1..=6 {
                        let idx = (out.len() * k) / 7;
                        out[idx] = 0x00;
                    }
                }
            }
        });

        let (sender_pipe, receiver_pipe) = make_pipe_pair(256, 256, Some(split_fault), None);
        let cfg = fast_test_config();
        let (tx_s, _rx_s) = mpsc::channel();
        let (tx_r, _rx_r) = mpsc::channel();
        let cancel_s = Arc::new(AtomicBool::new(false));
        let cancel_r = Arc::new(AtomicBool::new(false));

        let dst_path = dst_dir.path().to_path_buf();
        let cfg_r = cfg.clone();
        let recv_handle =
            thread::spawn(move || receive_file(receiver_pipe, &dst_path, &cfg_r, &tx_r, &cancel_r));

        let send_res = send_file(sender_pipe, &src_file, &cfg, &tx_s, &cancel_s).unwrap();
        let recv_res = recv_handle.join().unwrap().unwrap();

        assert_eq!(send_res.sha256, recv_res.sha256);
        assert_eq!(fs::read(&recv_res.path).unwrap(), payload);
        // Must recover cleanly in 1 retry instead of NACK-storming all 5 retries!
        assert_eq!(send_res.retries, 1, "expected single clean retry, got {}", send_res.retries);
        assert_eq!(recv_res.retries, 1, "expected debounced single NACK, got {}", recv_res.retries);
    }

    #[test]
    fn paced_transfer_succeeds_byte_for_byte() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let payload = deterministic_random_bytes(8_192, 0x1122_3344_5566_7788);
        let src_file = src_dir.path().join("paced_test.bin");
        fs::write(&src_file, &payload).unwrap();

        let (sender_pipe, receiver_pipe) = make_pipe_pair(64, 64, None, None);
        let mut cfg = fast_test_config();
        cfg.chunk_size = 1024;
        cfg.tx_pacing = TxPacing {
            burst_bytes: 60,
            burst_delay: Duration::from_micros(50),
        };

        let (tx_s, _rx_s) = mpsc::channel();
        let (tx_r, _rx_r) = mpsc::channel();
        let cancel_s = Arc::new(AtomicBool::new(false));
        let cancel_r = Arc::new(AtomicBool::new(false));

        let dst_path = dst_dir.path().to_path_buf();
        let cfg_r = cfg.clone();
        let recv_handle =
            thread::spawn(move || receive_file(receiver_pipe, &dst_path, &cfg_r, &tx_r, &cancel_r));

        let send_res = send_file(sender_pipe, &src_file, &cfg, &tx_s, &cancel_s).unwrap();
        let recv_res = recv_handle.join().unwrap().unwrap();

        assert_eq!(send_res.sha256, recv_res.sha256);
        assert_eq!(send_res.retries, 0);
        assert_eq!(recv_res.retries, 0);
        assert_eq!(fs::read(&recv_res.path).unwrap(), payload);
    }
}
