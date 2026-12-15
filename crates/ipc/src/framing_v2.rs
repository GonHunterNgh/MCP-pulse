use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::errors::{ApiError, ErrorCode};

/// Wire protocol version byte for v2 chunked data/control framing.
pub const PROTOCOL_V2_VERSION: u8 = 0x02;

/// Maximum permitted payload per individual v2 chunk (1 MiB).
pub const MAX_CHUNK_SIZE: usize = 1_048_576;

/// Default maximum assembled message size (32 MiB).
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 33_554_432;

/// Hard ceiling for any assembled v2 message (128 MiB).
pub const HARD_MAX_MESSAGE_SIZE: usize = 134_217_728;

/// Global broker in-flight byte budget across all connections (256 MiB, VF2).
pub const GLOBAL_BROKER_BUDGET_BYTES: usize = 268_435_456;

/// Missing-FIN stream timeout and budget backpressure ceiling in seconds.
pub const STREAM_FIN_TIMEOUT_SECS: u64 = 15;

/// Flag bit: final chunk of the message.
pub const FLAG_FIN: u8 = 0x01;

/// Flag bit: control/handshake payload.
pub const FLAG_CONTROL: u8 = 0x02;

/// Flag bit: JSON-RPC 2.0 payload.
pub const FLAG_JSONRPC: u8 = 0x04;

const HEADER_LEN: usize = 10;

/// Errors raised while reading, validating, or writing Chunked v2 binary frames.
#[derive(Debug, Error)]
pub enum FrameV2Error {
    #[error("unsupported protocol v2 version: {0} (expected: {PROTOCOL_V2_VERSION})")]
    UnsupportedVersion(u8),
    #[error("chunk size {0} bytes exceeds maximum {MAX_CHUNK_SIZE} bytes")]
    FrameTooLarge(usize),
    #[error("assembled message size {size} bytes exceeds maximum {max} bytes")]
    MessageTooLarge { size: usize, max: usize },
    #[error(
        "broker byte budget exceeded (requested {requested} bytes, available {available} bytes)"
    )]
    BudgetExceeded { requested: usize, available: usize },
    #[error("chunked stream timed out waiting for FIN")]
    StreamTimeout,
    #[error("stream_id mismatch across chunks (expected {expected}, got {got})")]
    StreamIdMismatch { expected: u32, got: u32 },
    #[error("frame v2 I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl FrameV2Error {
    pub fn to_api_error(&self) -> ApiError {
        match self {
            Self::UnsupportedVersion(ver) => ApiError {
                code: ErrorCode::ErrUnsupportedVersion,
                message: format!("unsupported IPC v2 protocol version: {ver}"),
                hint: Some(format!("Use protocol version {PROTOCOL_V2_VERSION}")),
                supported_versions: Some(vec![PROTOCOL_V2_VERSION]),
                conflict: None,
                reconcile_summary: None,
            },
            Self::FrameTooLarge(_) | Self::MessageTooLarge { .. } => {
                ApiError::new(ErrorCode::ErrFrameTooLarge, self.to_string())
            }
            Self::BudgetExceeded { .. } => {
                ApiError::new(ErrorCode::ErrBrokerBudgetExceeded, self.to_string())
            }
            Self::StreamTimeout => ApiError::new(ErrorCode::ErrStreamTimeout, self.to_string()),
            Self::StreamIdMismatch { .. } => {
                ApiError::new(ErrorCode::ErrProtocolOrder, self.to_string())
            }
            Self::Io(err) => ApiError::new(ErrorCode::ErrInternal, err.to_string()),
        }
    }
}

/// Global byte budget backed by a FIFO Tokio semaphore so excess payloads trigger
/// bounded backpressure rather than unbounded heap growth.
#[derive(Debug, Clone)]
pub struct GlobalByteBudget {
    total_bytes: usize,
    sem: Arc<Semaphore>,
}

impl GlobalByteBudget {
    pub fn new(total_bytes: usize) -> Self {
        Self {
            total_bytes,
            sem: Arc::new(Semaphore::new(total_bytes)),
        }
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn available_bytes(&self) -> usize {
        self.sem.available_permits()
    }

    /// Acquires `bytes` permits from the budget, waiting up to `timeout` under backpressure.
    /// The returned `BytePermit` releases all acquired bytes automatically on `Drop`.
    pub async fn acquire_timeout(
        &self,
        bytes: usize,
        timeout: Duration,
    ) -> Result<BytePermit, FrameV2Error> {
        if bytes == 0 {
            return Ok(BytePermit::zero());
        }
        if bytes > self.total_bytes {
            return Err(FrameV2Error::BudgetExceeded {
                requested: bytes,
                available: self.sem.available_permits(),
            });
        }
        let permits = u32::try_from(bytes).map_err(|_| FrameV2Error::BudgetExceeded {
            requested: bytes,
            available: self.sem.available_permits(),
        })?;

        let fut = self.sem.clone().acquire_many_owned(permits);
        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(permit)) => Ok(BytePermit {
                permit: Some(permit),
                bytes,
            }),
            Ok(Err(_)) | Err(_) => Err(FrameV2Error::BudgetExceeded {
                requested: bytes,
                available: self.sem.available_permits(),
            }),
        }
    }
}

/// RAII permit holding reserved bytes in `GlobalByteBudget`. Releases immediately on drop.
#[derive(Debug)]
pub struct BytePermit {
    permit: Option<OwnedSemaphorePermit>,
    bytes: usize,
}

impl BytePermit {
    fn zero() -> Self {
        Self {
            permit: None,
            bytes: 0,
        }
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn merge(&mut self, other: BytePermit) {
        match (&mut self.permit, other.permit) {
            (Some(existing), Some(added)) => existing.merge(added),
            (None, Some(added)) => self.permit = Some(added),
            (_, None) => {}
        }
        self.bytes += other.bytes;
    }
}

/// Assembled Chunked v2 message holding its RAII `BytePermit` until dropped.
#[derive(Debug)]
pub struct ChunkedMessage {
    pub stream_id: u32,
    pub flags: u8,
    pub payload: Vec<u8>,
    _permit: BytePermit,
}

impl ChunkedMessage {
    pub fn permit_bytes(&self) -> usize {
        self._permit.bytes()
    }
}

fn encode_header(flags: u8, stream_id: u32, len: u32) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0] = PROTOCOL_V2_VERSION;
    header[1] = flags;
    header[2..6].copy_from_slice(&stream_id.to_be_bytes());
    header[6..10].copy_from_slice(&len.to_be_bytes());
    header
}

fn parse_chunk_meta(
    rest: &[u8; 9],
    expected_stream_id: Option<u32>,
    total_so_far: usize,
    effective_max: usize,
) -> Result<(u8, u32, usize), FrameV2Error> {
    let flags = rest[0];
    let stream_id = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]);
    let len = u32::from_be_bytes([rest[5], rest[6], rest[7], rest[8]]) as usize;

    if let Some(expected) = expected_stream_id {
        if stream_id != expected {
            return Err(FrameV2Error::StreamIdMismatch {
                expected,
                got: stream_id,
            });
        }
    }
    if len > MAX_CHUNK_SIZE {
        return Err(FrameV2Error::FrameTooLarge(len));
    }
    let next_total = total_so_far
        .checked_add(len)
        .ok_or(FrameV2Error::MessageTooLarge {
            size: usize::MAX,
            max: effective_max,
        })?;
    if next_total > effective_max {
        return Err(FrameV2Error::MessageTooLarge {
            size: next_total,
            max: effective_max,
        });
    }

    Ok((flags, stream_id, len))
}

async fn read_exact_before<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    deadline: tokio::time::Instant,
) -> Result<(), FrameV2Error> {
    tokio::time::timeout_at(deadline, reader.read_exact(buf))
        .await
        .map_err(|_| FrameV2Error::StreamTimeout)?
        .map(|_| ())
        .map_err(FrameV2Error::Io)
}

fn validate_write_len(len: usize) -> Result<(), FrameV2Error> {
    if len > HARD_MAX_MESSAGE_SIZE {
        return Err(FrameV2Error::MessageTooLarge {
            size: len,
            max: HARD_MAX_MESSAGE_SIZE,
        });
    }
    Ok(())
}

fn chunk_header_for(
    idx: usize,
    total_chunks: usize,
    stream_id: u32,
    base_flags: u8,
    chunk_len: usize,
) -> Result<[u8; HEADER_LEN], FrameV2Error> {
    let flags = if idx + 1 == total_chunks {
        base_flags | FLAG_FIN
    } else {
        base_flags & !FLAG_FIN
    };
    let len = u32::try_from(chunk_len).map_err(|_| FrameV2Error::FrameTooLarge(chunk_len))?;
    Ok(encode_header(flags, stream_id, len))
}

/// Writes `payload` split into `<= 1 MiB` v2 chunks, setting `FLAG_FIN` on the final chunk
/// (including for a 0-byte payload), and flushes `writer`.
pub async fn write_chunked_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stream_id: u32,
    base_flags: u8,
    payload: &[u8],
) -> Result<(), FrameV2Error> {
    validate_write_len(payload.len())?;

    if payload.is_empty() {
        let header = encode_header(base_flags | FLAG_FIN, stream_id, 0);
        writer.write_all(&header).await?;
        writer.flush().await?;
        return Ok(());
    }

    let total_chunks = payload.len().div_ceil(MAX_CHUNK_SIZE);
    for (idx, chunk) in payload.chunks(MAX_CHUNK_SIZE).enumerate() {
        let header = chunk_header_for(idx, total_chunks, stream_id, base_flags, chunk.len())?;
        writer.write_all(&header).await?;
        writer.write_all(chunk).await?;
    }
    writer.flush().await?;
    Ok(())
}

/// Reads a single complete Chunked v2 message, enforcing header validation BEFORE allocation,
/// `GlobalByteBudget` backpressure, `max_msg_bytes` (clamped at 128 MiB), `stream_id` consistency,
/// and `fin_timeout` once the first byte of the message arrives.
pub async fn read_chunked_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    budget: &GlobalByteBudget,
    max_msg_bytes: usize,
    fin_timeout: Duration,
) -> Result<ChunkedMessage, FrameV2Error> {
    let effective_max = max_msg_bytes.min(HARD_MAX_MESSAGE_SIZE);

    // Wait cleanly for the first byte so idle connections between messages never timeout.
    let mut ver_buf = [0u8; 1];
    reader.read_exact(&mut ver_buf).await?;
    if ver_buf[0] != PROTOCOL_V2_VERSION {
        return Err(FrameV2Error::UnsupportedVersion(ver_buf[0]));
    }

    let mut stream_deadline = tokio::time::Instant::now() + fin_timeout;
    let mut expected_stream_id: Option<u32> = None;
    let mut msg_flags: u8 = 0;
    let mut payload = Vec::new();
    let mut msg_permit = BytePermit::zero();
    let mut first_chunk = true;

    loop {
        if !first_chunk {
            read_exact_before(reader, &mut ver_buf, stream_deadline).await?;
            if ver_buf[0] != PROTOCOL_V2_VERSION {
                return Err(FrameV2Error::UnsupportedVersion(ver_buf[0]));
            }
        }
        first_chunk = false;

        let mut rest = [0u8; 9];
        read_exact_before(reader, &mut rest, stream_deadline).await?;

        let (flags, stream_id, len) =
            parse_chunk_meta(&rest, expected_stream_id, payload.len(), effective_max)?;

        // Reserve budget BEFORE allocating chunk bytes. Exclude backpressure wait from I/O deadline.
        let wait_start = tokio::time::Instant::now();
        let chunk_permit = budget.acquire_timeout(len, fin_timeout).await?;
        stream_deadline += wait_start.elapsed();
        msg_permit.merge(chunk_permit);

        if len > 0 {
            let old_len = payload.len();
            payload.resize(old_len + len, 0);
            read_exact_before(reader, &mut payload[old_len..], stream_deadline).await?;
        }

        expected_stream_id = Some(stream_id);
        msg_flags |= flags;

        if (flags & FLAG_FIN) != 0 {
            return Ok(ChunkedMessage {
                stream_id,
                flags: msg_flags,
                payload,
                _permit: msg_permit,
            });
        }
    }
}

/// Zero-Tokio synchronous Chunked v2 codec for the `mcp-pulse proxy` stdio stub (`std::io` only).
pub mod sync_framing_v2 {
    use super::{
        chunk_header_for, encode_header, parse_chunk_meta, validate_write_len, FrameV2Error, Read,
        Write, FLAG_FIN, HARD_MAX_MESSAGE_SIZE, MAX_CHUNK_SIZE, PROTOCOL_V2_VERSION,
    };

    /// Assembled synchronous Chunked v2 message.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SyncChunkedMessage {
        pub stream_id: u32,
        pub flags: u8,
        pub payload: Vec<u8>,
    }

    /// Writes `payload` split into `<= 1 MiB` v2 chunks using blocking `std::io::Write`.
    pub fn write_chunked_message<W: Write>(
        writer: &mut W,
        stream_id: u32,
        base_flags: u8,
        payload: &[u8],
    ) -> Result<(), FrameV2Error> {
        validate_write_len(payload.len())?;

        if payload.is_empty() {
            let header = encode_header(base_flags | FLAG_FIN, stream_id, 0);
            writer.write_all(&header)?;
            writer.flush()?;
            return Ok(());
        }

        let total_chunks = payload.len().div_ceil(MAX_CHUNK_SIZE);
        for (idx, chunk) in payload.chunks(MAX_CHUNK_SIZE).enumerate() {
            let header = chunk_header_for(idx, total_chunks, stream_id, base_flags, chunk.len())?;
            writer.write_all(&header)?;
            writer.write_all(chunk)?;
        }
        writer.flush()?;
        Ok(())
    }

    /// Reads a complete Chunked v2 message using blocking `std::io::Read`, validating header
    /// bounds BEFORE allocating chunk memory.
    pub fn read_chunked_message<R: Read>(
        reader: &mut R,
        max_msg_bytes: usize,
    ) -> Result<SyncChunkedMessage, FrameV2Error> {
        let effective_max = max_msg_bytes.min(HARD_MAX_MESSAGE_SIZE);
        let mut expected_stream_id: Option<u32> = None;
        let mut msg_flags: u8 = 0;
        let mut payload = Vec::new();

        loop {
            let mut ver_buf = [0u8; 1];
            reader.read_exact(&mut ver_buf)?;
            if ver_buf[0] != PROTOCOL_V2_VERSION {
                return Err(FrameV2Error::UnsupportedVersion(ver_buf[0]));
            }

            let mut rest = [0u8; 9];
            reader.read_exact(&mut rest)?;

            let (flags, stream_id, len) =
                parse_chunk_meta(&rest, expected_stream_id, payload.len(), effective_max)?;

            if len > 0 {
                let old_len = payload.len();
                payload.resize(old_len + len, 0);
                reader.read_exact(&mut payload[old_len..])?;
            }

            expected_stream_id = Some(stream_id);
            msg_flags |= flags;

            if (flags & FLAG_FIN) != 0 {
                return Ok(SyncChunkedMessage {
                    stream_id,
                    flags: msg_flags,
                    payload,
                });
            }
        }
    }
}
