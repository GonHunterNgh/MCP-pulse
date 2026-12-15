use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::errors::{ApiError, ErrorCode};

/// Wire protocol version byte.
pub const PROTOCOL_VERSION: u8 = 0x01;

/// Maximum permitted IPC frame payload size (1 MiB).
pub const MAX_FRAME_SIZE: usize = 1_048_576;

/// Errors raised while reading or writing binary length-prefixed IPC frames.
#[derive(Debug, Error)]
pub enum FrameError {
    #[error("unsupported protocol version: {0} (supported: [{PROTOCOL_VERSION}])")]
    UnsupportedVersion(u8),
    #[error("frame size {0} bytes exceeds maximum {MAX_FRAME_SIZE} bytes")]
    FrameTooLarge(usize),
    #[error("frame I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl FrameError {
    pub fn to_api_error(&self) -> ApiError {
        match self {
            Self::UnsupportedVersion(ver) => ApiError {
                code: ErrorCode::ErrUnsupportedVersion,
                message: format!("unsupported IPC protocol version: {ver}"),
                hint: Some(format!("Use protocol version {PROTOCOL_VERSION}")),
                supported_versions: Some(vec![PROTOCOL_VERSION]),
                conflict: None,
                reconcile_summary: None,
            },
            Self::FrameTooLarge(len) => ApiError::new(
                ErrorCode::ErrFrameTooLarge,
                format!("frame size {len} bytes exceeds maximum {MAX_FRAME_SIZE} bytes"),
            ),
            Self::Io(err) => ApiError::new(ErrorCode::ErrInternal, err.to_string()),
        }
    }
}

/// Reads a single `[version: u8][length: u32 BE][UTF-8 JSON payload]` frame.
/// Validates the 5-byte header BEFORE allocating the payload buffer to prevent DoS.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, FrameError> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await?;

    let ver = header[0];
    if ver != PROTOCOL_VERSION {
        return Err(FrameError::UnsupportedVersion(ver));
    }

    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(FrameError::FrameTooLarge(len));
    }

    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(payload)
}

/// Writes a single `[version: u8][length: u32 BE][UTF-8 JSON payload]` frame and flushes.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), FrameError> {
    if payload.len() > MAX_FRAME_SIZE {
        return Err(FrameError::FrameTooLarge(payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::FrameTooLarge(payload.len()))?;

    let mut header = [0u8; 5];
    header[0] = PROTOCOL_VERSION;
    header[1..5].copy_from_slice(&len.to_be_bytes());

    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}
