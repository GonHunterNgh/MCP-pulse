use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical IPC error codes serialized as `SCREAMING_SNAKE_CASE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    ErrUnsupportedVersion,
    ErrFrameTooLarge,
    ErrInvalidJson,
    ErrBusy,
    ErrMissingIdempotencyKey,
    ErrTxInProgress,
    ErrCasMismatch,
    ErrConfigConflict,
    ErrConfigParse,
    ErrNeedsManualReview,
    ErrForbiddenProtectedTarget,
    ErrNonceExpired,
    ErrKillInProgress,
    ErrPidReused,
    ErrNotFound,
    ErrDaemonDown,
    ErrNotInstalled,
    ErrInternal,
    ErrProtocolOrder,
    ErrChallengeExpired,
    ErrBrokerUnavailable,
    ErrBrokerBudgetExceeded,
    ErrStreamTimeout,
    ErrUnsupportedWrap,
    ErrAlreadyWrapped,
    ErrNotWrapped,
}

/// Structured secret-free error returned over IPC and CLI JSON output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("{code:?}: {message}")]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported_versions: Option<Vec<u8>>,
}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            supported_versions: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}
