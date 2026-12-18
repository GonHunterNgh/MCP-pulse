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
    ErrTxTimeout,
    ErrKillSwitchActive,
    ErrPlanMismatch,
    ErrBinaryChanged,
    ErrConfigDrift,
    ErrStubClientMismatch,
    ErrIdempotencyReconcileRequired,
    ErrTxReconcileRequired,
    ErrUnsupportedCommand,
    ErrInvalidArgument,
    ErrIdempotencyConflict,
    ErrPortSnapshotStale,
    ErrPortOwnerChanged,
    ErrPortMultiOwner,
    ErrPortProtected,
    ErrPortNotFound,
    ErrPortPartialScan,
    ErrPortRateLimited,
    ErrPortBusyRetryable,
    ErrToolDisabled,
    ErrToolDriftBlocked,
    ErrKeychainUnavailable,
    ErrKeychainLocked,
    ErrRemoteProbeFailed,
}

/// Structured conflict detail returned on `ERR_CONFIG_CONFLICT` during sync or unwrap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictDetail {
    pub target_client: String,
    pub target_server_name: String,
    pub existing_kind: String, // "user_server" | "other_pulse_link"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_source_id: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<ConflictDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconcile_summary: Option<serde_json::Value>,
}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            supported_versions: None,
            conflict: None,
            reconcile_summary: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_conflict(mut self, conflict: ConflictDetail) -> Self {
        self.conflict = Some(conflict);
        self
    }

    pub fn with_reconcile_summary(mut self, summary: serde_json::Value) -> Self {
        self.reconcile_summary = Some(summary);
        self
    }
}
