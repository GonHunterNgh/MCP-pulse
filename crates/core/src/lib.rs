pub mod config;
pub mod fs_sync;
pub mod macos;
pub mod model;
pub mod paths;
pub mod policy;
pub mod storage;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HOME environment variable is unset or invalid")]
    MissingHome,
    #[error("unsafe directory ownership or symlink detected at {0}")]
    UnsafeDirectory(String),
    #[error("socket path exceeds 103-byte sun_path limit ({len} bytes): {path}")]
    SocketPathTooLong { path: String, len: usize },
    #[error("macOS syscall {op} failed: {detail}")]
    Syscall { op: &'static str, detail: String },
    #[error("config parse/validation error for {client}: {detail}")]
    ConfigParse { client: String, detail: String },
    #[error("config conflict: {detail}")]
    ConfigConflict { detail: String },
    #[error("server '{server}' not found in {client} config")]
    ServerNotFound { client: String, server: String },
    #[error("server '{server}' already exists in {client} config")]
    ServerAlreadyExists { client: String, server: String },
    #[error("unsupported operation for {client}: {detail}")]
    UnsupportedOperation { client: String, detail: String },
    #[error("CAS mismatch on target config {path}: expected {expected}, found {actual}")]
    CasMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("transaction already in progress: {0}")]
    TxInProgress(String),
    #[error("WAL needs manual review for tx {tx_id}: {detail}")]
    NeedsManualReview { tx_id: String, detail: String },
    #[error("WAL commit durability uncertain for tx {tx_id}: {detail}")]
    CommitDurabilityUncertain { tx_id: String, detail: String },
    #[error("database schema version {found} is newer than supported version {supported}")]
    SchemaVersionTooNew { found: u32, supported: u32 },
    #[error("database migration contended after retries: {0}")]
    MigrationContended(String),
    #[error("stash missing for ({client}, {server})")]
    StashMissing { client: String, server: String },
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("forbidden protected target: {0}")]
    ForbiddenProtectedTarget(String),
    #[error("UI confirmation nonce expired")]
    NonceExpired,
    #[error("invalid state: {0}")]
    InvalidState(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
