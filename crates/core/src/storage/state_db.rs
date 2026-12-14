use std::collections::HashSet;
use std::fmt;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

use crate::config::{ClientId, DisableStrategy};
use crate::fs_sync::atomic_write_0600;
use crate::model::classifier::classify_safety_class;
use crate::{CoreError, Result};

pub const IDEMPOTENCY_TTL_SECS: i64 = 24 * 3600;
pub const STATE_DB_SCHEMA_VERSION: u32 = 4;

static DB_BAK_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagPendingRecord {
    pub client: ClientId,
    pub server_name: String,
    pub edited_at_epoch_secs: i64,
    pub edited_at_abstime: u64,
    pub expires_at_epoch_secs: i64,
    pub first_armed_at_epoch_secs: i64,
    pub config_sha256: String,
}

#[derive(Clone)]
pub struct WrappedServerRecord {
    pub server_id: String,
    pub client: ClientId,
    pub config_source: String,
    pub server_name: String,
    pub original_raw_node: SecretString,
    pub original_command_json: String,
    pub original_args_json: String,
    pub original_env_json: SecretString,
    pub wrapped_node_sha256: String,
    pub config_version: u32,
    pub share_mode: String,
    pub idle_minutes: u32,
    pub call_timeout_secs: u32,
    pub wrapped_at: i64,
    pub wrapped_at_ms: i64,
    pub wrapped_config_version: u64,
    pub host_was_running_at_wrap: bool,
    pub host_main_pid_at_wrap: Option<u32>,
    pub host_main_start_abstime_at_wrap: Option<u64>,
    pub restart_banner_dismissed: bool,
    pub safety_class: String,
}

impl fmt::Debug for WrappedServerRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedServerRecord")
            .field("server_id", &self.server_id)
            .field("client", &self.client)
            .field("config_source", &self.config_source)
            .field("server_name", &self.server_name)
            .field("original_raw_node", &"[REDACTED]")
            .field("original_command_json", &self.original_command_json)
            .field("original_args_json", &"[REDACTED]")
            .field("original_env_json", &"[REDACTED]")
            .field("wrapped_node_sha256", &self.wrapped_node_sha256)
            .field("config_version", &self.config_version)
            .field("share_mode", &self.share_mode)
            .field("idle_minutes", &self.idle_minutes)
            .field("call_timeout_secs", &self.call_timeout_secs)
            .field("wrapped_at", &self.wrapped_at)
            .field("wrapped_at_ms", &self.wrapped_at_ms)
            .field("wrapped_config_version", &self.wrapped_config_version)
            .field("host_was_running_at_wrap", &self.host_was_running_at_wrap)
            .field("host_main_pid_at_wrap", &self.host_main_pid_at_wrap)
            .field(
                "host_main_start_abstime_at_wrap",
                &self.host_main_start_abstime_at_wrap,
            )
            .field("restart_banner_dismissed", &self.restart_banner_dismissed)
            .field("safety_class", &self.safety_class)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedLinkRecord {
    pub link_id: String,
    pub source_server_id: String,
    pub target_client: ClientId,
    pub target_server_name: String,
    pub injected_node_sha256: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerManifestRecord {
    pub server_id: String,
    pub protocol_version: String,
    pub config_fingerprint: String,
    pub capabilities_json: String,
    pub tools_json: String,
    pub prompts_json: String,
    pub resources_json: String,
    pub captured_at: i64,
}

pub struct StateDb {
    conn: Connection,
}

impl StateDb {
    pub fn open_readonly(path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
        Ok(Self { conn })
    }

    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let existed_non_empty = fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false);
        let mut conn = Connection::open(path)?;
        if path.exists() {
            fs::set_permissions(path, Permissions::from_mode(0o600))?;
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;

        let user_version: u32 = conn
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .map(|v| v.max(0) as u32)?;
        let has_wrapped_table: bool = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'wrapped_servers'",
                [],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);

        if existed_non_empty && has_wrapped_table && user_version < STATE_DB_SCHEMA_VERSION {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let pid = std::process::id();
            let file_name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("state.db");
            let mut bak_path =
                path.with_file_name(format!("{file_name}.v{user_version}.{ts}.{pid}.bak"));
            if bak_path.exists() {
                let ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                bak_path =
                    path.with_file_name(format!("{file_name}.v{user_version}.{ms}.{pid}.bak"));
                if bak_path.exists() {
                    let seq = DB_BAK_SEQ.fetch_add(1, Ordering::Relaxed);
                    bak_path = path.with_file_name(format!(
                        "{file_name}.v{user_version}.{ms}.{pid}.{seq}.bak"
                    ));
                }
            }
            let raw_bytes = fs::read(path)?;
            atomic_write_0600(&bak_path, &raw_bytes)?;
            apply_tm_exclusion_best_effort(&bak_path)?;

            let mut existing_cols = HashSet::new();
            {
                let mut stmt = conn.prepare("PRAGMA table_info(wrapped_servers)")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
                for col in rows {
                    existing_cols.insert(col?);
                }
            }

            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if user_version < 3 {
                let migrations_v3 = [
                    (
                        "wrapped_at_ms",
                        "ALTER TABLE wrapped_servers ADD COLUMN wrapped_at_ms INTEGER NOT NULL DEFAULT 0",
                    ),
                    (
                        "wrapped_config_version",
                        "ALTER TABLE wrapped_servers ADD COLUMN wrapped_config_version INTEGER NOT NULL DEFAULT 1",
                    ),
                    (
                        "host_was_running_at_wrap",
                        "ALTER TABLE wrapped_servers ADD COLUMN host_was_running_at_wrap INTEGER NOT NULL DEFAULT 0",
                    ),
                    (
                        "host_main_pid_at_wrap",
                        "ALTER TABLE wrapped_servers ADD COLUMN host_main_pid_at_wrap INTEGER",
                    ),
                    (
                        "host_main_start_abstime_at_wrap",
                        "ALTER TABLE wrapped_servers ADD COLUMN host_main_start_abstime_at_wrap INTEGER",
                    ),
                    (
                        "restart_banner_dismissed",
                        "ALTER TABLE wrapped_servers ADD COLUMN restart_banner_dismissed INTEGER NOT NULL DEFAULT 0",
                    ),
                ];
                for (col, ddl) in migrations_v3 {
                    if !existing_cols.contains(col) {
                        tx.execute_batch(ddl)?;
                        existing_cols.insert(col.to_string());
                    }
                }
                tx.execute_batch(
                    "UPDATE wrapped_servers
                     SET wrapped_at_ms = wrapped_at * 1000
                     WHERE wrapped_at_ms = 0 AND wrapped_at > 0;
                     UPDATE wrapped_servers
                     SET wrapped_config_version = config_version
                     WHERE wrapped_config_version = 1 AND config_version > 1;
                     UPDATE wrapped_servers
                     SET restart_banner_dismissed = 1
                     WHERE host_was_running_at_wrap = 0;",
                )?;
            }

            if user_version < 4 {
                if !existing_cols.contains("safety_class") {
                    tx.execute_batch(
                        "ALTER TABLE wrapped_servers ADD COLUMN safety_class TEXT NOT NULL DEFAULT 'stateless';",
                    )?;
                }

                let mut backfills: Vec<(String, &'static str)> = Vec::new();
                {
                    let mut stmt = tx.prepare(
                        "SELECT server_id, server_name, original_command_json, original_args_json, original_env_json
                         FROM wrapped_servers",
                    )?;
                    let rows = stmt.query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                        ))
                    })?;
                    for item in rows {
                        let (sid, sname, cmd_json, args_json, env_json) = item?;
                        let cmd = serde_json::from_str::<Option<String>>(&cmd_json)
                            .unwrap_or_else(|_| (!cmd_json.is_empty()).then_some(cmd_json.clone()));
                        let args =
                            serde_json::from_str::<Vec<String>>(&args_json).unwrap_or_default();
                        let env_keys: Vec<String> = serde_json::from_str::<
                            serde_json::Map<String, serde_json::Value>,
                        >(&env_json)
                        .map(|m| m.keys().cloned().collect())
                        .unwrap_or_default();
                        let sc = classify_safety_class(&sname, cmd.as_deref(), &args, &env_keys);
                        backfills.push((sid, sc.as_str()));
                    }
                }
                for (sid, sc_str) in backfills {
                    tx.execute(
                        "UPDATE wrapped_servers SET safety_class = ?1 WHERE server_id = ?2",
                        params![sc_str, sid],
                    )?;
                }

                tx.execute_batch(
                    "CREATE TABLE IF NOT EXISTS synced_links (
                         link_id TEXT PRIMARY KEY,
                         source_server_id TEXT NOT NULL,
                         target_client TEXT NOT NULL,
                         target_server_name TEXT NOT NULL,
                         injected_node_sha256 TEXT NOT NULL,
                         created_at INTEGER NOT NULL,
                         UNIQUE(source_server_id, target_client, target_server_name)
                     );
                     CREATE INDEX IF NOT EXISTS idx_synced_links_source
                         ON synced_links(source_server_id);
                     PRAGMA user_version = 4;",
                )?;
            }
            tx.commit()?;
        }

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS idempotency_cache (
                 key TEXT PRIMARY KEY,
                 response_json TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_idempotency_created_at
                 ON idempotency_cache(created_at);

             CREATE TABLE IF NOT EXISTS processed_tx_ids (
                 tx_id TEXT PRIMARY KEY,
                 audit_written_at INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS server_strategy_overrides (
                 client_id TEXT NOT NULL,
                 server_name TEXT NOT NULL,
                 strategy TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 updated_at INTEGER NOT NULL,
                 PRIMARY KEY (client_id, server_name)
             );

             CREATE TABLE IF NOT EXISTS flag_pending_verify (
                 client_id TEXT NOT NULL,
                 server_name TEXT NOT NULL,
                 edited_at_epoch_secs INTEGER NOT NULL,
                 edited_at_abstime INTEGER NOT NULL,
                 expires_at_epoch_secs INTEGER NOT NULL,
                 first_armed_at_epoch_secs INTEGER NOT NULL,
                 config_sha256 TEXT NOT NULL,
                 PRIMARY KEY (client_id, server_name)
             );

             CREATE TABLE IF NOT EXISTS wrapped_servers (
                 server_id TEXT PRIMARY KEY,
                 client_host TEXT NOT NULL,
                 config_source TEXT NOT NULL,
                 server_name TEXT NOT NULL,
                 original_raw_node TEXT NOT NULL,
                 original_command_json TEXT NOT NULL,
                 original_args_json TEXT NOT NULL,
                 original_env_json TEXT NOT NULL,
                 wrapped_node_sha256 TEXT NOT NULL,
                 config_version INTEGER NOT NULL DEFAULT 1,
                 share_mode TEXT NOT NULL DEFAULT 'isolate_per_cwd',
                 idle_minutes INTEGER NOT NULL DEFAULT 10,
                 call_timeout_secs INTEGER NOT NULL DEFAULT 120,
                 wrapped_at INTEGER NOT NULL,
                 wrapped_at_ms INTEGER NOT NULL DEFAULT 0,
                 wrapped_config_version INTEGER NOT NULL DEFAULT 1,
                 host_was_running_at_wrap INTEGER NOT NULL DEFAULT 0,
                 host_main_pid_at_wrap INTEGER,
                 host_main_start_abstime_at_wrap INTEGER,
                 restart_banner_dismissed INTEGER NOT NULL DEFAULT 0,
                 safety_class TEXT NOT NULL DEFAULT 'stateless'
             );
             CREATE UNIQUE INDEX IF NOT EXISTS idx_wrapped_servers_host_name
                 ON wrapped_servers(client_host, server_name);

             CREATE TABLE IF NOT EXISTS synced_links (
                 link_id TEXT PRIMARY KEY,
                 source_server_id TEXT NOT NULL,
                 target_client TEXT NOT NULL,
                 target_server_name TEXT NOT NULL,
                 injected_node_sha256 TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 UNIQUE(source_server_id, target_client, target_server_name)
             );
             CREATE INDEX IF NOT EXISTS idx_synced_links_source
                 ON synced_links(source_server_id);

             CREATE TABLE IF NOT EXISTS server_manifests (
                 server_id TEXT NOT NULL,
                 protocol_version TEXT NOT NULL,
                 config_fingerprint TEXT NOT NULL,
                 capabilities_json TEXT NOT NULL,
                 tools_json TEXT NOT NULL,
                 prompts_json TEXT NOT NULL,
                 resources_json TEXT NOT NULL,
                 captured_at INTEGER NOT NULL,
                 PRIMARY KEY(server_id, protocol_version)
             );
             CREATE INDEX IF NOT EXISTS idx_server_manifests_captured
                 ON server_manifests(server_id, captured_at DESC);
             PRAGMA user_version = 4;",
        )?;

        Ok(Self { conn })
    }

    pub fn get_idempotency(&self, key: &str, now_epoch_secs: i64) -> Result<Option<String>> {
        let min_created = now_epoch_secs.saturating_sub(IDEMPOTENCY_TTL_SECS);
        let row: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT response_json, created_at FROM idempotency_cache WHERE key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        match row {
            Some((json, created_at)) if created_at >= min_created => Ok(Some(json)),
            _ => Ok(None),
        }
    }

    pub fn put_idempotency(
        &self,
        key: &str,
        response_json: &str,
        now_epoch_secs: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO idempotency_cache (key, response_json, created_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET
                 response_json = excluded.response_json,
                 created_at = excluded.created_at",
            params![key, response_json, now_epoch_secs],
        )?;
        Ok(())
    }

    pub fn prune_expired_idempotency(&self, now_epoch_secs: i64) -> Result<usize> {
        let cutoff = now_epoch_secs.saturating_sub(IDEMPOTENCY_TTL_SECS);
        let count = self.conn.execute(
            "DELETE FROM idempotency_cache WHERE created_at < ?1",
            params![cutoff],
        )?;
        Ok(count)
    }

    pub fn is_tx_processed(&self, tx_id: &str) -> Result<bool> {
        let found: Option<String> = self
            .conn
            .query_row(
                "SELECT tx_id FROM processed_tx_ids WHERE tx_id = ?1",
                params![tx_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn mark_tx_processed(&self, tx_id: &str, now_epoch_secs: i64) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO processed_tx_ids (tx_id, audit_written_at) VALUES (?1, ?2)",
            params![tx_id, now_epoch_secs],
        )?;
        Ok(())
    }

    pub fn get_strategy_override(
        &self,
        client: ClientId,
        server_name: &str,
    ) -> Result<Option<DisableStrategy>> {
        let row: Option<String> = self
            .conn
            .query_row(
                "SELECT strategy FROM server_strategy_overrides
                 WHERE client_id = ?1 AND server_name = ?2",
                params![client.slug(), server_name],
                |r| r.get(0),
            )
            .optional()?;
        Ok(row.and_then(|s| DisableStrategy::from_str_name(&s)))
    }

    pub fn set_strategy_override(
        &self,
        client: ClientId,
        server_name: &str,
        strategy: DisableStrategy,
        reason: &str,
        now_epoch_secs: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO server_strategy_overrides
                 (client_id, server_name, strategy, reason, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(client_id, server_name) DO UPDATE SET
                 strategy = excluded.strategy,
                 reason = excluded.reason,
                 updated_at = excluded.updated_at",
            params![
                client.slug(),
                server_name,
                strategy.as_str(),
                reason,
                now_epoch_secs
            ],
        )?;
        Ok(())
    }

    pub fn clear_strategy_override(&self, client: ClientId, server_name: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM server_strategy_overrides WHERE client_id = ?1 AND server_name = ?2",
            params![client.slug(), server_name],
        )?;
        Ok(())
    }

    pub fn upsert_flag_pending(&self, rec: &FlagPendingRecord) -> Result<()> {
        let abstime_i64 = i64::try_from(rec.edited_at_abstime).map_err(|_| {
            CoreError::InvalidState("edited_at_abstime exceeds SQLite i64 range".into())
        })?;
        self.conn.execute(
            "INSERT INTO flag_pending_verify
                 (client_id, server_name, edited_at_epoch_secs, edited_at_abstime,
                  expires_at_epoch_secs, first_armed_at_epoch_secs, config_sha256)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(client_id, server_name) DO UPDATE SET
                 edited_at_epoch_secs = excluded.edited_at_epoch_secs,
                 edited_at_abstime = excluded.edited_at_abstime,
                 expires_at_epoch_secs = excluded.expires_at_epoch_secs,
                 first_armed_at_epoch_secs = excluded.first_armed_at_epoch_secs,
                 config_sha256 = excluded.config_sha256",
            params![
                rec.client.slug(),
                rec.server_name,
                rec.edited_at_epoch_secs,
                abstime_i64,
                rec.expires_at_epoch_secs,
                rec.first_armed_at_epoch_secs,
                rec.config_sha256,
            ],
        )?;
        Ok(())
    }

    pub fn get_flag_pending(
        &self,
        client: ClientId,
        server_name: &str,
    ) -> Result<Option<FlagPendingRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT client_id, server_name, edited_at_epoch_secs, edited_at_abstime,
                        expires_at_epoch_secs, first_armed_at_epoch_secs, config_sha256
                 FROM flag_pending_verify
                 WHERE client_id = ?1 AND server_name = ?2",
                params![client.slug(), server_name],
                row_to_flag_pending,
            )
            .optional()?;
        row.transpose()
    }

    pub fn list_flag_pending(&self) -> Result<Vec<FlagPendingRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT client_id, server_name, edited_at_epoch_secs, edited_at_abstime,
                    expires_at_epoch_secs, first_armed_at_epoch_secs, config_sha256
             FROM flag_pending_verify",
        )?;
        let rows = stmt.query_map([], row_to_flag_pending)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn delete_flag_pending(&self, client: ClientId, server_name: &str) -> Result<()> {
        self.conn.execute(
            "DELETE FROM flag_pending_verify WHERE client_id = ?1 AND server_name = ?2",
            params![client.slug(), server_name],
        )?;
        Ok(())
    }

    pub fn upsert_wrapped_server(&self, rec: &WrappedServerRecord) -> Result<()> {
        let safety_class = if rec.safety_class.trim().is_empty() {
            "stateless"
        } else {
            rec.safety_class.as_str()
        };
        self.conn.execute(
            "INSERT INTO wrapped_servers (
                 server_id, client_host, config_source, server_name,
                 original_raw_node, original_command_json, original_args_json, original_env_json,
                 wrapped_node_sha256, config_version, share_mode, idle_minutes,
                 call_timeout_secs, wrapped_at, wrapped_at_ms, wrapped_config_version,
                 host_was_running_at_wrap, host_main_pid_at_wrap, host_main_start_abstime_at_wrap,
                 restart_banner_dismissed, safety_class
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)
             ON CONFLICT(server_id) DO UPDATE SET
                 client_host = excluded.client_host,
                 config_source = excluded.config_source,
                 server_name = excluded.server_name,
                 original_raw_node = excluded.original_raw_node,
                 original_command_json = excluded.original_command_json,
                 original_args_json = excluded.original_args_json,
                 original_env_json = excluded.original_env_json,
                 wrapped_node_sha256 = excluded.wrapped_node_sha256,
                 config_version = excluded.config_version,
                 share_mode = excluded.share_mode,
                 idle_minutes = excluded.idle_minutes,
                 call_timeout_secs = excluded.call_timeout_secs,
                 wrapped_at = excluded.wrapped_at,
                 wrapped_at_ms = excluded.wrapped_at_ms,
                 wrapped_config_version = excluded.wrapped_config_version,
                 host_was_running_at_wrap = excluded.host_was_running_at_wrap,
                 host_main_pid_at_wrap = excluded.host_main_pid_at_wrap,
                 host_main_start_abstime_at_wrap = excluded.host_main_start_abstime_at_wrap,
                 restart_banner_dismissed = excluded.restart_banner_dismissed,
                 safety_class = excluded.safety_class",
            params![
                rec.server_id,
                rec.client.slug(),
                rec.config_source,
                rec.server_name,
                rec.original_raw_node.expose_secret(),
                rec.original_command_json,
                rec.original_args_json,
                rec.original_env_json.expose_secret(),
                rec.wrapped_node_sha256,
                rec.config_version as i64,
                rec.share_mode,
                rec.idle_minutes as i64,
                rec.call_timeout_secs as i64,
                rec.wrapped_at,
                rec.wrapped_at_ms,
                rec.wrapped_config_version as i64,
                if rec.host_was_running_at_wrap { 1i64 } else { 0i64 },
                rec.host_main_pid_at_wrap.map(|p| p as i64),
                rec.host_main_start_abstime_at_wrap.map(|s| s as i64),
                if rec.restart_banner_dismissed { 1i64 } else { 0i64 },
                safety_class,
            ],
        )?;
        Ok(())
    }

    pub fn get_wrapped_server(&self, server_id: &str) -> Result<Option<WrappedServerRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT server_id, client_host, config_source, server_name,
                        original_raw_node, original_command_json, original_args_json, original_env_json,
                        wrapped_node_sha256, config_version, share_mode, idle_minutes,
                        call_timeout_secs, wrapped_at, wrapped_at_ms, wrapped_config_version,
                        host_was_running_at_wrap, host_main_pid_at_wrap, host_main_start_abstime_at_wrap,
                        restart_banner_dismissed, safety_class
                 FROM wrapped_servers
                 WHERE server_id = ?1",
                params![server_id],
                row_to_wrapped_server,
            )
            .optional()?;
        row.transpose()
    }

    pub fn get_wrapped_server_by_client_server(
        &self,
        client: ClientId,
        server_name: &str,
    ) -> Result<Option<WrappedServerRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT server_id, client_host, config_source, server_name,
                        original_raw_node, original_command_json, original_args_json, original_env_json,
                        wrapped_node_sha256, config_version, share_mode, idle_minutes,
                        call_timeout_secs, wrapped_at, wrapped_at_ms, wrapped_config_version,
                        host_was_running_at_wrap, host_main_pid_at_wrap, host_main_start_abstime_at_wrap,
                        restart_banner_dismissed, safety_class
                 FROM wrapped_servers
                 WHERE client_host = ?1 AND server_name = ?2",
                params![client.slug(), server_name],
                row_to_wrapped_server,
            )
            .optional()?;
        row.transpose()
    }

    pub fn list_wrapped_servers(&self) -> Result<Vec<WrappedServerRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT server_id, client_host, config_source, server_name,
                    original_raw_node, original_command_json, original_args_json, original_env_json,
                    wrapped_node_sha256, config_version, share_mode, idle_minutes,
                    call_timeout_secs, wrapped_at, wrapped_at_ms, wrapped_config_version,
                    host_was_running_at_wrap, host_main_pid_at_wrap, host_main_start_abstime_at_wrap,
                    restart_banner_dismissed, safety_class
             FROM wrapped_servers
             ORDER BY wrapped_at ASC, server_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_wrapped_server)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn update_wrap_host_tracking(
        &self,
        server_id: &str,
        wrapped_at_ms: i64,
        wrapped_config_version: u64,
        host_was_running: bool,
        host_main_pid: Option<u32>,
        host_main_start_abstime: Option<u64>,
    ) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers
             SET wrapped_at_ms = ?2,
                 wrapped_config_version = ?3,
                 host_was_running_at_wrap = ?4,
                 host_main_pid_at_wrap = ?5,
                 host_main_start_abstime_at_wrap = ?6,
                 restart_banner_dismissed = 0
             WHERE server_id = ?1",
            params![
                server_id,
                wrapped_at_ms,
                wrapped_config_version as i64,
                if host_was_running { 1i64 } else { 0i64 },
                host_main_pid.map(|p| p as i64),
                host_main_start_abstime.map(|s| s as i64),
            ],
        )?;
        Ok(count > 0)
    }

    pub fn dismiss_restart_banner_for_client(&self, client: ClientId) -> Result<usize> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers SET restart_banner_dismissed = 1 WHERE client_host = ?1",
            params![client.slug()],
        )?;
        Ok(count)
    }

    pub fn clear_restart_required_for_server(&self, server_id: &str) -> Result<bool> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers
             SET host_was_running_at_wrap = 0,
                 host_main_pid_at_wrap = NULL,
                 host_main_start_abstime_at_wrap = NULL,
                 restart_banner_dismissed = 1
             WHERE server_id = ?1",
            params![server_id],
        )?;
        Ok(count > 0)
    }

    pub fn clear_restart_required_for_client(&self, client: ClientId) -> Result<usize> {
        let count = self.conn.execute(
            "UPDATE wrapped_servers
             SET host_was_running_at_wrap = 0,
                 host_main_pid_at_wrap = NULL,
                 host_main_start_abstime_at_wrap = NULL,
                 restart_banner_dismissed = 1
             WHERE client_host = ?1",
            params![client.slug()],
        )?;
        Ok(count)
    }

    pub fn delete_wrapped_server(&self, server_id: &str) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM wrapped_servers WHERE server_id = ?1",
            params![server_id],
        )?;
        Ok(count > 0)
    }

    /// Updates `idle_minutes` and increments `config_version` on every wrapped server
    /// so the broker picks up the new Lazy Proxy idle slider value immediately.
    pub fn update_all_wrapped_idle_minutes(&self, idle_minutes: u32) -> Result<Vec<(String, u64)>> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE wrapped_servers
             SET idle_minutes = ?1, config_version = config_version + 1",
            params![idle_minutes as i64],
        )?;
        let mut updated = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT server_id, config_version FROM wrapped_servers ORDER BY server_id ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                let id: String = row.get(0)?;
                let ver: i64 = row.get(1)?;
                Ok((id, ver.max(1) as u64))
            })?;
            for item in rows {
                updated.push(item?);
            }
        }
        tx.commit()?;
        Ok(updated)
    }

    /// Upserts a captured server manifest and enforces M3 LRU eviction keeping
    /// at most the 2 latest `protocol_version` rows per `server_id`.
    pub fn upsert_manifest(&self, rec: &ServerManifestRecord) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO server_manifests (
                 server_id, protocol_version, config_fingerprint,
                 capabilities_json, tools_json, prompts_json, resources_json, captured_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.server_id,
                rec.protocol_version,
                rec.config_fingerprint,
                rec.capabilities_json,
                rec.tools_json,
                rec.prompts_json,
                rec.resources_json,
                rec.captured_at,
            ],
        )?;
        tx.execute(
            "DELETE FROM server_manifests
             WHERE server_id = ?1
               AND protocol_version NOT IN (
                   SELECT protocol_version FROM server_manifests
                   WHERE server_id = ?1
                   ORDER BY captured_at DESC, rowid DESC
                   LIMIT 2
               )",
            params![rec.server_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_manifest(
        &self,
        server_id: &str,
        protocol_version: Option<&str>,
    ) -> Result<Option<ServerManifestRecord>> {
        if let Some(pv) = protocol_version {
            let row = self
                .conn
                .query_row(
                    "SELECT server_id, protocol_version, config_fingerprint,
                            capabilities_json, tools_json, prompts_json, resources_json, captured_at
                     FROM server_manifests
                     WHERE server_id = ?1 AND protocol_version = ?2",
                    params![server_id, pv],
                    row_to_server_manifest,
                )
                .optional()?;
            Ok(row)
        } else {
            let row = self
                .conn
                .query_row(
                    "SELECT server_id, protocol_version, config_fingerprint,
                            capabilities_json, tools_json, prompts_json, resources_json, captured_at
                     FROM server_manifests
                     WHERE server_id = ?1
                     ORDER BY captured_at DESC, rowid DESC
                     LIMIT 1",
                    params![server_id],
                    row_to_server_manifest,
                )
                .optional()?;
            Ok(row)
        }
    }

    pub fn list_manifests(&self, server_id: &str) -> Result<Vec<ServerManifestRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT server_id, protocol_version, config_fingerprint,
                    capabilities_json, tools_json, prompts_json, resources_json, captured_at
             FROM server_manifests
             WHERE server_id = ?1
             ORDER BY captured_at DESC, rowid DESC",
        )?;
        let rows = stmt.query_map(params![server_id], row_to_server_manifest)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn delete_manifests_for_server(&self, server_id: &str) -> Result<usize> {
        let count = self.conn.execute(
            "DELETE FROM server_manifests WHERE server_id = ?1",
            params![server_id],
        )?;
        Ok(count)
    }

    pub fn insert_synced_link(&self, rec: &SyncedLinkRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO synced_links (
                 link_id, source_server_id, target_client, target_server_name,
                 injected_node_sha256, created_at
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rec.link_id,
                rec.source_server_id,
                rec.target_client.slug(),
                rec.target_server_name,
                rec.injected_node_sha256,
                rec.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn delete_synced_link(
        &self,
        source_server_id: &str,
        target_client: ClientId,
        target_server_name: &str,
    ) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM synced_links
             WHERE source_server_id = ?1 AND target_client = ?2 AND target_server_name = ?3",
            params![source_server_id, target_client.slug(), target_server_name],
        )?;
        Ok(count > 0)
    }

    pub fn delete_synced_link_by_id(&self, link_id: &str) -> Result<bool> {
        let count = self.conn.execute(
            "DELETE FROM synced_links WHERE link_id = ?1",
            params![link_id],
        )?;
        Ok(count > 0)
    }

    pub fn delete_synced_links_for_source(&self, source_server_id: &str) -> Result<usize> {
        let count = self.conn.execute(
            "DELETE FROM synced_links WHERE source_server_id = ?1",
            params![source_server_id],
        )?;
        Ok(count)
    }

    pub fn list_synced_links(&self) -> Result<Vec<SyncedLinkRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT link_id, source_server_id, target_client, target_server_name,
                    injected_node_sha256, created_at
             FROM synced_links
             ORDER BY created_at ASC, link_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_synced_link)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn list_synced_links_for_source(
        &self,
        source_server_id: &str,
    ) -> Result<Vec<SyncedLinkRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT link_id, source_server_id, target_client, target_server_name,
                    injected_node_sha256, created_at
             FROM synced_links
             WHERE source_server_id = ?1
             ORDER BY created_at ASC, link_id ASC",
        )?;
        let rows = stmt.query_map(params![source_server_id], row_to_synced_link)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item??);
        }
        Ok(out)
    }

    pub fn find_synced_link_at_target(
        &self,
        target_client: ClientId,
        target_server_name: &str,
    ) -> Result<Option<SyncedLinkRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT link_id, source_server_id, target_client, target_server_name,
                        injected_node_sha256, created_at
                 FROM synced_links
                 WHERE target_client = ?1 AND target_server_name = ?2
                 ORDER BY created_at DESC, rowid DESC
                 LIMIT 1",
                params![target_client.slug(), target_server_name],
                row_to_synced_link,
            )
            .optional()?;
        row.transpose()
    }
}

fn apply_tm_exclusion_best_effort(path: &Path) -> Result<()> {
    if let Err(err) = crate::paths::apply_tm_exclusion(path) {
        let unsupported = matches!(
            &err,
            CoreError::Io(ioe)
                if matches!(ioe.raw_os_error(), Some(libc::ENOTSUP) | Some(libc::EOPNOTSUPP))
        );
        if !unsupported {
            return Err(err);
        }
    }
    Ok(())
}

fn row_to_wrapped_server(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<WrappedServerRecord>> {
    let server_id: String = row.get(0)?;
    let client_slug: String = row.get(1)?;
    let config_source: String = row.get(2)?;
    let server_name: String = row.get(3)?;
    let original_raw_node: String = row.get(4)?;
    let original_command_json: String = row.get(5)?;
    let original_args_json: String = row.get(6)?;
    let original_env_json: String = row.get(7)?;
    let wrapped_node_sha256: String = row.get(8)?;
    let config_version: i64 = row.get(9)?;
    let share_mode: String = row.get(10)?;
    let idle_minutes: i64 = row.get(11)?;
    let call_timeout_secs: i64 = row.get(12)?;
    let wrapped_at: i64 = row.get(13)?;
    let wrapped_at_ms: i64 = row.get(14)?;
    let wrapped_config_version: i64 = row.get(15)?;
    let host_was_running_at_wrap: i64 = row.get(16)?;
    let host_main_pid_at_wrap: Option<i64> = row.get(17)?;
    let host_main_start_abstime_at_wrap: Option<i64> = row.get(18)?;
    let restart_banner_dismissed: i64 = row.get(19)?;
    let safety_class: String = row.get(20)?;

    let Some(client) = ClientId::from_slug(&client_slug) else {
        return Ok(Err(CoreError::InvalidState(format!(
            "unknown client_host '{client_slug}' in wrapped_servers"
        ))));
    };

    Ok(Ok(WrappedServerRecord {
        server_id,
        client,
        config_source,
        server_name,
        original_raw_node: SecretString::from(original_raw_node),
        original_command_json,
        original_args_json,
        original_env_json: SecretString::from(original_env_json),
        wrapped_node_sha256,
        config_version: config_version.max(0) as u32,
        share_mode,
        idle_minutes: idle_minutes.max(0) as u32,
        call_timeout_secs: call_timeout_secs.max(0) as u32,
        wrapped_at,
        wrapped_at_ms,
        wrapped_config_version: wrapped_config_version.max(1) as u64,
        host_was_running_at_wrap: host_was_running_at_wrap != 0,
        host_main_pid_at_wrap: host_main_pid_at_wrap.and_then(|v| u32::try_from(v).ok()),
        host_main_start_abstime_at_wrap: host_main_start_abstime_at_wrap
            .and_then(|v| u64::try_from(v).ok()),
        restart_banner_dismissed: restart_banner_dismissed != 0,
        safety_class,
    }))
}

fn row_to_synced_link(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<SyncedLinkRecord>> {
    let link_id: String = row.get(0)?;
    let source_server_id: String = row.get(1)?;
    let client_slug: String = row.get(2)?;
    let target_server_name: String = row.get(3)?;
    let injected_node_sha256: String = row.get(4)?;
    let created_at: i64 = row.get(5)?;

    let Some(target_client) = ClientId::from_slug(&client_slug) else {
        return Ok(Err(CoreError::InvalidState(format!(
            "unknown target_client '{client_slug}' in synced_links"
        ))));
    };

    Ok(Ok(SyncedLinkRecord {
        link_id,
        source_server_id,
        target_client,
        target_server_name,
        injected_node_sha256,
        created_at,
    }))
}

fn row_to_server_manifest(row: &rusqlite::Row<'_>) -> rusqlite::Result<ServerManifestRecord> {
    Ok(ServerManifestRecord {
        server_id: row.get(0)?,
        protocol_version: row.get(1)?,
        config_fingerprint: row.get(2)?,
        capabilities_json: row.get(3)?,
        tools_json: row.get(4)?,
        prompts_json: row.get(5)?,
        resources_json: row.get(6)?,
        captured_at: row.get(7)?,
    })
}

fn row_to_flag_pending(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<FlagPendingRecord>> {
    let client_slug: String = row.get(0)?;
    let server_name: String = row.get(1)?;
    let edited_at_epoch_secs: i64 = row.get(2)?;
    let abstime_i64: i64 = row.get(3)?;
    let expires_at_epoch_secs: i64 = row.get(4)?;
    let first_armed_at_epoch_secs: i64 = row.get(5)?;
    let config_sha256: String = row.get(6)?;

    let Some(client) = ClientId::from_slug(&client_slug) else {
        return Ok(Err(CoreError::InvalidState(format!(
            "unknown client_id '{client_slug}' in flag_pending_verify"
        ))));
    };
    Ok(Ok(FlagPendingRecord {
        client,
        server_name,
        edited_at_epoch_secs,
        edited_at_abstime: abstime_i64.max(0) as u64,
        expires_at_epoch_secs,
        first_armed_at_epoch_secs,
        config_sha256,
    }))
}
