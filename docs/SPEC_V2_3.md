# MCP Pulse v2.3.0 — Engineering Specification (`SPEC_V2_3.md`)

> **Status:** `UNANIMOUS_CONSENSUS ✅` (Antigravity Lead Architect ↔ Muse AI #2 Red Team, 10 rounds verbatim sign-off) -> Ready for User Gate 1 Approval.
> **Target Platform:** macOS ARM64 (Apple Silicon, macOS 14+).
> **Base Commit:** `main` @ `29d088e` (`v2.2.0`).

---

## 1. Product Verdict & Scope Boundary

### 1.1 Honest Baseline (`v2.2.0`)
Forensic audit of `v2.2.0` (live macOS runtime + full Rust & SwiftUI code read) revealed **32 bugs + 1 CI gate = 33 tracked items**:
- **5 Gate 0 Criticals (`G0-C1..C5`)**, **8 Gate 0 Highs (`G0-H1..H8`)**, **1 CI Gate (`G0-CI`)**
- **19 Verified Forensic v2.2 Bugs (`F-01..F-19`)** across discovery/correlation, `launchd` `PATH`, Auto-Idle (`foreground_state_unknown` + 450-sample 15m cap), Broker protocol/wake/cache, CLI parity, and SwiftUI dead buttons/state desync.

### 1.2 In-Scope for `v2.3.0`
1. **Gate 0 Security & Integrity Closure** (blocks ALL v2.3 feature merges into `main` and ALL `v2.3.*` tags/releases).
2. **Reliable LaunchAgent `PATH` & Executable Resolution** (live `PATH` injection into broker & upstream so `npx`/`uvx`/`node`/`python3` never fail with ENOENT under `launchd`).
3. **3-Layer Identity & Scored Correlation** (eliminates `unmanaged` double cards and blind duplicate detection).
4. **SQLite v5 Atomic Migration + Orthogonal 4-Axis State** (`enabled ⊥ wrapped ⊥ running ⊥ restart_state`).
5. **Daemon-Owned Idle Engine** (works 24/7 when GUI closed, full `5..=120` min range, sleep-wake grace).
6. **Broker Protocol & Cache Correctness** (strict `LAZY_ONLY_NO_SHARE` isolation, canonical HMAC cache, singleflight wake without killing warming upstream).
7. **Auto-Wrap Safe Mode + Review Queue + Pause 24h** (opt-in per client, allowlist-only auto-wrap into `LAZY_ONLY_NO_SHARE`, 1-click Review Queue for interpreters/runners/env/browser/stateful, self-write suppression, circuit breaker).
8. **CLI Parity + Capability-Driven SwiftUI Overhaul** (fixes every broken button, Menu Bar parity, Onboarding wrap flow, 100% EN/VI localization).

### 1.3 Explicitly Deferred (YAGNI)
- Wrapping Hermes YAML (`~/.hermes/config.yaml` remains safe toggle-only until a comment-preserving YAML round-trip parser + golden fixtures exist).
- Auto-wrapping project-scoped configs (`~/.claude.json -> projects[...].mcpServers`, `.mcp.json`, `.vscode/mcp.json`: read-only discovery in v2.3.0).
- Remote HTTP/SSE/StreamableHTTP proxying, automatic cross-app sharing (`auto_wrap != auto_share`), auto-restarting/killing AI host apps, new locales beyond EN/VI.

---

## 2. Threat Model & Gate 0 Security Invariants

### 2.1 Honest Threat Model (`adhoc-oss` vs `release-codesign`)
- **Ad-Hoc OSS Build (default public GitHub build, `signing_mode = "adhoc-oss"`):** Explicitly documented in `SECURITY.md` as a **same-UID local tool** (`same-UID trust`). Peer checks and `0600` files provide defense-in-depth and accidental-overwrite safety, **NOT** a cryptographic security boundary against another malicious process running as the same macOS UID.
- **Signed Release Build (`--features release-codesign`, Apple Developer ID):**
  - `build.rs` emits `cargo:rerun-if-env-changed=MCPPULSE_APPLE_TEAM_ID` and fails compilation if `release-codesign` is enabled without a valid 10-char alphanumeric `MCPPULSE_APPLE_TEAM_ID`.
  - **`strict_peer_auth` Semantics:** Under `--features release-codesign`, `strict_peer_auth` is a **compile-time constant `true`** (cannot be disabled at runtime!). Under `adhoc-oss`, `strict_peer_auth` defaults to `true` in production binaries (`false` ONLY inside `#[cfg(test)]`).
  - Designated Requirement pinned per role `<role> ∈ {app, cli, daemon, broker}`:
    `identifier "dev.mcppulse.<role>" and anchor apple generic and certificate leaf[subject.OU] = "<TEAM_ID>"`
  - **Runtime Self-Check:** Daemon/Broker compiled with `release-codesign` verify their own code signature on startup; fail-closed if ad-hoc or wrong Team ID.
  - **Post-Sign Release Gate (`scripts/package-release.sh --signed` — runs in signed release workflow with Apple Developer ID/notary secrets; standard OSS PR CI runs ad-hoc packaging + compile-gate test with zero skipped required jobs):** Strictly **AFTER** the final codesign + notarization/stapling step, verify EVERY binary:
    1. `codesign --verify --strict --deep -R '<exact DR>'`
    2. `codesign -dvv` exact `TeamIdentifier=<TEAM_ID>` and hardened runtime (`flags=0x10000(runtime)`)
    3. `codesign -d --entitlements` allowlist check forbidding `com.apple.security.get-task-allow`, `com.apple.security.cs.disable-library-validation`, `com.apple.security.cs.allow-unsigned-executable-memory`
    4. Execute `<bin> --build-info` asserting `signing_mode == "release-codesign"` and `embedded_team_id == $MCPPULSE_APPLE_TEAM_ID`
    5. `spctl --assess` on signed `.app`, then compute SHA-256 of the final signed/notarized `.zip`.
  - **Residual Same-UID File Trust:** Even in signed mode, files inside user-writable directories (`~/.local/share/mcp-pulse/`) remain writable by same-UID processes; `O_EXCL` pinned backups defend against accidental overwrite and non-same-UID symlink races.

### 2.2 Bidirectional Peer Authentication Matrix
Socket directory `~/.local/share/mcp-pulse/` is validated before every bind/connect: `lstat` non-symlink, owned by `geteuid()`, mode `0700` (`mode & 0o077 == 0`). Every accepted connection binds verified `audit_token_t` (`pid + pidversion`) to the live connection object for its entire lifetime. Every `(st_dev, st_ino)` check below explicitly verifies the inode of the **peer executable binary** resolved via `audit_token_t -> pid -> proc_pidpath` + `lstat` (NOT the socket file inode):

| Socket | Server Verifies Client | Client Verifies Server |
|---|---|---|
| `pulse.sock` | `euid`, `audit_token_t` (`dev.mcppulse.app` -> `Ui`, `dev.mcppulse.cli` -> `Cli`; DR in signed mode; reject `InvalidSignature`/`IdentifierMismatch`/`UnsignedOrError` when `strict_peer_auth == true`) | UI (`SocketClient.swift`) & CLI verify `euid`, `audit_token_t` (`dev.mcppulse.daemon` DR in signed mode), peer executable non-symlink `(st_dev, st_ino)` match against installed `mcp-pulsed` |
| `broker.sock` | `euid`, `audit_token_t` (`dev.mcppulse.cli` DR in signed mode), peer executable non-symlink `(st_dev, st_ino)`, `KERN_PROCARGS2` argv, nearest-host ancestry | Stub verifies `euid`, `audit_token_t` (`dev.mcppulse.broker` DR in signed mode), peer executable non-symlink `(st_dev, st_ino)` of installed `mcp-pulse-broker` BEFORE sending `BrokerHello` |
| `broker-ctl.sock` | Daemon verifies `euid`, `LOCAL_PEERPID == supervised_broker_pid`, `ri_proc_start_abstime`, `dev.mcppulse.broker` DR, mutual HMAC `ctl_token` | Broker verifies `euid`, `LOCAL_PEERPID == expected_daemon_pid`, `ri_proc_start_abstime == expected_daemon_start_abstime`, `dev.mcppulse.daemon` DR, mutual HMAC `ctl_token` |

### 2.3 Central Clean Spawn Wrapper & FD Hygiene (`X1`)
- **Single Spawn Mechanism (`crates/core/src/macos/spawn.rs::spawn_clean`):**
  - ALL child spawns (broker, upstream MCP servers, interactive shell probe) MUST go through `spawn_clean(spec, keep_fd_map)`. A CI grep/clippy test forbids raw `std::process::Command::new` / `tokio::process::Command::new` outside `spawn_clean` (excluding `#[cfg(test)]`).
  - Guarded by global `SPAWN_LOCK: Mutex<()>` plus audit invariant that ALL internal daemon/broker FDs are created `O_CLOEXEC`/`SOCK_CLOEXEC`/`FD_CLOEXEC`.
  - **Exact Target-FD Remapping (`keep_fd_map: &[(RawFd, RawFd)]` where every `target_fd >= 3`):**
    1. In parent (before `fork`), if any `src_fd` collides with a `target_fd` of another pair, duplicate it out of the way via `fcntl(src_fd, F_DUPFD_CLOEXEC, max_target + 1)`.
    2. Parent computes sweep upper bound ONCE via `sysctlbyname("kern.maxfilesperproc")` (NEVER capped down to lowered `RLIMIT_NOFILE.rlim_cur` and NEVER calls `getdtablesize()` inside `pre_exec`!).
    3. Inside `pre_exec` (100% async-signal-safe, zero heap allocation):
       - For each `(src_fd, target_fd)` in `keep_fd_map`: if `src_fd != target_fd`, call `libc::dup2(src_fd, target_fd)` (atomically places FD at exact `target_fd` even if `target_fd` was occupied in parent, and clears `FD_CLOEXEC` on `target_fd`!); if `src_fd == target_fd`, call `libc::fcntl(target_fd, libc::F_SETFD, 0)`.
       - For `fd` in `3..max_fd`: if `fd ∉ target_fds`, call **`libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC)`** (NEVER `libc::close(fd)`, preserving Rust `std::process::Command`'s internal `exec`-error pipe!).
       - If `spec.new_process_group == true`, call **`libc::setpgid(0, 0)`** and abort `pre_exec` with `Err(last_os_error)` if it fails (guaranteeing `kill(-pgid, ...)` NEVER kills broker!).
- **Explicit Child Stdio, Keep-FD, PGID & `PATH` Policy:**
  | Child Class | `stdin` | `stdout` | `stderr` | `keep_fd_map` | `new_process_group` | `PATH` Injection |
  |---|---|---|---|---|---|---|
  | `mcp-pulse-broker` | `/dev/null` | pipe -> supervisor | pipe -> supervisor | `[(ctl_read_fd, 3)]` | `true` (`setpgid(0,0)`) | Live `user_path_snapshot` |
  | Upstream MCP server | pipe -> broker | pipe -> broker | pipe -> broker | `[]` | `true` (`setpgid(0,0)`) | Live `user_path_snapshot` (merged unless server env explicitly approved) |
  | Shell PATH probe | `/dev/null` | `/dev/null` | `/dev/null` | `[(path_write_fd, 3)]` | `true` (`setpgid(0,0)`) | Clean allowlist env (`HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM=dumb`) |
- Broker reads 32-byte `ctl_token` ONCE from FD `3` at boot and immediately calls `libc::close(3)` before binding sockets or spawning children.

### 2.4 Lockfile & Kill-Switch Linearization (`G0-C3`, `G0-C4`, `T1`)
- **`daemon.lock` (`startup.rs`):** Open with `O_CREAT | O_NOFOLLOW | O_CLOEXEC` (`0600`), verify `S_ISREG`, acquire `flock(LOCK_EX | LOCK_NB)`, then verify `fstat(fd).(st_dev, st_ino) == lstat(path).(st_dev, st_ino)` (retry once on inode race, else fail). Stale socket unlink occurs ONLY while holding `daemon.lock` after `connect()` returns `ECONNREFUSED`/`ENOTSOCK`.
- **Kill-Switch (`disable-v2`):**
  1. Internal creation of `disable-v2` acquires the WAL exclusive lock.
  2. `wrap_server_at` & `sync_server_to_clients` check `disable_v2_path.exists()` pre-rename AND post-rename (before DB commit). If present post-rename -> entry-level CAS rollback (verifying live hash == `sha256_after`; if externally modified -> `NeedsManualReview`, NEVER overwrite user edit!).
  3. Post-commit reconciliation: Broker checks `disable_v2_path.exists()` on EVERY `StubConnected` and `tools/call` (refusing with `ERR_KILL_SWITCH_ACTIVE`); Daemon watcher / startup reconciler executes controlled `UnwrapAll`.
  4. Multi-client sync runs per-target WAL records; failure/kill-switch at target `k` performs entry-level CAS rollback on targets `1..k-1` (reporting any externally-edited target as `NeedsManualReview` in `partial_rollback_failures`).

### 2.5 Gate 0 Release & Branch Contract (`W8`, `X6`)
- **M0 Fresh-Eyes Sweep (`docs/GATE0_DISPOSITION_V2_3.md`):** Before ANY v2.3 feature merges into `main`, run a fresh-eyes read-only audit on exact `main` SHA (`29d088e`) covering Rust + Swift + `scripts/` + `.github/workflows/ci.yml`. Severity bar: `Critical`/`High` block merge; `Medium`/`Low` documented. Every finding gets 1 individual row (`ID | Location | Severity | Disposition | Commit SHA | Named Test | CI Run URL | Independent Sign-Off`, zero grouping; implementer never downgrades/closes own finding; independent verbatim re-audit on pushed diff).
- **Exact Tracked Item Arithmetic:** `5 Critical (G0-C1..C5) + 8 High (G0-H1..H8) + 1 CI Gate (G0-CI) + 19 Forensic Bugs (F-01..F-19) = 33 tracked items` (32 bugs + 1 CI gate), plus any additional findings discovered during M0 sweep.
- **Branch & Pre-Merge CI Gate:** `develop` is unreleasable staging. Gate 0 blocks ALL v2.3 feature merges into `main` AND ALL `v2.3.*` tags/releases. After P6 independent review and all fixes land on `develop`, PR / squash-result CI runs on macOS ARM64 (`uname -m == arm64` asserted!), executes real Rust + Swift tests + ad-hoc `package-release.sh` + `gitleaks`, uploads JUnit/test-list artifact proving real execution, zero `continue-on-error`, zero skipped required jobs. Only AFTER squash-result CI is GREEN does `main` advance and `git tag v2.3.0` get created.

---

## 3. SQLite v5 Schema, Migration & Backup Invariants (`X2`)

### 3.1 Three-Connection Deadlock-Free Online Backup & Migration
1. Hold exclusive `daemon.lock`.
2. Open **Connection A** (`state.db`); read `pre_version = PRAGMA user_version`.
   - **`pre_version > 5`:** Write atomic `0600` `daemon-startup-error.json` (`{ "schema": 1, "code": "SCHEMA_VERSION_TOO_NEW", "db_version": pre_version, "daemon_version": "2.3.0" }`) and exit `0` (LaunchAgent `KeepAlive = { SuccessfulExit = false }`, `ThrottleInterval = 30` -> zero crash loop!).
   - **`pre_version == 5` (Normal Startup Fast Path):** Verify v5 structural schema fingerprint + `PRAGMA quick_check == "ok"` -> skip backup & migration -> proceed immediately! (Mismatch -> fail-closed `NeedsManualReview`, exit `0`.)
   - **`pre_version == 0` AND `0` user tables:** Initialize fresh v5 schema directly inside a single `BEGIN IMMEDIATE` tx (`PRAGMA user_version = 5`, `PRAGMA foreign_key_check`, `PRAGMA integrity_check` before `COMMIT`).
   - **`pre_version ∈ 0..4` (Non-Empty DB):** Compute **Structural Schema Fingerprint** from sorted `PRAGMA table_info`, `PRAGMA index_list`/`index_info`, `PRAGMA foreign_key_list` (NOT `sqlite_master.sql` text!) and match against exact historical v1..v4 fingerprints. No match -> fail-closed `NeedsManualReview` (`daemon-startup-error.json`, exit `0`).
3. Before `BEGIN` on Connection A: set `PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = ON;`.
4. Execute **`BEGIN IMMEDIATE`** on **Connection A** (acquires real SQLite RESERVED write lock blocking external writers, without writing yet!).
5. Open **Connection B** (`SQLITE_OPEN_READ_ONLY`) to `state.db` and **Connection C** to `O_CREAT | O_EXCL | O_NOFOLLOW` `0600` `state.db.pre-v5.<ts>.<pid>.pinned.bak`.
6. Run bounded `rusqlite::backup::Backup::new(&conn_b, &mut conn_c)` loop: 100 pages/step, **10s wall deadline**, max **20** `SQLITE_BUSY`/`SQLITE_LOCKED` retries (NEVER unbounded `run_to_completion`!). Close B & C, `fsync` backup file + parent dir.
7. Open backup read-only and assert ALL 4:
   - `PRAGMA integrity_check == "ok"`,
   - `backup.user_version == pre_version`,
   - Structural schema fingerprint matches Connection A,
   - **Canonical Logical-Content SHA-256** matches Connection A: domain `"mcpp.v5.dbhash\0"` -> sorted `(table_name, sorted_col_names)` -> for each table: `u32be(len(name)) || name || u32be(n_cols) || [u32be(len(col)) || col]` -> rows sorted by explicit PK columns (`ORDER BY pk1, pk2...`, or `ORDER BY _rowid_` for non-PK tables, or canonical row-byte sort for `WITHOUT ROWID`), each row prefixed `0xAA` and each cell encoded (`0x00` NULL, `0x01||i64be`, `0x02||f64be(-0.0->+0.0)`, `0x03||u32be||utf8`, `0x04||u32be||bytes`), terminated by `0xFF` -> followed by `0xFE` + sorted `(type, name, normalized_sql)` for all `view`/`trigger` + `sqlite_sequence`.
8. Preflight duplicate check on `wrapped_servers(client_host, server_name)` and `synced_links(source_server_id, target_client, target_server_name)`:
   - If duplicates exist: `ROLLBACK` Connection A cleanly, write deterministic content-hashed `0600` `migration-quarantine-<sha256_16>.json` beside backup (OUTSIDE aborted tx), write `daemon-startup-error.json` (`code: "MIGRATION_DUPLICATES_QUARANTINED"`, referencing `mcp-pulse daemon resolve-quarantine`), exit `0`.
   - Offline `mcp-pulse daemon resolve-quarantine [--keep <id>]`: acquires `daemon.lock`, creates Online Backup, displays duplicates, deletes rejected rows in a single `BEGIN IMMEDIATE` tx, writes audit entry, clears `daemon-startup-error.json`, kickstarts daemon.
9. Execute step-wise v1..v4 -> v5 DDL rebuild + `PRAGMA user_version = 5` on **Connection A**.
10. **Pre-Commit Verification (BEFORE `COMMIT`!):** Still inside Connection A's transaction, assert `PRAGMA foreign_key_check` returns 0 rows AND `PRAGMA integrity_check == "ok"`! Any failure triggers `ROLLBACK` + fail-closed `NeedsManualReview` (NEVER commits a broken v5 DB!). Only after passing: `COMMIT;` -> `PRAGMA foreign_keys = ON;`.
11. **Contention / Retention / Error Recovery:**
    - `MigrationContended` after 2 retries -> fail-closed: atomic `0600` `daemon-startup-error.json` (`code: "MIGRATION_CONTENDED"`, `retry_hint: "launchctl kickstart -k gui/$(id -u)/dev.mcppulse.daemon"`), exit `0`. `MCPPulse.app` detects `daemon-startup-error.json` on socket connect failure and displays an actionable Retry/Kickstart alert.
    - `pre-v5.*.pinned.bak` stays pinned until `daemon_meta['v5_boot_verified']` is persisted; unfinished `.tmp` files cleaned on startup; unpinned legacy backups retain max 3; healthy startup unlinks `daemon-startup-error.json`.

### 3.2 Complete SQLite v5 DDL (All 13 Tables Enumerated Verbatim)
1. `processed_tx_ids(tx_id TEXT PRIMARY KEY, audit_written_at INTEGER NOT NULL)`
2. `server_strategy_overrides(client_id TEXT NOT NULL, server_name TEXT NOT NULL, strategy TEXT NOT NULL, reason TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(client_id, server_name))`
3. `flag_pending_verify(client_id TEXT NOT NULL, server_name TEXT NOT NULL, edited_at_epoch_secs INTEGER NOT NULL, edited_at_abstime INTEGER NOT NULL, expires_at_epoch_secs INTEGER NOT NULL, first_armed_at_epoch_secs INTEGER NOT NULL, config_sha256 TEXT NOT NULL, PRIMARY KEY(client_id, server_name))`
4. `idempotency_cache` (rebuilt cleanly inside migration tx; v4 rows migrated with `status = 'legacy_completed'`):
   ```sql
   CREATE TABLE idempotency_cache (
       key TEXT PRIMARY KEY,
       caller_identity TEXT NULL,
       command_name TEXT NULL,
       payload_sha256 TEXT NULL,
       status TEXT NOT NULL CHECK (status IN ('in_progress','completed','legacy_completed','expired_in_progress','tombstoned')),
       response_json TEXT NULL,
       redacted_summary_json TEXT NULL,
       lease_boot_uuid TEXT NULL,
       lease_expires_uptime_secs INTEGER NULL,
       created_at INTEGER NOT NULL,
       expires_at INTEGER NOT NULL,
       CHECK ((status = 'in_progress' AND response_json IS NULL AND lease_boot_uuid IS NOT NULL AND lease_expires_uptime_secs IS NOT NULL)
           OR (status = 'completed' AND response_json IS NOT NULL AND caller_identity IS NOT NULL AND command_name IS NOT NULL AND payload_sha256 IS NOT NULL)
           OR (status IN ('legacy_completed','expired_in_progress','tombstoned')))
   );
   CREATE INDEX idx_idempotency_created_at ON idempotency_cache(created_at);
   ```
   - `legacy_completed` NEVER replays blindly -> returns `ERR_IDEMPOTENCY_RECONCILE_REQUIRED` with `redacted_summary_json` (`op_hint`, `target_hint`, `created_at`). User acknowledgement via `ReconcileLegacyIdempotency(key)` marks `'tombstoned'` (retained 24h then pruned); new action requires CAS `expected_state_hash`. Non-interactive CLI exits code `4` + JSON details unless `--reconcile-ack <key>` is supplied. Stale v5 `in_progress` lease transitions to `'expired_in_progress'` -> `ERR_TX_RECONCILE_REQUIRED`.
5. `wrapped_servers` (rebuilt inside migration tx mapping all 21 v4 columns verbatim + v5 columns + all-or-none `CHECK` constraints):
   ```sql
   CREATE TABLE wrapped_servers (
       -- 21 v4 columns (preserved verbatim via INSERT INTO wrapped_servers_v5 SELECT ... FROM wrapped_servers):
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
       share_mode TEXT NOT NULL DEFAULT 'lazy_only_no_share',
       idle_minutes INTEGER NOT NULL DEFAULT 10,
       call_timeout_secs INTEGER NOT NULL DEFAULT 120,
       wrapped_at INTEGER NOT NULL,
       wrapped_at_ms INTEGER NOT NULL DEFAULT 0,
       wrapped_config_version INTEGER NOT NULL DEFAULT 1,
       host_was_running_at_wrap INTEGER NOT NULL DEFAULT 0,
       host_main_pid_at_wrap INTEGER NULL,
       host_main_start_abstime_at_wrap INTEGER NULL,
       restart_banner_dismissed INTEGER NOT NULL DEFAULT 0,
       safety_class TEXT NOT NULL DEFAULT 'stateless',
       -- v5 columns (NULL = unknown for migrated rows):
       resolved_command_path TEXT NULL,
       resolved_interpreter_path TEXT NULL,
       binary_dev INTEGER NULL,
       binary_ino INTEGER NULL,
       binary_size INTEGER NULL,
       binary_mtime_ns INTEGER NULL,
       binary_sha256 TEXT NULL,
       approved_arg_hashes_json TEXT NULL,
       was_enabled_before_wrap INTEGER NULL CHECK (was_enabled_before_wrap IN (0, 1)),
       auto_sleep_eligible INTEGER NULL CHECK (auto_sleep_eligible IN (0, 1)),
       shared_eligible INTEGER NOT NULL DEFAULT 1 CHECK (shared_eligible IN (0, 1)),
       config_hmac TEXT NULL,
       hmac_epoch INTEGER NULL,
       restart_state TEXT NOT NULL DEFAULT 'none'
           CHECK (restart_state IN ('none','pending_restart','awaiting_stub','stub_active','stub_timeout','duplicate_active','restore_failed')),
       unwrapping_tombstone INTEGER NOT NULL DEFAULT 0 CHECK (unwrapping_tombstone IN (0, 1)),
       legacy_direct_pid INTEGER NULL,
       legacy_direct_start_abstime INTEGER NULL,
       pending_since_boot_uuid TEXT NULL,
       pending_since_uptime_secs INTEGER NULL,
       pending_since_wall_unix INTEGER NULL,
       awaiting_since_boot_uuid TEXT NULL,
       awaiting_since_uptime_secs INTEGER NULL,
       awaiting_since_wall_unix INTEGER NULL,
       host_instances_json TEXT NULL,
       CHECK ((legacy_direct_pid IS NULL) = (legacy_direct_start_abstime IS NULL)),
       CHECK ((pending_since_boot_uuid IS NULL) = (pending_since_uptime_secs IS NULL)
          AND (pending_since_boot_uuid IS NULL) = (pending_since_wall_unix IS NULL)),
       CHECK ((awaiting_since_boot_uuid IS NULL) = (awaiting_since_uptime_secs IS NULL)
          AND (awaiting_since_boot_uuid IS NULL) = (awaiting_since_wall_unix IS NULL)),
       CHECK ((config_hmac IS NULL) = (hmac_epoch IS NULL))
   );
   CREATE UNIQUE INDEX idx_wrapped_servers_host_name ON wrapped_servers(client_host, server_name);
   ```
6. `synced_links` (rebuilt inside migration tx mapping all 6 v4 columns verbatim + v5 columns + FK):
   ```sql
   CREATE TABLE synced_links (
       link_id TEXT PRIMARY KEY,
       source_server_id TEXT NOT NULL REFERENCES wrapped_servers(server_id) ON DELETE CASCADE,
       target_client TEXT NOT NULL,
       target_server_name TEXT NOT NULL,
       injected_node_sha256 TEXT NOT NULL,
       created_at INTEGER NOT NULL,
       suspended_by_profile INTEGER NOT NULL DEFAULT 0 CHECK (suspended_by_profile IN (0, 1)),
       tombstoned_tx_id TEXT NULL,
       UNIQUE(source_server_id, target_client, target_server_name)
   );
   CREATE INDEX idx_synced_links_source ON synced_links(source_server_id);
   ```
   *(Preflight orphan-link check before enabling FK ensures any dangling v4 `synced_links` row without a matching `wrapped_servers.server_id` is quarantined into `migration-quarantine-<hash>.json` cleanly.)*
7. `server_manifests` (rebuilt inside migration tx):
   ```sql
   CREATE TABLE server_manifests (
       server_id TEXT NOT NULL,
       protocol_version TEXT NOT NULL,
       cache_key_hmac TEXT NOT NULL,
       hmac_epoch INTEGER NOT NULL,
       share_profile TEXT NOT NULL CHECK (share_profile IN ('lazy_only','shared_global')),
       config_hmac TEXT NOT NULL,
       binary_sha256 TEXT NOT NULL,
       client_caps_hash TEXT NOT NULL,
       cwd_hash TEXT NOT NULL,
       roots_hash TEXT NOT NULL,
       client_info_hash TEXT NOT NULL,
       server_info_json TEXT NULL,
       instructions TEXT NULL,
       capabilities_json TEXT NOT NULL,
       tools_json TEXT NOT NULL,
       prompts_json TEXT NOT NULL,
       resources_json TEXT NOT NULL,
       row_hmac TEXT NOT NULL,
       captured_at INTEGER NOT NULL,
       PRIMARY KEY(server_id, protocol_version, cache_key_hmac)
   );
   CREATE INDEX idx_server_manifests_captured ON server_manifests(server_id, captured_at DESC);
   ```
8. `pending_unwrap_restarts` (preserves post-unwrap restart tracking after `wrapped_servers` row is deleted):
   ```sql
   CREATE TABLE pending_unwrap_restarts (
       client TEXT NOT NULL,
       server_name TEXT NOT NULL,
       unwrapped_boot_uuid TEXT NOT NULL,
       unwrapped_uptime_secs INTEGER NOT NULL,
       unwrapped_wall_unix INTEGER NOT NULL,
       host_instances_json TEXT NOT NULL,
       dismissed INTEGER NOT NULL DEFAULT 0 CHECK (dismissed IN (0, 1)),
       PRIMARY KEY(client, server_name)
   );
   ```
9. `auto_wrap_policy(client TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)), pause_boot_uuid TEXT NULL, paused_until_uptime_secs INTEGER NULL, pause_set_wall_unix INTEGER NULL, paused_until_wall_unix INTEGER NULL, consecutive_client_failures INTEGER NOT NULL DEFAULT 0, circuit_broken_reason TEXT NULL, updated_at INTEGER NOT NULL)`
10. `auto_wrap_decisions(instance_key TEXT PRIMARY KEY, client TEXT NOT NULL, server_name TEXT NOT NULL, decision TEXT NOT NULL CHECK (decision IN ('approved','rejected','unwrapped_opt_out')), config_hmac TEXT NOT NULL, hmac_epoch INTEGER NOT NULL, binary_sha256 TEXT NULL, approved_arg_hashes_json TEXT NULL, consecutive_failures INTEGER NOT NULL DEFAULT 0, next_retry_boot_uuid TEXT NULL, next_retry_uptime_secs INTEGER NULL, updated_at INTEGER NOT NULL)` + `idx_awd_client(client, decision)`
11. `review_queue(instance_key TEXT PRIMARY KEY, client TEXT NOT NULL, server_name TEXT NOT NULL, config_path TEXT NOT NULL, config_hmac TEXT NOT NULL, hmac_epoch INTEGER NOT NULL, reason_codes_json TEXT NOT NULL, redacted_preview_json TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)` + `idx_rq_client(client)`
12. `orphan_observations(pid INTEGER NOT NULL, start_abstime INTEGER NOT NULL, known_host_pid INTEGER NOT NULL, known_host_start_abstime INTEGER NOT NULL, first_seen_boot_uuid TEXT NOT NULL, first_seen_uptime_secs INTEGER NOT NULL, last_seen_boot_uuid TEXT NOT NULL, last_seen_uptime_secs INTEGER NOT NULL, max_gap_secs INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(pid, start_abstime))`
13. `daemon_meta(key TEXT PRIMARY KEY, value_json TEXT NOT NULL, updated_at INTEGER NOT NULL)` (keys: `global_auto_wrap_pause`, `user_path_snapshot`, `sleep_wake_clock_pair`, `v5_boot_verified`, `hmac_key_epoch`).

---

## 4. Identity, Correlation, `PATH` & Discovery Invariants (`X3`)

### 4.1 3-Layer Identity & Purpose-Separated HMAC
- Dedicated `0600` keyfile `~/.local/share/mcp-pulse/hmac.key` (32 random bytes; zero Keychain popup in headless LaunchAgent; explicitly documented as DB-separation + collision resistance, NOT same-UID cryptographic isolation).
- Domain-separated length-prefixed HMAC (`u32be` lengths, sorted env keys with last-wins dedup):
  - `"mcpp.v5.id\0"` -> `WorkspaceScopedLogicalId` (exe + args + strict `CwdState` + env kv pairs)
  - `"mcpp.v5.cfg\0"` -> `config_hmac` (config approval binding)
  - `"mcpp.v5.args\0"` -> `args_hmac` (clean plan hash)
  - `"mcpp.v5.manifest\0"` -> broker manifest cache key & row integrity (RFC 8785 JCS JSON canonicalization preserving unknown fields)
- Unknown `cwd` stays `CwdState::Unknown` (NEVER normalized to `Global`).
- Collision-free `server_id` (`G0-H1`): if sanitized slug collides, append deterministic 8-hex SHA-256 suffix of exact `(client, server_name)`.

### 4.2 Deterministic Correlation Scoring (0..100)
- Resolved canonical exe + semantic args match (+ HMAC check when env available): `+45`
- `cwd` exact match (or both explicitly Global): `+25` (`Unknown`: `-15`; mismatch: `-40`)
- Nearest-host ancestry matches client family: `+20`
- Unambiguous normalized server/package name match (`_` == `-`, lowercase; never generic `node`/`python`/`index.js`): `+10`
- **Tie/Cap Rules:** Top-2 candidates within `10` pts -> forced `Ambiguous`. When process `env` is unreadable via `KERN_PROCARGS2` and config has non-Tier-1 env -> score capped at `89` (`Strong`, NEVER `Exact`).
- **Bands:** `Exact` (`>= 90` AND exe+args AND cwd AND host matched), `Strong` (`60..89` — single merged UI card, ZERO auto-wrap / ZERO auto-clean), `Ambiguous` (`< 60` or tied — single `"Ambiguous"` card, ZERO auto-action).
- Separate `CrossClientServerGroup` (advisory UI badge only, NEVER auto-killed across workspaces!).

### 4.3 Discovery, OpenCode Dual-Schema, Claude Code, Orca/ChatGPT
- Dynamic ConfigWatcher: watches existing parent dirs + 30s newly-installed client check + 60s periodic hash reconciliation scan.
- OpenCode (`.json` & `.jsonc`): supports BOTH `mcp.<name>` AND `mcp.servers.<name>`; duplicate server name in both locations or both files -> `Ambiguous` -> Review Queue; `handle_set_mcp_dry_run` uses the exact same `resolve_opencode_target` as live path.
- Claude Code: discovers `~/.claude.json -> projects[...].mcpServers` as read-only entries.
- Protected AI Host registry adds `Orca.app` and `ChatGPT.app` (matched by bundle ID / signing identifier / canonical path, NEVER bare process name).

### 4.4 `PATH` Provenance, Live Injection & Executable Allowlist Gate (`X3`, `W5`)
- **Explicit Invariant:** **`auto_wrap != auto_share`**. Auto-Wrap ALWAYS wraps into `LAZY_ONLY_NO_SHARE`; `SHARED_GLOBAL` requires separate explicit user Share opt-in.
- **PATH Provenance & Live Propagation:**
  1. Deterministic macOS base scan (default, zero shell exec): `/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin`, `~/.cargo/bin`, `~/.volta/bin`, `~/.asdf/shims`, `~/.mise/shims`, highest-semver `~/.nvm/versions/node/*/bin`, `/usr/bin:/bin:/usr/sbin:/sbin`.
  2. Optional interactive `"Detect Shell PATH"` button (or `mcp-pulse daemon refresh-path --probe-shell`): canonicalizes `$SHELL`; verifies original & canonical path are verbatim in `/etc/shells`, owned by `uid == 0`, every parent dir `mode & 0o022 == 0`, POSIX shell only (`/bin/{zsh,bash,sh,ksh,dash}`); runs via `spawn_clean` with exact invocation **`<shell> -l -c 'printf "%s" "$PATH" >&3'`** (login non-interactive, NO `-i`!), `stdin/stdout/stderr = /dev/null`, clean env allowlist ONLY (`HOME`, `USER`, `LOGNAME`, `SHELL`, `TERM=dumb`), `keep_fd_map = [(pipe_write, 3)]`, bounded read max `8192` bytes, 3s timeout + PGID + descendant `SIGKILL` (residual `setsid` escape documented). Non-root/Homebrew shells (e.g. `/opt/homebrew/bin/fish`) fall back gracefully to deterministic base scan + Review Queue.
  3. Every PATH entry validated: non-empty, absolute (reject `.`/relative), symlink canonicalized then re-validated (`uid == 0 || uid == euid`, `mode & 0o002 == 0`), deduped, capped at 64 entries / 8 KiB.
  4. **Live Spawn Injection (`X3`):** Single source of truth in `daemon_meta['user_path_snapshot']`, synced to LaunchAgent plist AND **pushed live to broker via `BrokerControlCommand::UpdatePathSnapshot`** whenever refreshed; `spawn_clean` ALWAYS injects `PATH=<live snapshot>` into broker and upstream spawns (zero stale PATH while daemon is running!).
  5. If live running host's `PATH` resolves bare `cmd` to a different binary than snapshot -> `Ambiguous` -> Review Queue.
- **Strict Allowlist Auto-Wrap Gate:** Auto-wrap ONLY when ALL hold:
  1. Standalone Mach-O executable (NOT script/shebang, NOT matching interpreter/shell/runner/container signing ID or path);
  2. Every arg is in frozen safe flag allowlist (`["stdio", "--stdio", "mcp", "serve", "--transport=stdio", "--transport", "--quiet", "-q", "--verbose", "-v"]`);
  3. Every env key+value matches strict Tier-1 allowlist: `NODE_ENV ∈ {production,development,test}`, `TZ` (`^[A-Za-z0-9_/+.-]{1,64}$`), `LANG`/`LC_ALL` (`^[A-Za-z0-9_.-]{1,32}$`), `NO_COLOR ∈ {0,1,true,false}`, `LOG_LEVEL`/`RUST_LOG ∈ {error,warn,info,debug,trace}` (NO `DEBUG`, NO `FORCE_COLOR`, NO `${VAR}`!).
  - Everything else routes to **Review Queue** (1-click Approve binding full `config_hmac` + `binary_sha256` + `approved_arg_hashes_json` for every approved local script/entrypoint file!).
- **Full Pre-Spawn Revalidation (`X3`):** Immediately before EVERY upstream spawn, broker verifies:
  1. Executable metadata `(dev, ino, size, mtime_ns)` + full `binary_sha256` (on metadata change or once per broker boot);
  2. Every file hash in `approved_arg_hashes_json` (script/entrypoint files!);
  3. `wrapped_servers.config_hmac` matches current persisted approval (`ERR_BINARY_CHANGED` / `ERR_CONFIG_DRIFT` on mismatch!);
  4. Post-spawn checks `proc_pidpath` (and `cdhash` if signed), killing child on mismatch. Residual same-UID runtime-loaded file risk documented in `SECURITY.md`.

---

## 5. Broker Protocol, Cache, Wake & Session Semantics (`X4`, `W4`)

- **Isolation & Canonical Cache Keys (`X4`):**
  - `LAZY_ONLY_NO_SHARE`: **STRICT 1 upstream per `(instance_id, session_id)`** (`PoolKey::LazyOnly { instance_id, session_id }`).
    - Manifest cache key (`share_profile = 'lazy_only'`): `HMAC("mcpp.v5.manifest\0" || server_id || config_hmac || binary_sha256 || protocol_version || client_caps_hash || cwd_hash || roots_hash || client_info_hash)`.
  - `SHARED_GLOBAL` (explicit user opt-in ONLY): `PoolKey::SharedGlobal { instance_id, config_hmac, binary_sha256, protocol_version, SHARED_STRIPPED_CAPS_HASH, cwd_hash, SHARED_BROKER_CLIENT_INFO_HASH }`.
    - Manifest cache key (`share_profile = 'shared_global'`): uses the EXACT same canonical `SHARED_STRIPPED_CAPS_HASH`, `roots_hash = ""`, and `SHARED_BROKER_CLIENT_INFO_HASH` so pool key and manifest cache key align 100%!
  - **Pool-Hit + Cache-Miss Handling (`X4`):** When a warm `SHARED_GLOBAL` upstream already exists in pool (`pool hit`) and manifest cache expired/missed (`cache miss`): broker serves `InitializeResult` from the warm instance's captured `UpstreamInitState` (NEVER sends a second `initialize` to an already-initialized upstream!) and calls live `tools/list`, `prompts/list`, `resources/list` to refresh `server_manifests`.
  - `session_id`: 100% broker-generated `Uuid::new_v4()` bound to authenticated socket connection (client-supplied `session_id` ignored).
- **Ancestry & `StubConnected` Reporting:**
  - Public `libproc` `ppid` chain walk (depth <= 16, ancestor start time from `proc_pid_rusage.ri_proc_start_abstime`, NO private SPI!), matching host by **signing ID / bundle ID / canonical path**, re-verifying `audit_token_t` (`pid + pidversion`) after walk. **Nearest-Host Rule:** first matched AI host ancestor MUST equal registered `target_client`; broken chains (`tmux`/`screen`/`ssh`) fail closed with clear UX explanation.
  - When authenticated stub connects, broker looks up `wrapped_servers.config_hmac` from read-only `state.db`, attaches its own `broker_epoch`, and sends `BrokerReport::StubConnected { server_id, client, config_hmac, broker_epoch, stub_pid, stub_start_abstime }` to daemon (stub argv only carries `--server-id` and `--client`).
- **Shared-Mode Runtime Contract & Single-Writer Persistence (`X4`):**
  - Upstream `initialize` sends fixed broker `clientInfo: { name: "mcp-pulse-broker", version: "2.3.0" }` and strips `roots`, `sampling`, `elicitation`, `logging` capabilities.
  - Runtime reverse-request downgrade: if a `SHARED_GLOBAL` upstream ever sends `roots/list`, `sampling/createMessage`, or `elicitation/create`, broker replies `-32601`, sends **`BrokerReport::SharedIneligibleDetected { server_id, reason }`** over `broker-ctl.sock` to daemon (single-writer actor persists idempotent `UPDATE wrapped_servers SET shared_eligible = 0` — **broker NEVER writes SQLite directly!**), drains upstream, returns error to caller (NEVER auto-retries non-idempotent `tools/call`), and routes future sessions to `LAZY_ONLY_NO_SHARE`.
  - Notifications in `SHARED_GLOBAL`: `tools/list_changed`, `prompts/list_changed`, **`resources/list_changed`** invalidate manifest cache AND fan-out; `resources/subscribe` refused (`-32601` -> use `LAZY_ONLY_NO_SHARE`); `notifications/message` & `logging/setLevel` dropped / `-32601`; `progressToken` rewritten to `"mcpp-<u64>"` mapped strictly to owning session; `notifications/cancelled` forwards mapped unique `broker_req_id`.
- **Singleflight Wake, Activity, Auto-Sleep Probe & Scrubbing (`X5`):**
  - Singleflight wake keyed by `(pool_key, protocol_version, client_caps_hash, cwd_hash)`. Client wait timeout (25s) cancels local mapping without killing warming upstream (60s hard ceiling -> kills entire PGID `setpgid(0,0)`).
  - Manifest cache persists full `InitializeResult` (`serverInfo` + `instructions`), 15s pagination timeout, NEVER overwrites last-known-good cache with `tools: []` on error/timeout. Stale tool-not-found on `tools/call` refreshes manifest and returns error (NEVER auto-retries `tools/call`).
  - **Auto-Sleep Probe & Activity (`X5`):** On first `initialize` response from upstream, broker inspects `capabilities.resources.subscribe != Some(true)` and sends `BrokerReport::AutoSleepEligibilityProbed { server_id, eligible }` to daemon (persisted in `wrapped_servers.auto_sleep_eligible`; user can override via `SetServerAutoSleepEligible` RPC/CLI). Broker activity timer (`CLOCK_UPTIME_RAW`) resets on ANY active client request (`tools/call`, `resources/read`, `resources/list`, `prompts/get`, `prompts/list`, `completion/complete`), with `in_flight > 0` absolute veto!
  - `proxy wake` on `LAZY_ONLY_NO_SHARE` returns clear error (never spawns orphan `Uuid::nil()`).
  - Bounded notification replay queue (`32` entries AND `64 KiB`; overflow sets BOTH `needs_roots_refresh = true` AND `needs_manifest_invalidate = true`).
  - `stderr` scrubber: 4 KiB rolling overlap across chunk boundaries, scrubs literal env values, URL userinfo, `Bearer` headers, base64/URL-encoded env secrets (`G0-H6`).

---

## 6. 4-Axis State Machine, Auto-Wrap, Idle & Clean Invariants (`X5`, `W6`, `W7`)

### 6.1 `enabled ⊥ wrapped ⊥ running ⊥ restart_state` & Unwrap Ordering (`X5`, `W6`)
- `active_stub_count` is ALWAYS derived from live broker `sessions` registry + 15s `audit_token_t` (`pid + pidversion`) liveness sweep.
- **Complete `restart_state` Transitions:**
  - **`enabled == false` (disabled/stashed):** Always `restart_state = 'none'`, clearing `pending_since_*`, `awaiting_since_*`, `legacy_direct_*` (never shows restart banner for a disabled server!).
  - **Migrated v4 wrapped rows on v5 first boot:** Reconciled immediately against live runtime: if stub connected -> `stub_active`; else if host running with live direct PID -> `pending_restart`; else `none`.
  - Wrap while host stopped -> `none` (when host starts later -> `awaiting_stub`; `> 60s` -> `stub_timeout`).
  - Wrap while host running -> `pending_restart` (records `legacy_direct_pid/start_abstime`, `pending_since_*`, `host_instances_json`; 24h soft reminder uses `pending_since_wall_unix`).
  - `DismissRestartBanner`: sets `restart_banner_dismissed = 1` (hides top banner, preserves subtle `"Pending first launch"` badge until `StubConnected` clears `restart_state`).
  - All host instances stop while `pending_restart` OR `stub_active` -> `none` (clears `pending_since_*`, `awaiting_since_*`, `legacy_direct_*`, `host_instances_json`).
  - Host instances restart AND `legacy_direct_pid` exits -> `awaiting_stub` (`> 60s` -> `stub_timeout`).
  - `StubConnected`: if `legacy_direct_pid` STILL alive -> **`duplicate_active`** (UI warning; manual kill requires confirmation + `(pid, start_abstime)` reverify + `SIGTERM->3s->SIGKILL`, NEVER kills host!); else -> **`stub_active`** (clears `pending_since_*`, `awaiting_since_*`, `legacy_direct_*`, updates `host_instances_json` to live set).
  - Exit from `duplicate_active`: `legacy_direct_pid` dies while stub live -> `stub_active`; last stub disconnects while legacy alive -> `pending_restart`; host restarts + new stub while legacy alive -> stays `duplicate_active`.
  - Subsequent host restart after `stub_active`: when `active_stub_count == 0` AND live `host_instances` pair changes -> `awaiting_stub`.
- **Unwrap Ordering & Post-Unwrap Restart Tracking (`X5`, `W6`):**
  1. Entry-level CAS precheck on config file;
  2. Drain server in broker (30s in-flight grace -> terminate upstream -> disconnect stubs);
  3. Entry-level CAS restore config (preserving `was_enabled_before_wrap`: if stashed/disabled or `NULL` while stashed, restore original upstream inside stash without re-enabling!). If restore fails AFTER drain -> set **`restart_state = 'restore_failed'`** (keep wrapped row intact with Retry Unwrap action -> zero lost config; broker cold-wakes normally if called!).
  4. On restore success: if host was running, insert row into `pending_unwrap_restarts` so UI still guides user to restart host to restore direct launch; set `unwrapping_tombstone = 1` until `active_stub_count == 0`, then delete `wrapped_servers` row!
- **`ApplyUserSnapshot`:** Sets `synced_links.suspended_by_profile = 1` on temporary disable instead of deleting synced links; enforces Kill-Switch at commit boundary.

### 6.2 Auto-Wrap Safe Mode Engine
- Per-client opt-in (default OFF after upgrade; consent copy explicitly covers eligible future servers).
- Self-write suppression: one-shot `(path, sha256_after, monotonic_ts)` with 5s TTL (never swallows later user revert).
- Debounce & coalesce (10s window, max 1 tx/client/10s); transient `ERR_CONFIG_PARSE` retries at 1s + 3s without tripping circuit breaker; real wrap failures use per-instance backoff (`1m -> 5m -> 30m`, 3 fails -> Review Queue) and per-client breaker (3 distinct instances or 3 write/verify fails -> pause client + Reset button).
- `PauseAutoWrap24h`: scope `Option<ClientId>` (`None` = global); persists `(pause_boot_uuid, paused_until_uptime_secs, pause_set_wall_unix, paused_until_wall_unix)` — uses monotonic uptime within same boot and clamped wall-clock (`<= pause_set_wall_unix + 86400`) across reboot!
- Entry-level CAS Undo from audit log (preserves comments/formatting; external edits -> `ERR_CONFIG_CONFLICT`).
- Canonical stub exact-match (`G0-H5`): exact installed `mcp-pulse` path + exact `["proxy", "--server-id", sid, "--client", slug]`.

### 6.3 Daemon-Owned Idle, Post-Wake Grace & `clean` (`X5`, `W7`)
- **Clocks & Post-Wake Grace Propagation:** Uses `CLOCK_UPTIME_RAW` (excludes sleep) vs `CLOCK_MONOTONIC_RAW` (includes sleep). At the start of EVERY daemon tick (before evaluating ANY timer), if `current_boot_uuid == persisted_boot_uuid` and `(mono_now - uptime_now) - (last_mono - last_uptime) > 30s` -> arm `post_wake_grace_until_uptime = uptime_now + 120s`, **immediately update `last_mono`/`last_uptime`** (zero infinite re-arm!), AND push **`BrokerControlCommand::SetPostWakeGrace { grace_until_uptime_secs }`** to broker over `broker-ctl.sock`! Grace suppresses Auto-Idle, Auto-Orphan, OpenCode Sidecar Auto-Sleep, and Broker idle sleep.
- **Unmanaged Auto-Idle (`W7`):**
  - Foreground app queried via `lsappinfo` + `CGSessionCopyCurrentDictionary` (lock/console check) when UI heartbeat absent (Manual Aqua Release Gate per macOS version; if unknown -> fail-safe veto!).
  - Whole-tree activity sampled every `<= 2s` ONLY for active unmanaged MCP candidates: `proc_pid_rusage` (`ri_user_time + ri_system_time` delta + `ri_diskio_bytesread + ri_diskio_byteswritten` delta across root + all children) + 2s sampled child-set churn approximation + `PROC_PIDFDSOCKETINFO` (`AF_INET`/`AF_INET6` `IPPROTO_TCP` `TSI_S_ESTABLISHED` non-loopback = fail-safe veto; `TSI_S_LISTEN`, loopback, unconnected UDP, DNS `53`, mDNS `5353` ignored). Continuous zero activity required across full `idle_minutes` (`5..=120` min, removing 450-sample cap!).
- **OpenCode Sidecar Auto-Sleep:** Matches resolved executable + semantic `serve` args, surfaces explicit `dry_run` badge + toggle on UI & CLI.
- **`clean` Activity Drift & Provenance-Mandatory Orphan (`X5`, `T6`):**
  - `plan_hash` v2 binds `{ pid, start_abstime, exe_path, pgid, orphan_proof_kind, host_pid, host_start_abstime, host_foreground, in_flight_state, workspace_cwd_hash, policy_epoch, args_hmac, signal_plan, last_cpu_ns, last_io_bytes, idle_since_uptime_secs }`.
  - Keep `--dry-run` (strictly read-only), add `--apply [--plan <hash>]`; bare `clean` deprecates with stderr warning. On `--apply`, daemon re-samples live CPU/IO/foreground/in_flight immediately before `SIGTERM`: ANY state or activity drift -> `ERR_PLAN_MISMATCH`!
  - Orphan kill requires ALL of: prior live AI-host provenance in `orphan_observations` + continuous `>= 30s` observation (`max_gap <= 15s`, reset on gap/boot) + `PROC_PIDFDPIPEINFO` proving `pipe_peer == 0` (error/non-pipe = fail-safe veto!) + `(pid, start_abstime, exe_path)` reverify before `SIGTERM` and before `SIGKILL`. `ppid == 1` without prior host provenance = `SuspectOrphan` (never auto-killed!).

---

## 7. IPC, CLI Parity & Capability-Driven SwiftUI (`X6`, `B2`, `B11`)

- **IPC Handshake:** `HandshakeRequest { client_major, client_minor, client_version }`: `major != 2` hard reject; `client_minor > daemon_minor` warns + disables unknown v2.3+ features; additive JSON (`#[serde(default)]`); all Swift enums implement `case unknown(String)`.
- **100% CLI Parity (`crates/cli/tests/cli_parity_contract.rs`):** Add ALL missing user-facing CLI subcommands:
  - `config auto-reap`, `config opencode-sleep`, `config lazy-proxy`, `config auto-wrap`
  - `mcp dismiss-restart`
  - `review list|approve|reject` (`ResolveReviewItem` with `--hmac`)
  - `proxy re-resolve` (`ReResolveWrappedBinary`), `proxy auto-sleep` (`SetServerAutoSleepEligible`)
  - `daemon refresh-path`, `daemon resolve-quarantine`, `daemon reconcile-idempotency` (`ReconcileLegacyIdempotency`)
  - Plus fix `status --json` & wire `proxy wrap-all --targets`.
  - Exhaustive zero-wildcard match over `mcp_pulse_ipc::Command` using closed `enum InternalOnlyReason { UiHeartbeatOnly, InternalBrokerLifecycle, HandshakeOnly }`, verified against `Cli::command()` via `clap::CommandFactory` + argv parse fixtures with generated-field normalization.
- **SwiftUI Capability-Driven Overhaul:**
  1. Daemon computes `can_lock`, `can_quit`, `can_wrap`, `restart_action_kind`, `restart_target_bundle_id`, `blocked_reason_code`, `profile_match_state` (`matched`/`modified`/`not_active`), `idle_sleep_deadline_unix_ms` (SwiftUI `TimelineView` counts down locally), and peer-derived `audit.caller_kind` (`G0-H7`). Daemon revalidates every capability at execution time.
  2. `AppsTabView`: Lock disabled on System/AI Hosts; Quit disable unified with `MenuBarPopoverView`.
  3. `ProfilesAutoTabView`: Apply clickable whenever `modified`/`not_active`; hoisted `SettingsEditorState` survives tab switches; `"Use Recommended Setup"` saves immediately with confirmation; `"Already matching"` card has close button; aligned `5...120` Steppers; Rejected/Opted-out Auto-Wrap Undo; PATH Snapshot viewer + `"Detect Shell PATH"`.
  4. `AppCoordinator`: ALL actions route through `runTrackedAction` (zero `isBusyAction` race); `IntentIdempotencyTracker` evicts on terminal errors & prompts reconcile on `ERR_IDEMPOTENCY_RECONCILE_REQUIRED`; partial save failure refreshes snapshot & resyncs draft; separate `mcpSearchText` & `appSearchText`; persisted Tab 1 filters.
  5. `McpTabView`: `restart_target_bundle_id` validated against static GUI allowlist + `/Applications` or `~/Applications` path + Apple/vendor signature (`G0-H8` — never kills Claude Desktop for `claude_code`; CLI reload hint); `Wrap All Safe` always visible (deduped count + Excluded Targets); single unified list with `TimelineView` countdown; distinct badges & inline `blocked_reason`; `Review Queue` (redacted env + args diff, NO `"Approve All"`, Reject undoable in Settings, coalesced single banner); `duplicate_active` + `restore_failed` alerts; single Cascade Unwrap dialog; `ShareServerSheet` per-target conflict review + disabled synced checkboxes + inline warnings.
  6. `OnboardingSheetView`: Gate Step 1 Next on connected Helper; `await` real RPC before green badge; **Step 3: 1-Click Wrap Safe + Opt-In Auto-Wrap Safe Mode + Review Queue preview + clean `"Skip for now"`**.
  7. `MenuBarPopoverView`: Inline errors/notices, Install/Start Helper when offline, pending restart badge, quick `Wrap All Safe` & `Pause Auto-Wrap 24h`, scrollable full profile list.
  8. **100% EN/VI Localization:** Remove hardcoded Vietnamese strings from Rust `actor.rs`; localize `HelperInstaller` & `FrameError`; fix `.errUnsupportedWrap` & mixed EN/VI strings; remove dead methods/properties; show spinner in `KillConfirmationSheet`.
