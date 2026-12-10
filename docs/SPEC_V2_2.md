# Technical Specification — MCP Pulse v2.2 (Public-Ready UX, Universal Profiles & 1-Click Cross-App Sync)

- **Status:** Frozen — `UNANIMOUS_CONSENSUS` (Antigravity ↔ Muse AI #2, 4 rounds)
- **Public Target:** `https://github.com/GonHunterNgh/MCP-pulse.git`
- **Baseline:** MCP Pulse v2.1 (`9196558`, 142/142 tests PASS, ~32.2 MB live RAM)

---

## 1. Scope Boundaries & Two-Stage Release Gate (C1, M3)

### Two-Stage Public Release Strategy
1. **Stage 0 (`M0` — Pre-Push Hygiene & Verifiable `v2.1.1-base` on GitHub):**
   - Purge all personal hardcoded server names (`muse`, `muse2`, `tri-brain-room`, `skill-manager`) from `profiles.rs` and test fixtures before first public push.
   - Pin all GitHub Actions in `.github/workflows/ci.yml` by full commit SHA + add SHA-pinned `gitleaks` CI step.
   - Create pristine orphan `main` authored & committed strictly as `GonHunterNgh <numeric-id+GonHunterNgh@users.noreply.github.com>`, delete & recreate local `develop` from pristine `main`, install local `.git/hooks/pre-push`, push `main` to `https://github.com/GonHunterNgh/MCP-pulse.git`, wait for **GitHub Actions `macos-15` CI GREEN**, and tag `v2.1.1-base`.
2. **Stage 1 (`M1`–`M3` — v2.2 Features on `feature/v2.2` branched from `v2.1.1-base`):**
   - Implement Universal Profiles + User Snapshots, Tab 1 Declutter + `WrapAllSafe`, and 1-Click Cross-App Sync + Single-Consumer Lock.
   - Perform P6 Review on the exact `v2.1.1-base..feature/v2.2` diff + live GitHub Actions CI green → CLI squash-merge to `main` (verified noreply Author+Committer) → tag `v2.2.0` once public CI on `main` is green.

### MUST Ship in v2.2
- Universal Builtin Profiles (`memory_saver`, `all_enabled`) + separate `user_profiles.toml` (`0600`) snapshot matrix (`SaveCurrentProfile`, `DeleteProfile`) + idempotent non-destructive v1→v2 migration.
- Tab 1 Declutter (Status & Client filter pills, prominent `Enable Start on Demand` CTA, Copy Proxy Command) + `WrapAllSafe` (mandatory preview, idempotent, per-client partial-failure recovery, aggregate expandable restart banner).
- 1-Click Cross-App Sync across all **9 wrappable config targets** + Single-Consumer Lock for `browser`/`stateful` MCPs (`-32001`/`-32002`, `BreakServerLock`) + atomic SQLite v4 migration + Drain-Mode Kill-Switch + canonical cascade cleanup.
- Clean public repo publishing & security hygiene on `GonHunterNgh/MCP-pulse`.

### Explicitly DEFERRED to v2.3+
- Arbitrary Custom Client writing (e.g., Orca — deferred until verified real config schema/sample; v2.2 provides 1-click **Copy Proxy Command**).
- Remote MCP syncing (never copy remote URLs + auth headers across client files).
- Estimated Token Footprint badge, project-level Cursor/Windsurf config writing, cloud sync, Apple Developer ID notarization, Windows/Linux.

---

## 2. Frozen Client & Config Target Table (C4, H7, R1)

10 config locations across **9 AI apps** (**9 wrappable/syncable config files** + **1 toggle-only**):

| # | `ClientId` | Slug | Global Config Path | Format / Key | Wrap & Sync? |
|---|---|---|---|---|---|
| 1 | `Antigravity` | `antigravity` | `~/.gemini/config/mcp_config.json` | JSON (`mcpServers.*`) | **YES** |
| 2 | `OpenCodeJsonc` | `opencode_jsonc` | `~/.config/opencode/opencode.jsonc` | JSONC (`mcp.servers.*`, array/object) | **YES** |
| 3 | `OpenCodeJson` | `opencode_json` | `~/.config/opencode/opencode.json` | JSON (`mcp.*`, array/object) | **YES** |
| 4 | `Cursor` | `cursor` | `~/.cursor/mcp.json` | JSONC (`mcpServers.*`) | **YES** |
| 5 | `Windsurf` | `windsurf` | `~/.codeium/windsurf/mcp_config.json` | JSONC (`mcpServers.*`) | **YES** |
| 6 | `ClaudeDesktop` | `claude_desktop` | `~/Library/Application Support/Claude/claude_desktop_config.json` | JSON (`mcpServers.*`) | **YES** |
| 7 | `ClaudeCode` | `claude_code` | `~/.claude.json` | JSON (`mcpServers.*`) | **YES** |
| 8 | `VsCode` | `vscode` | `~/Library/Application Support/Code/User/mcp.json` | JSON (`servers.*`) | **YES** |
| 9 | `Codex` | `codex` | `~/.codex/config.toml` | TOML (`[mcp_servers.*]`, `toml_edit`) | **YES** |
| 10 | `Hermes` | `hermes` | `~/.hermes/config.yaml` | YAML (`mcp_servers.*`) | **NO** (`NO_WRAP_V2` / `NO_SYNC_V2`) |

### Uniform OpenCode Dual-File Rule (Both Wrap & Sync — R1)
- When targeting generic `"opencode"`:
  - If **neither** file exists → create `~/.config/opencode/opencode.jsonc`.
  - If **exactly one** of `opencode.jsonc` / `opencode.json` exists → operate on that file.
  - If **BOTH** exist → return `ERR_CONFIG_CONFLICT` (*"Both opencode.jsonc and opencode.json exist — specify `opencode_jsonc` or `opencode_json` explicitly, or remove the unused file"*).
- When targeting an explicit slug (`opencode_jsonc` or `opencode_json`) → operate on that exact file only, and emit a non-fatal warning if the sibling file defines the same server name.

---

## 3. Universal Profiles & User Snapshots (H2, H3, M2, R5)

### 3.1 Builtin Presets (Zero Personal Server Names)
- **`memory_saver` (*Memory Saver / Tiết kiệm RAM*):** Disables only universally-standard heavy browser automation servers if detected (`playwright`, `puppeteer`, `chrome-devtools`, `browser-use`, matched by name/command/package). If 0 matching servers exist, returns `applied_count: 0` and UI displays *"No heavy browser MCPs detected (0 changes)"*.
- **`all_enabled` (*Enable All Configured / Bật toàn bộ MCP*):** Wildcard `["*"]` re-enabling all stashed/disabled MCPs, strictly respecting denylist and Hermes toggle-only (`NO_WRAP_V2` / `NO_SYNC_V2`).

### 3.2 Separate User Snapshot File (`~/.config/mcp-pulse/user_profiles.toml`, `0600`)
- Never stored in repository (added to `.gitignore` + CI scrub denylist).
- Schema (`schema_version = 2`, `migrated_from_v1: bool`):
  - Each profile: `{ name, display_name, description, created_at_unix, entries: Vec<{ client, server_name, enabled, wrapped }> }` — explicit **`(client, server_name)` matrix**.
- **RPCs:**
  - `Command::SaveCurrentProfile { name, description, overwrite: bool }`: default `overwrite = false` → duplicate name returns `ERR_CONFIG_CONFLICT` (UI confirms before overwriting). Rejects builtin names (`ERR_FORBIDDEN_PROTECTED_TARGET`).
  - `Command::DeleteProfile { name }`: rejects builtins (`ERR_FORBIDDEN_PROTECTED_TARGET`).
- **Restore Semantics (R5 / H2):**
  - Applies ONLY `(enabled, wrapped)` transitions per `(client, server_name)`:
    - `enabled = false` → stashes intact (preserving `env`).
    - `enabled = true, wrapped = false` → enables/unwraps restoring original `command + args + env` verbatim from stash/`state.db`.
    - `enabled = true, wrapped = true` → enables (if stashed) + wraps using live `command + args + env` stored into `state.db` and re-injects proxy stub. Snapshot **NEVER** stores or overwrites `env` values!
  - Missing/removed servers are skipped and returned explicitly in `ApplyProfileResult { applied_count, skipped_missing: Vec<(String, String)>, warnings: Vec<String> }` (rendered in UI banner + CLI JSON + `audit.jsonl`).

### 3.3 Non-Destructive Idempotent v1 → v2 Migration (H3, R5)
1. If legacy `profiles.toml` has `schema_version < 2` (or unset): create collision-proof backup `profiles.toml.v1.<unix_secs>.<pid>.bak` (`0600`).
2. Read existing `user_profiles.toml` (if any, preserving all v2 user profiles). For each legacy profile in `profiles.toml`, append `"Legacy (<name>)"` ONLY if that name does not already exist (name dedup), dropping any non-existent server names with an explicit migration warning log.
3. Atomically write `user_profiles.toml` (`tmp → F_FULLFSYNC → rename → F_FULLFSYNC(dir)`) with `migrated_from_v1 = true`, then atomically bump `profiles.toml` to `schema_version = 2`. Crash between the two steps recovers idempotently via `migrated_from_v1` / name dedup.

---

## 4. Tab 1 UX Declutter & `WrapAllSafe` (H1, H4, M1)

### 4.1 Tab 1 Filtering & Actions
- **Status Filter Pills:** `Running (N)` (default when running > 0, else `All`) | `Start on Demand (N)` | `Direct (N)` | `All (N)`.
- **Client Filter Pills:** `All Apps` + dynamic pills for clients actually present in snapshot (`Antigravity`, `OpenCode`, `Cursor`, `Windsurf`, `Claude`, `VS Code`, `Codex`, `Hermes`).
- **Row Controls:** Prominent `.borderedProminent` teal **`Enable Start on Demand`** CTA on eligible unwrapped rows; **`Share to Apps…`** button on eligible stdio rows; **`Copy Proxy Command`** button on wrapped rows (disabled with tooltip *"Install Background Helper first"* if `~/.local/bin/mcp-pulse` is missing).

### 4.2 `WrapAllSafe` RPC & Partial-Failure Recovery
- `Command::WrapAllSafe { dry_run: bool, targets: Option<Vec<(String, String)>> }`.
- **Safe Eligibility:** Enabled + `TransportKind::Stdio` + `wrappable == true` + not Hermes + not Remote + not already wrapped + not in `wrap_denylist_reason` + not a `synced_link`. Servers with `env` API keys ARE eligible (secrets stay in `0600` Time-Machine-excluded `state.db`). Stateful/browser servers receive a visible **Browser/Stateful** risk tag in the preview modal.
- **Mandatory Preview Modal:** Shows exact counts `N to wrap / M already wrapped (skip) / K excluded (with reason)` + per-row risk tag + explicit confirmation checkbox before executing.
- **Idempotency & Partial Failure:** Second click = 0 changed. Executes sequentially through the serialized single-writer `active_tx` with per-file atomic write + `.bak` + re-read verify; continues across remaining clients on error, restores `.bak` on any failed file, returns `WrapAllSafeResult { wrapped, skipped, failed: Vec<{ client, server, error }> }`. UI NEVER displays global success when `!failed.isEmpty()`; offers **"Retry Failed Only"** which re-checks `fingerprint + config_version + already_wrapped` on each failed entry before retrying.

### 4.3 Aggregate Expandable Restart Banner (H4)
- Reuses v2.1 durable `state.db` `(host_main_pid_at_wrap, host_main_start_abstime_at_wrap)` + `BrokerReport::StubConnected { server_id, config_version, client, stub_pid, stub_start_abstime }`.
- When 2+ running clients need restart, renders **ONE compact expandable aggregate banner** (*"Restart N apps to activate Start on Demand"*) with per-client Quit/Dismiss rows. Restarting 1 of 3 apps shrinks dynamically `3 → 2 → 1 → hidden`. Clients not running at wrap time display a subtle `Pending first launch` row pill (no banner), cleared on first fresh broker `StubConnected` `Hello`.

---

## 5. 1-Click Cross-App Sync, Single-Consumer Lock & Cascade Cleanup (C2–C5, H5, R2–R4)

### 5.1 Frozen `safety_class` Classifier & Secret Redaction (C5, R4)
Persisted in `wrapped_servers.safety_class` at wrap time (zero personal names):
1. **`browser`**: lowercase `server_name` / `cmd` / `args` contains any of `["playwright", "puppeteer", "chrome-devtools", "browser-use", "selenium", "chromium", "msedge", "webkit"]` OR any `env_key` contains `"PROFILE_DIR"`, `"USER_DATA_DIR"`, `"CHROME_"`, `"BROWSER_"`.
2. **`stateful`**: lowercase `server_name` / `cmd` / `args` contains any of `["sqlite", "postgres", "mysql", "redis", "mongo", "memory", "session", "terminal", "shell", "tmux", "ssh", "docker"]` OR any `env_key` contains `"SESSION"`, `"COOKIE"`, `"STORAGE_DIR"`.
3. Otherwise **`stateless`**.

**Secret Enforcement (R4):**
- All IPC DTOs, CLI JSON, logs, and `audit.jsonl` expose `env_refs` (sorted key names only, NEVER values).
- Every line drained from the dedicated 256 KB child `stderr` pipe passes through BOTH `redact_log_line(line, home)` AND literal replacement of all server `original_env_json` secret values (`len >= 6 → [REDACTED_ENV]`) BEFORE writing to `broker-stderr.log` or memory ring buffer.
- `InvalidateConfig` transitions live instances for `server_id` to `DirtyDraining` (new calls spawn a fresh instance with new `config_version`/env; in-flight calls drain up to 30s normal / 600s progress-liveness; stale instance terminates cleanly).

### 5.2 SQLite Schema v4 & Atomic Migration (C3)
- Collision-proof backup `state.db.v3.<unix_secs>.<pid>.bak` (`0600` + Time Machine exclusion xattr) BEFORE migration.
- Single SQLite `BEGIN IMMEDIATE ... COMMIT` transaction:
  ```sql
  ALTER TABLE wrapped_servers ADD COLUMN safety_class TEXT NOT NULL DEFAULT 'stateless';
  CREATE TABLE IF NOT EXISTS synced_links (
      link_id TEXT PRIMARY KEY,
      source_server_id TEXT NOT NULL,
      target_client TEXT NOT NULL,
      target_server_name TEXT NOT NULL,
      injected_node_sha256 TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      UNIQUE(source_server_id, target_client, target_server_name)
  );
  CREATE INDEX IF NOT EXISTS idx_synced_links_source ON synced_links(source_server_id);
  PRAGMA user_version = 4;
  ```
- Crash mid-migration rolls back atomically (`user_version` remains `3`); startup integrity failure restores from `.bak` and sets `needs_manual_review`.

### 5.3 Cross-App Sync RPCs, Conflict Resolution & Canonical Removal (C4, H5)
- **RPCs:**
  - `Command::SyncServerToClients { source_client, source_server, target_clients: Vec<String>, conflict_policy: String, allow_stateful_sync: bool, dry_run: bool }`
  - `Command::UnsyncServer { source_server_id, target_client, target_server_name, dry_run: bool }`
  - `Command::BreakServerLock { server_id }`
- **Flow:**
  1. Ensure source is wrapped (if not, wrap atomically first). If `safety_class in {browser, stateful}` and `!allow_stateful_sync`, return explicit confirmation error requiring opt-in warning.
  2. Remote MCPs & Hermes are rejected cleanly (`ERR_UNSUPPORTED_WRAP`).
  3. **Conflict Check (H5):** If `target_server_name` already exists in target config and is NOT a pulse link to this exact `source_server_id` (including user server OR pulse link to a *different* `source_server_id`):
     - Default (`conflict_policy = "skip"`): return structured `ERR_CONFIG_CONFLICT` with `ConflictDetail { target_client, target_server_name, existing_kind: "user_server" | "other_pulse_link", existing_source_id }`.
     - Explicit `conflict_policy = "alias"`: deterministic collision loop `<name>-shared`, `<name>-shared-2`, ..., `<name>-shared-99` (if all 99 collide → `ERR_CONFIG_CONFLICT`), storing chosen alias verbatim as `target_server_name` in `synced_links`.
  4. Inject proxy stub ONLY (`mcp-pulse proxy --server-id <source_server_id> --client <target_flag>`, zero secrets, preserving JSON/JSONC/OpenCode array-vs-object/Codex TOML format losslessly!) via serialized single-writer + 2-phase journal.
- **Canonical Stub Removal (C4):** Primary match parses target entry (object OR OpenCode array `command`), confirming executable basename == `mcp-pulse` AND exact `--server-id <source_server_id>`. `injected_node_sha256` is secondary audit info only (formatting changes never orphan cleanup!). If primary match fails (user replaced entry with non-pulse server), refuse deletion and log `skipped: user_modified_target`.
- **Unwrap-While-Links-Exist (C5):** `Command::UnwrapMcp { ..., cascade_links: bool }` defaults `false` → blocks with `ERR_CONFIG_CONFLICT` listing linked target clients. UI confirmation dialog lists affected clients and passes `cascade_links: true` to remove links atomically before unwrapping source.

### 5.4 Single-Consumer Lock in `crates/broker` (C2, R3, M1)
- In-memory lock table inside broker's single `Mutex<PoolState>` (atomic acquisition, zero TOCTOU), scoped to `broker_epoch`:
  `{ server_id, owner_session_id, owner_host_label, owner_stub_pid, owner_stub_start_abstime, owner_euid, acquired_at, last_activity_at, broker_epoch }`.
- Ownership bound to `(session_id, stub_pid, stub_start_abstime)` verified via `LOCAL_PEERPID` + `LOCAL_PEERTOKEN`; `owner_host_label` derived from kernel PPID attribution (never blindly trusting `--client custom`). Same-app separate windows/stubs have distinct `(session_id, stub_pid)` and are intentionally separate owners.
- Acquired ONLY on operational calls (`tools/call`, `resources/read`, `prompts/get`) for `safety_class in {browser, stateful}` (never on `initialize` or cached `tools/list`).
- `last_activity_at` updates on BOTH call start AND call completion (plus progress notifications); release forbidden while `in_flight_calls > 0`.
- Released on: (a) transport EOF / socket close / stub crash, (b) normal idle sleep, (c) **60s contended idle release** (`in_flight_calls == 0` when another client requests it → auto-sleeps upstream & transfers lock), (d) manual `BreakServerLock` (leaf-first sleep + `AuditAction::BreakLock`), or (e) broker restart (prior-epoch upstreams reaped via `epochs/broker-epoch-<uuid>.json` `{ epoch, broker_pid, broker_start_abstime, expected_servers: [{ server_id, exe_path, logical_fingerprint }] }` + `MCP_PULSE_BROKER_EPOCH` env tag).
- **Exact JSON-RPC Errors:**
  - Contender blocked: **`-32001`** (`ServerLocked`, `data: { "code": "ERR_SERVER_IN_USE", "server_id", "owner_host", "owner_pid", "retry_hint": String }`).
  - Displaced owner (returned **once** on next operational call, then cleared): **`-32002`** (`SessionDisplaced`, `data: { "code": "ERR_SESSION_DISPLACED", "server_id", "reason": "displaced_by_other_client" | "manual_break_lock", "retry_hint": String }`).

### 5.5 2-Phase Journal Crash Recovery, Watchdog & Drain-Mode Kill-Switch (C3, H1, R2)
- **Startup Recovery (`WalEngine::recover_on_startup()`):**
  1. No `journal.json` → clean startup.
  2. `IntentWritten` (crash before rename): if live target SHA == `sha256_before`, delete leftover `.tmp.*` & `journal.json`; if live SHA ≠ `sha256_before` → set `needs_manual_review`, preserve `journal.json` + backup, do NOT delete `journal.json`.
  3. `TargetRenamed` (crash after rename, before DB commit): if live target SHA == `sha256_after`, atomically restore `backup_path` (`tmp → F_FULLFSYNC → rename → F_FULLFSYNC(dir)`), delete partial `synced_links`/`wrapped_servers` row for `tx_id`, delete `journal.json`; if live SHA matches neither → `needs_manual_review`, preserve `journal.json` + backup.
  4. `Committed` → delete `journal.json`.
- **Timeouts:**
  - `active_tx` watchdog = **30s** → abort hung tx, release `active_tx`, roll back uncommitted journal, audit `TxTimeout`, return `ERR_TX_TIMEOUT`.
  - Drain-Mode Kill-Switch = **30s** → `EnterDrainMode` (reject new wakes/sessions, drain active calls up to 30s; at 30s force-sleep remaining upstreams leaf-first) → remove all `synced_links` → `UnwrapAll` → re-scan all 9 wrappable config targets verifying **0 dangling `mcp-pulse proxy`** entries → `BrokerControlCommand::Shutdown`.

---

## 6. Public GitHub Publishing & Security Hygiene (H6, M4, R5)
- **Public Repo:** `https://github.com/GonHunterNgh/MCP-pulse.git`
- **Identity & Clean History:** Verified numeric noreply identity `GonHunterNgh <numeric-id+GonHunterNgh@users.noreply.github.com>` for BOTH Author and Committer on `main` (CLI squash merge only, post-merge verified via `git log main --format='%an %ae %cn %ce' | sort -u`). Delete old local `develop` containing historical university email and recreate `develop` from pristine `main` + install `.git/hooks/pre-push`.
- **Full-Blob Scrub & CI Backstop:** Scan ALL objects (`git rev-list --all --objects`) + `gitleaks detect --source . --redact --verbose` against explicit denylist (personal username/ID/university domain/personal email, local scratch directories, `state.db`, `user_profiles.toml`, `.env`, `*.bak`, `pulse.sock`, real API token prefixes). Pin ALL third-party GitHub Actions in `.github/workflows/ci.yml` by full commit SHA (including SHA-pinned `gitleaks` CI step).
- **Auth:** NEVER paste SSH private keys in chat. User authenticates locally via `gh auth login` or dedicated `ssh-keygen -t ed25519` (uploading only `.pub` to GitHub).
- **Frozen macOS 15+ Gatekeeper Text (M4):** Ad-hoc signed, not notarized; recommended for devs: Build from source (`./scripts/install-local.sh`, zero quarantine); prebuilt `.zip`: drag to `/Applications` and run `xattr -dr com.apple.quarantine /Applications/MCPPulse.app` before first launch; LaunchAgent helpers have no "Open Anyway" UI; `SHA256SUMS.txt` is an integrity checksum only; never `spctl --master-disable`, never `sudo`, never claim Notarized.
