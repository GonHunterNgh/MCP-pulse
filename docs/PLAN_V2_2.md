# Implementation Plan — MCP Pulse v2.2 & Clean Public GitHub Release

- **Spec:** [SPEC_V2_2.md](SPEC_V2_2.md)
- **Dual-Brain Audit Log:** Dual-Brain 4-round review log (`STATUS: UNANIMOUS_CONSENSUS`)
- **Public GitHub Target:** `https://github.com/GonHunterNgh/MCP-pulse.git`

---

## Milestone 0 (`M0`) — Pre-Push Hygiene, Universal Builtin Cleanup & Verifiable `v2.1.1-base` on GitHub
**Goal:** Establish a 100% clean, publicly CI-verified base on `GonHunterNgh/MCP-pulse` with zero personal names/emails/paths in Git history before starting v2.2 feature commits.

1. **Purge Personal Server Names & Update Repo Links:**
   - Replace personal hardcoded server names (`muse`, `muse2`, `tri-brain-room`, `skill-manager`) in `crates/core/src/policy/profiles.rs` with the 2 universal builtins (`memory_saver`, `all_enabled`) and rename personal test names in `crates/core/tests/` (e.g., `test_distinct_profile_env_vars_not_duplicate`).
   - Update repository URLs in `README.md`, `README.vi.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/` to `https://github.com/GonHunterNgh/MCP-pulse`.
   - Update `.gitignore` to ensure `user_profiles.toml`, `state.db*`, `*.bak`, `.env*`, `*.sock` are ignored.
2. **Harden `.github/workflows/ci.yml`:**
   - Pin all GitHub Actions (`actions/checkout`, `dtolnay/rust-toolchain`, `Swatinem/rust-cache`, `actions/upload-artifact`, `actions/download-artifact`, `softprops/action-gh-release`) by full commit SHA (zero mutable `@v*` tags).
   - Add SHA-pinned `gitleaks` secret-scan step alongside the scrub-grep gate.
3. **Pristine Git Identity & History Replacement (User supplies public GitHub noreply email once):**
   - Create clean orphan commit on `main` authored & committed strictly with `GonHunterNgh <numeric-id+GonHunterNgh@users.noreply.github.com>`.
   - Delete old local `develop` (containing historical university email commits) and recreate `develop` from pristine `main`; install `.git/hooks/pre-push` blocking accidental push of non-noreply commits.
   - Verify `git log --all --format='%an %ae %cn %ce' | sort -u` shows ONLY `GonHunterNgh <noreply>`, and full-blob scan (`git rev-list --all --objects`) + `gitleaks` pass with 0 hits.
4. **Push `main` & Verify Public GitHub Actions CI (`macos-15`) GREEN:**
   - User pushes (or authorizes local `gh` / dedicated `ed25519` SSH key — **never paste private key in chat!**) `main` to `https://github.com/GonHunterNgh/MCP-pulse.git`.
   - Confirm live GitHub Actions `macos-15` CI turns **GREEN** on `main` and tag `v2.1.1-base`.

---

## Milestone 1 (`M1`) — Rust Backend (`feature/v2.2`): Schema v4, Universal Snapshot Profiles, `WrapAllSafe`, Cross-App Sync & Single-Consumer Lock
**Branch:** `feature/v2.2` branched from CI-green `v2.1.1-base`.

1. **IPC Contract (`crates/ipc`):**
   - Add commands: `SaveCurrentProfile { name, description, overwrite }`, `DeleteProfile { name }`, `WrapAllSafe { dry_run, targets }`, `SyncServerToClients { source_client, source_server, target_clients, conflict_policy, allow_stateful_sync, dry_run }`, `UnsyncServer { source_server_id, target_client, target_server_name, dry_run }`, `BreakServerLock { server_id }`; add `cascade_links: bool` (`#[serde(default)]`) to `UnwrapMcp`.
   - Add `ErrorCode::ErrTxTimeout` (`"ERR_TX_TIMEOUT"`), structured `ConflictDetail`, `ApplyProfileResult`, `WrapAllSafeResult`, `SyncedLinkDto`, `env_refs: Vec<String>`, `safety_class: String`, and `lock_owner: Option<LockOwnerDto>` on DTOs.
   - Add `BrokerControlCommand::EnterDrainMode` and `BrokerControlCommand::BreakServerLock { server_id }`; extend `BrokerReport::StubConnected` with `(stub_pid, stub_start_abstime)`.
2. **Core (`crates/core`):**
   - **SQLite Schema v4 (`storage/state_db.rs`):** Collision-proof `state.db.v3.<ts>.<pid>.bak` (`0600` + Time Machine exclusion xattr) + single `BEGIN IMMEDIATE ... COMMIT` migration adding `wrapped_servers.safety_class` and `synced_links` (`UNIQUE(source_server_id, target_client, target_server_name)` + `INDEX(source_server_id)`).
   - **Frozen `safety_class` classifier (`model/classifier.rs`):** Deterministic zero-personal-name `browser` / `stateful` / `stateless` classifier.
   - **Separate `user_profiles.toml` (`policy/profiles.rs`):** `0600`, `schema_version = 2`, `(client, server_name, enabled, wrapped)` matrix, non-destructive idempotent v1→v2 migration (`profiles.toml.v1.<ts>.<pid>.bak`, `migrated_from_v1`, name dedup), builtin delete protection, and missing-server reporting.
   - **Cross-App Sync & Canonical Removal (`config/wrap.rs`, `config/jsonc_adapter.rs`, `config/toml_adapter.rs`, `config/wal.rs`):**
     - Uniform OpenCode dual-file rule (generic `opencode` creates `opencode.jsonc` if neither exists, returns `ERR_CONFIG_CONFLICT` if both exist).
     - Lossless stub injection across all 9 wrappable targets (JSON, JSONC, OpenCode array/object, Codex TOML), alias collision loop `-shared`..`-shared-99`, canonical stub removal matching (SHA secondary only — survives reformatting; never deletes user-modified entries).
     - Complete 2-phase `WalEngine::recover_on_startup()` covering `IntentWritten` (including live SHA ≠ `sha256_before` → `needs_manual_review`), `TargetRenamed` rollback, and `Committed`.
3. **Broker (`crates/broker`):**
   - **Single-Consumer Lock (`pool.rs`, `router.rs`):** Atomic lock inside `Mutex<PoolState>` bound to `(session_id, stub_pid, stub_start_abstime)` via `LOCAL_PEERPID`/`LOCAL_PEERTOKEN` + kernel PPID host label; acquired only on operational calls (`tools/call`, `resources/read`, `prompts/get`); `last_activity_at` updated on start/completion/progress; 60s contended idle release (`in_flight_calls == 0`); `-32001` (`ERR_SERVER_IN_USE`) to contenders & one-shot `-32002` (`ERR_SESSION_DISPLACED`) to displaced owner; `BreakServerLock` + `AuditAction::BreakLock`.
   - **Drain Mode (`control.rs`, `router.rs`):** `EnterDrainMode` stops new cold wakes/sessions, drains active calls up to 30s, force-sleeps remaining upstreams leaf-first on timeout.
   - **Literal `stderr` Secret Scrubbing (`child.rs`):** Scrub every child `stderr` line with `redact_log_line` + literal env-value replacement (`len >= 6 → [REDACTED_ENV]`).
4. **Daemon & CLI (`crates/daemon`, `crates/cli`):**
   - 30s `active_tx` watchdog (`ERR_TX_TIMEOUT`), Drain-Mode Kill-Switch (drain → remove `synced_links` → `UnwrapAll` → verify 0 dangling `mcp-pulse proxy` across all 9 targets → `Shutdown`), `UnwrapMcp` `cascade_links` guard, `WrapAllSafe` per-client partial-failure recovery & retry re-validation, `SaveCurrentProfile` / `DeleteProfile` / `SyncServerToClients` / `UnsyncServer` / `BreakServerLock` RPCs + CLI subcommands.

**Verification Gate (`M1`):**
- Add ~30+ new Rust unit/integration tests covering: OpenCode dual-file conflict/create, JSON/JSONC/OpenCode-array/TOML sync round-trip + **reformatted-file removal**, single-consumer lock `-32001` & displaced `-32002` + `BreakServerLock` + 60s idle transfer, `stderr` literal env-value scrubbing, `WalEngine` crash recovery (`IntentWritten` mismatch & `TargetRenamed` rollback), 30s tx timeout, v3→v4 SQLite migration backup, `user_profiles.toml` matrix & v1→v2 idempotent migration, and `WrapAllSafe` partial failure + idempotency.
- `RUSTFLAGS="-D warnings" cargo test --workspace --locked --all-targets` — 100% PASS, 0 warnings, `ZERO_LEAKED_DEBUG_BROKERS`.

---

## Milestone 2 (`M2`) — SwiftUI v2.2 UX Overhaul (`apps/macos-ui`)
1. **Wire Contract & `L10n.swift`:** Mirror all v2.2 IPC commands/DTOs + `ErrTxTimeout` + bilingual EN/VI strings for Filters, `WrapAllSafe` Preview/Retry, Share-to-Apps sheet, Conflict/Alias dialog, Single-Consumer Lock / Release Lock button, and User Profile Snapshots.
2. **Tab 1 (`McpTabView.swift`):**
   - Status filter pills (`Running` default when running > 0 | `Start on Demand` | `Direct` | `All`) + dynamic Client filter pills.
   - Prominent **`Enable Start on Demand for All Safe (N)`** button + mandatory Preview Modal (counts, per-row risk tags, confirm checkbox, partial-failure table + **Retry Failed Only**).
   - **Aggregate expandable Restart Banner** shrinking dynamically (`3 → 2 → 1`) + `Pending first launch` row pill.
   - Row actions: prominent teal **`Enable Start on Demand`**, **`Share to Apps…`** sheet (with explicit stateful/browser single-consumer warning & conflict Skip/Alias choices + synced target chips with 1-click Unsync), **`Copy Proxy Command`** (disabled if helper missing), and **`Release Lock / Sleep Now`** on locked Shared Pool cards.
3. **Tab 3 (`ProfilesAutoTabView.swift`):**
   - Render the 2 universal builtins (`Memory Saver`, `Enable All Configured`) + user's own snapshot profiles from `user_profiles.toml` with **"Save Current Setup as Profile"** modal (name + description + overwrite confirmation) & Delete button (blocked on builtins) + explicit missing-server warning toast on restore.
   - Update Uninstall flow to verify `remaining_wrapped == 0 && remaining_links == 0 && errors == 0` before deleting binaries.

**Verification Gate (`M2`):**
- Add Swift unit tests for v2.2 DTO decoding/encoding, Tab 1 filter logic, `WrapAllSafe` partial-failure & retry state, Sync conflict/alias handling, aggregate banner shrinking, and User Profile snapshot UI state.
- `swift test --package-path apps/macos-ui -Xswiftc -warnings-as-errors` — 100% PASS, 0 warnings.

---

## Milestone 3 (`M3`) — P6 Fresh-Eyes Review, Live CI Verification & `v2.2.0` Public Release
1. Push `feature/v2.2` to `https://github.com/GonHunterNgh/MCP-pulse.git` and confirm GitHub Actions `macos-15` CI (`gitleaks`, scrub-grep, `fmt`, `clippy`, `cargo test`, `swift test`, `package-release.sh` with `ditto` + 4-binary `+x` check) passes **GREEN**.
2. Run **P6 Fresh-Eyes Review** (Muse AI #2 + Security/Code audit) against the exact public `v2.1.1-base..feature/v2.2` diff; fix any Critical/High findings immediately.
3. Reinstall v2.2 live on macOS (`./scripts/install-local.sh`) and verify real RAM footprint (~32 MB), universal profiles, Tab 1 filters, and `package-release.sh` drill.
4. Perform **CLI squash-merge** `feature/v2.2 → main` with verified `GonHunterNgh` noreply identity, verify `git log main --format='%an %ae %cn %ce' | sort -u`, push `main`, wait for `main` CI GREEN, then tag & push **`v2.2.0`** so GitHub Actions publishes the public Release `.zip` + `SHA256SUMS.txt`!
