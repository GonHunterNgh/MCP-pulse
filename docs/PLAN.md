# MCP Pulse Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task on branch `develop`. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build **MCP Pulse** — a native macOS ARM64 MCP & Application RAM Control Center powered by a single-writer Rust daemon (`mcp-pulsed`), an instant ultra-low-token Rust CLI (`mcp-pulse`) for both humans and AI agents, and a lightweight native SwiftUI Menu Bar + Dashboard app (`MCPPulse.app`).

**Architecture:** A Cargo workspace (`crates/core`, `crates/ipc`, `crates/daemon`, `crates/cli`) compiles the headless LaunchAgent daemon (`mcp-pulsed`, ~10–15 MB RAM) and thin socket-only CLI (`mcp-pulse`, 0 MB idle). A SwiftPM macOS app (`apps/macos-ui`, Swift 6.4 + SwiftUI + Swift Charts, ~15–25 MB RAM) connects to `mcp-pulsed` over a length-prefixed binary Unix Domain Socket (zero FFI boilerplate) and streams 5s foreground heartbeats. All config edits across the 7 detected AI clients execute sequentially inside the daemon actor through a crash-safe 2-phase WAL using `F_FULLFSYNC`, format-preserving CST/TOML/YAML patchers, and SQLite-backed idempotency.

**Tech Stack:** Rust 1.100 (`tokio`, `serde`, `serde_json`, `rusqlite`, `jsonc-parser`, `toml_edit`, `serde_yaml_ng`, `notify`, `secrecy`, `zeroize`, `hmac`, `sha2`, `url`, `clap`, `libc`, `tracing`), Swift 6.4 (`SwiftUI`, `AppKit`, `Charts`, `Security`, `Network`/POSIX Unix Socket), macOS LaunchAgent + shell packaging (`scripts/bundle-macos.sh`).

**Spec:** [SPEC.md](SPEC.md) | **Dual-Brain Audit:** Antigravity ↔ Muse AI (`UNANIMOUS_CONSENSUS`)

## Global Constraints

- Target platform: macOS 14+ ARM64 (Apple Silicon), userland only (no root, no SIP disable, no App Sandbox entitlement).
- Repository path: `$REPO` (repo root); ALL code & templates resolve `$HOME` dynamically (never hardcode `/Users/<name>`).
- Git workflow: ALL development on branch `develop`; draft logs in `.scratch/` (`.gitignore`d); before merging to `main`, run full Muse diff review (`git diff main..develop`) + OpenCode QA verification, then squash merge to `main`.
- Memory budget: `mcp-pulsed` ≤ 20 MB RSS/footprint; `MCPPulse.app` ≤ 35 MB when Dashboard open, ≤ 20 MB in Menu Bar idle.
- Secret invariant: NO `env` values, headers, tokens, or credentials may EVER appear in IPC payloads, `idempotency_cache`, UI state, CLI output, diffs, `audit-*.jsonl`, or `daemon.log`.
- Persistence invariant: Every WAL journal, stash, backup, and target config write MUST use temp-file → `fcntl(fd, F_FULLFSYNC)` → atomic `rename` → `F_FULLFSYNC(parent_dir)`.
- Single-writer invariant: `mcp-pulse` CLI NEVER bypasses `mcp-pulsed` to mutate or read state directly.
- Daemon directories `~/.config/mcp-pulse` and `~/.local/share/mcp-pulse` MUST be `chmod 0700` + `xattr com.apple.metadata:com_apple_backup_excludeItem` excluded from Time Machine; files `0600`.
- Total RAM measurements report BOTH `self_phys_footprint_mb` and `tree_upper_bound_mb`; auto-reap policies NEVER trigger on summed tree upper bounds.

---

## File Structure Map

```text
$REPO/mcp-pulse/
├── Cargo.toml                                # Workspace root (resolver = "2")
├── .gitignore                                # Ignores target/, .build/, .scratch/, *.app
├── README.md                                 # Quickstart, architecture, threat model
├── crates/
│   ├── ipc/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs                        # Public exports
│   │       ├── framing.rs                    # [ver:u8=1][len:u32 BE][JSON], MAX 1MiB, pre-alloc guard
│   │       ├── protocol.rs                   # Request/Response envelopes, CompactSnapshot, KillJob, Events
│   │       └── errors.rs                     # Canonical ErrorCode enum (ERR_BUSY, ERR_CAS_MISMATCH, ...)
│   ├── core/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── paths.rs                      # Dynamic XDG/macOS paths, chmod 0700, TM xattr, sun_path<=103
│   │       ├── fs_sync.rs                    # F_FULLFSYNC file & parent dir + atomic_write_file + zero_unlink
│   │       ├── macos/
│   │       │   ├── mod.rs
│   │       │   ├── sys_memory.rs             # host_statistics64, vm.swapusage, memorystatus_vm_pressure_level
│   │       │   ├── proc_collect.rs           # proc_listpids, proc_pid_rusage(V4), KERN_PROCARGS2, proc_pidpath
│   │       │   ├── fd_probe.rs               # PROC_PIDLISTFDS, PROC_PIDFDPIPEINFO, PROC_PIDFDSOCKETINFO + PoC capability flag
│   │       │   └── code_sign.rs              # LOCAL_PEERTOKEN audit_token_t -> SecCodeCopyGuestWithAttributes
│   │       ├── model/
│   │       │   ├── mod.rs
│   │       │   ├── fingerprint.rs            # Denylist>Allowlist env classifier, url::Url, HMAC-SHA256 salt
│   │       │   ├── catalog_vi.rs             # Embedded plain-Vietnamese MCP dictionary + fallback heuristics
│   │       │   ├── classifier.rs             # 3-layer grouper (MCP -> AI Hosts/Dev -> .app bundles, Chromium ancestor rule)
│   │       │   └── orphan.rs                 # observed_lineage, 5-sample idle thresholds, PoC fail-safe SUSPECTED_ORPHAN
│   │       ├── config/
│   │       │   ├── mod.rs                    # ClientId enum (7 clients) + ConfigAdapter trait + project-level detector
│   │       │   ├── jsonc_adapter.rs          # Antigravity, OpenCode(jsonc+json), Claude Desktop/Code, VS Code via CstRootNode
│   │       │   ├── toml_adapter.rs           # Codex [mcp_servers.*] + subtables via toml_edit
│   │       │   ├── yaml_adapter.rs           # Hermes in-place enabled flip + serde_yaml_ng validation
│   │       │   ├── stash.rs                  # StashCodec trait + Plaintext0600Stash + atomic rolling backups (20)
│   │       │   ├── wal.rs                    # 5-step atomic journal + CAS + startup crash recovery + NEEDS_MANUAL_REVIEW
│   │       │   └── flag_verifier.rs          # Per-server FlagVerifier (24h floor, 7d re-arm, external watcher clear)
│   │       ├── policy/
│   │       │   ├── mod.rs
│   │       │   ├── denylist.rs               # Immutable hard denylist + target-bound ui_confirm_nonce (60s)
│   │       │   ├── circuit_breaker.rs        # 3 kills / 10 min respawn detector -> HOST_MANAGED
│   │       │   ├── killer.rs                 # Leaf-first SIGTERM(5s)->SIGKILL with PID+start_abstime+path+args re-check
│   │       │   └── profiles.rs               # Built-in (minimal, dev, full) & custom profiles TOML loader
│   │       └── storage/
│   │           ├── mod.rs
│   │           ├── state_db.rs               # SQLite WAL: idempotency_cache(24h), processed_tx_ids, strategy_overrides
│   │           └── audit_log.rs              # Daily append-only audit-YYYY-MM-DD.jsonl + F_FULLFSYNC + 30d prune
│   ├── daemon/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── main.rs                       # Startup lock-then-probe sequence, tracing 5MBx3 rotation
│   │       ├── actor.rs                      # Single-owner ManagerState, control_tx(256), heartbeat_tx(16), Semaphore(8)
│   │       ├── watcher.rs                    # notify debounce 200ms + recent_writes self-write ignore
│   │       ├── reaper.rs                     # Auto-Orphan (PoC-gated) & Auto-Idle (heartbeat-gated) submission to actor
│   │       └── server.rs                     # UnixListener accept(), LOCAL_PEERTOKEN/LOCAL_PEERPID capture, ui_session
│   └── cli/
│       ├── Cargo.toml
│       └── src/
│           ├── main.rs                       # clap CLI: status, list, apps, kill, clean, mcp, profile, daemon
│           ├── client.rs                     # Socket-first probe -> plist check -> launchctl kickstart (10s backoff)
│           └── launchd.rs                    # daemon install/uninstall/start/stop/status + plist generator
├── apps/
│   └── macos-ui/
│       ├── Package.swift                     # Swift 6.4 executable target MCPPulse (macOS 14+)
│       ├── Resources/Info.plist.template     # LSUIElement=true, CFBundleIdentifier=dev.mcppulse.app
│       └── Sources/MCPPulse/
│           ├── MCPPulseApp.swift             # @main MenuBarExtra + Dashboard WindowGroup (destroy VM on close)
│           ├── IPC/
│           │   ├── SocketClient.swift        # POSIX Unix Socket + [ver][len BE][JSON] + exponential backoff reconnect
│           │   └── Models.swift              # Codable mirrors of crates/ipc/src/protocol.rs
│           ├── Services/
│           │   ├── AppCoordinator.swift      # Live snapshot state, 5s foreground heartbeat, intent UUID generator
│           │   └── AppTerminator.swift       # NSRunningApplication.terminate() for .app bundles ONLY
│           └── Views/
│               ├── MenuBarPopoverView.swift  # Quick RAM pressure bar, active MCPs, 1-click clean, quick profile
│               ├── DashboardView.swift       # 4-tab container (MCP, Apps, Profiles & Auto, Audit)
│               ├── McpTabView.swift          # Plain-Vietnamese MCP cards, toggle, dry-run kill preview
│               ├── AppsTabView.swift         # Grouped .app rows + 120-sample Swift Charts sparkline
│               ├── ProfilesAutoTabView.swift # Presets, Safe/Auto-Reap toggles, Protected List
│               └── AuditTabView.swift        # Daily timeline + 1-click Config Undo
├── scripts/
│   ├── bundle-macos.sh                       # swift build -c release + .app assembly + ad-hoc codesign
│   └── install-local.sh                      # Builds Rust+Swift, installs CLI/daemon/app/LaunchAgent/Skill
└── skills/
    └── mcp-pulse/
        └── SKILL.md                          # 15-line Agent Skill for Antigravity & OpenCode
```

---

## Execution Roadmap & Bite-Sized TDD Tasks

### Milestone 1 — Workspace Bootstrap & macOS Telemetry PoC (Critical Gate)

#### Task 1: Workspace Scaffold, Safe FS Sync (`F_FULLFSYNC`) & macOS Syscall PoC
**Files:**
- Create: `Cargo.toml`, `.gitignore`, `crates/ipc/Cargo.toml`, `crates/core/Cargo.toml`, `crates/daemon/Cargo.toml`, `crates/cli/Cargo.toml`
- Create: `crates/core/src/paths.rs`, `crates/core/src/fs_sync.rs`
- Create: `crates/core/src/macos/{mod.rs,sys_memory.rs,proc_collect.rs,fd_probe.rs,code_sign.rs}`
- Test: `crates/core/tests/macos_telemetry_poc.rs`

**Interfaces:**
- Produces:
  - `paths::AppPaths::resolve() -> Result<AppPaths>` (creates & repairs `chmod 0700`, applies Time Machine xattr `com.apple.metadata:com_apple_backup_excludeItem`, asserts `socket_path.as_os_str().len() <= 103` with `/tmp/mcp-pulse-<uid>/pulse.sock` fallback)
  - `fs_sync::full_fsync_file(&File) -> io::Result<()>`, `fs_sync::full_fsync_dir(&Path) -> io::Result<()>`, `fs_sync::atomic_write_0600(&Path, &[u8]) -> io::Result<()>`, `fs_sync::zero_and_unlink(&Path) -> io::Result<()>`
  - `macos::sys_memory::read_system_memory() -> Result<SystemMemory>` (`total_bytes`, `used_bytes`, `wired_bytes`, `compressed_bytes`, `swap_used_bytes`, `pressure: MemoryPressure`)
  - `macos::proc_collect::collect_all_processes() -> Result<Vec<RawProcess>>` (`pid`, `ppid`, `pgid`, `uid`, `start_abstime`, `exe_path`, `args`, `cwd`, `env_pairs_redacted_handle`, `phys_footprint_bytes`, `resident_bytes`, `user_time_ns`, `sys_time_ns`, `disk_read_bytes`, `disk_write_bytes`)
  - `macos::fd_probe::probe_capabilities() -> FdProbeCapabilities` (`pipe_eof_supported: bool`, `socket_state_supported: bool`) + `probe_process_fds(pid: u32) -> Result<FdSummary>`
  - `macos::code_sign::verify_peer_audit_token(token: audit_token_t, expected_bundle_id: &str) -> PeerCodeSignStatus`

- [ ] **Step 1: Initialize git repo on branch `develop` and scaffold Cargo workspace files**
  Create `$REPO/mcp-pulse`, `git init -b main && git commit --allow-empty -m "chore: init repo" && git checkout -b develop`, write workspace `Cargo.toml` and crate manifests.
- [ ] **Step 2: Write the failing macOS Telemetry & FD PoC integration test (`crates/core/tests/macos_telemetry_poc.rs`)**
  Test verifies: (a) `read_system_memory()` returns `total_bytes > 0` and valid `MemoryPressure`; (b) `collect_all_processes()` finds the current test PID with `phys_footprint_bytes > 0` and `start_abstime > 0`; (c) spawns a child subprocess holding a stdin pipe, closes parent write-end, calls `probe_process_fds(child.id())` to empirically determine `FdProbeCapabilities.pipe_eof_supported` on macOS 27.2; (d) binds a local TCP listener + connected socket in child to verify `socket_state_supported`; (e) verifies `atomic_write_0600` sets mode `0600` and `AppPaths` sets `0700` + TM xattr.
- [ ] **Step 3: Run test to verify it fails**
  Run: `cargo test -p mcp-pulse-core --test macos_telemetry_poc`
  Expected: FAIL (modules not yet implemented).
- [ ] **Step 4: Implement `paths.rs`, `fs_sync.rs`, and `crates/core/src/macos/*`**
  Implement `F_FULLFSYNC` via `libc::fcntl(fd, libc::F_FULLFSYNC)`, `proc_pid_rusage(RUSAGE_INFO_V4)`, `KERN_PROCARGS2` parser, `host_statistics64`, `kern.memorystatus_vm_pressure_level`, `PROC_PIDFDPIPEINFO`/`PROC_PIDFDSOCKETINFO` probe with explicit fail-safe capability detection (if pipe/socket kernel info is unavailable, `FdProbeCapabilities` permanently records `false` → caps orphans at `SUSPECTED_ORPHAN`), and `LOCAL_PEERTOKEN` `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAuditToken)` wrapper.
- [ ] **Step 5: Run PoC test and verify PASS on real macOS ARM64**
  Run: `cargo test -p mcp-pulse-core --test macos_telemetry_poc -- --nocapture`
  Expected: PASS; inspect printed PoC output confirming real `phys_footprint` and `FdProbeCapabilities` flags.
- [ ] **Step 6: Commit Milestone 1 foundation on `develop`**
  `git add . && git commit -m "feat(core): add workspace, F_FULLFSYNC helpers, and macOS telemetry PoC"`

---

### Milestone 2 — Fingerprint, 3-Layer Classifier, Plain-Vietnamese Catalog & Orphan Engine

#### Task 2: Salted Fingerprint, Plain-Vietnamese Dictionary & 3-Layer Process Classifier
**Files:**
- Create: `crates/core/src/model/{mod.rs,fingerprint.rs,catalog_vi.rs,classifier.rs,orphan.rs}`
- Test: `crates/core/tests/classifier_and_orphan_tests.rs`

**Interfaces:**
- Consumes: `RawProcess`, `FdSummary`, `FdProbeCapabilities` from Task 1; `ConfiguredServer` from Task 3 (shared lightweight DTO defined in `model/mod.rs`).
- Produces:
  - `fingerprint::compute_fingerprint(exe, args, cwd, env_pairs, salt: &[u8; 32]) -> ServerFingerprint` (Denylist ALWAYS overrides Allowlist; `url::Url::parse` userinfo/query check; 16-byte hex `HMAC-SHA256` for secrets)
  - `catalog_vi::describe_server(name: &str, cmd: &str, args: &[String]) -> ServerDescriptionVi`
  - `classifier::classify_snapshot(procs: &[RawProcess], configured: &[ConfiguredServer], lineage: &mut LineageTracker, caps: FdProbeCapabilities) -> ClassifiedSnapshot`
  - `orphan::evaluate_orphan(proc, lineage, fds, samples, is_shared_daemon, caps) -> OrphanVerdict` (`NotOrphan | SuspectedOrphan | VerifiedOrphan`)

- [ ] **Step 1: Write failing unit tests (`crates/core/tests/classifier_and_orphan_tests.rs`)**
  Cover:
  1. `muse` vs `muse2` (same `muse-server.mjs`, different `MUSE_PROFILE_DIR`) produce **distinct** fingerprints and are NOT flagged `DUPLICATE`.
  2. Denylist precedence: `API_KEY_DIR=/foo` is classified `SECRET` (HMAC'd, never raw-hashed); URL `https://user:pass@host` is reclassified `SECRET`.
  3. Two instances differing ONLY by a secret token value produce **distinct** fingerprints via salted HMAC without exposing plaintext.
  4. Chromium ancestor chain: `chrome-devtools-mcp -> chromium --headless=new --user-data-dir=/var/folders/... -> Renderer` ALL join MCP subtree; user Chrome (`/Applications/Google Chrome.app` or `--user-data-dir=~/.chrome-debug-profile` or `~/Library/Application Support/Google/Chrome Beta`) is STRICTLY excluded into User Apps group.
  5. `.app` grouping collapses 5 Chrome helpers into 1 row reporting BOTH `self_mb` per child and `tree_upper_bound_mb`, while excluding MCP-claimed PIDs and hiding `/System/...` & UID 0 by default.
  6. `observed_lineage` preserves original parent after reparenting to PID 1; idle threshold accepts `< 0.1% CPU` & `< 4096 B/sample` across 5 samples; `SHARED_DAEMON` excludes both stdio and HTTP daemons; when `caps.pipe_eof_supported == false`, stdio orphan caps strictly at `SuspectedOrphan`.
- [ ] **Step 2: Run test to verify failure**
  Run: `cargo test -p mcp-pulse-core --test classifier_and_orphan_tests`
- [ ] **Step 3: Implement `fingerprint.rs`, `catalog_vi.rs`, `classifier.rs`, `orphan.rs`**
  Include built-in Vietnamese catalog (`claude-mem`, `codegraph`, `chrome-devtools`, `muse`, `muse2`, `skill-manager`, `tri-brain-room`, `context7`, `context-monitor`, `aki`, `node_repl`, `chatgpt`, plus heuristic fallback).
- [ ] **Step 4: Run tests to verify PASS**
  Run: `cargo test -p mcp-pulse-core --test classifier_and_orphan_tests`
  Expected: ALL 6 test suites PASS.
- [ ] **Step 5: Commit**
  `git add crates/core/src/model crates/core/tests/classifier_and_orphan_tests.rs && git commit -m "feat(core): add salted fingerprint, 3-layer classifier, Vietnamese catalog, and orphan detector"`

---

### Milestone 3 — 7-Client Format-Preserving Config Adapters & Crash-Safe 2-Phase WAL

#### Task 3: Format-Preserving Adapters (JSONC `CstRootNode`, TOML `toml_edit`, YAML Hermes)
**Files:**
- Create: `crates/core/src/config/{mod.rs,jsonc_adapter.rs,toml_adapter.rs,yaml_adapter.rs}`
- Test: `crates/core/tests/config_adapters_tests.rs`

**Interfaces:**
- Produces:
  - `ClientId` (`Antigravity`, `OpenCodeJsonc`, `OpenCodeJson`, `ClaudeDesktop`, `ClaudeCode`, `VsCode`, `Codex`, `Hermes`)
  - `ConfigAdapter` trait: `list_servers(&self, raw: &str) -> Result<Vec<ParsedServer>>`, `patch_toggle_flag(&self, raw: &str, server: &str, enabled: bool) -> Result<String>`, `patch_remove_for_stash(&self, raw: &str, server: &str) -> Result<(String, StashedBlock)>`, `patch_restore_from_stash(&self, raw: &str, server: &str, block: &StashedBlock) -> Result<String>`, `validate_syntax(&self, raw: &str) -> Result<()>`
  - `detect_project_level_configs(live_mcps: &[LiveMcp]) -> Vec<ProjectLevelConfigHint>` (Read-only detection of `.mcp.json`, `.vscode/mcp.json`, `.opencode/opencode.json`)

- [ ] **Step 1: Write failing tests (`crates/core/tests/config_adapters_tests.rs`)**
  Cover all real machine formats with fixture files:
  1. **JSONC (`opencode.jsonc`)** with `//` comments, `/* */` block comments, `https://` URLs, and mixed `enabled: true` / `disabled: false`: test canonicalization (has `enabled` → flip; has `disabled` → flip; has both → remove `disabled` & set `enabled`; has neither → insert `"enabled": false` at end of object) across **4 positions (first, middle, last, sole entry)** verifying 100% comment preservation and valid JSONC re-parse!
  2. **JSON Stash & Remove / Restore** (`mcp_config.json`, `opencode.json`, `claude_desktop_config.json`, `.claude.json`, `mcp.json` preserving `inputs`): remove first/middle/last/sole server with zero trailing-comma corruption, restore byte-equivalently preserving `env` (kept opaque as `SecretString`).
  3. **TOML (`codex/config.toml`)** via `toml_edit`: removing `node_repl` atomically extracts BOTH `[mcp_servers.node_repl]` AND `[mcp_servers.node_repl.env]` into `StashedBlock`, leaves surrounding comments intact, and restores BOTH tables losslessly!
  4. **YAML (`hermes/config.yaml`)**: in-place 1-line flip `enabled: true` ↔ `enabled: false` preserves comments, anchors, indentation, and passes `serde_yaml_ng` validation; verify anchor/alias refusal guard if block-removal is ever invoked on an anchored node.
- [ ] **Step 2: Run test to verify failure**
  Run: `cargo test -p mcp-pulse-core --test config_adapters_tests`
- [ ] **Step 3: Implement `jsonc_adapter.rs` (using `jsonc_parser::cst::CstRootNode::parse`), `toml_adapter.rs` (`toml_edit`), `yaml_adapter.rs` (`serde_yaml_ng` + span patcher)**
- [ ] **Step 4: Run tests to verify PASS**
  Run: `cargo test -p mcp-pulse-core --test config_adapters_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/core/src/config crates/core/tests/config_adapters_tests.rs && git commit -m "feat(config): add format-preserving JSONC, TOML, and YAML adapters for 7 clients"`

#### Task 4: Crash-Safe 2-Phase WAL, Plaintext `0600` Stash, SQLite State DB & `FlagVerifier`
**Files:**
- Create: `crates/core/src/config/{stash.rs,wal.rs,flag_verifier.rs}`
- Create: `crates/core/src/storage/{mod.rs,state_db.rs,audit_log.rs}`
- Test: `crates/core/tests/wal_recovery_and_storage_tests.rs`

**Interfaces:**
- Consumes: `fs_sync::*`, `ConfigAdapter`.
- Produces:
  - `StashCodec` trait + `Plaintext0600Stash` (key `(client_id, server_name)`, atomic `.tmp` + `F_FULLFSYNC` + `rename` + `F_FULLFSYNC(dir)`, atomic rolling backups max 20/client with zero-overwrite rotation)
  - `WalEngine::execute_disable(...) -> Result<TxOutcome>`, `WalEngine::execute_enable(...) -> Result<TxOutcome>`, `WalEngine::recover_on_startup() -> Result<RecoveryReport>`
  - `StateDb` (SQLite `PRAGMA synchronous = FULL; PRAGMA journal_mode = WAL;`: `idempotency_cache` TTL 24h, `processed_tx_ids`, `server_strategy_overrides`, `flag_pending_verify`)
  - `AuditLog::append_redacted(&AuditEntry) -> Result<()>` (daily `audit-YYYY-MM-DD.jsonl`, `F_FULLFSYNC`, 30d prune, compile-time secret-free struct)
  - `FlagVerifier::record_flag_disable(...)`, `on_live_snapshot(...)`, `on_external_config_reload(...)` (24h floor, auto-rearm up to 7d if still disabled, clear immediately on manual re-enable)

- [ ] **Step 1: Write failing crash-injection & recovery tests (`crates/core/tests/wal_recovery_and_storage_tests.rs`)**
  Simulate crashes at EVERY WAL state for BOTH Disable (`PREPARING`, `STASH_WRITTEN`, `TARGET_WRITTEN`) AND Enable (`PREPARING`, `TARGET_WRITTEN`, `STASH_REMOVED`):
  1. Crash at `STASH_WRITTEN` with target unchanged → clean rollback, stash zero-unlinked.
  2. Crash at `STASH_WRITTEN` with target == `sha256_after` & `!server_exists` → finishes `COMMITTED`, writes audit ONCE (verify re-running recovery does NOT duplicate audit entry!).
  3. Crash at `STASH_WRITTEN` with external edit (`h ∉ {before, after}`) → enters `NEEDS_MANUAL_REVIEW`, keeps BOTH backup & stash untouched!
  4. Crash at `STASH_REMOVED` (Enable) → finishes `COMMITTED` cleanly.
  5. CAS mismatch during Step 4 → aborts cleanly with `ERR_CAS_MISMATCH`, never overwrites external edit.
  6. `StateDb` idempotency store survives restart, returns cached redacted response, and `FlagVerifier` catches lazy-loaded respawn hours later + clears on manual re-enable.
- [ ] **Step 2: Run test to verify failure**
  Run: `cargo test -p mcp-pulse-core --test wal_recovery_and_storage_tests`
- [ ] **Step 3: Implement `stash.rs`, `wal.rs`, `flag_verifier.rs`, `state_db.rs`, `audit_log.rs`**
- [ ] **Step 4: Run tests to verify PASS**
  Run: `cargo test -p mcp-pulse-core --test wal_recovery_and_storage_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/core/src/config crates/core/src/storage crates/core/tests/wal_recovery_and_storage_tests.rs && git commit -m "feat(wal): add 2-phase F_FULLFSYNC WAL, recovery, SQLite idempotency, and FlagVerifier"`

---

### Milestone 4 — Safety Policy, Leaf-First Async Killer, IPC Protocol & Daemon Actor

#### Task 5: Hard Denylist, Target-Bound Nonce, Circuit Breaker, Profiles & Leaf-First Killer
**Files:**
- Create: `crates/core/src/policy/{mod.rs,denylist.rs,circuit_breaker.rs,killer.rs,profiles.rs}`
- Test: `crates/core/tests/policy_and_killer_tests.rs`

**Interfaces:**
- Consumes: `RawProcess`, `proc_collect::verify_pid_identity`.
- Produces:
  - `PolicyEngine::check_kill_allowed(target: &ProcessIdentity, caller: &CallerKind, nonce: Option<&str>) -> Result<()>`
  - `PolicyEngine::mint_ui_confirm_nonce(target: &ProcessIdentity, ui_session_id: Uuid) -> Result<ConfirmNonce>` (128-bit CSPRNG, single-use, TTL 60s, rejected for non-UI callers!)
  - `CircuitBreaker::record_kill(server_key) -> BreakerState` (3 kills / 10 min → `LockedHostManaged`)
  - `killer::execute_leaf_first_kill(subtree: Vec<ProcessIdentity>, force: bool, dry_run: bool) -> KillReport` (re-verifies `start_abstime + exe_path + args_sha256` immediately before `SIGTERM` AND before `SIGKILL`; never kills client PGID)
  - `ProfileStore::load_or_init_defaults()` (`minimal`, `dev`, `full` + user custom profiles)

- [ ] **Step 1: Write failing tests (`crates/core/tests/policy_and_killer_tests.rs`)**
  Cover: (a) `opencode-cli serve` and AI hosts rejected unconditionally for CLI/Agent callers; (b) `ui_confirm_nonce` works ONCE for exact `(pid, start_abstime, ui_session_id)`, fails if replayed, fails if bound to another PID, fails with `ERR_NONCE_EXPIRED` after TTL; (c) Circuit breaker trips on 4th kill within 10 min; (d) Live subprocess test: spawns a mock parent + child sleep process, verifies leaf-first `SIGTERM` termination, AND tests `PID_REUSED` abort when passing a mismatched `start_abstime`.
- [ ] **Step 2: Run test to verify failure**
  Run: `cargo test -p mcp-pulse-core --test policy_and_killer_tests`
- [ ] **Step 3: Implement `denylist.rs`, `circuit_breaker.rs`, `killer.rs`, `profiles.rs`**
- [ ] **Step 4: Run tests to verify PASS**
  Run: `cargo test -p mcp-pulse-core --test policy_and_killer_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/core/src/policy crates/core/tests/policy_and_killer_tests.rs && git commit -m "feat(policy): add hard denylist, target-bound nonce, circuit breaker, and leaf-first killer"`

#### Task 6: Binary Length-Prefixed IPC Crate (`crates/ipc`)
**Files:**
- Create: `crates/ipc/src/{lib.rs,framing.rs,protocol.rs,errors.rs}`
- Test: `crates/ipc/tests/framing_tests.rs`

**Interfaces:**
- Produces:
  - `framing::read_frame<R: AsyncRead>(r: &mut R) -> Result<Vec<u8>, FrameError>` (reads 5B `[ver:u8][len:u32 BE]`; checks `ver == 1` → `ERR_UNSUPPORTED_VERSION`; checks `len <= 1_048_576` BEFORE allocation → `ERR_FRAME_TOO_LARGE`)
  - `framing::write_frame<W: AsyncWrite>(w: &mut W, payload: &[u8]) -> Result<(), FrameError>`
  - `RequestEnvelope { request_id: Uuid, idempotency_key: Option<String>, command: Command }` (daemon enforces mandatory `Some(non_empty)` for all mutations)
  - `ResponseEnvelope { request_id: Uuid, replayed: bool, payload: ResponsePayload }`
  - `CompactStatus`, `CompactListItem`, `KillJobAccepted`, `DaemonEvent` (strictly secret-free types!)

- [ ] **Step 1: Write failing framing & DoS guard tests (`crates/ipc/tests/framing_tests.rs`)**
  Test: valid round-trip, split TCP/Unix chunks (partial reads), coalesced back-to-back frames, `ver = 0x02` → `ERR_UNSUPPORTED_VERSION`, `len = 0xFFFF_FFFF` (4 GiB) rejected BEFORE allocating memory (`ERR_FRAME_TOO_LARGE`), and `CompactStatus` serialization stays < 250 bytes.
- [ ] **Step 2: Run test to verify failure**
  Run: `cargo test -p mcp-pulse-ipc`
- [ ] **Step 3: Implement `framing.rs`, `protocol.rs`, `errors.rs`**
- [ ] **Step 4: Run tests to verify PASS**
  Run: `cargo test -p mcp-pulse-ipc`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ipc && git commit -m "feat(ipc): add length-prefixed framing protocol with pre-alloc DoS guard"`

#### Task 7: Single-Writer Daemon (`crates/daemon` — `mcp-pulsed`)
**Files:**
- Create: `crates/daemon/src/{main.rs,actor.rs,watcher.rs,reaper.rs,server.rs}`
- Test: `crates/daemon/tests/daemon_integration_tests.rs`

**Interfaces:**
- Consumes: `mcp-pulse-core`, `mcp-pulse-ipc`.
- Produces: Executable `mcp-pulsed` implementing:
  - Lock-then-probe startup (`mkdir/chmod 0700` → `flock(daemon.lock)` → `recover_journal()` → probe stale socket → `bind` + `chmod 0600`)
  - Dedicated `heartbeat_tx: mpsc(16)` + `control_tx: mpsc(256)` (`try_send` → `ERR_BUSY` backpressure)
  - Non-blocking async kill dispatch via `Semaphore(8)` + duplicate `(pid, start_abstime)` → `ERR_KILL_IN_PROGRESS`
  - Concurrent same-`idempotency_key` coalescing via in-flight `broadcast` waiter (F4a)
  - `notify` watcher with 200ms debounce + `recent_writes` self-write ignore + external `FlagVerifier` clear
  - 2s telemetry tick + heartbeat-gated Auto-Idle Reaper (pauses when UI disconnected >15s or silent >20s) + PoC-gated Auto-Orphan Reaper
  - `accept()` immediate capture of `getpeereid()`, `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN` (`audit_token_t`) for `ui_session`

- [ ] **Step 1: Write failing end-to-end daemon integration tests (`crates/daemon/tests/daemon_integration_tests.rs`)**
  Using an isolated `TempDir` socket + fake client config dir:
  1. Startup lock prevents second instance (`ALREADY_RUNNING`); stale socket file after simulated crash is unlinked cleanly.
  2. Mutation without `idempotency_key` returns `ERR_MISSING_IDEMPOTENCY_KEY`; two concurrent mutations with the SAME `idempotency_key` execute ONCE and both receive cached `ResponseEnvelope`.
  3. Async kill of a real spawned dummy child returns `ACCEPTED` in `< 200ms` (does NOT block concurrent `Status` query!), then emits `KillCompleted` event.
  4. CLI-like peer attempting to kill protected target or mint `ui_confirm_nonce` is hard-rejected with `ERR_FORBIDDEN_PROTECTED_TARGET`.
  5. Heartbeat silence > 20s transitions `foreground_state` to `Unknown` and pauses Auto-Idle Reaper.
- [ ] **Step 2: Run test to verify failure**
  Run: `cargo test -p mcp-pulse-daemon`
- [ ] **Step 3: Implement `main.rs`, `actor.rs`, `watcher.rs`, `reaper.rs`, `server.rs`**
- [ ] **Step 4: Run tests to verify PASS**
  Run: `cargo test -p mcp-pulse-daemon`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/daemon && git commit -m "feat(daemon): implement single-writer mcp-pulsed actor, Unix socket server, watcher, and reaper"`

---

### Milestone 5 — Ultra-Low-Token Agent CLI & LaunchAgent Lifecycle

#### Task 8: Socket-Only CLI (`crates/cli` — `mcp-pulse`) & Agent Skill
**Files:**
- Create: `crates/cli/src/{main.rs,client.rs,launchd.rs}`
- Create: `skills/mcp-pulse/SKILL.md`
- Test: `crates/cli/tests/cli_e2e_tests.rs`

**Interfaces:**
- Consumes: `mcp-pulse-ipc` ONLY (NO direct `mcp-pulse-core` state mutation or process kill!).
- Produces: Binary `mcp-pulse` supporting:
  - `mcp-pulse status [--compact] [--json]`
  - `mcp-pulse list [--compact] [--fields ...] [--since-seq N] [--limit 10]`
  - `mcp-pulse apps [--compact] [--limit 10]`
  - `mcp-pulse kill <pid> --start <abstime> [--force] [--dry-run] [--wait] [--idempotency-key <k>]`
  - `mcp-pulse clean [--orphans] [--idle] [--dry-run]`
  - `mcp-pulse mcp list|enable|disable <client> <server> [--dry-run]`
  - `mcp-pulse profile list|apply <name> [--dry-run]`
  - `mcp-pulse daemon install|uninstall|start|stop|status`

- [ ] **Step 1: Write failing CLI tests (`crates/cli/tests/cli_e2e_tests.rs`)**
  Test: (a) socket probe runs first; when socket absent AND plist absent → exits cleanly with `{"error":"NOT_INSTALLED",...}`; (b) connected to a running test `mcp-pulsed`, `mcp-pulse status --compact` prints valid single-line JSON `< 300 bytes` with Vietnamese `summary` and zero secrets; (c) `mcp-pulse mcp disable --dry-run` returns redacted preview without modifying file; (d) `mcp-pulse kill ... --wait` polls `job_status` and reports `freed_mb`.
- [ ] **Step 2: Run test to verify failure**
  Run: `cargo test -p mcp-pulse-cli`
- [ ] **Step 3: Implement `main.rs`, `client.rs` (probe-first → plist check → `launchctl kickstart` 10s backoff), `launchd.rs`, and `skills/mcp-pulse/SKILL.md`**
- [ ] **Step 4: Run tests to verify PASS**
  Run: `cargo test -p mcp-pulse-cli`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/cli skills/mcp-pulse && git commit -m "feat(cli): add socket-only mcp-pulse CLI, LaunchAgent management, and agent skill"`

---

### Milestone 6 — Native SwiftUI macOS App (`MCPPulse.app`), Packaging & QA Gate

#### Task 9: SwiftPM App Core — Length-Prefixed Unix Socket Client, Reconnect & 5s Heartbeat
**Files:**
- Create: `apps/macos-ui/Package.swift`, `apps/macos-ui/Resources/Info.plist.template`
- Create: `apps/macos-ui/Sources/MCPPulse/IPC/{SocketClient.swift,Models.swift}`
- Create: `apps/macos-ui/Sources/MCPPulse/Services/{AppCoordinator.swift,AppTerminator.swift}`
- Test: `apps/macos-ui/Tests/MCPPulseTests/IPCClientTests.swift`

**Interfaces:**
- Consumes: `mcp-pulsed` Unix Socket v1 binary framing (`[ver=1][len BE][JSON]`).
- Produces:
  - `SocketClient` (async Swift actor: POSIX `AF_UNIX`, exact length-prefixed framing with `<= 1 MiB` guard, exponential backoff `100ms → 2s` reconnect + full snapshot resync on reconnect, `ui_session` handshake)
  - `AppCoordinator` (`@Observable @MainActor`: lightweight Menu Bar summary always alive; Dashboard view model allocated lazily & released on window close; 120-sample ring buffer for RAM history; 5s periodic + `didActivateApplicationNotification` foreground heartbeat; single intent `UUID` per click reused on retry)
  - `AppTerminator.gracefulQuit(bundleId:pid:)` (`NSRunningApplication.terminate()` for `.app` User Apps ONLY)

- [ ] **Step 1: Write failing Swift XCTest / Swift Testing suite (`IPCClientTests.swift`)**
  Test: (a) length-prefixed encoder/decoder handles split chunks & rejects `len > 1 MiB` and `ver != 1`; (b) ring buffer caps strictly at 120 samples without growing over 1,000 pushes; (c) intent UUID stays stable across retries and resets after completion.
- [ ] **Step 2: Run Swift test to verify failure**
  Run: `swift test --package-path apps/macos-ui`
- [ ] **Step 3: Implement `Package.swift`, `SocketClient.swift`, `Models.swift`, `AppCoordinator.swift`, `AppTerminator.swift`**
- [ ] **Step 4: Run Swift test to verify PASS**
  Run: `swift test --package-path apps/macos-ui`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add apps/macos-ui && git commit -m "feat(ui): add Swift 6.4 Unix socket client, ring-buffered coordinator, and 5s heartbeat"`

#### Task 10: Menu Bar Popover & 4-Tab Native Dashboard UI (Plain Vietnamese, Easy to Scan)
**Files:**
- Create: `apps/macos-ui/Sources/MCPPulse/MCPPulseApp.swift`
- Create: `apps/macos-ui/Sources/MCPPulse/Views/{MenuBarPopoverView.swift,DashboardView.swift,McpTabView.swift,AppsTabView.swift,ProfilesAutoTabView.swift,AuditTabView.swift}`

**Interfaces:**
- Consumes: `AppCoordinator`, `AppTerminator`.
- Produces:
  - `MenuBarExtra` displaying compact live RAM % + active MCP count (e.g. `59% · 6 MCP`), memory pressure bar, 1-click "Dọn rác ngay", quick profile switcher, top 5 user apps, "Mở Dashboard".
  - 4-Tab Dashboard window (`MCP`, `Ứng dụng`, `Profiles & Tự động`, `Nhật ký`) with Vietnamese descriptions, dry-run subtree kill preview, 2-step typed confirmation modal for `PROTECTED` targets (`ui_confirm_nonce` + `ERR_NONCE_EXPIRED` re-issue prompt), `Swift Charts` 4-minute sparkline, and explicit `.onDisappear` task cancellation + ViewModel teardown.

- [ ] **Step 1: Implement `MCPPulseApp.swift` and all 6 Views**
  Keep views clean, uncluttered, dark/light macOS adaptive, with clear color-coded badges (`Xanh / Vàng / Đỏ`, `Trùng lặp`, `Nghi mồ côi`, `Host đang giữ`, `Theo dự án`).
- [ ] **Step 2: Build release Swift binary and verify zero warnings/errors**
  Run: `swift build -c release --package-path apps/macos-ui`
  Expected: Build succeeds cleanly under Swift 6 strict concurrency.
- [ ] **Step 3: Commit**
  `git add apps/macos-ui/Sources && git commit -m "feat(ui): implement Menu Bar popover and 4-tab SwiftUI Dashboard"`

#### Task 11: macOS `.app` Bundle Script, Local Installer & Live Smoke Verification
**Files:**
- Create: `scripts/bundle-macos.sh`, `scripts/install-local.sh`, `README.md`

- [ ] **Step 1: Implement `scripts/bundle-macos.sh` & `scripts/install-local.sh`**
  - `bundle-macos.sh`: builds `swift build -c release`, assembles `MCPPulse.app/Contents/{MacOS/MCPPulse, Info.plist (LSUIElement=true, LSMinimumSystemVersion=14.0, CFBundleIdentifier=dev.mcppulse.app), Resources/}`, runs `codesign --force --sign - MCPPulse.app`, verifies with `codesign --verify --deep --strict`.
  - `install-local.sh`: builds `cargo build --release --workspace`, installs `mcp-pulsed` & `mcp-pulse` to `~/.local/bin/`, runs `bundle-macos.sh` → copies to `~/Applications/MCPPulse.app`, runs `mcp-pulse daemon install`, installs `SKILL.md` to `~/.gemini/config/skills/mcp-pulse/` and `~/.config/opencode/skills/mcp-pulse/`.
- [ ] **Step 2: Run full workspace test suite + live read-only smoke test on this Mac**
  Run:
  - `cargo test --workspace`
  - `swift test --package-path apps/macos-ui`
  - `./scripts/bundle-macos.sh`
  - Verify live `mcp-pulse status --compact`, `mcp-pulse list --compact`, `mcp-pulse apps --compact` against real running processes & 7 client configs (read-only + `--dry-run` checks, verify total RAM footprint of `mcp-pulsed` + `MCPPulse.app` ≤ 50 MB and zero secret leakage!).
- [ ] **Step 3: Commit**
  `git add scripts README.md && git commit -m "chore(build): add macOS .app bundler, local installer, and documentation"`

#### Task 12: Dual-Brain Final Diff Review, OpenCode QA Gate & Clean Squash Merge
- [ ] **Step 1: Run OpenCode QA Verification (`opencode-tester` skill)**
  Confirm `"status": "PASSED"` across Rust workspace tests, Swift tests, and security/secret-redaction checks.
- [ ] **Step 2: Send `git diff main..develop` summary to Muse AI (`muse2`) for P6 Fresh-Eyes Review**
  Fix any Critical/High findings before final sign-off.
- [ ] **Step 3: Clean Repo Squash Merge (only after User approval)**
  Remove `.scratch/` artifacts, keep `main` history spotless via `git merge --squash develop` into one clean Conventional Commit, and verify `git status` clean.

---

## Self-Review Against Spec (Completed)
- **Spec coverage:** Every requirement from `SPEC.md` §1–§8 (including all 4 Muse Footnotes F1–F4: `LOCAL_PEERTOKEN` audit token, atomic tmp+rename backups + `ERR_CAS_MISMATCH`, `FlagVerifier` 24h/7d re-arm + external clear, redacted coalescing `idempotency_cache` + full fingerprint formula + symmetric HTTP PoC fallback + `CstRootNode::parse`) maps directly to Tasks 1–12.
- **Placeholder scan:** Zero `TBD` / `TODO` / hand-waving phrases.
- **Type & path consistency:** Binary names (`mcp-pulsed`, `mcp-pulse`, `MCPPulse.app`), bundle IDs (`dev.mcppulse.app` / `dev.mcppulse.daemon`), socket framing (`[0x01][len BE][JSON]`), and directory layout (`~/.config/mcp-pulse`, `~/.local/share/mcp-pulse`) are 100% consistent across all 12 tasks.
