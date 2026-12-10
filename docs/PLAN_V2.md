# MCP Pulse v2.0 Upgrade — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task on branch `develop` (or `feature/v2-lazy-proxy` branched from `develop`). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Upgrade **MCP Pulse** to **v2.0** with accurate real-parent host attribution & 2-tier workspace duplicate detection, guarded `opencode-cli serve` Auto-Sleep, a crash-isolated Data Plane broker (`mcp-pulse-broker`) + zero-Tokio stdio shim (`mcp-pulse proxy`) enabling 0 MB On-Demand Lazy MCP execution with safe 6-gate opt-in sharing, and lossless surgical wrap/unwrap across 6 AI clients.

**Architecture:** Preserve `mcp-pulsed` as the single-writer Control Plane (`state.db`, WAL, telemetry, policy, Auto-Sleep, broker supervision) and introduce a separate `crates/broker` (`mcp-pulse-broker`, read-only SQLite WAL) communicating with `mcp-pulsed` over `broker-ctl.sock` and with zero-Tokio `mcp-pulse proxy` stdio shims over `broker.sock` using Chunked Binary Framing v2 (256 MiB global budget, 32 MiB default / 128 MiB ceiling). All wrap/unwrap mutations reuse v1's 2-phase `F_FULLFSYNC` WAL per client/server.

**Tech Stack:** Rust 1.100 (`tokio` in daemon/broker only; pure `std::thread` + `libc::poll` + `serde_json` in `proxy` stub; `jsonc-parser 0.34.2`, `toml_edit`, `rusqlite`, `libc`), Swift 6.4 (`SwiftUI`, `AppKit`, `Charts`).

**Spec:** [SPEC_V2.md](SPEC_V2.md) | **Dual-Brain Audit:** Antigravity ↔ Muse AI (`UNANIMOUS_CONSENSUS`)

## Global Constraints

- Repository: `$REPO` (branch `develop`, never commit drafts to `main`; squash merge only after P6 review + User approval).
- Zero regression on v1: ALL 64 Rust tests + 12 Swift tests MUST remain green with `RUSTFLAGS="-D warnings"` (`--locked --all-targets`) and `-Xswiftc -warnings-as-errors`.
- Single-writer `state.db`: ONLY `mcp-pulsed` writes to `state.db`; `mcp-pulse-broker` opens SQLite `SQLITE_OPEN_READ_ONLY` + `PRAGMA busy_timeout = 5000`.
- Zero-Tokio stub: `mcp-pulse proxy` MUST NOT spin up a Tokio runtime; benchmarked empirically with **5 simultaneous stubs running 60 seconds** (real `phys_footprint` + RSS logged).
- Hermes (`config.yaml`) is strictly **`NO_WRAP_V2`** (no risky YAML block rewriting).
- `opencode-cli serve` Auto-Sleep defaults to **Dry-Run ON** on first enable; `TIME_WAIT` never blocks sleep (VF4); `opencode_bridge.py` & TTY/shell parents are unconditionally protected.
- Secrets: NO `env` values, tokens, or `sampling`/`elicitation` bodies ever enter IPC, `manifest_cache`, `broker-stderr.log`, `audit-*.jsonl`, CLI output, or SwiftUI state.

---

## File Structure Map (v2.0 Additions & Modifications)

```text
$REPO/mcp-pulse/
├── Cargo.toml                                        # Add workspace member crates/broker
├── crates/
│   ├── ipc/src/
│   │   ├── framing_v2.rs                             # [NEW] Chunked v2 [0x02][flags][stream_id][len][chunk], 1MiB chunk, 256MiB RAII BytePermit
│   │   ├── broker_protocol.rs                        # [NEW] BrokerChallenge, BrokerHello, BrokerHelloAck, InvalidateConfig, ManifestCaptured, PoolMetrics
│   │   └── protocol.rs                               # [MOD] Add host_name, logical_group, stale_cwd, proxy_state, SharedPoolDto, Proxy/AutoSleep commands
│   ├── core/src/
│   │   ├── model/
│   │   │   ├── fingerprint.rs                        # [MOD] 2-tier logical_fingerprint + instance_fingerprint + shared redactor fn
│   │   │   └── classifier.rs                         # [MOD] Real parent-PID host attribution + 2-tier duplicates + stale_cwd detection
│   │   ├── config/
│   │   │   ├── jsonc_adapter.rs                      # [MOD] Surgical wrap/unwrap for object-form (Antigravity/Claude/VS Code) & array-form (OpenCode)
│   │   │   ├── toml_adapter.rs                       # [MOD] Surgical wrap/unwrap for Codex [mcp_servers.*] + subtables
│   │   │   ├── wrap.rs                               # [NEW] Per-client WAL wrap/unwrap orchestrator, Hermes NO_WRAP_V2 guard, disable-v2 kill-switch
│   │   │   └── manifest_cache.rs                     # [NEW] Versioned atomic manifest_cache/<server_id>.json (0600, F_FULLFSYNC, VF5)
│   │   ├── policy/
│   │   │   └── opencode_sleep.rs                     # [NEW] 5-condition Auto-Sleep evaluator, 5m bridge history, pre-snapshot + post-SIGTERM re-scan
│   │   └── storage/
│   │       └── state_db.rs                           # [MOD] Add tables: wrapped_servers, server_manifests (LRU max 2 versions/server)
│   ├── broker/                                       # [NEW CRATE: mcp-pulse-broker]
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── main.rs                               # Startup lock, read-only SQLite WAL, bind broker.sock (0600), connect broker-ctl.sock
│   │       ├── auth.rs                               # CONNECT->Challenge(30s)->Hello state machine, LOCAL_PEERPID, proc_pidpath, KERN_PROCARGS2, kernel cwd
│   │       ├── epoch.rs                              # Atomic epochs/broker-epoch-<uuid>.json (F_FULLFSYNC, VF1)
│   │       ├── control.rs                            # Dedicated Tokio task on broker-ctl.sock (Ack < 100ms, dirty_draining warm invalidation, VF3)
│   │       ├── pool.rs                               # Share 6-gate classifier, ISOLATE_PER_CWD / LAZY_ONLY / SHARED_GLOBAL, 4-signal idle reaper
│   │       ├── router.rs                             # MCP JSON-RPC 2.0 NDJSON router: u64 id remap, notifications/cancelled, progress-liveness, sampling/roots/elicitation
│   │       └── child.rs                              # Upstream spawn with MCP_PULSE_BROKER_EPOCH, 32/128 MiB bounded stdout, 256KB stderr drain + central redactor
│   ├── daemon/src/
│   │   ├── actor.rs                                  # [MOD] Integrate 2-tier classifier, OpenCode Auto-Sleep, Wrap/Unwrap commands, Broker metrics/invalidation
│   │   └── broker_supervisor.rs                      # [NEW] Supervise mcp-pulse-broker, reap_stale_broker_epochs on startup (VF6) & crash (RC1), kill-switch watcher
│   └── cli/src/
│       ├── main.rs                                   # [MOD] Add `proxy` subcommand + `proxy wrap|unwrap|list|status|wake|sleep|refresh` & `unwrap --all`
│       └── proxy_stub.rs                             # [NEW] Zero-Tokio std::thread + libc::poll stdio shim, Challenge->Hello, manifest_cache fallback, reconnect backoff
├── apps/macos-ui/Sources/MCPPulse/
│   ├── IPC/Models.swift                              # [MOD] Mirror v2 DTOs (hostName, logicalGroup, staleCwd, proxyState, sharedPool, opencodeAutoSleep)
│   ├── Services/AppCoordinator.swift                 # [MOD] Actions for wrap/unwrap, wake/sleep, refresh manifest, kill-switch, OpenCode Auto-Sleep
│   └── Views/
│       ├── McpTabView.swift                          # [MOD] Shared Pool section (M5), real-host grouping, 2-tier duplicate rows, Lazy Proxy controls
│       └── ProfilesAutoTabView.swift                 # [MOD] Lazy Proxy idle slider, Kill-switch toggle, OpenCode Sidecar Auto-Sleep (Dry-Run/Live)
└── scripts/
    └── install-local.sh                              # [MOD] Also install mcp-pulse-broker binary to ~/.local/bin/
```

---

## Execution Roadmap & Bite-Sized TDD Tasks

### Milestone V2-1 — Host Attribution, 2-Tier Duplicates & Guarded `opencode-cli serve` Auto-Sleep

#### Task V2-1: 2-Tier Fingerprint, Real Parent-PID Host Attribution & Stale `cwd`
**Files:**
- Modify: `crates/core/src/model/{fingerprint.rs,classifier.rs,mod.rs}`
- Modify: `crates/ipc/src/protocol.rs`
- Test: `crates/core/tests/v2_host_attribution_tests.rs`

**Interfaces:**
- Produces:
  - `fingerprint::compute_logical_fingerprint(exe, args_without_cwd, env_pairs, salt) -> String`
  - `fingerprint::redact_log_line(line: &str, home_dir: &str) -> String` (shared central redactor — RM2)
  - `McpGroup` fields: `real_host: String` (`"OpenCode"`, `"Antigravity"`, `"Hermes"`, `"Claude"`, `"Codex"`, `"Unknown"`), `logical_fingerprint: String`, `logical_duplicate_count: usize`, `stale_cwd: bool`

- [ ] **Step 1: Write failing tests (`crates/core/tests/v2_host_attribution_tests.rs`)**
  Cover: (a) 6 OpenCode `codegraph`/`muse`/`claude-mem` instances across 6 different `cwd`s ALL attribute `real_host = "OpenCode"` (NOT `"Antigravity"`) and group with `logical_duplicate_count == 6`; (b) non-existent `cwd` sets `stale_cwd = true`; (c) `redact_log_line` masks `sk-...`, `Bearer ...`, `API_KEY=...`, and `$HOME`.
- [ ] **Step 2: Run test to verify failure** (`cargo test -p mcp-pulse-core --test v2_host_attribution_tests`)
- [ ] **Step 3: Implement 2-tier fingerprint, ppid-tree host attribution, stale `cwd` check, and central redactor**
- [ ] **Step 4: Run tests to verify PASS** (`RUSTFLAGS="-D warnings" cargo test -p mcp-pulse-core -p mcp-pulse-ipc`)
- [ ] **Step 5: Commit** (`feat(core): add 2-tier duplicate grouping, real parent-PID host attribution, and central log redactor`)

#### Task V2-2: Guarded `opencode-cli serve` Auto-Sleep Engine
**Files:**
- Create: `crates/core/src/policy/opencode_sleep.rs`
- Modify: `crates/core/src/policy/mod.rs`, `crates/daemon/src/actor.rs`
- Test: `crates/core/tests/v2_opencode_sleep_tests.rs`

**Interfaces:**
- Produces:
  - `OpenCodeSleepGuard`: 5-minute sliding `opencode_bridge.py` / CLI history (fed on every 2s tick), 5-condition check (no `OpenCode.app`, 0 `ESTABLISHED` TCP/Unix sockets with `TIME_WAIT` ignored per VF4, cumulative CPU+IO delta idle over `idle_minutes`, no `ctty`/shell parent, no recent bridge), 2 consecutive verification passes 60s apart, Dry-Run default, pre-snapshot + `SIGTERM serve` + 3s + post-SIGTERM re-scan + leaf-first `start_abstime`-verified cleanup (H3).

- [ ] **Step 1: Write failing tests (`crates/core/tests/v2_opencode_sleep_tests.rs`)**
  Cover: (a) blocks when `OpenCode.app` active; (b) blocks when `opencode_bridge.py` ran 2 min ago; (c) blocks when `ctty` or `zsh` parent present; (d) allows sleep when `TIME_WAIT` only & 0 `ESTABLISHED` (VF4); (e) resets idle timer when `serve` CPU/IO delta spikes from a 0.5s RPC (RH2); (f) Dry-Run logs without killing; (g) post-SIGTERM re-scan catches late-spawned child.
- [ ] **Step 2: Run test to verify failure**
- [ ] **Step 3: Implement `opencode_sleep.rs` and wire into `actor.rs`**
- [ ] **Step 4: Run tests to verify PASS**
- [ ] **Step 5: Commit** (`feat(policy): add 5-condition guarded opencode-cli serve Auto-Sleep with dry-run default`)

---

### Milestone V2-2 — Chunked Framing v2, Surgical 6-Client Wrap/Unwrap & Manifest Cache

#### Task V2-3: Chunked Binary Framing v2 (256 MiB Budget) & Broker Protocol Crate Extensions
**Files:**
- Create: `crates/ipc/src/{framing_v2.rs,broker_protocol.rs}`
- Modify: `crates/ipc/src/lib.rs`
- Test: `crates/ipc/tests/framing_v2_tests.rs`

**Interfaces:**
- Produces:
  - `GlobalByteBudget::new(256 * 1024 * 1024)` + RAII `BytePermit` (drop releases bytes automatically!)
  - `framing_v2::{write_chunked_message, read_chunked_message}`: `[0x02][flags][stream_id: u32 BE][len: u32 BE][chunk]`, chunk max `1 MiB` validated BEFORE alloc, soft default `32 MiB`, hard ceiling `128 MiB`, 15s missing-`FIN` stream timeout (VF2).
  - `broker_protocol`: `BrokerChallenge`, `BrokerHello`, `BrokerHelloAck`, `ControlCommand::InvalidateConfig`, `BrokerReport::{ManifestCaptured, PoolMetricsSnapshot}`.

- [ ] **Step 1: Write failing tests (`crates/ipc/tests/framing_v2_tests.rs`)**
  Test: 5 MiB multi-chunk round-trip, chunk `> 1 MiB` rejected BEFORE alloc, RAII `BytePermit` releases budget on drop & enforces backpressure when 256 MiB exhausted, missing-`FIN` timeout cleans stream permits.
- [ ] **Step 2: Run test to verify failure**
- [ ] **Step 3: Implement `framing_v2.rs` and `broker_protocol.rs`**
- [ ] **Step 4: Run tests to verify PASS** (`RUSTFLAGS="-D warnings" cargo test -p mcp-pulse-ipc`)
- [ ] **Step 5: Commit** (`feat(ipc): add chunked binary framing v2 with 256 MiB RAII byte budget`)

#### Task V2-4: Surgical 6-Client Wrap/Unwrap (OpenCode Array-Form + Verbatim Byte-Diff Tests) & Manifest Cache
**Files:**
- Create: `crates/core/src/config/{wrap.rs,manifest_cache.rs}`
- Modify: `crates/core/src/config/{jsonc_adapter.rs,toml_adapter.rs,mod.rs}`, `crates/core/src/storage/state_db.rs`
- Test: `crates/core/tests/v2_wrap_unwrap_verbatim_tests.rs`

**Interfaces:**
- Produces:
  - `StateDb` tables: `wrapped_servers(server_id PRIMARY KEY, client_host, config_source, server_name, original_raw_node, original_command_json, original_env_json, wrapped_node_sha256, config_version, share_mode, idle_minutes, call_timeout_secs)` & `server_manifests(server_id, protocol_version, config_fingerprint, capabilities_json, tools_json, prompts_json, resources_json, captured_at)` with LRU eviction keeping max 2 versions/server (M3).
  - `ManifestCache::write_atomic` & `read_validated(server_id, expected_fp, requested_ver)` (VF5, `0600`, `F_FULLFSYNC`).
  - `WrapEngine::wrap_server(client, server, dry_run)`, `unwrap_server(client, server, dry_run)`, `unwrap_all()`:
    - Refuses Hermes with `UnsupportedOperation("Hermes YAML is NO_WRAP_V2")`.
    - OpenCode uses `--client opencode` (VF7) and array-form `["<expanded_home>/.local/bin/mcp-pulse", "proxy", "--server-id", "<id>", "--client", "opencode"]` with zero secrets left in config.
    - Independent per-client WAL transactions (H8), idempotent via `wrapped_node_sha256`.

- [ ] **Step 1: Write failing verbatim byte-diff tests (`crates/core/tests/v2_wrap_unwrap_verbatim_tests.rs`)**
  Test on realistic fixtures matching User's exact machine files:
  1. `opencode.jsonc` (with comments, `https://` URLs, array `command`, `env`): wrap changes ONLY 1 server node, leaves comments/other servers byte-identical; adding a NEW server `supabase` after wrap and then calling `unwrap` restores original node byte-identically WITHOUT losing `supabase`!
  2. `codex/config.toml` (`[mcp_servers.node_repl]` + `.env` subtable + comments): wrap replaces cleanly, unwrap restores BOTH tables byte-identically!
  3. `mcp_config.json` (Antigravity) & `mcp.json` (VS Code preserving `inputs`): wrap/unwrap byte-identical!
  4. `hermes/config.yaml`: cleanly rejected with `NO_WRAP_V2`.
  5. `ManifestCache` atomic write + LRU eviction (3rd version evicts oldest) + fingerprint mismatch invalidates cache.
- [ ] **Step 2: Run test to verify failure**
- [ ] **Step 3: Implement `wrap.rs`, `manifest_cache.rs`, adapter wrap methods, and `state_db.rs` schema migration**
- [ ] **Step 4: Run tests to verify PASS**
- [ ] **Step 5: Commit** (`feat(config): add surgical 6-client wrap/unwrap, OpenCode array adapter, and versioned manifest cache`)

---

### Milestone V2-3 — Data Plane Broker (`mcp-pulse-broker`) & Zero-Tokio Proxy Stub (`mcp-pulse proxy`)

#### Task V2-5: Data Plane Broker (`crates/broker` — Auth, Epoch WAL, Control Task, Pool, Router, Child Stderr)
**Files:**
- Modify: `Cargo.toml` (add `crates/broker`)
- Create: `crates/broker/Cargo.toml`
- Create: `crates/broker/src/{main.rs,auth.rs,epoch.rs,control.rs,pool.rs,router.rs,child.rs}`
- Test: `crates/broker/tests/broker_e2e_tests.rs`

**Interfaces:**
- Produces: Binary `mcp-pulse-broker` implementing:
  - `auth.rs`: `CONNECT` → `BrokerChallenge(30s)` → `BrokerHello` state machine (`ERR_PROTOCOL_ORDER` on early frame), `getpeereid()`, `LOCAL_PEERPID`, `proc_pidpath`, `KERN_PROCARGS2` argv check, kernel `PROC_PIDVNODEPATHINFO` `cwd` (ignores self-claimed `cwd`!).
  - `epoch.rs`: writes `epochs/broker-epoch-<uuid>.json` atomically (`F_FULLFSYNC`, VF1) before spawning any child.
  - `control.rs`: dedicated Tokio task on `broker-ctl.sock` (`Ack < 100ms`), warm `InvalidateConfig` (`dirty_draining = true`, 30s drain for normal calls, wait for progress-liveness calls up to 600s per VF3), bounded ring queue (100 msgs) to daemon.
  - `child.rs`: spawns upstream with `MCP_PULSE_BROKER_EPOCH`, bounded NDJSON reader (32 MiB soft / 128 MiB ceiling), dedicated async `stderr` drain task (256 KB ring + `dropped_lines` + central redactor → `logs/broker-stderr.log`).
  - `router.rs` & `pool.rs`: `u64` `id` remapping, max 8 in-flight/server, `notifications/cancelled` (`-32800` in queue, cancel wake, drop late response), `_meta.progressToken`-gated cold-wake progress, monotonic progress-liveness timeout extension (RH3), per-client `HashMap<SessionId, ClientCapabilities>` routing for `sampling`/`elicitation`/`roots` (zero body logging per RM4, `roots` divergence → `[]` + auto de-share), 6-test Share eligibility gate, 4-signal Idle Sleep (10m default, child worker check via `proc_pid_rusage` RH4), 3-crash/60s circuit breaker.

- [ ] **Step 1: Write failing integration tests (`crates/broker/tests/broker_e2e_tests.rs`)**
  Using a tiny mock stdio MCP script (Python/sh) spawned by broker:
  1. Handshake order: frame before `BrokerChallenge` rejected with `ERR_PROTOCOL_ORDER`; valid Challenge→Hello→HelloAck succeeds with kernel-verified `cwd`.
  2. Cold-start zero-wake: `initialize` + `tools/list` served from `manifest_cache` with **0 upstream spawns**; first `tools/call` lazily wakes upstream and returns result; idle sleep terminates upstream while stub stays connected!
  3. `stderr` flood test: mock server dumps 512 KB to `stderr` before answering `tools/call` → zero deadlock, response succeeds, `dropped_lines > 0`, secrets in `stderr` redacted!
  4. `notifications/cancelled` on queued call returns `-32800` without waking upstream; `u64` ID remapping interleaves 2 concurrent clients cleanly.
  5. Warm `InvalidateConfig`: `Ack < 100ms`, drains in-flight call, restarts upstream with updated config on next call.
  6. Large payload (> 2 MiB) streams over Chunked v2 without truncation.
- [ ] **Step 2: Run test to verify failure**
- [ ] **Step 3: Implement `crates/broker/src/*`**
- [ ] **Step 4: Run tests to verify PASS** (`RUSTFLAGS="-D warnings" cargo test -p mcp-pulse-broker`)
- [ ] **Step 5: Commit** (`feat(broker): implement crash-isolated mcp-pulse-broker data plane with chunked v2 framing and MCP JSON-RPC router`)

#### Task V2-6: Zero-Tokio Proxy Stub (`mcp-pulse proxy`), Broker Supervisor & 5-Stub 60s RAM Benchmark
**Files:**
- Create: `crates/cli/src/proxy_stub.rs`
- Modify: `crates/cli/src/main.rs`
- Create: `crates/daemon/src/broker_supervisor.rs`
- Modify: `crates/daemon/src/{actor.rs,main.rs}`
- Test: `crates/daemon/tests/v2_broker_supervisor_tests.rs`

**Interfaces:**
- Produces:
  - `mcp-pulse proxy --server-id <id> --client <host>`: pure `std::thread` + `libc::poll` + minimal `serde_json` (`method`/`id` only, NO Tokio runtime!), reconnects on broker crash with backoff `100ms → 2s` while serving `initialize`/`tools/list`/`ping` from disk `manifest_cache`, fail-fast `-32000` after 5s broker outage (max 8 queued calls).
  - `BrokerSupervisor` in `mcp-pulsed`: runs `reap_stale_broker_epochs()` on daemon startup (VF6) AND before every broker respawn (RC1: `KERN_PROCARGS2` epoch + MCP fingerprint double filter), monitors `~/.config/mcp-pulse/disable-v2` kill-switch (`unwrap --all` < 30s).
  - CLI commands: `mcp-pulse proxy wrap|unwrap|list|status|wake|sleep|refresh` and `mcp-pulse unwrap --all`.

- [ ] **Step 1: Write failing tests (`crates/daemon/tests/v2_broker_supervisor_tests.rs`)**
  Test: (a) kill `mcp-pulse-broker` with `SIGKILL` while an upstream child is alive and stub is connected → daemon reaps the orphaned child via `epochs/broker-epoch-<uuid>.json`, respawns broker, stub reconnects WITHOUT exiting, next `tools/call` succeeds cleanly! (b) `disable-v2` kill-switch unwraps wrapped config back to direct command; (c) **5-stub × 60s empirical RAM benchmark** (feature-gated/ignored or quick 5-stub test + live 60s run) measuring actual `phys_footprint` & RSS!
- [ ] **Step 2: Run test to verify failure**
- [ ] **Step 3: Implement `proxy_stub.rs`, `broker_supervisor.rs`, and CLI proxy subcommands**
- [ ] **Step 4: Run tests to verify PASS** (`RUSTFLAGS="-D warnings" cargo test --workspace --locked --all-targets`)
- [ ] **Step 5: Commit** (`feat(proxy,daemon): add zero-Tokio stdio stub, broker supervisor with epoch orphan reaping, and proxy CLI`)

---

### Milestone V2-4 — SwiftUI Dashboard v2 & Installer Update

#### Task V2-7: SwiftUI v2 Models, Shared Pool RAM Attribution, Real-Host Grouping & Controls
**Files:**
- Modify: `apps/macos-ui/Sources/MCPPulse/IPC/Models.swift`
- Modify: `apps/macos-ui/Sources/MCPPulse/Services/AppCoordinator.swift`
- Modify: `apps/macos-ui/Sources/MCPPulse/Views/{McpTabView.swift,ProfilesAutoTabView.swift,MenuBarPopoverView.swift}`
- Modify: `apps/macos-ui/Tests/MCPPulseTests/IPCClientTests.swift`
- Modify: `scripts/install-local.sh`, `skills/mcp-pulse/SKILL.md`, `README.md`

- [ ] **Step 1: Add failing Swift tests for v2 DTO decoding (`sharedPool`, `proxyState`, `realHost`, `staleCwd`, `opencodeAutoSleep`)**
- [ ] **Step 2: Update `Models.swift`, `AppCoordinator.swift`, and Views**
  - Tab 1 (`McpTabView`): Dedicated **"Dùng chung (Shared Pool)"** section (M5: zero double-counted RAM), real-host grouping (`OpenCode`, `Antigravity`, `Hermes`...), 2-tier duplicate expansion with `Workspace cũ` badge, 1-click **Bọc Lazy Proxy / Gỡ Proxy**, **Đánh thức / Cho ngủ**, **Refresh Cache** (Hermes displays clear `Chỉ bật/tắt (NO_WRAP)` badge).
  - Tab 3 (`ProfilesAutoTabView`): Lazy Proxy idle slider (default 10m), Global **Kill-Switch v2**, **Tự ngủ OpenCode Sidecar** toggle (Dry-Run default / Live, 15m).
  - Update `scripts/install-local.sh` to install `mcp-pulse-broker` alongside `mcp-pulsed` and `mcp-pulse`, and update `SKILL.md` with `proxy` commands.
- [ ] **Step 3: Verify Swift tests & release build (`-warnings-as-errors`) + `.app` bundle**
  Run: `swift test --package-path apps/macos-ui -Xswiftc -warnings-as-errors && ./scripts/bundle-macos.sh`
- [ ] **Step 4: Commit** (`feat(ui,build): add v2 Lazy Proxy controls, Shared Pool RAM view, and OpenCode Auto-Sleep UI`)

---

### Milestone V2-5 — Empirical Benchmark, Live Smoke, P6 Audit & Clean Release

#### Task V2-8: 5-Stub 60s Empirical Benchmark, Live Smoke & P6 Code/Security Audit
- [ ] **Step 1:** Run full hardened test suite: `RUSTFLAGS="-D warnings" cargo test --workspace --locked --all-targets && swift test --package-path apps/macos-ui -Xswiftc -warnings-as-errors && swift build -c release --package-path apps/macos-ui -Xswiftc -warnings-as-errors`.
- [ ] **Step 2:** Run empirical **5-stub × 60s RAM benchmark** (`top -l 1` `phys_footprint` + RSS) and live read-only smoke test on real `$HOME` confirming: real-host attribution (`OpenCode` vs `Antigravity` vs `Hermes`), 2-tier duplicate counts, zero secrets, and working wrap/unwrap dry-run.
- [ ] **Step 3:** Run independent **P6 Code Review** + **P6 Security Audit** (and OpenCode QA gate); fix all Critical/High findings with regression tests.
- [ ] **Step 4:** Re-install via `./scripts/install-local.sh`, relaunch `MCPPulse.app`, verify live `mcp-pulsed` + `mcp-pulse-broker` + `MCPPulse.app` RAM & connectivity, and present clean squash-merge readiness for `main`.

---

## Self-Review Against `SPEC_V2.md` (Completed)
- **Spec coverage:** Every requirement in `SPEC_V2.md` §1–§3 and ALL 7 Muse Footnotes (`VF1` epoch file versioning, `VF2` 256 MiB RAII budget + `stream_id` reuse + 15s `FIN` timeout, `VF3` warm drain respecting progress-liveness up to 600s, `VF4` `TIME_WAIT` non-blocking, `VF5` versioned atomic `manifest_cache`, `VF6` daemon startup orphan reap, `VF7` `--client opencode` clean host ID) maps directly to Tasks V2-1 through V2-8.
- **Placeholder scan:** Zero `TBD`/`TODO` placeholders.
- **Consistency:** Binary names (`mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`, `MCPPulse.app`), sockets (`pulse.sock`, `broker.sock`, `broker-ctl.sock`), and directories are 100% consistent with v1.
