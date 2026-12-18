<!-- section:header-badges -->
# MCP Pulse

[Tiếng Việt (README.vi.md)](README.vi.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [MIT License](LICENSE)

[![Release v2.4.1](https://img.shields.io/badge/release-v2.4.1-blue.svg)](https://github.com/GonHunterNgh/MCP-pulse/releases/tag/v2.4.1)
[![Platform macOS 14+ Apple Silicon](https://img.shields.io/badge/macOS-14%2B%20Apple%20Silicon%20(arm64)-000000.svg)](#platform-support)
[![Stack Rust + Swift 6](https://img.shields.io/badge/stack-Rust%20%2B%20Swift%206-orange.svg)](#architecture-overview)
[![License MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Native macOS (Apple Silicon) **MCP, Application RAM & Dev Ports Control Center** built with a single-writer **Rust** daemon (`mcp-pulsed`), a crash-isolated lazy proxy broker (`mcp-pulse-broker`), a zero-Tokio stdio shim / ultra-low-token **Rust CLI** (`mcp-pulse`), and a native **SwiftUI** Menu Bar + 5-tab Dashboard app (`MCPPulse.app`).

---

<!-- section:platform-support -->
## Platform Support

MCP Pulse relies directly on Apple Silicon macOS kernel APIs (`libproc`, `proc_pid_rusage`, `PROC_PIDFDSOCKETINFO`, `audit_token_t` / `LOCAL_PEERTOKEN`, `launchd`, and SwiftUI 6). No cross-platform ports are promised.

| Platform | Architecture | Status | Notes |
|---|---|---|---|
| **macOS 14+ (Sonoma / Sequoia)** | Apple Silicon (`arm64`) | **Supported** | Primary build, CI (`macos-latest` ARM64), and release target. |
| **macOS (Intel)** | `x86_64` | **Not supported / untested** | Not built, verified, or released on Intel Macs. |
| **Windows** | `x86_64` / `arm64` | **Not supported** | Not applicable; macOS-only kernel and LaunchAgent architecture. |
| **Linux** | `x86_64` / `arm64` | **Not supported** | Not applicable; no Linux port planned. |

---

<!-- section:why-mcp-pulse -->
## Why MCP Pulse?

Running multiple AI coding apps (`Cursor`, `Windsurf`, `Claude Desktop`, `Claude Code`, `VS Code`, `Codex`, `OpenCode`, `Antigravity`, `Hermes`) spawns dozens of duplicate Node/Python MCP servers (`filesystem`, `github`, `playwright`, etc.) and leaves orphaned local dev listeners holding gigabytes of RAM and conflicting localhost ports.

### Two Core Pillars

1. **MCP Control Center & Lazy Proxy (`mcp-pulse-broker` + 9-Client WAL):** Answers `initialize` and `tools/list` in `<50 ms` from a local `0600` manifest cache, wakes the real upstream server only on the first `tools/call`, sleeps idle servers automatically (`5–120` min) without dropping IDE connections, and mutates client configs via 2-phase `F_FULLFSYNC` WAL + CAS guards.
2. **macOS RAM & Dev Ports Control (`MCPPulse.app` + `mcp-pulse ports`):** Tracks real process memory with 16-level `.app` bundle-ID host attribution and adds an on-demand **Dev Ports Manager** with zero background polling, full uncapped collateral-port visibility, safe loopback **Open in Browser**, and two-phase identity-bound port stopping.

### Who Is It For / Who Doesn't Need It?

| User Profile | Fit | Why |
|---|---|---|
| **AI & Coding Power Users on Apple Silicon** | **Great fit** | Runs 2+ AI IDEs/CLIs (`Cursor`, `Claude Code`, `Codex`, `OpenCode`, etc.) and local dev servers (`vite`, `next`, `uvicorn`, Docker, DBs) and wants unified RAM + config + port control. |
| **General macOS Users / Single-Client / Non-ARM64** | **Probably unnecessary** | If you only run one MCP server in a single client, rarely hit RAM or port conflicts, or use Intel Mac / Windows / Linux, native Activity Monitor or manual IDE settings are simpler. |

---

<!-- section:features -->
## Features (`v2.3.0` + `v2.4.0`)

- **0 MB Idle MCP RAM & Cross-App Sync:** `mcp-pulse-broker` defaults to strict per-session isolation (`LAZY_ONLY_NO_SHARE`) and supports explicit opt-in `SHARED_GLOBAL` pooling (`proxy sync` / `unsync`) while keeping Remote MCPs (`sse`, `http`, `streamable-http`, `ws`) excluded from wrapping and reaping.
- **Auto-Wrap Safe Mode + Review Queue + Pause 24h:** Per-client opt-in (`auto_wrap != auto_share`) wraps only allowlisted standalone Mach-O binaries with safe flags and Tier-1 env keys into `LAZY_ONLY_NO_SHARE`. Scripts, runners (`npx`/`uvx`), custom envs, and ambiguous servers route to a 1-click **Review Queue** (`review list|approve|reject`) bound by `config_hmac`, `binary_sha256`, and `approved_arg_hashes_json`, backed by self-write suppression, circuit breakers, and global or per-client `auto-wrap-pause-24h`.
- **LaunchAgent Live `PATH` Snapshot & `spawn_clean`:** Deterministic macOS base `PATH` discovery (plus optional non-interactive `<shell> -l -c` probe) persisted in `daemon_meta['user_path_snapshot']`, synced to the LaunchAgent plist, and pushed live to `mcp-pulse-broker` over `broker-ctl.sock`. Every child spawn passes through `spawn_clean` with `FD_CLOEXEC` sweeps, target-FD remapping, and `setpgid(0, 0)` isolation.
- **3-Layer Identity & `0..100` Correlation:** Uses a dedicated `0600` `hmac.key` with domain-separated tags (`mcpp.v5.id`, `mcpp.v5.cfg`, `mcpp.v5.args`, `mcpp.v5.manifest`), preserves `CwdState::Unknown`, and scores processes `0..100` (`Exact >= 90`, `Strong 60..89`, `Ambiguous < 60` or tied within `10` pts) to avoid double cards and unsafe auto-actions.
- **Daemon-Owned Idle Engine (`5..120m`) + Sleep-Wake Grace:** Evaluates whole-tree CPU/IO/TCP activity (`5..=120` min) 24/7 even when the GUI is closed. Compares `CLOCK_UPTIME_RAW` vs `CLOCK_MONOTONIC_RAW` at every tick to arm a `120s` post-wake grace period pushed live to `mcp-pulse-broker`, plus opt-in dry-run-default `opencode-cli serve` Auto-Sleep.
- **SQLite v5 3-Connection Online Backup:** Atomic schema migration holds `BEGIN IMMEDIATE` on `Connection A`, reads `Connection B`, and streams a bounded online backup to an `O_EXCL` `0600` pinned file (`Connection C`), validated via structural schema fingerprints, Canonical Logical-Content SHA-256, and pre-commit `foreign_key_check` / `integrity_check`.
- **Dev Ports Manager (`v2.4.0`):**
  - **Zero-Background-Polling Discovery:** Probes `TSI_S_LISTEN` TCP sockets on demand via `proc_listallpids` + `proc_pidinfo(PROC_PIDLISTFDS)` + `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` (zero `lsof` spawns; `0` background scans when the `Ports` tab is closed; `>= 10s` UI refresh only while `Ports` is visible and key).
  - **Two-Phase Capability-Bound Kill:** `ListDevPorts` (`60s` caller-bound `snapshot_id`) → `PrepareKillPort` (per-owner consent snapshot + canonical `risk_digest`) → `KillPort` (durable SQLite v5 replay-first `idempotency_cache`, reservation-first actor guard, `PreSignalBaseline` + final Step 8b revalidation, graceful `SIGTERM → 3s → SIGKILL` or `--immediate-kill`, and post-kill verification).
  - **Endpoint-Level Open in Browser & Frozen Confirmation Sheet:** Normalizes `0.0.0.0 → http://127.0.0.1:<port>`, `:: → http://[::1]:<port>`, preserves exact loopback addresses (`127.0.0.2`, `::1`), and hides non-loopback LAN buttons. `KillConfirmationSheet` freezes `PrepareKillPort` results (all `target_endpoints`, uncapped `collateral_ports_count`, `subset_leaves_remaining_owners` warnings) and locks confirm on expiry until explicit Re-Review.
- **100% EN / VI UI & VoiceOver Parity:** Native 5-tab SwiftUI Dashboard (`MCPs`, `Apps`, `Profiles & Auto`, `Audit`, `Ports`) and Menu Bar popover (deep-link only to `Ports`, zero misclick kill button in the popover) with instant English / Vietnamese switching.

---

<!-- section:supported-clients -->
## Supported Clients (9 Total)

| Client | Global Config Path | Format | Toggle Strategy | Lazy Proxy Wrap |
|---|---|---|---|---|
| **Cursor** | `~/.cursor/mcp.json` | JSONC | `StashAndRemove` | Stdio only (`Remote` excluded) |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` | JSONC | `StashAndRemove` | Stdio only (`Remote` excluded) |
| **Claude Desktop** | `~/Library/Application Support/Claude/claude_desktop_config.json` | JSON | `StashAndRemove` | Stdio only |
| **Claude Code** | `~/.claude.json` (+ read-only `projects[...].mcpServers` discovery) | JSON | `StashAndRemove` | Stdio only (global entries) |
| **VS Code** | `~/Library/Application Support/Code/User/mcp.json` | JSONC | `StashAndRemove` (preserves `inputs`) | Stdio only |
| **Codex** | `~/.codex/config.toml` | TOML | `StashAndRemove` (`toml_edit`) | Stdio only |
| **OpenCode** | `~/.config/opencode/opencode.jsonc` / `.json` | JSONC / JSON | Native `enabled: false` (dual-schema `mcp.<name>` + `mcp.servers.<name>`) | Array-form Stdio only |
| **Antigravity** | `~/.gemini/config/mcp_config.json` | JSON | `StashAndRemove` | Stdio only |
| **Hermes** | `~/.hermes/config.yaml` | YAML | In-place `enabled` toggle | **`NO_WRAP_V2`** / **`NO_SYNC_V2`** (safe toggle only) |

> **Note:** Project-scoped configs (`.cursor/mcp.json`, `.mcp.json`, `.vscode/mcp.json`, `~/.claude.json -> projects[...].mcpServers`) are never mutated, and MCP Pulse never crawls `$HOME` for project configs.

---

<!-- section:comparison -->
## Honest Comparison: MCP Pulse vs Alternatives

| Tool | Primary Focus | Native macOS RAM, `.app` & Dev Ports | 9-Client Lossless Config + WAL | Lazy Broker + Stdio Stub | Native Menu Bar UI + Compact CLI |
|---|---|---|---|---|---|
| **MCP Pulse** | macOS MCP, RAM & Dev Ports control center | Yes (`proc_pid_rusage`, 16-level bundle ID, native `libproc` `TSI_S_LISTEN` ports) | Yes (JSONC/TOML/YAML + `F_FULLFSYNC` WAL + Auto-Wrap Safe Mode) | Yes (crash-isolated broker + zero-Tokio stub) | Yes (SwiftUI 5-tab + `status`/`ports --compact`) |
| **Moor** | Cross-platform MCP proxy/multiplexer | No | Focused on proxy routing, not multi-client WAL | Yes (proxy multiplexing) | CLI/proxy focused |
| **lazy-mcp** | On-demand tool/schema lazy loading | No | Focused on lazy MCP tool loading | Yes (lazy tool loading) | CLI/proxy focused |
| **mcp-gate** | MCP gateway, policy & auth proxy | No | Gateway rules, not local IDE config manager | Gateway proxy | Gateway/server focused |

**Bottom line:** Choose `Moor`, `lazy-mcp`, or `mcp-gate` if you want cross-platform or server-side gateway routing. Choose **MCP Pulse** if you work on macOS Apple Silicon with multiple AI IDEs/agents and local dev servers and want unified RAM visibility, safe config management, lazy wrapping, and dev port control.

---

<!-- section:installation -->
## Installation (macOS 14+ / macOS 15+ Gatekeeper Guide)

Community builds of MCP Pulse are **ad-hoc signed** (not notarized with an Apple Developer ID). Choose either installation path:

### Path 1: Build from Source (Recommended for Developers — Zero Gatekeeper Friction)

Requires Xcode Command Line Tools (Swift 6.0+) and a Rust toolchain (`cargo`).

```bash
git clone https://github.com/GonHunterNgh/MCP-pulse.git
cd MCP-pulse
./scripts/install-local.sh
open ~/Applications/MCPPulse.app
```

Locally compiled binaries do not receive `com.apple.quarantine`, so macOS Gatekeeper will not block `MCPPulse.app` or its LaunchAgent helpers.

### Path 2: Prebuilt `.zip` (macOS 15+ Gatekeeper Steps)

1. Download `MCPPulse-v2.4.1-macos-arm64.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/GonHunterNgh/MCP-pulse/releases).
2. Verify download integrity (**note:** `SHA256SUMS.txt` is an integrity checksum only, **not** an Apple Notarization or cryptographic signature):
   ```bash
   shasum -a 256 -c SHA256SUMS.txt
   ```
3. Unzip (`ditto -x -k MCPPulse-v2.4.1-macos-arm64.zip .` or double-click in Finder) and drag `MCPPulse.app` to `/Applications` (or `~/Applications`). Do **not** launch directly from `~/Downloads` (macOS App Translocation runs the app from a randomized read-only path and `HelperInstaller` will refuse installation).
4. **Before opening `MCPPulse.app` for the first time**, strip the quarantine attribute in Terminal:
   ```bash
   xattr -dr com.apple.quarantine /Applications/MCPPulse.app
   ```
5. Open `/Applications/MCPPulse.app` and install/start the Background Helper.

> **Why Terminal `xattr` is required on macOS 15+:** Even if you click *System Settings → Privacy & Security → Open Anyway* for the `.app` bundle, macOS **LaunchAgent background helpers** (`mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`) have **no "Open Anyway" dialog** and are silently killed (`SIGKILL` / exit `137`) when quarantined.
>
> **Never** run `sudo spctl --master-disable` or `sudo` to install or run MCP Pulse.

---

<!-- section:cli-reference -->
## CLI Quick Reference

All CLI commands communicate with `mcp-pulsed` over Unix domain sockets (except `daemon install|uninstall|start|stop|status|resolve-quarantine` and the zero-Tokio `proxy` stdio shim) and emit structured, secret-free JSON/compact output.

### Telemetry, Cleanup & Dev Ports

```bash
mcp-pulse status --compact                   # Low-token RAM & MCP summary (--json supported)
mcp-pulse list --compact                     # Active/duplicate/orphan MCPs (--fields, --since-seq, --limit)
mcp-pulse apps --compact --limit 10          # Grouped user .app RAM usage (--include-system)
mcp-pulse snapshot                           # Full daemon snapshot JSON

# Dev Ports Manager (v2.4.0)
mcp-pulse ports --compact                    # Listening dev/notable TCP ports (add --all, --refresh, --json, --strict)
mcp-pulse kill-port 3000                     # Dry-run preview ONLY (prints --owner & --expect-risk digest)
mcp-pulse kill-port 3000 \
  --owner 42100:987654321 \
  --expect-risk a1b2c3d4e5f60718 \
  --idempotency-key <uuid> \
  --yes                                      # Execute graceful SIGTERM -> 3s -> SIGKILL (--immediate-kill skips SIGTERM)

# MCP process & orphan cleanup
mcp-pulse kill <pid> --start <abstime> --dry-run
mcp-pulse clean --orphans --plan             # Dry-run plan (computes deterministic --plan-hash; --dry-run alias)
mcp-pulse clean --orphans --apply --plan-hash <HASH>
```

#### `mcp-pulse kill-port` Flags & Exit Codes

- `mcp-pulse kill-port <port> [--owner <pid>:<start_abstime> ...] [--expect-risk <digest>] [--idempotency-key <key>] [--yes] [--dry-run] [--immediate-kill] [--json]`
- Without `--yes`, `kill-port` defaults to read-only dry-run preview. Passing `--dry-run` and `--yes` together, or `--yes` without `--owner <pid>:<start_abstime>`, fails validation immediately.
- When `--idempotency-key` is omitted with `--yes`, `mcp-pulse` generates a UUIDv4 and writes `idempotency_key=<uuid>` to `stderr` **before** sending the RPC (even with `--json`), enabling safe retries after owner termination.

| Exit Code | Meaning |
|---|---|
| `0` | `FreedObserved` with `SameUidComplete` and no `persistence_warning`, or valid unprotected dry-run (`ports` normal exit). |
| `2` | `PortProtected` (protected tier, dry-run on protected target, or fail-closed `IdentityOrRegistryUnknown`). |
| `3` | CLI validation error, `PortNotFound`, `PortMultiOwner` (multi-owner without `--owner`), `PortSnapshotStale`, `PortOwnerChanged` (or `--expect-risk` mismatch), `PortPartialScan` (CLI `CollateralUnknown`), `PortRateLimited`. |
| `4` | `ERR_IDEMPOTENCY_CONFLICT`, `ERR_IDEMPOTENCY_RECONCILE_REQUIRED`, `ERR_TX_RECONCILE_REQUIRED`, `ERR_TX_IN_PROGRESS`, or post-signal `persistence_warning`. |
| `5` | Post-signal non-freed outcome (`StillListeningSameOwner`, `InheritedSocketOwner`, `PartiallyFreed`, `NewOwnerListening`, `UnverifiedPartial`), or `ports --strict` encountering `SameUidPartial`. |
| `6` | `PortBusyRetryable` (transient pre-signal DB/scan-worker contention; safe to retry with the exact same `--idempotency-key`). |

### Configs, Lazy Proxy, Profiles, Review, Audit & Daemon

```bash
# 9-Client WAL Config Control
mcp-pulse mcp list
mcp-pulse mcp disable cursor context7 --dry-run
mcp-pulse mcp enable cursor context7 --dry-run
mcp-pulse mcp dismiss-restart cursor

# Lazy Proxy & Cross-Client Sync
mcp-pulse proxy list                         # Shared Pool & lock state (`proxy status` alias)
mcp-pulse proxy wrap cursor context7 --dry-run
mcp-pulse proxy wrap-all --targets claude-desktop,cursor --dry-run
mcp-pulse proxy sync cursor context7 --to antigravity,opencode_jsonc --dry-run
mcp-pulse proxy unsync cursor__context7 antigravity context7 --dry-run
mcp-pulse proxy unwrap cursor context7 --cascade-links --dry-run
mcp-pulse proxy break-lock cursor__context7
mcp-pulse proxy wake <server_id>             # Also: sleep, refresh
mcp-pulse proxy re-resolve cursor context7   # Re-hash upgraded binary/interpreter
mcp-pulse proxy auto-sleep cursor context7 --eligible true
mcp-pulse unwrap --all --dry-run

# Auto-Wrap Review Queue, Policy, Profiles, Audit & Daemon
mcp-pulse review list
mcp-pulse review approve <instance_key> --expected-hmac <hmac>
mcp-pulse review reject <instance_key> --expected-hmac <hmac>

mcp-pulse config auto-reap --auto-clean-orphans true --auto-idle-enabled false --idle-minutes 30 --protected-apps Cursor,Claude
mcp-pulse config opencode-sleep --enabled true --idle-minutes 15 --dry-run
mcp-pulse config lazy-proxy --idle-minutes 10
mcp-pulse config auto-wrap --client cursor --enabled true
mcp-pulse config auto-wrap-pause-24h --client cursor

mcp-pulse profile list
mcp-pulse profile save "my-setup" --description "Daily stack"
mcp-pulse profile apply memory_saver --dry-run
mcp-pulse profile delete "my-setup"

mcp-pulse audit list --limit 20
mcp-pulse audit undo <tx_id> --expected-sha256 <sha256> --dry-run

mcp-pulse daemon status                      # Also: install, uninstall, start, stop, handshake
mcp-pulse daemon refresh-path --probe-shell
mcp-pulse daemon reconcile-idempotency <key>
mcp-pulse daemon resolve-quarantine --confirm
mcp-pulse daemon job-status <job_uuid>
```

---

<!-- section:safety-model -->
## Safety & Threat Model

See [SECURITY.md](SECURITY.md) for full details on both signing modes and invariants:

- **`adhoc-oss` vs `release-codesign`:** Community/source builds are ad-hoc signed and operate strictly as a **same-UID local tool** (same-UID defense-in-depth, not cryptographic isolation from other same-UID processes). `--features release-codesign` compiles in Team-ID-pinned Designated Requirements, `strict_peer_auth = true`, startup signature self-checks, and post-sign `spctl` + hardened-runtime verification.
- **Dev Ports 3-Tier Identity Protection (Recomputed Fresh at Kill Time):**
  1. **`AbsoluteHardDeny` (Never killable by CLI or UI):** `pid <= 1`, `uid != geteuid()` (including `uid == 0`/root), `/System/*`, `/usr/libexec/*`, self-protection (`mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`, `MCPPulse.app`), ancestors/descendants of daemon/broker/connected peer, managed MCP servers and their descendants, and fail-closed `IdentityOrRegistryUnknown` (stale/unreadable registry, broken/cyclic ancestry, unreadable exe identity — **no caller may override**).
  2. **`ProtectedOverrideableByUi` (CLI always rejects with `ERR_PORT_PROTECTED`; UI requires single-use `ConfirmNonce` + explicit consequence copy):** Protected AI hosts, IDEs/language servers, browsers (`Chrome`, `Edge`, `Safari`, `Firefox`, `Arc`, `Brave`, including debug port `:9222`), containers/VMs (`Docker Desktop`, `OrbStack`, `Colima`), databases (`postgres`, `mysqld`, `mariadbd`, `mongod`, `redis-server`, `valkey-server`, etc.), terminals/shells, `ConfirmedSupervisor` `launchd`/Homebrew services, and privileged/system ports `< 1024` (evaluated across both target endpoints and the owner's full uncapped collateral listening ports).
  3. **`Unprotected`:** User-owned dev runtimes (`node`, `bun`, `deno`, `python`, `ruby`, `java`, `go`, `php`, etc.) matching neither tier above with `protection_completeness == Complete`.
- **Zero-Secret DTO Guarantee:** `mcp-pulse`, `mcp-pulsed`, and `mcp-pulse-broker` never emit raw `argv`, `env`, full `cwd`, LaunchAgent script paths, or raw capability tokens/nonces in IPC responses, CLI `--json`/`--compact` output, `server_manifests`, `idempotency_cache`, or `audit-*.jsonl`. `runtime_hint` is a closed static allowlist.
- **`same_uid_processes` Visibility Scope:** Dev Ports discovery inspects only processes running under `uid == geteuid()`; root and other-UID processes are never probed or signaled and are reported as `other_uid_pids_skipped`.
- **Honest Residual macOS `pidfd` TOCTOU Disclosure:** Unlike Linux `pidfd_send_signal`, macOS exposes no file-descriptor-atomic `kill(2)` syscall. A microsecond TOCTOU window remains between final per-owner `(pid, start_abstime, exe_dev, exe_ino)` + socket revalidation and `kill(2)` (minimized by tight revalidation immediately prior to signaling, never claimed zero).

---

<!-- section:architecture -->
## Architecture Overview

- `crates/ipc`: Binary length-prefixed framing v1 (`pulse.sock`, IPC `2.4` with `2.3 ↔ 2.4` negotiation) and Chunked Binary Framing v2 (`broker.sock`, `broker-ctl.sock`, 256 MiB RAII `BytePermit`).
- `crates/core`: macOS telemetry (`proc_pid_rusage`, `host_statistics64`, `PROC_PIDLISTFDS`, `PROC_PIDFDSOCKETINFO`, `KERN_PROCARGS2`, `LOCAL_PEERTOKEN`), 16-level `.app` bundle-ID host attribution, remote truth table, 9-client lossless adapters, 2-phase `F_FULLFSYNC` WAL, **SQLite v5** 3-connection Online Backup + `idempotency_cache` CAS primitives, `spawn_clean`, port policy engine, and `OpenCodeSleepGuard`.
- `crates/broker` (`mcp-pulse-broker`): Crash-isolated Data Plane serving `0600` HMAC-verified `server_manifests`, enforcing `LAZY_ONLY_NO_SHARE` / `SHARED_GLOBAL` invariants, live `PATH` updates, and post-wake grace.
- `crates/daemon` (`mcp-pulsed`): Single-writer Control Plane (`state.db` SQLite v5), LaunchAgent supervisor, bounded Dev Ports scan/kill coordinator, epoch orphan reaper, and `250 ms` kill-switch watcher.
- `crates/cli` (`mcp-pulse`): Socket-only CLI (`status`, `ports`, `kill-port`, etc.) and zero-Tokio (`std::thread` + `libc::poll`) `mcp-pulse proxy` stdio stub.
- `apps/macos-ui` (`MCPPulse.app`): Native Swift 6 / SwiftUI Menu Bar + 5-tab Dashboard (`MCPs`, `Apps`, `Profiles & Auto`, `Audit`, `Ports`) + `PortUrlBuilder` + atomic `HelperInstaller` + reactive EN/VI `L10n`.

---

<!-- section:troubleshooting-faq -->
## Troubleshooting & FAQ

- **`TIME_WAIT` sockets vs listening ports:** `mcp-pulse ports` discovers TCP `LISTEN` (`TSI_S_LISTEN`) sockets only. After killing a server, lingering client `TIME_WAIT` entries may appear briefly in `lsof`/`netstat`; the kernel expires them automatically, and `kill-port` does not touch `ESTABLISHED` or `TIME_WAIT` sockets.
- **Process immediately respawns (`Respawned` / `NewOwnerListening`):** If a killed listener restarts under a new PID (`launchd` `KeepAlive`, `nodemon`, `vite --watch`, Docker, Homebrew service), `kill-port` sets `NewOwnerListening` (exit `5`) and `respawn_suspected` after a single settle check rather than looping. Stop the parent supervisor via `launchctl bootout`, `brew services stop`, or `docker stop`.
- **`Protected` target rejected on CLI (`ERR_PORT_PROTECTED`, exit `2`):** CLI callers cannot kill `AbsoluteHardDeny` targets, `IdentityOrRegistryUnknown` targets, or `ProtectedOverrideableByUi` targets (such as Chrome `:9222`, Docker, databases, IDEs, or AI hosts). For `ProtectedOverrideableByUi`, use the **Ports** tab in `MCPPulse.app` with explicit risk review and single-use `ConfirmNonce`.
- **`Same-UID` / `Partial scan` visibility (`SameUidPartial`, `CollateralUnknown`, `UnverifiedPartial`):** Listeners owned by `root` (`uid == 0`) or other users are outside userland control (`other_uid_pids_skipped`). When a same-UID process fails with `EPERM`, exceeds `4096` FDs, total listeners exceed `1024`, or scanning exceeds `2000 ms`, completeness drops to `SameUidPartial` (CLI exits `3` pre-kill or `5` with `ports --strict` / post-kill `UnverifiedPartial`).
- **macOS 15+ Gatekeeper `SIGKILL` (exit `137`) on launch:** Prebuilt `.zip` helpers (`mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`) remain quarantined if opened before clearing extended attributes. Run `xattr -dr com.apple.quarantine /Applications/MCPPulse.app` or build from source with `./scripts/install-local.sh` (never `sudo spctl --master-disable`).

---

<!-- section:kill-switch-uninstall -->
## Kill-Switch & Clean Uninstall

### Instant Global Kill-Switch

To immediately revert every wrapped server back to its direct upstream launch command:

```bash
touch ~/.config/mcp-pulse/disable-v2
# or explicitly via CLI:
mcp-pulse unwrap --all
```

`mcp-pulsed` polls `~/.config/mcp-pulse/disable-v2` every **250 ms** (and checks synchronously on wrap/sync boundaries) to unwrap all wrapped configs cleanly. Remove `~/.config/mcp-pulse/disable-v2` before re-enabling lazy wrapping.

### Clean Uninstall

- **GUI (Recommended):** Open **Settings → Uninstall Background Helper**. MCP Pulse enforces a blocking `unwrap --all` **before** stopping the daemon or removing binaries — if any client config fails to restore, uninstall aborts so your IDEs never retain dangling `mcp-pulse proxy` entries.
- **CLI:**
  ```bash
  mcp-pulse unwrap --all
  mcp-pulse daemon uninstall
  rm -f ~/.local/bin/mcp-pulse ~/.local/bin/mcp-pulsed ~/.local/bin/mcp-pulse-broker
  rm -rf /Applications/MCPPulse.app ~/Applications/MCPPulse.app
  ```
  Rolling backups under `~/.local/share/mcp-pulse/backups/` are preserved by default; delete `~/.config/mcp-pulse` and `~/.local/share/mcp-pulse` manually if you want a complete state wipe.
