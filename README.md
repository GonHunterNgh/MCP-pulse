<!-- section:header-badges -->
# MCP Pulse

[Tiếng Việt (README.vi.md)](README.vi.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [MIT License](LICENSE)

[![Release v2.6.1](https://img.shields.io/badge/release-v2.6.1-blue.svg)](https://github.com/GonHunterNgh/MCP-pulse/releases/tag/v2.6.1)
[![Platform macOS 14+ Apple Silicon](https://img.shields.io/badge/macOS-14%2B%20Apple%20Silicon%20(arm64)-000000.svg)](#platform-support)
[![Stack Rust + Swift 6](https://img.shields.io/badge/stack-Rust%20%2B%20Swift%206-orange.svg)](#architecture-overview)
[![License MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Native macOS (Apple Silicon) **MCP Governance, Context Token Tax, Application RAM & Dev Ports Control Center** built with a single-writer **Rust** daemon (`mcp-pulsed`), a crash-isolated lazy proxy broker (`mcp-pulse-broker`), a zero-Tokio stdio shim / ultra-low-token **Rust CLI** (`mcp-pulse`), and a native **SwiftUI** Menu Bar + 5-tab Dashboard app (`MCPPulse.app`).

---

<!-- section:platform-support -->
## Platform Support

MCP Pulse relies directly on Apple Silicon macOS kernel and security APIs (`libproc`, `proc_pid_rusage`, `PROC_PIDFDSOCKETINFO`, `PROC_PIDVNODEPATHINFO`, `audit_token_t` / `LOCAL_PEERTOKEN`, `Security.framework` Keychain FFI, `launchd`, and SwiftUI 6). No cross-platform ports are promised.

| Platform | Architecture | Status | Notes |
|---|---|---|---|
| **macOS 14+ (Sonoma / Sequoia)** | Apple Silicon (`arm64`) | **Supported** | Primary build, CI (`macos-latest` ARM64), and release target. |
| **macOS (Intel)** | `x86_64` | **Not supported / untested** | Not built, verified, or released on Intel Macs. |
| **Windows** | `x86_64` / `arm64` | **Not supported** | Not applicable; macOS-only kernel and LaunchAgent architecture. |
| **Linux** | `x86_64` / `arm64` | **Not supported** | Not applicable; no Linux port planned. |

---

<!-- section:why-mcp-pulse -->
## Why MCP Pulse?

Running multiple AI coding apps (`Cursor`, `Windsurf`, `Claude Desktop`, `Claude Code`, `VS Code`, `VS Code Insiders`, `Codex`, `OpenCode`, `Antigravity`, `Hermes`, `Gemini CLI`, `Cline`, `Roo Code`) spawns dozens of duplicate Node/Python MCP servers (`filesystem`, `github`, `playwright`, etc.), bloats every model prompt with tens of thousands of unused tool-schema tokens, exposes plaintext API keys in JSON configs, and leaves orphaned local dev listeners holding gigabytes of RAM and conflicting localhost ports.

### Two Core Pillars

1. **MCP Governance, Token Tax & Lazy Proxy (`mcp-pulse-broker` + 13-Client WAL):** Answers `initialize`, `tools/list`, and MCP `2026-07-28` `server/discover` in `<50 ms` from a local `0600` HMAC-verified manifest cache (zero wake), trims unused tools per server to cut context token tax, pins tool schemas offline against rug-pull/prompt-injection drift, injects opt-in `keychain://` secrets strictly at spawn time, wakes real upstreams only on `tools/call`, sleeps idle servers automatically (`5–120` min), and mutates 13 client configs via 2-phase `F_FULLFSYNC` WAL + CAS guards.
2. **macOS RAM & Dev Ports Control (`MCPPulse.app` + `mcp-pulse ports`):** Tracks real process memory with 16-level `.app` bundle-ID host attribution and provides an on-demand **Dev Ports Manager** with zero background polling, sanitized `cwd` snippets, full uncapped collateral-port visibility, safe loopback **Open in Browser**, **Copy URL / Copy PID**, and two-phase identity-bound port stopping.

### Who Is It For / Who Doesn't Need It?

| User Profile | Fit | Why |
|---|---|---|
| **AI & Coding Power Users on Apple Silicon** | **Great fit** | Runs 2+ AI IDEs/CLIs (`Cursor`, `Claude Code`, `Gemini CLI`, `Codex`, `OpenCode`, `Cline`, `Roo Code`, etc.) and local dev servers (`vite`, `next`, `uvicorn`, Docker, DBs) and wants unified RAM, context token budget, tool governance, secret hygiene, and port control. |
| **General macOS Users / Single-Client / Non-ARM64** | **Probably unnecessary** | If you only run one MCP server in a single client, rarely hit RAM/context-token bloat or port conflicts, or use Intel Mac / Windows / Linux, native Activity Monitor or manual IDE settings are simpler. |

---

<!-- section:features -->
## Features (`v2.3.0` → `v2.6.1`)

- **Hands-Off RAM Autopilot, 1-Click Optimize & Simple / Pro Modes (`v2.6.0`):** `MCPPulse.app` now defaults to **Simple Mode** for effortless everyday use — featuring a single instant-save **RAM Autopilot** switch (0-MB lazy sleep after 10 min, automatic verified orphan and idle reaping via `VerifiedOrphan` / `IdleReady`, live 5-signal-safe `OpenCode Sidecar` auto-sleep, and safe auto-wrap with zero `"Save..."` button friction), a 1-click **`Optimize RAM Now`** full sweep in both the Menu Bar and Dashboard Hero Card (which also cleans active duplicate instances on demand, wraps eligible direct servers, and sleeps idle proxies), and one unified human status badge per tool — while **Pro Mode** retains 100% of engineer telemetry, Token Tax grades, `Audit` JSONL inspection, and draft policy controls.
- **Smart TOFU Benign Update Auto-Pin & Startup Auto-Heal (`v2.6.0`):** Routine tool-definition updates on non-strict servers that trigger `0` offline poisoning heuristics automatically advance `tool_pins` in the background (with redacted audit logging and live broker pin reload) and auto-heal legacy `v2.5.x` benign drift rows on daemon startup — reserving red security alerts strictly for suspicious poisoning heuristics (`poison_*`) or explicit strict-pin blocks.

- **MCP `2026-07-28` Stateless Stdio Readiness (`v2.5.0`):** Zero-wake `server/discover` handling from HMAC-verified `server_manifests` cache (including cached `-32601` fallback with 0 wake for v1 servers), dynamic upstream `protocolVersion` propagation, and full preservation of top-level + per-item `_meta` (including `io.modelcontextprotocol/ui` `_meta.ui.resourceUri`) and `capabilities.extensions`.
- **Context Token Tax Meter (`v2.5.0`):** Deterministic zero-dependency integer estimator computing per-server (`A–F`) and per-client aggregate (`A–F`) context token footprint across enabled tools, instructions, prompts, and resources — plus `saved_tokens` reclaimed by tool filtering — surfaced in `status --compact` (`tok_total`, `tok_grade`), `list --compact --sort tokens|mb|calls`, and the macOS UI.
- **Per-Tool Allowlist / Denylist Governance (`v2.5.0`):** Always persists unfiltered raw tool manifests so toggling tools is instant (0 wake). Enforces per-server `denylist` or `allowlist` filtering across all `tools/list` paths, `server/discover`, and `tools/call` (returning `-32602` / `ERR_TOOL_DISABLED` without waking sleeping upstreams) and pushes live `notifications/tools/list_changed` to attached clients.
- **Offline Rug-Pull & Poisoning Drift Guard (`v2.5.0`):** Canonical JCS SHA-256 tool-definition pinning (`TOFU` auto-pin on clean capture) paired with 4 pure-Rust offline prompt-injection heuristics (`poison_hidden_unicode`, `poison_concealment_override`, `poison_credential_exfil`, `poison_suspicious_passthrough` — 0 cloud calls). Schema mutations emit `tool_drift` Review Queue cards with CAS-checked approval, and per-server strict mode (`tools strict-block --enabled true`) immediately blocks drifted tools (`ERR_TOOL_DRIFT_BLOCKED`) until approved.
- **Opt-In macOS Keychain Secret Injection (`v2.5.0`):** Uses direct `Security.framework` FFI (zero `security` CLI subprocesses; fail-fast `kSecUseAuthenticationUIFail` prevents headless LaunchAgent modal hangs). `mcp-pulse keychain set (--stdin|--env) | list | delete --yes` executes locally so raw secrets never cross Unix socket IPC; `keychain bind` stores `keychain://<item>` or `keychain://<service>/<account>` refs via WAL; `mcp-pulse-broker` resolves secrets strictly at upstream spawn time into `SecretString`, scrubs resolved values from stderr, and zeroizes buffers.
- **Metadata-Only Tool-Call Activity Log (`v2.5.0`):** Captures `(ts, client, server_id, tool_name, duration_ms, outcome)` with **zero arguments, zero error bodies, and zero responses**. Batches writes in a single `BEGIN IMMEDIATE ... COMMIT` transaction to SQLite v6 (pruned to last `10,000` rows) with **0 SQLite writes / 0 fsyncs when idle**, exposed via `mcp-pulse proxy stats` and static snapshot UI captions.
- **First-Class Remote MCP Hygiene, Cross-App Sync & RFC 9728 Probe (`v2.5.0`):** Classifies `streamable_http`, deprecated `sse`, `http`, and `websocket` with secret-free `remote_url_display` (scheme + host + path only). Syncs remote MCPs directly across compatible clients via WAL (`remote_synced_links`, never wrapped in the stdio broker), and supports on-demand `mcp-pulse mcp probe <client> <server>` (5s timeout, 64 KiB cap, 0 background polling) checking reachability, transport, deprecated SSE, and RFC 9728 OAuth protected-resource metadata.
- **0 MB Idle MCP RAM & Cross-App Sync:** `mcp-pulse-broker` defaults to strict per-session isolation (`LAZY_ONLY_NO_SHARE`), supports explicit opt-in `SHARED_GLOBAL` pooling (`proxy sync` / `unsync`) and instant `proxy sleep-all`, and guards manual `wrap` / `wrap-all` against unexpanded variable placeholders (`${VAR}`, `${env:VAR}`, `${input:...}`, `envFile`, `env_vars`) while allowing `keychain://...`.
- **Auto-Wrap Safe Mode + Review Queue + Pause 24h:** Per-client opt-in (`auto_wrap != auto_share`) wraps only allowlisted standalone Mach-O binaries with safe flags and Tier-1 env keys into `LAZY_ONLY_NO_SHARE`. Scripts, runners (`npx`/`uvx`), custom envs, and ambiguous servers route to a 1-click **Review Queue** (`review list|approve|reject`) bound by `config_hmac`, `binary_sha256`, and `approved_arg_hashes_json`, backed by self-write suppression, circuit breakers, and global or per-client `auto-wrap-pause-24h`.
- **LaunchAgent Live `PATH` Snapshot & `spawn_clean`:** Deterministic macOS base `PATH` discovery (plus optional non-interactive `<shell> -l -c` probe) persisted in `daemon_meta['user_path_snapshot']`, synced to the LaunchAgent plist, and pushed live to `mcp-pulse-broker` over `broker-ctl.sock`. Every child spawn passes through `spawn_clean` with `FD_CLOEXEC` sweeps, target-FD remapping, and `setpgid(0, 0)` isolation.
- **3-Layer Identity, Daemon Auto-Idle (`5..120m`) & SQLite v6 Atomic Migration:** Uses a dedicated `0600` `hmac.key` with domain-separated tags, `0..100` process correlation, `120s` post-wake grace, and **SQLite v6** 3-connection Online Backup (`BEGIN IMMEDIATE` on `Connection A`, read `Connection B`, bounded `O_EXCL` `0600` `.pre-v6.` backup on `Connection C`, validated with historical schema fingerprints, Canonical Logical-Content SHA-256, `foreign_key_check`, and `integrity_check`).
- **Dev Ports Manager (`v2.4.0` + `v2.5.0`):**
  - **Zero-Background-Polling Discovery:** Probes `TSI_S_LISTEN` TCP sockets on demand via `libproc` (`0` `lsof` spawns; `0` background scans when the `Ports` tab is closed), now including sanitized on-demand `cwd_snippet` (`PROC_PIDVNODEPATHINFO`), **Copy URL**, and **Copy PID**.
  - **Two-Phase Capability-Bound Kill:** `ListDevPorts` (`60s` caller-bound `snapshot_id`) → `PrepareKillPort` (per-owner consent snapshot + canonical `risk_digest`) → `KillPort` (durable SQLite v6 replay-first `idempotency_cache`, reservation-first actor guard, `PreSignalBaseline` + final Step 8b revalidation, graceful `SIGTERM → 3s → SIGKILL` or `--immediate-kill`, and post-kill verification).
  - **Endpoint-Level Open in Browser & Frozen Confirmation Sheet:** Normalizes `0.0.0.0 → http://127.0.0.1:<port>`, `:: → http://[::1]:<port>`, preserves exact loopback addresses (`127.0.0.2`, `::1`), hides non-loopback LAN buttons, and locks `KillConfirmationSheet` on expiry until explicit Re-Review.
- **macOS Power-User UX & 100% EN / VI Parity (`v2.5.0`):** Native 5-tab SwiftUI Dashboard (`MCPs`, `Apps`, `Profiles & Auto`, `Audit`, `Ports`) with `⌘1–⌘5` tab switching, `⌘,` Settings, `⌘F` tab search, `⌘R` refresh, `⌘S` Settings save, `Full` / `Compact` / `Icon Only` Menu Bar styles (for notched MacBooks, `~0.0%` idle CPU), clickable `Review Queue (N)` popover badge (red on `tool_drift`), `ServerToolsSheet`, **Reveal Config in Finder**, **Sleep All Active**, native `BadgeFlowLayout`, and clear Settings separation between Instant Actions vs Draft Policy Settings.

---

<!-- section:supported-clients -->
## Supported Clients (13 Total)

| Client | Global Config Path | Format | Toggle Strategy | Lazy Proxy Wrap & Remote Sync |
|---|---|---|---|---|
| **Cursor** | `~/.cursor/mcp.json` | JSONC | `StashAndRemove` | Stdio wrap + Remote WAL sync |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` | JSONC | `StashAndRemove` | Stdio wrap + Remote WAL sync |
| **Claude Desktop** | `~/Library/Application Support/Claude/claude_desktop_config.json` | JSON | `StashAndRemove` | Stdio wrap only |
| **Claude Code** | `~/.claude.json` (+ read-only `projects[...].mcpServers` discovery) | JSON | `StashAndRemove` | Stdio wrap (global) + Remote WAL sync |
| **VS Code** | `~/Library/Application Support/Code/User/mcp.json` | JSONC | `StashAndRemove` (preserves `inputs`) | Stdio wrap + Remote WAL sync |
| **VS Code Insiders** | `~/Library/Application Support/Code - Insiders/User/mcp.json` | JSONC | `StashAndRemove` (preserves `inputs`) | Stdio wrap + Remote WAL sync |
| **Codex** | `~/.codex/config.toml` | TOML | `StashAndRemove` (`toml_edit`) | Stdio wrap + Remote WAL sync (`http_headers`) |
| **OpenCode** | `~/.config/opencode/opencode.jsonc` / `.json` | JSONC / JSON | Native `enabled: false` (dual-schema `mcp.<name>` + `mcp.servers.<name>`) | Array-form Stdio wrap + Remote WAL sync (`type: "remote"`) |
| **Antigravity** | `~/.gemini/config/mcp_config.json` | JSON | `StashAndRemove` | Stdio wrap + Remote WAL sync (`serverUrl`) |
| **Gemini CLI** | `~/.gemini/settings.json` | JSON | `StashAndRemove` | Stdio wrap + Remote WAL sync (`httpUrl`/`url`) |
| **Cline** | `~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` | JSON | Native `disabled: true` (`ToggleFlag`) | Stdio wrap + Remote WAL sync |
| **Roo Code** | `~/Library/Application Support/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json` | JSON | Native `disabled: true` (`ToggleFlag`) | Stdio wrap + Remote WAL sync |
| **Hermes** | `~/.hermes/config.yaml` | YAML | In-place `enabled` toggle | **`NO_WRAP_V2`** / **`NO_SYNC_V2`** (safe toggle only) |

> **Note:** Project-scoped configs (`.cursor/mcp.json`, `.mcp.json`, `.vscode/mcp.json`, `.codex/config.toml`, `.gemini/settings.json`, `.opencode/opencode.jsonc`, `.agents/mcp_config.json`, and `~/.claude.json -> projects[...].mcpServers`) are surfaced read-only without mutating files or crawling `$HOME`. Entries containing unexpanded variables (`${VAR}`, `${env:VAR}`, `${input:...}`, `envFile`, `env_vars`) are safely blocked from manual wrap (`keychain://...` references are explicitly allowed).

---

<!-- section:comparison -->
## Honest Comparison: MCP Pulse vs Alternatives

| Tool | Primary Focus | Native macOS RAM, `.app` & Dev Ports | 13-Client Lossless Config + WAL | Token Tax, Tool Filter, Drift Guard & Keychain | Native Menu Bar UI + Compact CLI |
|---|---|---|---|---|---|
| **MCP Pulse** | macOS MCP governance, RAM & Dev Ports control center | Yes (`proc_pid_rusage`, 16-level bundle ID, native `libproc` `TSI_S_LISTEN` ports) | Yes (JSONC/TOML/YAML + `F_FULLFSYNC` WAL + Auto-Wrap Safe Mode + Remote sync) | Yes (zero-wake `server/discover`, per-tool filter, JCS rug-pull guard, `Security.framework` Keychain FFI) | Yes (SwiftUI 5-tab + `⌘1–⌘5` + `status`/`list`/`ports --compact`) |
| **Moor** | Cross-platform MCP proxy/multiplexer | No | Focused on proxy routing, not multi-client WAL | Proxy multiplexing | CLI/proxy focused |
| **lazy-mcp** | On-demand tool/schema lazy loading | No | Focused on lazy MCP tool loading | On-demand tool loading | CLI/proxy focused |
| **mcp-gate** | MCP gateway, policy & auth proxy | No | Gateway rules, not local IDE config manager | Server-side gateway policy | Gateway/server focused |

**Bottom line:** Choose `Moor`, `lazy-mcp`, or `mcp-gate` if you want cross-platform or server-side gateway routing. Choose **MCP Pulse** if you work on macOS Apple Silicon with multiple AI IDEs/agents and local dev servers and want unified RAM visibility, context token tax governance, offline rug-pull defense, opt-in Keychain secret injection, safe 13-client WAL config management, and dev port control.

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

1. Download `MCPPulse-v2.6.1-macos-arm64.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/GonHunterNgh/MCP-pulse/releases).
2. Verify download integrity (**note:** `SHA256SUMS.txt` is an integrity checksum only, **not** an Apple Notarization or cryptographic signature):
   ```bash
   shasum -a 256 -c SHA256SUMS.txt
   ```
3. Unzip (`ditto -x -k MCPPulse-v2.6.1-macos-arm64.zip .` or double-click in Finder) and drag `MCPPulse.app` to `/Applications` (or `~/Applications`). Do **not** launch directly from `~/Downloads` (macOS App Translocation runs the app from a randomized read-only path and `HelperInstaller` will refuse installation).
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
## CLI Quick Reference (18 Top-Level Commands)

All CLI commands communicate with `mcp-pulsed` over Unix domain sockets (except `daemon install|uninstall|start|stop|status|resolve-quarantine`, local `keychain set|list|delete`, and the zero-Tokio `proxy` stdio shim) and emit structured, secret-free JSON/compact output.

### Telemetry, Token Tax, Cleanup & Dev Ports

```bash
mcp-pulse status --compact                   # Low-token RAM, MCP & Token Tax (`tok_total`, `tok_grade`) summary (--json supported)
mcp-pulse list --compact --sort tokens       # Sort MCPs by `tokens`, `mb`, or `calls` (--fields, --since-seq, --limit)
mcp-pulse apps --compact --limit 10          # Grouped user .app RAM usage (--include-system)
mcp-pulse snapshot                           # Full daemon snapshot JSON

# Dev Ports Manager (on-demand, zero background polling)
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

### Tool Governance, Keychain, 13-Client Configs, Lazy Proxy, Review & Daemon

```bash
# Per-Tool Allowlist/Denylist Governance & Rug-Pull Pinning (v2.5.0)
mcp-pulse tools list <server_id> --compact   # Cached tools, Token Tax, 24h calls, policy mode, poisoning flags (--json)
mcp-pulse tools disable <server_id> write_file delete_file
mcp-pulse tools enable <server_id> write_file
mcp-pulse tools mode <server_id> allowlist   # Switch between `denylist` and `allowlist`
mcp-pulse tools reset <server_id>            # Reset per-tool overrides to defaults
mcp-pulse tools strict-block <server_id> --enabled true

# Opt-In macOS Keychain Secret Injection (v2.5.0 — local FFI, NEVER positional secret arg)
printf '%s' "$TOKEN" | mcp-pulse keychain set github_token --stdin
mcp-pulse keychain set github_token --env GITHUB_TOKEN
mcp-pulse keychain list                      # Account names only (zero secret values; --service, --json)
mcp-pulse keychain delete github_token --yes
mcp-pulse keychain bind gemini_cli github GITHUB_TOKEN keychain://github_token --dry-run   # Wrap with `mcp-pulse proxy wrap` FIRST (only broker resolves keychain:// at spawn)

# 13-Client WAL Config Control & On-Demand Remote Probe
mcp-pulse mcp list
mcp-pulse mcp disable cursor context7 --dry-run
mcp-pulse mcp enable gemini_cli github --dry-run
mcp-pulse mcp probe cursor linear --json     # On-demand remote transport & RFC 9728 OAuth probe
mcp-pulse mcp dismiss-restart cursor

# Lazy Proxy, Cross-Client Sync & Metadata-Only Call Stats
mcp-pulse proxy list                         # Shared Pool & lock state (`proxy status` alias)
mcp-pulse proxy stats --compact              # 24h metadata-only tool call stats (--server <id>, --limit <n>)
mcp-pulse proxy wrap cursor context7 --dry-run
mcp-pulse proxy wrap-all --targets claude-desktop,cursor --dry-run
mcp-pulse proxy sync cursor context7 --to antigravity,gemini_cli,opencode_jsonc --dry-run
mcp-pulse proxy unsync cursor__context7 antigravity context7 --dry-run
mcp-pulse proxy unwrap cursor context7 --cascade-links --dry-run
mcp-pulse proxy break-lock cursor__context7
mcp-pulse proxy wake <server_id>             # Also: sleep, refresh
mcp-pulse proxy sleep-all                    # Immediately sleep all idle active wrapped instances
mcp-pulse proxy re-resolve cursor context7   # Re-hash upgraded binary/interpreter
mcp-pulse proxy auto-sleep cursor context7 --eligible true
mcp-pulse unwrap --all --dry-run

# Review Queue (Auto-Wrap & Tool Drift), Policy, Profiles, Audit & Daemon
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
- **Zero-Secret Keychain & Tool-Call Invariants (`v2.5.0`):** `keychain set|list|delete` runs directly in the CLI against `Security.framework` (never crosses IPC, never accepts positional secrets); `mcp-pulse-broker` resolves `keychain://...` strictly at upstream spawn with `kSecUseAuthenticationUIFail`, scrubs resolved values from stderr, and zeroizes buffers. `tool_call_activity` stores metadata only (zero arguments, error strings, or response bodies).
- **Dev Ports 3-Tier Identity Protection (Recomputed Fresh at Kill Time):**
  1. **`AbsoluteHardDeny` (Never killable by CLI or UI):** `pid <= 1`, `uid != geteuid()` (including `uid == 0`/root), `/System/*`, `/usr/libexec/*`, self-protection (`mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`, `MCPPulse.app`), ancestors/descendants of daemon/broker/connected peer, managed MCP servers and their descendants, and fail-closed `IdentityOrRegistryUnknown` (stale/unreadable registry, broken/cyclic ancestry, unreadable exe identity — **no caller may override**).
  2. **`ProtectedOverrideableByUi` (CLI always rejects with `ERR_PORT_PROTECTED`; UI requires single-use `ConfirmNonce` + explicit consequence copy):** Protected AI hosts, IDEs/language servers, browsers (`Chrome`, `Edge`, `Safari`, `Firefox`, `Arc`, `Brave`, including debug port `:9222`), containers/VMs (`Docker Desktop`, `OrbStack`, `Colima`), databases (`postgres`, `mysqld`, `mariadbd`, `mongod`, `redis-server`, `valkey-server`, etc.), terminals/shells, `ConfirmedSupervisor` `launchd`/Homebrew services, and privileged/system ports `< 1024` (evaluated across both target endpoints and the owner's full uncapped collateral listening ports).
  3. **`Unprotected`:** User-owned dev runtimes (`node`, `bun`, `deno`, `python`, `ruby`, `java`, `go`, `php`, etc.) matching neither tier above with `protection_completeness == Complete`.
- **Zero-Secret DTO Guarantee:** `mcp-pulse`, `mcp-pulsed`, and `mcp-pulse-broker` never emit raw `argv`, `env`, full `cwd`, LaunchAgent script paths, or raw capability tokens/nonces in IPC responses, CLI `--json`/`--compact` output, `server_manifests`, `idempotency_cache`, `tool_call_activity`, or `audit-*.jsonl`. `runtime_hint` is a closed static allowlist.
- **`same_uid_processes` Visibility Scope:** Dev Ports discovery inspects only processes running under `uid == geteuid()`; root and other-UID processes are never probed or signaled and are reported as `other_uid_pids_skipped`.
- **Honest Residual macOS `pidfd` TOCTOU Disclosure:** Unlike Linux `pidfd_send_signal`, macOS exposes no file-descriptor-atomic `kill(2)` syscall. A microsecond TOCTOU window remains between final per-owner `(pid, start_abstime, exe_dev, exe_ino)` + socket revalidation and `kill(2)` (minimized by tight revalidation immediately prior to signaling, never claimed zero).

---

<!-- section:architecture -->
## Architecture Overview

- `crates/ipc`: Binary length-prefixed framing v1 (`pulse.sock`, IPC `2.5` with `2.3 / 2.4 ↔ 2.5` backwards-compatible negotiation) and Chunked Binary Framing v2 (`broker.sock`, `broker-ctl.sock`, 256 MiB RAII `BytePermit`).
- `crates/core`: macOS telemetry (`proc_pid_rusage`, `host_statistics64`, `PROC_PIDLISTFDS`, `PROC_PIDFDSOCKETINFO`, `PROC_PIDVNODEPATHINFO`, `KERN_PROCARGS2`, `LOCAL_PEERTOKEN`), `Security.framework` Keychain FFI (`macos/keychain.rs`), deterministic Context Token Tax estimator (`model/token_tax.rs`), canonical JCS tool pinning & 4 offline prompt-injection heuristics (`model/tool_guard.rs`), 16-level `.app` bundle-ID host attribution, remote transport classifier, 13-client lossless adapters, 2-phase `F_FULLFSYNC` WAL, **SQLite v6** 3-connection Online Backup + `idempotency_cache` CAS primitives, `spawn_clean`, port policy engine, and `OpenCodeSleepGuard`.
- `crates/broker` (`mcp-pulse-broker`): Crash-isolated Data Plane serving `0600` HMAC-verified `server_manifests` (including zero-wake MCP `2026-07-28` `server/discover` and `_meta`), enforcing `LAZY_ONLY_NO_SHARE` / `SHARED_GLOBAL`, per-tool allowlist/denylist & strict rug-pull blocking, spawn-time `keychain://` resolution + stderr scrubbing, metadata-only tool-call batching, live `PATH` updates, and post-wake grace.
- `crates/daemon` (`mcp-pulsed`): Single-writer Control Plane (`state.db` SQLite v6 with 0 idle fsyncs), LaunchAgent supervisor, on-demand remote RFC 9728 probe (`remote_probe.rs`), bounded Dev Ports scan/kill coordinator, epoch orphan reaper, and `250 ms` kill-switch watcher.
- `crates/cli` (`mcp-pulse`): 18-command socket CLI (`status`, `list`, `ports`, `kill-port`, `tools`, `mcp probe`, `proxy stats|sleep-all`, etc.), local Keychain FFI CLI (`keychain set|list|delete`), and zero-Tokio (`std::thread` + `libc::poll`) `mcp-pulse proxy` stdio stub.
- `apps/macos-ui` (`MCPPulse.app`): Native Swift 6 / SwiftUI Menu Bar (`Full` / `Compact` / `Icon Only`) + 5-tab Dashboard (`MCPs`, `Apps`, `Profiles & Auto`, `Audit`, `Ports`) with `⌘1–⌘5`/`⌘,`/`⌘F`/`⌘R`/`⌘S`, `ServerToolsSheet`, `BadgeFlowLayout`, `PortUrlBuilder`, atomic `HelperInstaller`, and reactive EN/VI `L10n`.

---

<!-- section:troubleshooting-faq -->
## Troubleshooting & FAQ

- **Keychain item fails with `ERR_KEYCHAIN_LOCKED` or `errSecInteractionNotAllowed`:** `mcp-pulse-broker` calls `SecItemCopyMatching` with `kSecUseAuthenticationUIFail` so headless LaunchAgents fail fast instead of hanging on hidden modal dialogs. Unlock your login Keychain (or grant the signed binary access in Keychain Access) and re-try `tools/call`; `unwrap` always preserves your Keychain items untouched.
- **Tool calls return `ERR_TOOL_DISABLED` or `ERR_TOOL_DRIFT_BLOCKED`:** Either the tool was disabled via `mcp-pulse tools disable` / `allowlist` mode (inspect with `mcp-pulse tools list <server_id>` or reset with `mcp-pulse tools reset <server_id>`), or the upstream server changed a tool schema while `strict-block` is enabled — review the diff in `MCPPulse.app` Review Queue or `mcp-pulse review list` before approving.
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
  # Optional (complete wipe ONLY — run BEFORE removing ~/.local/bin/mcp-pulse):
  # mcp-pulse keychain list
  # mcp-pulse keychain delete <name> --yes
  rm -f ~/.local/bin/mcp-pulse ~/.local/bin/mcp-pulsed ~/.local/bin/mcp-pulse-broker
  rm -rf /Applications/MCPPulse.app ~/Applications/MCPPulse.app
  ```
  Rolling backups under `~/.local/share/mcp-pulse/backups/` and any opt-in macOS Keychain items under `dev.mcppulse.secrets` are preserved by default. For a complete state wipe, inspect and delete any retained Keychain items (`mcp-pulse keychain list`, then `mcp-pulse keychain delete <name> --yes`) **before** removing `~/.local/bin/mcp-pulse`, and then delete `~/.config/mcp-pulse` and `~/.local/share/mcp-pulse` manually.
