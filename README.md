# MCP Pulse

[Tiếng Việt (README.vi.md)](README.vi.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [MIT License](LICENSE)

Native macOS (Apple Silicon) **MCP & Application RAM Control Center** built with a single-writer **Rust** daemon (`mcp-pulsed`), a crash-isolated lazy proxy broker (`mcp-pulse-broker`), a zero-Tokio stdio shim / ultra-low-token **Rust CLI** (`mcp-pulse`), and a native **SwiftUI** Menu Bar + Dashboard app (`MCPPulse.app`).

---

## Why MCP Pulse?

Running multiple AI coding apps (`Cursor`, `Windsurf`, `Claude Desktop`, `Claude Code`, `VS Code`, `Codex`, `OpenCode`, `Antigravity`, `Hermes`) often spawns dozens of duplicate Node/Python MCP servers (`codegraph`, `claude-mem`, `playwright`, etc.) eating gigabytes of RAM even when idle.

- **0 MB Idle MCP RAM (`mcp-pulse-broker` + `mcp-pulse proxy`):** Answers `initialize` and `tools/list` in `<50 ms` from a local `0600` manifest cache (`Tools: N (cached)`), spawns the real upstream server only on the first `tools/call`, and sleeps it again via a 4-signal idle check (default 10 min) while keeping the client stdio connection alive.
- **True 16-Level `.app` Bundle-ID Host Attribution & 2-Tier Duplicates:** Walks up to 16 parent levels and resolves `CFBundleIdentifier` from enclosing `.app/Contents/Info.plist` so nested Electron helpers are attributed to their actual host (`Cursor`, `Windsurf`, `OpenCode`, `Antigravity`, etc.), groups duplicates across workspaces (`logical_fingerprint`), and flags deleted-workspace instances (`stale_cwd`).
- **Safe Lossless 9-Client Config Control:** Uses 2-phase WAL (`F_FULLFSYNC` + `rename` + CAS hash/mtime guard) and format-preserving CST/TOML/YAML adapters. Automatically detects and excludes **Remote MCPs** (`sse`, `http`, `streamable-http`, `ws`) from wrapping or reaping.
- **First-Time Friendly macOS UX (EN / VI):** Plain-language Settings with a 1-click **Use Recommended Setup** (`old → new` diff preview + sticky Save/Discard bar), durable per-client post-wrap restart banner, 3-step onboarding sheet, blocking "Background Helper Not Running" guard, and instant **English / Vietnamese** switching.
- **Guarded `opencode-cli serve` Auto-Sleep:** Opt-in (defaults to **Preview only / Dry-Run**, 15 min idle) requiring 5 safety conditions (`OpenCode.app` closed, 0 `ESTABLISHED` sockets with `TIME_WAIT` non-blocking, subtree CPU+IO idle, no TTY/shell parent, 5-min bridge clear window).
- **100% Local, Zero Telemetry, Zero Secret Reads:** No cloud sync, no analytics, no outbound network calls. Secrets stay on disk in your client configs or in `SecretString` memory (`zeroize`) and never enter IPC, CLI `--compact` output, `manifest_cache`, `audit-*.jsonl`, or `daemon.log`.

---

## Supported Clients (9 Total)

| Client | Global Config Path | Format | Toggle Strategy | Lazy Proxy Wrap |
|---|---|---|---|---|
| **Cursor** | `~/.cursor/mcp.json` | JSONC | `StashAndRemove` | Stdio only (`Remote` excluded) |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` | JSONC | `StashAndRemove` | Stdio only (`Remote` excluded) |
| **Claude Desktop** | `~/Library/Application Support/Claude/claude_desktop_config.json` | JSON | `StashAndRemove` | Stdio only |
| **Claude Code** | `~/.claude.json` | JSON | `StashAndRemove` | Stdio only |
| **VS Code** | `~/Library/Application Support/Code/User/mcp.json` | JSON | `StashAndRemove` (preserves `inputs`) | Stdio only |
| **Codex** | `~/.codex/config.toml` | TOML | `StashAndRemove` (`toml_edit`) | Stdio only |
| **OpenCode** | `~/.config/opencode/opencode.jsonc` / `.json` | JSONC / JSON | Native `enabled: false` | Array-form Stdio only |
| **Antigravity** | `~/.gemini/config/mcp_config.json` | JSON | `StashAndRemove` | Stdio only |
| **Hermes** | `~/.hermes/config.yaml` | YAML | In-place `enabled` toggle | **`NO_WRAP_V2`** (safe toggle only) |

> **Note:** Project-level files (e.g., `.cursor/mcp.json`, `.mcp.json`, `.vscode/mcp.json`) are never mutated and MCP Pulse never scans `$HOME` for project configs.

---

## Honest Comparison: MCP Pulse vs Alternatives

| Tool | Primary Focus | Native macOS RAM & `.app` Telemetry | 9-Client Lossless Config + WAL | Lazy Broker + Stdio Stub | Native Menu Bar UI + Compact CLI |
|---|---|---|---|---|---|
| **MCP Pulse** | macOS RAM & MCP control center | Yes (`proc_pid_rusage`, pressure, 16-level bundle ID) | Yes (JSONC/TOML/YAML + `F_FULLFSYNC` WAL) | Yes (crash-isolated broker + zero-Tokio stub) | Yes (SwiftUI + `status --compact`) |
| **Moor** | Cross-platform MCP proxy/multiplexer | No | Focused on proxy routing, not multi-client WAL | Yes (proxy multiplexing) | CLI/proxy focused |
| **lazy-mcp** | On-demand tool/schema lazy loading | No | Focused on lazy MCP tool loading | Yes (lazy tool loading) | CLI/proxy focused |
| **mcp-gate** | MCP gateway, policy & auth proxy | No | Gateway rules, not local IDE config manager | Gateway proxy | Gateway/server focused |

**Bottom line:** Choose `Moor`, `lazy-mcp`, or `mcp-gate` if you want cross-platform or server-side gateway routing. Choose **MCP Pulse** if you run multiple AI IDEs/agents on macOS Apple Silicon and want unified memory visibility, orphan cleanup, and reversible on-demand wrapping across all 9 local client configs.

---

## Installation (macOS 14+ / macOS 15+ Gatekeeper Guide)

MCP Pulse community builds are **ad-hoc signed** (not notarized with an Apple Developer ID). Pick whichever path fits you best:

### Path 1: Build from Source (Recommended for Developers — Zero Gatekeeper Friction)

Requires Xcode Command Line Tools (Swift 6.0+) and a Rust toolchain (`cargo`).

```bash
git clone https://github.com/GonHunterNgh/MCP-pulse.git
cd MCP-pulse
./scripts/install-local.sh
open ~/Applications/MCPPulse.app
```

Locally compiled binaries never receive `com.apple.quarantine`, so macOS Gatekeeper will not block the app or its LaunchAgent helpers.

### Path 2: Prebuilt `.zip` (macOS 15+ Gatekeeper Steps)

1. Download `MCPPulse-v2.3.0-macos-arm64.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/GonHunterNgh/MCP-pulse/releases).
2. Verify download integrity (**note:** `SHA256SUMS.txt` is an integrity checksum, **not** a cryptographic signature or Apple Notarization):
   ```bash
   shasum -a 256 -c SHA256SUMS.txt
   ```
3. Unzip (double-click in Finder or run `ditto -x -k MCPPulse-v2.3.0-macos-arm64.zip .`) and drag `MCPPulse.app` into `/Applications` (or `~/Applications`).
   - Do **not** launch directly from `~/Downloads` — macOS App Translocation runs the app from a randomized read-only path and `HelperInstaller` will refuse installation until moved.
4. **Before opening `MCPPulse.app` for the first time**, strip the quarantine attribute in Terminal:
   ```bash
   xattr -dr com.apple.quarantine /Applications/MCPPulse.app
   ```
5. Open `/Applications/MCPPulse.app` and click **Install / Start Background Helper**.

> **Why Terminal `xattr` is required on macOS 15+:** Even if you use *System Settings → Privacy & Security → Open Anyway* (only valid during a ~30-minute window for the `.app` itself), macOS **LaunchAgent background binaries** (`mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`) have **no "Open Anyway" UI dialog** and are silently killed (`SIGKILL` / exit `137`) when quarantined.
>
> **Never** run `sudo spctl --master-disable` or `sudo` to install MCP Pulse.

---

## CLI Quick Reference

```bash
mcp-pulse status --compact                   # ~120-180 token RAM & MCP summary
mcp-pulse list --compact                     # Active/duplicate/orphan MCPs
mcp-pulse apps --compact --limit 10          # User .app RAM groups
mcp-pulse clean --orphans --dry-run          # Preview eligible orphan cleanup
mcp-pulse mcp disable cursor context7 --dry-run
mcp-pulse proxy wrap cursor context7 --dry-run
mcp-pulse proxy wrap-all --dry-run
mcp-pulse proxy sync cursor context7 --to antigravity,opencode_jsonc --dry-run
mcp-pulse proxy unsync cursor__context7 antigravity context7 --dry-run
mcp-pulse proxy break-lock cursor__playwright
mcp-pulse profile save "my-setup" --description "Daily stack"
mcp-pulse unwrap --all --dry-run
```

---

## Kill-Switch & Clean Uninstall

### Instant Global Kill-Switch
If you ever want to immediately revert every wrapped server back to its direct upstream launch command:

```bash
touch ~/.config/mcp-pulse/disable-v2
# or explicitly via CLI:
mcp-pulse unwrap --all
```

`mcp-pulsed` polls `~/.config/mcp-pulse/disable-v2` every **250 ms** (and checks synchronously on every wrap request) to unwrap all wrapped configs cleanly. Remove the file before re-enabling Start on Demand.

### Clean Uninstall
- **GUI (Recommended):** Open **Settings → Uninstall Background Helper**. MCP Pulse forces a blocking `unwrap --all` **before** stopping the daemon or removing binaries — if any client config fails to restore, uninstall aborts so your IDEs never retain dangling `mcp-pulse proxy` entries.
- **CLI:**
  ```bash
  mcp-pulse unwrap --all
  mcp-pulse daemon uninstall
  rm -f ~/.local/bin/mcp-pulse ~/.local/bin/mcp-pulsed ~/.local/bin/mcp-pulse-broker
  rm -rf /Applications/MCPPulse.app ~/Applications/MCPPulse.app
  ```
  Rolling backups under `~/.local/share/mcp-pulse/backups/` are preserved by default; delete `~/.config/mcp-pulse` and `~/.local/share/mcp-pulse` manually if you want a full state wipe.

---

## Architecture Overview

- `crates/ipc`: Binary length-prefixed v1 framing (`pulse.sock`) and Chunked Binary Framing v2 (`broker.sock`, `broker-ctl.sock`, 256 MiB RAII `BytePermit`).
- `crates/core`: macOS telemetry (`proc_pid_rusage`, `host_statistics64`, `PROC_PIDFDSOCKETINFO`, `KERN_PROCARGS2`, `LOCAL_PEERTOKEN`), 16-level `.app` bundle-ID host attribution, remote truth table, 9-client lossless adapters, 2-phase `F_FULLFSYNC` WAL, SQLite schema v3, and `OpenCodeSleepGuard`.
- `crates/broker` (`mcp-pulse-broker`): Crash-isolated Data Plane serving cached `manifest_cache` discovery and managing lazy upstream wake/sleep.
- `crates/daemon` (`mcp-pulsed`): Single-writer Control Plane (`state.db`), LaunchAgent supervisor, epoch orphan reaper, and 250 ms kill-switch watcher.
- `crates/cli` (`mcp-pulse`): Socket-only CLI and zero-Tokio (`std::thread` + `libc::poll`) `mcp-pulse proxy` stdio stub.
- `apps/macos-ui` (`MCPPulse.app`): Native Swift 6 / SwiftUI Menu Bar + 4-tab Dashboard + atomic `HelperInstaller` + reactive EN/VI `L10n`.
