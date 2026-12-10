# Security Policy

## Reporting a Vulnerability

If you discover a security issue in MCP Pulse, please report it **privately** rather than opening a public GitHub issue:

- Use GitHub's **Private Vulnerability Reporting** ([Report a vulnerability](https://github.com/GonHunterNgh/MCP-pulse/security/advisories/new)) on `https://github.com/GonHunterNgh/MCP-pulse`, or contact the maintainers privately with reproduction details.
- Include the MCP Pulse version (`mcp-pulse --version` or app bundle version), macOS version, and minimal reproduction steps.

### Never Paste Secrets in Issues or Pull Requests

Do **not** paste raw AI client configuration files or environment blocks (`~/.cursor/mcp.json`, `~/.codeium/windsurf/mcp_config.json`, `~/.claude.json`, `~/.codex/config.toml`, `~/.hermes/config.yaml`, `~/.config/opencode/opencode.json*`, `~/.gemini/config/mcp_config.json`), API keys, Bearer tokens, or cookies into public issues, discussions, or PRs.

---

## Threat Model & Boundaries (Honest Ad-Hoc Model)

MCP Pulse runs strictly in userland under your normal macOS user account (same UID). It never requires `root`, never disables System Integrity Protection (SIP), and does not use App Sandbox entitlements.

### 1. Ad-Hoc Signing & `UiSession` Boundary
Community and source-built releases of `MCPPulse.app` and its helpers are **ad-hoc signed** (`codesign --force --sign -`) without an Apple Developer ID Team ID.

- **What `UiSession` + `ui_confirm_nonce` protects against:** When `MCPPulse.app` connects to `mcp-pulsed` over the Unix socket (`0600` inside a `0700` directory), the daemon checks `getpeereid()`, `LOCAL_PEERTOKEN`, and `SecCodeCopyGuestWithAttributes` for bundle identifier `dev.mcppulse.app`, and gates UI-only overrides (quitting protected AI hosts, profile changes, settings updates, uninstall) with single-use target-bound `ui_confirm_nonce` tokens.
- **Explicit limitation without a Developer ID Team ID:** Under ad-hoc signing, `UiSession` + `ui_confirm_nonce` is a **UI-convenience and anti-accidental-CLI boundary**, **not** a hostile same-UID security boundary. On macOS, any process running under your same UID can already call `kill(2)` on your processes, read your user files, or attach an ad-hoc signature claiming `dev.mcppulse.app`. Same-UID local spoofing is an accepted risk for unsigned/ad-hoc community builds.

### 2. Unconditional Guardrails
Even without Apple Developer ID signing, the following safety rules remain enforced unconditionally in `mcp-pulsed` and `mcp-pulse-broker`:

- **Hard Process Denylist:** `kernel_task`, `launchd`, `WindowServer`, `loginwindow`, `mcp-pulsed`, `MCPPulse`, `opencode-cli serve`, and protected AI host `.app` processes (`Cursor.app`, `Windsurf.app`, `Antigravity`, `OpenCode`, `Claude`, `Codex`) cannot be killed by CLI/agent callers or background reapers.
- **Remote MCP Exclusion:** Remote servers (`sse`, `http`, `streamable-http`, `ws`) are never wrapped into the local stdio broker and never auto-reaped.
- **PID Reuse Protection:** Before sending `SIGTERM` and again before `SIGKILL`, `mcp-pulsed` re-verifies `ri_proc_start_abstime`, executable path, and `args` SHA-256.
- **Zero-Secret-Read & Redaction Invariant:** `mcp-pulse`, `mcp-pulsed`, and `mcp-pulse-broker` never send plaintext secret `env` or `headers` values over IPC, CLI `--compact` output, `manifest_cache`, `idempotency_cache`, `audit-*.jsonl`, or `broker-stderr.log`. Secret env variables used for duplicate fingerprinting are HMAC-SHA256 hashed with a local per-machine salt (`0600`).

### 3. Stash, Backups & Plaintext Configs on Disk
- Config stashes and rolling backups are stored locally under `~/.local/share/mcp-pulse/stash` and `~/.local/share/mcp-pulse/backups` as **`0600` files inside `0700` directories**, outside iCloud Drive, with the macOS Time Machine exclusion extended attribute (`com.apple.metadata:com_apple_backup_excludeItem`) applied to both directories.
- **Honest disk-storage note:** The underlying AI client configuration files (`~/.cursor/mcp.json`, `~/.claude.json`, etc.) are stored in plaintext on disk by those clients. Stashes and backups keep matching local `0600` permissions + Time Machine exclusion rather than moving secrets into macOS Keychain ACLs (which silently break across ad-hoc rebuilds). Enable FileVault full-disk encryption on macOS for at-rest protection.
