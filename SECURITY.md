# Security Policy

## Reporting a Vulnerability

If you discover a security issue in MCP Pulse, please report it **privately** rather than opening a public GitHub issue:

- Use GitHub's **Private Vulnerability Reporting** ([Report a vulnerability](https://github.com/GonHunterNgh/MCP-pulse/security/advisories/new)) on `https://github.com/GonHunterNgh/MCP-pulse`, or contact the maintainers privately with reproduction details.
- Include the MCP Pulse version (`mcp-pulse --version` or app bundle version), macOS version, and minimal reproduction steps.

### Never Paste Secrets in Issues or Pull Requests

Do **not** paste raw AI client configuration files or environment blocks (`~/.cursor/mcp.json`, `~/.codeium/windsurf/mcp_config.json`, `~/.claude.json`, `~/.codex/config.toml`, `~/.hermes/config.yaml`, `~/.config/opencode/opencode.json*`, `~/.gemini/config/mcp_config.json`, `~/.gemini/settings.json`, VS Code / Insiders `mcp.json`, Cline / Roo Code settings), API keys, Bearer tokens, or cookies into public issues, discussions, or PRs.

---

## Threat Model & Boundaries (`adhoc-oss` vs `release-codesign`)

MCP Pulse runs strictly in userland under your normal macOS user account (same UID). It never requires `root`, never disables System Integrity Protection (SIP), and does not use App Sandbox entitlements.

### 1. Ad-Hoc OSS Build (`signing_mode = "adhoc-oss"`, Default Public Build)
Community and source-built releases of `MCPPulse.app` and its helpers (`mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`) are **ad-hoc signed** (`codesign --force --sign - --identifier dev.mcppulse.<role>`) without an Apple Developer ID Team ID.

- **Same-UID local tool model:** In `adhoc-oss` mode, MCP Pulse explicitly operates under a **same-UID trust** model. Unix socket peer checks (`getpeereid()`, `LOCAL_PEERTOKEN` / `audit_token_t`, executable non-symlink inode checks, `UiSession` + `ui_confirm_nonce`, and `0600`/`0700` file permissions) provide defense-in-depth and accidental-overwrite safety, **NOT** a cryptographic security boundary against another malicious process running as the same macOS UID.
- **Accepted same-UID limitation:** On macOS, any process running under your same UID can already call `kill(2)` on your processes, read or modify user-writable files, or attach an ad-hoc signature claiming `dev.mcppulse.*`.

### 2. Signed Release Build (`--features release-codesign`, Apple Developer ID)
When built from source or CI release workflows with Apple Developer ID credentials and `--features release-codesign`:

- **Compile-time Team ID & `strict_peer_auth`:** `build.rs` requires a valid 10-character alphanumeric `MCPPULSE_APPLE_TEAM_ID`, and `strict_peer_auth` is a **compile-time constant `true`** that cannot be disabled at runtime.
- **Role-Pinned Designated Requirements:** Every role (`app`, `cli`, `daemon`, `broker`) is pinned to its exact Designated Requirement:
  `identifier "dev.mcppulse.<role>" and anchor apple generic and certificate leaf[subject.OU] = "<TEAM_ID>"`
- **Bidirectional Peer Authentication & Self-Check:**
  - `pulse.sock`, `broker.sock`, and `broker-ctl.sock` verify `euid`, `audit_token_t` (`pid + pidversion`) against the role-specific Designated Requirement, non-symlink peer executable `(st_dev, st_ino)`, and (for `broker-ctl.sock`) supervisor PID, `ri_proc_start_abstime`, and mutual HMAC `ctl_token` passed once over FD `3`.
  - Daemon and broker compiled with `release-codesign` verify their own code signature on startup and fail closed if ad-hoc or signed by a mismatched Team ID.
- **Post-Sign Release Gate (`scripts/package-release.sh --signed`):** Strictly after final signing and notarization/stapling, verifies exact Designated Requirements (`codesign --verify --strict --deep -R`), `TeamIdentifier`, hardened runtime (`flags=0x10000(runtime)`), strict entitlements allowlist (forbidding `com.apple.security.get-task-allow`, `com.apple.security.cs.disable-library-validation`, and `com.apple.security.cs.allow-unsigned-executable-memory`), `<bin> --build-info` parity, and `spctl --assess`.

### 3. Residual Trust & Accepted Risks (Both Modes)
Even when compiled with `--features release-codesign` and Developer ID signing, the following userland boundaries remain by design:

- **User-Writable Data Directory Residual Trust:** Files under user-writable directories (`~/.local/share/mcp-pulse/`, `~/.config/mcp-pulse/`) remain writable by processes running under your same macOS UID. `0700`/`0600` permissions, `O_CREAT | O_EXCL | O_NOFOLLOW` pinned backups, and the `0600` `hmac.key` provide DB separation, collision resistance, and defense against accidental overwrites or non-same-UID symlink races — not cryptographic isolation from same-UID processes.
- **Runtime-Loaded Scripts & Dynamic Modules Residual Risk:** Before spawning wrapped upstream MCP servers, `mcp-pulse-broker` re-verifies executable metadata + `binary_sha256`, `approved_arg_hashes_json` for local entrypoint scripts, `config_hmac`, and post-spawn `proc_pidpath` / `cdhash`. However, scripts, packages, or shared libraries dynamically loaded *after* upstream startup from user-writable directories remain within the same-UID trust boundary.
- **Optional Shell `PATH` Probe (`setsid` Escape Residual Risk):** Default `PATH` discovery performs a deterministic base scan with zero shell execution. The optional user-initiated interactive `PATH` probe validates a root-owned POSIX shell listed in `/etc/shells` and runs it non-interactively (`<shell> -l -c 'printf "%s" "$PATH" >&3'`) under `spawn_clean` with a clean allowlisted environment, `setpgid(0, 0)`, and a 3-second PGID + descendant `SIGKILL` timeout. A user shell startup script that explicitly detaches a grandchild via `setsid()` can escape PGID termination; this residual risk is accepted when the user opts into probing their login shell.

### 4. Unconditional Guardrails
Across both `adhoc-oss` and `release-codesign` builds, `mcp-pulsed` and `mcp-pulse-broker` enforce unconditionally:

- **Hard Process Denylist:** `kernel_task`, `launchd`, `WindowServer`, `loginwindow`, `mcp-pulsed`, `MCPPulse`, `opencode-cli serve`, and protected AI host `.app` processes (`Cursor.app`, `Windsurf.app`, `Antigravity`, `OpenCode`, `Claude`, `Codex`, `Orca`, `ChatGPT`) cannot be killed by CLI/agent callers or background reapers.
- **Remote MCP Exclusion:** Remote servers (`sse`, `http`, `streamable-http`, `ws`) are never wrapped into the local stdio broker and never auto-reaped.
- **PID Reuse Protection:** Before sending `SIGTERM` and again before `SIGKILL`, `mcp-pulsed` re-verifies `ri_proc_start_abstime`, executable path, and `args` SHA-256.
- **Zero-Secret-Read & Redaction Invariant:** `mcp-pulse`, `mcp-pulsed`, and `mcp-pulse-broker` never send plaintext secret `env` or `headers` values over IPC, CLI `--compact` output, `server_manifests`, `idempotency_cache`, `audit-*.jsonl`, or `broker-stderr.log` (with rolling 4 KiB overlap scrubbing for literal, URL userinfo, Bearer, and encoded secrets).

### 5. Stash, Backups & Plaintext Configs on Disk
- Config stashes and rolling/pinned backups are stored locally under `~/.local/share/mcp-pulse/stash` and `~/.local/share/mcp-pulse/backups` as **`0600` files inside `0700` directories**, outside iCloud Drive, with the macOS Time Machine exclusion extended attribute (`com.apple.metadata:com_apple_backup_excludeItem`) applied to both directories.
- **Honest disk-storage & opt-in Keychain note:** The underlying AI client configuration files (`~/.cursor/mcp.json`, `~/.claude.json`, etc.) are stored in plaintext on disk by those clients. Stashes and backups keep matching local `0600` permissions + Time Machine exclusion rather than automatically migrating existing files into macOS Keychain ACLs. Starting in `v2.5.0`, users may explicitly opt into `keychain://` references via local `Security.framework` FFI (`mcp-pulse keychain set|bind`); the broker resolves those items strictly at upstream spawn time using `kSecUseAuthenticationUIFail` (failing fast instead of hanging headless LaunchAgents), scrubs resolved values from stderr, and zeroizes buffers. Enable FileVault full-disk encryption on macOS for at-rest protection.

### 6. Dev Ports Manager Security & Residual TOCTOU
Added in `v2.4.0`, the Dev Ports Manager enforces strict identity-based guardrails across `ListDevPorts`, `PrepareKillPort`, and `KillPort` (recomputing protection fresh from uncapped per-owner listening state at kill time):

- **3-Tier Identity Protection (`AbsoluteHardDeny` / `ProtectedOverrideableByUi` / `Unprotected`):**
  - **`AbsoluteHardDeny` (never killable by CLI or UI):** `pid <= 1`, `uid != geteuid()` (including `uid == 0`/root), `/System/*`, `/usr/libexec/*`, MCP Pulse self-processes (`mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`, `MCPPulse.app`), any ancestor/descendant of daemon, broker, or connected peer, and all managed/wrapped MCP servers plus their descendants.
  - **`ProtectedOverrideableByUi` (CLI always fails with `ERR_PORT_PROTECTED`; UI requires single-use `ConfirmNonce` + explicit consequence copy):** Protected AI hosts, IDEs/language servers, browsers (`Chrome`, `Edge`, `Safari`, `Firefox`, `Arc`, `Brave`, including debug port `:9222`), containers/VMs (`Docker Desktop`, `OrbStack`, `Colima`), databases (`postgres`, `mysqld`, `mariadbd`, `mongod`, `redis-server`, `valkey-server`, etc.), terminals/shells, `ConfirmedSupervisor` `launchd`/Homebrew services, and privileged/system ports `< 1024` across both target and full uncapped collateral ports.
  - **`Unprotected`:** User-owned dev runtimes (`node`, `bun`, `deno`, `python`, `ruby`, `java`, `go`, `php`, etc.) matching neither protected tier above and verified with `protection_completeness == Complete`.
- **Fail-Closed `IdentityOrRegistryUnknown` (All Callers):** Whenever the managed MCP registry is stale/unreadable, process ancestry traversal hits a cycle/broken link/depth cap, or executable identity cannot be verified, `protection_completeness` resolves to `IdentityOrRegistryUnknown` and **all callers (both CLI and UI)** fail closed with `ERR_PORT_PROTECTED` (zero overrides permitted). `CollateralUnknown` (collateral socket enumeration truncated after target identity verification) is rejected by CLI (`ERR_PORT_PARTIAL_SCAN`) and requires an explicit red-warning UI confirmation.
- **Zero-Secret DTO Invariant:** Dev Ports IPC payloads, CLI `--json`/`--compact` output, `idempotency_cache`, and `audit-*.jsonl` never emit raw `argv`, `env`, full `cwd`, LaunchAgent script paths, or raw capability tokens/nonces; `runtime_hint` is restricted to a closed static enum allowlist.
- **`same_uid_processes` Visibility Scope:** Port probing inspects only processes running under `uid == geteuid()`. Processes owned by `root` (`uid == 0`) or other UIDs are never probed or signaled and are reported strictly as an `other_uid_pids_skipped` count.
- **Honest Residual `pidfd` Microsecond TOCTOU Disclosure:** Unlike Linux's `pidfd_send_signal(2)`, macOS provides no file-descriptor-bound atomic `kill(2)` syscall. Even with reservation-first locking and immediate Step 8b per-owner revalidation (`(pid, start_abstime, exe_dev, exe_ino)`, protection tier, collateral subset, and exact `target_endpoints`) right before dispatching `SIGTERM`/`SIGKILL`, a microsecond TOCTOU window remains between the final userland check and the kernel `kill(2)` call. MCP Pulse minimizes this window and never claims zero race risk.
