# Technical Specification — MCP Pulse v2.1 (macOS Public Open-Source Release)

- **Status:** Frozen — `UNANIMOUS_CONSENSUS` (Antigravity ↔ Muse AI #2)
- **Baseline:** MCP Pulse v2.0 (`develop` @ `04a2f40`, 123/123 tests PASS, ~32 MB live RAM)
- **Philosophy:** *v2.1 is not more power — it is zero fear and zero friction for a stranger installing MCP Pulse from GitHub on Day 1.*

---

## 1. Scope Boundaries

### MUST Ship in v2.1
1. **Cursor & Windsurf Global Adapters (9-client total coverage):** Lossless read, `StashAndRemove` toggle, surgical wrap/unwrap, remote MCP exclusion, 16-level bundle-ID host attribution, and host hard-denylist.
2. **Bundled Self-Contained macOS App (`MCPPulse.app`):** Inside-out ad-hoc signed `Contents/Helpers/{mcp-pulsed,mcp-pulse-broker,mcp-pulse}` + `helpers-manifest.json`, atomic `HelperInstaller` with translocation gate, quarantine strip, version/downgrade guard, rollback, post-install socket health check, and mandatory `unwrap --all` on Uninstall.
3. **First-Time User UX Overhaul:** Plain-language Settings tab (1 sticky Save/Discard bar, `SettingsDraft` state machine), 1-click **Use Recommended Setup** with explicit `old → new` diff preview, durable per-client post-wrap restart detection + banner, lightweight 3-step onboarding sheet, blocking "Helper Not Running" Dashboard state, and factual `Tools: N` count from `manifest_cache`.
4. **Bilingual EN (default) + VI UI:** Reactive `@MainActor` `L10n.swift` with instant live toggle, plural/number/date formatters, exhaustive `ErrorCode` localization with `unknown(String)` fallback, and dual-language Rust server catalog `(en, vi)`.
5. **Open-Source Public Release Hygiene & CI:** Complete personal-path scrub + CI scrub-grep gate with allowlist, `LICENSE` (MIT), `README.md` (EN) + `README.vi.md`, `SECURITY.md`, `CONTRIBUTING.md`, GitHub Actions `macos-15` CI (`rustfmt`, `clippy`, `cargo test`, `swift test`, `ditto` packaging + `+x` assertion on all 4 binaries), and honest macOS 15+ Gatekeeper documentation.

### Explicitly DEFERRED to v2.2
- Estimated Token Footprint badge (needs real tokenizer calibration, not `chars/4`).
- Project-level Cursor/Windsurf config discovery & editing (`.cursor/mcp.json`, `.windsurf/mcp_config.json`).
- Apple Developer ID notarization, Homebrew Cask, Sparkle auto-update.
- Linux / Windows support; new proxy/broker transport features.

### NEVER in v2.1
- `sudo spctl --master-disable`, global Gatekeeper bypasses, or claiming "Notarized" / "Apple Verified".
- Scanning `$HOME` for project configs.
- Wrapping remote MCPs, auto-killing `Unknown`-host processes, or logging plaintext `env`/`headers` secrets.

---

## 2. Cursor & Windsurf Adapter Specification (C5, C6, H8)

### 2.1 Global Config Paths & Strategy
| Client | Enum Variant | Slug | Global Config Path | Format | Disable Strategy | Wrap Support |
|---|---|---|---|---|---|---|
| **Cursor** | `ClientId::Cursor` | `cursor` | `~/.cursor/mcp.json` | JSONC (`mcpServers.*`) | `StashAndRemove` | Stdio only |
| **Windsurf** | `ClientId::Windsurf` | `windsurf` | `~/.codeium/windsurf/mcp_config.json` | JSONC (`mcpServers.*`) | `StashAndRemove` | Stdio only |

- Both reuse existing lossless `jsonc_adapter.rs` (preserves comments, trailing commas, unrelated keys, and formatting) + 2-phase WAL (`tmp → F_FULLFSYNC → rename → F_FULLFSYNC(dir)`) + `RecentWrites` & CAS mtime/hash conflict detection against concurrent editor rewrites.
- **Never invent `enabled: false`** on Cursor or Windsurf.
- **Restore Conflict Guard:** Before restoring a stashed server `<name>`, check if `<name>` already exists in the live config; if so, refuse silent overwrite and return `ERR_CONFIG_CONFLICT`.

### 2.2 Deterministic Remote vs Stdio Truth Table (C6)
Evaluated per server entry in strict precedence order:
1. `type` or `transport` (case-insensitive) in `["sse", "http", "streamable-http", "streamablehttp", "ws", "websocket"]` → **`Remote`** (non-wrappable, non-reapable, `0 MB`, `Remote` badge in UI).
2. `command` is absent/empty AND any of `url`, `serverUrl`, `httpUrl` is non-empty → **`Remote`**.
3. `command` is non-empty AND (`type` is absent or `"stdio"`):
   - If `args` is absent or array of strings → **`Stdio` (wrappable)** (even if an informational `url` field exists).
   - If `args` is non-array (e.g., string) → parse non-fatally as **`Stdio` (`wrappable = false`)** with warning.
4. Neither `command` nor remote URL → **`Invalid/Empty`** (parse non-fatally as skipped entry; never crash or overwrite).
5. Malformed JSON/JSONC file → return structured `ErrConfigParse` with file path + line; never overwrite; keep last-good backup.

### 2.3 Host Attribution & Split Denylist (C5)
- **Ancestor Walk Depth:** Increase from 8 to **16 levels** (`proc_pidpath` + `realpath`).
- **Bundle ID Resolution (Cached):** For each ancestor whose path contains `.app/Contents/`, extract the enclosing `*.app` root and read `CFBundleIdentifier` from `<app>/Contents/Info.plist`, cached in memory by `(app_root, plist_mtime)`:
  - **Cursor:** `com.todesktop.230313mzl4w4u92` (verified official ToDesktop Cursor bundle ID). Fallback ONLY if `Info.plist` is unreadable AND canonical path starts with `/Applications/Cursor` or `~/Applications/Cursor` (rejects `/tmp/evil/Cursor.app/` spoofing!).
  - **Windsurf:** `com.exafunction.windsurf` (verified official Exafunction Windsurf bundle ID). Fallback ONLY if `Info.plist` is unreadable AND canonical path starts with `/Applications/Windsurf` or `~/Applications/Windsurf`.
- **Explicit Denylist Split:**
  - *Host Process Hard Denylist (`policy/denylist.rs`):* Protects `Cursor.app`, `Windsurf.app`, and their Electron helper/renderer processes from ever being killed.
  - *Wrap Target Denylist (`config/wrap.rs`):* Refuses wrapping `opencode serve`, any command resolving to `mcp-pulse` / `mcp-pulse-broker` (self-wrap loop), or any `Remote` entry — logs `skipped: <reason>` instead of erroring.

### 2.4 Stash & Backup Secret Policy (C6)
- Stash & timestamped backups live under `~/.local/share/mcp-pulse/{stash,backups}` (`0700` dir, `0600` files) with macOS Time Machine exclusion xattr (`com.apple.metadata:com_apple_backup_excludeItem`) applied & unit-tested on both directories.
- Zero plaintext `env` or `headers` values in logs, CLI output, or `audit.jsonl`. Honest security note in `SECURITY.md`: client configs on disk are plaintext; backups/stash enforce stricter `0600` + Time Machine exclusion.

---

## 3. Bundled Helpers, Atomic Install/Upgrade, Uninstall & Gatekeeper (C1, C2, C3, H1, H2, H3)

### 3.1 Inside-Out Bundle Layout & Signing
`scripts/bundle-macos.sh` produces `dist/MCPPulse.app`:
- `Contents/MacOS/MCPPulse`
- `Contents/Helpers/mcp-pulsed`
- `Contents/Helpers/mcp-pulse-broker`
- `Contents/Helpers/mcp-pulse`
- `Contents/Helpers/helpers-manifest.json` (`{ "schema_version": 1, "app_version": "2.1.0", "build_timestamp": <u64>, "sha256": { "mcp-pulsed": "...", "mcp-pulse-broker": "...", "mcp-pulse": "..." } }`)

**Signing order (NEVER `codesign --deep`):**
1. `codesign --force --sign -` on each of the 3 binaries in `Contents/Helpers/`.
2. Write `helpers-manifest.json` (computed over the signed helper binaries so runtime SHA-256 matches installed bytes!).
3. `codesign --force --sign - --identifier dev.mcppulse.app` on `Contents/MacOS/MCPPulse` and `dist/MCPPulse.app`.
4. Verify with `codesign --verify --strict` on the bundle and each helper binary.

**Packaging (H7):** Always archive using:
```bash
ditto -c -k --sequesterRsrc --keepParent dist/MCPPulse.app dist/MCPPulse-v2.1.0-macos-arm64.zip
```
(Preserves `+x`, symlinks, and resource forks.) Generate `SHA256SUMS.txt` and explicitly state in README/Release notes that it is an integrity checksum, not a cryptographic signature.

### 3.2 Atomic `HelperInstaller.swift` Flow (C1, C2, H3)
All 3 Rust binaries expose `--version` printing `<bin> <semver> (<git_sha>)`.
1. **Translocation Gate:** Inspect `Bundle.main.bundlePath`. If it starts with `/private/var/folders/` or contains `/AppTranslocation/`, refuse install and prompt: *"Move MCPPulse.app to `/Applications` (or `~/Applications`) first, then reopen it."*
2. **Exclusive Lock:** Create `~/.local/share/mcp-pulse` (`0700`), open `install.lock`, acquire `flock(LOCK_EX | LOCK_NB)`. On `EWOULDBLOCK`, display non-destructive notice *"Another installation is already in progress — please wait."*
3. **Version & Checksum Guard:**
   - Compute SHA-256 of `~/.local/bin/{mcp-pulsed,mcp-pulse-broker,mcp-pulse}`. If all 3 match `helpers-manifest.json` → skip binary copy and go straight to Step 6 (LaunchAgent & health check).
   - If installed `--version` semver > bundled `app_version` → pause and ask explicit confirmation (*"Newer helper version detected — overwrite with bundled v2.1.0?"*). Never silently downgrade.
4. **Stage & Quarantine Strip:**
   - Ensure `~/.local/bin` exists (`0755`). Copy each helper via raw byte stream to `~/.local/bin/.<bin>.tmp.<pid>`, set `0755`, call `fsync`, call `removexattr(path, "com.apple.quarantine", 0)` (ignoring `ENOATTR`), and verify SHA-256 against `helpers-manifest.json`.
5. **Stop-Before-Replace (Current + Legacy v2.0 Migration) & Rollback:**
   - Run `launchctl bootout gui/<uid>/dev.mcppulse.daemon` (stops ANY running daemon — both current and legacy v2.0 plist — preventing deleted-inode survivors and duplicate daemons). Wait up to 3s polling `launchctl print gui/<uid>/dev.mcppulse.daemon` / PID exit.
   - Move existing `~/.local/bin/mcp-*` to `.prev`, atomically `rename()` all 3 `.tmp.<pid>` files into place, `fsync` `~/.local/bin`, and run `~/.local/bin/mcp-pulse daemon install` (canonical LaunchAgent pointing to `~/.local/bin/mcp-pulsed`).
   - On **ANY** failure in copy, SHA check, rename, or `daemon install`: restore `.prev` binaries, re-bootstrap LaunchAgent, and surface exact error. Delete `.prev` only after Step 6 passes.
6. **Post-Install Socket Health Check (Mandatory):**
   - Run `~/.local/bin/mcp-pulse --version` AND poll `pulse.sock` `Ping` for up to 5s.
   - If exit code 137 (`SIGKILL`/Gatekeeper) or `pulse.sock` fails to come up → transition UI to explicit **"Blocked by macOS Gatekeeper"** state with a 1-click Copy button for:
     ```bash
     xattr -dr com.apple.quarantine /Applications/MCPPulse.app ~/.local/bin/mcp-pulse ~/.local/bin/mcp-pulsed ~/.local/bin/mcp-pulse-broker && ~/.local/bin/mcp-pulse daemon install
     ```

### 3.3 Mandatory Unwrap on Uninstall (C3)
Settings → **Uninstall Background Helper**:
1. Query live `wrapped_servers.count`. Show blocking confirmation dialog stating exact count `N` (*"Restore N wrapped MCP server(s) to their original configs, stop background helper, and remove CLI/daemon binaries?"*).
2. Run `UnwrapAll { dry_run: false }` via daemon RPC. Assert `errors.isEmpty && remainingWrapped == 0`. **If ANY unwrap fails, ABORT uninstall** and display the failing client/server — never delete `~/.local/bin/mcp-pulse` while configs still reference `mcp-pulse proxy`.
3. `launchctl bootout gui/<uid>/dev.mcppulse.daemon` and wait up to 3s until both `mcp-pulsed` and `mcp-pulse-broker` exit.
4. Remove `~/Library/LaunchAgents/dev.mcppulse.daemon.plist`, `pulse.sock`, `broker.sock`, `broker-ctl.sock`, and `epochs/broker-epoch-*.json`.
5. Delete `~/.local/bin/{mcp-pulsed,mcp-pulse-broker,mcp-pulse}`. Keep `~/.local/share/mcp-pulse/backups/` intact (with README instructions for full manual wipe).

### 3.4 Honest Gatekeeper & Ad-Hoc Security Model (H1, H2)
- **Gatekeeper (H1):** Document honestly in `README.md` that ad-hoc builds are not notarized and LaunchAgent background binaries have **no** macOS "Open Anyway" UI dialog. Present 2 clear paths:
  1. *Build from source (recommended for devs, zero Gatekeeper friction):* `git clone ... && ./scripts/install-local.sh`
  2. *Prebuilt `.zip`:* Unzip → Drag `MCPPulse.app` to `/Applications` → Run `xattr -dr com.apple.quarantine /Applications/MCPPulse.app` **before first launch** (also explain System Settings → Privacy & Security → Open Anyway ~30m window caveat for the `.app` only).
- **Ad-Hoc Threat Model (`SECURITY.md`, H2):** Explicitly state that without an Apple Developer ID Team ID, `UiSession + ui_confirm_nonce` is a **UI-convenience / anti-accidental-CLI boundary** (gating protected-app quit, profile apply, settings updates, and uninstall), NOT a hostile same-UID security boundary. Same-UID local spoofing is an accepted risk for unsigned community builds; hard system denylist and zero-secret-read guarantees remain enforced unconditionally.

---

## 4. UX Polish, Post-Wrap Detection & State Versioning (C4, H4, H5, H6, M1–M5)

### 4.1 Durable Per-Client Post-Wrap Restart Detection (C4, M5)
- **Schema Versioning (M5):**
  - `state.db`: bump `PRAGMA user_version` from `2` → `3`. Before running `ALTER TABLE`, copy `state.db` atomically to `state.db.v2.<ts>.bak` (`0600`).
  - Add `schema_version = 1` to `settings.toml` and `journal.json` (`manifest_cache` already has `schema_version = 1`).
- **New columns on `wrapped_servers`:** `wrapped_at_ms`, `wrapped_config_version`, `host_was_running_at_wrap`, `host_main_pid_at_wrap`, `host_main_start_abstime_at_wrap`, `restart_banner_dismissed`.
- **Main-App PID Selection (Binding Footnote #5):**
  - Find all running processes inside the target client's `.app` bundle. Pick the lowest-depth process (root app process, never a Helper/Renderer). If two processes tie at lowest depth, tie-break by matching `<app>/Contents/Info.plist` `CFBundleExecutable`, then oldest `start_abstime`.
  - Record `(pid, start_abstime)` — zero wall-clock vs boot-relative comparison!
- **Per-Client Banner & Auto-Clear Rules:**
  - `host_was_running_at_wrap == 0` → dismissible info pill: *"Ready — starts on demand next time you open `<Client>`."*
  - `host_was_running_at_wrap == 1` → **per-client** banner: *"Quit & reopen `<Client>` (`Cmd+Q`) to activate Start on Demand for N server(s)"* + `Restart needed` pill on affected rows.
  - Auto-clears when EITHER:
    - (a) Exact `(host_main_pid_at_wrap, host_main_start_abstime_at_wrap)` is no longer alive (real app quit), OR
    - (b) Broker reports a fresh stub `BrokerHello` handshake for `(server_id, config_version >= wrapped_config_version)` (fires immediately on client startup/`initialize`, even before any `tools/call`, and cannot be falsely triggered by a stale pre-wrap instance).
  - Secondary **Dismiss** button persists `restart_banner_dismissed = 1` in `state.db` via RPC (`DismissRestartBanner { client }`) so user is never trapped, while keeping the subtle `Restart needed` row pill until (a) or (b) clears it.

### 4.2 Tab 3 (Settings) Redesign & Dirty State Machine (H5, M1, M2)
- **Plain-Language Terminology (EN default / VI):**
  - *Lazy Proxy* → **Start on Demand** (*Khởi động khi cần*)
  - *Dry-Run* → **Preview only (no changes)** (*Chỉ mô phỏng, chưa tắt thật*)
  - *Orphan* → **Left-over servers after app quit** (*Server sót lại sau khi đóng app*)
  - *Auto-Idle (Unwrapped)* → **Stop unused direct servers** (*Tự dừng server chưa bọc khi rảnh*)
  - Hide *Sidecar / Broker* from top-level headings (use **Background Helper**).
- **Explicit `SettingsDraft` State Machine (H5):**
  - `SettingsDraft` mirrors committed daemon snapshot (`isDirty = draft != committed`).
  - Clicking **Use Recommended Setup** populates `draft` with:
    - Start on Demand: **ON · 10 min**
    - Clean up left-over servers (Orphan Reap): **ON**
    - Stop unused direct servers (Unwrapped Auto-Idle): **OFF**
    - OpenCode Auto-Sleep: **Preview only (Dry-Run), 15 min**
  - Renders an explicit per-setting diff card (`old → new`, e.g., `Stop unused direct servers: ON → OFF`) above a **single sticky bottom bar** (`Save Changes` + `Discard`).
  - Clicking **Discard** reverts strictly to `committed` pre-click values.
- **OpenCode Section (M1):** Always present; if OpenCode is not detected on the machine, render as a collapsed disclosure labeled *"OpenCode Auto-Sleep (not detected)"* whose current `Preview only` default is visible when expanded.
- **Kill-Switch SLA (M2):** Documented 250ms poll interval in `broker_supervisor.rs` + synchronous check on every `WrapMcp` RPC.

### 4.3 Blocking Disconnected State, Onboarding & Factual Tool Count (M4, H6)
- **Dashboard Empty-State Guard (M4):** Whenever `!coordinator.isConnected`, render a blocking **"Background Helper Not Running"** panel with 1-click **Install / Start Helper** CTA — never show an empty server table that looks like "0 duplicates".
- **3-Step First-Launch Onboarding Sheet:** (1) What MCP Pulse does + Enable Background Helper; (2) Recommended Setup vs Custom; (3) How Wrap + Restart + Kill-Switch (`~/.config/mcp-pulse/disable-v2`) work. Dismissible & reopenable from Settings.
- **Factual `Tools: N` (H6):** Broker refreshes `manifest_cache/<server_id>.json` automatically on every upstream wake answering `tools/list`; Tab 1 displays `Tools: N` (and `Tools: N (cached)` when sleeping). Token estimates deferred to v2.2.

### 4.4 Bilingual i18n Architecture (H4)
- **SwiftUI (`L10n.swift`):** `@MainActor` `AppLanguage` (`en` default, `vi` toggle in Dashboard header & Settings, persisted in `UserDefaults`, live instant switch without restart). Includes plural helpers (`serverCount(Int)`, `minuteCount(Int)`), `ByteCountFormatter` / `NumberFormatter`, and exhaustive `switch ErrorCode` with `ErrorCode.unknown(String)` fallback displaying raw code + server English message (never crash).
- **Rust:** English logs + structured `ErrorCode`; `catalog.rs` returns both `en` and `vi` descriptions (preserving JSON `vi` field for backwards compatibility while adding `en`). CLI `--help` remains EN-only.

---

## 5. Open-Source Hygiene & CI Pipeline (H7, M3)
- **Personal Scrub + CI Gate (M3):** Replace hardcoded personal-user fixtures in tests/docs with generic `$TMPDIR` / `/Users/example` fixtures; add `.github/scrub-allowlist.txt` and CI grep check failing on personal usernames, local scratch paths, or unexpected `/Users/` paths.
- **OSS Files:** `LICENSE` (MIT), `README.md` (EN), `README.vi.md`, `SECURITY.md`, `CONTRIBUTING.md`.
- **GitHub Actions (`.github/workflows/ci.yml` on `macos-15`):**
  1. Pin Rust toolchain with `rustfmt` & `clippy` components + verify Swift 6.4 toolchain.
  2. `cargo fmt --all -- --check`
  3. `cargo clippy --workspace --all-targets -- -D warnings`
  4. `RUSTFLAGS="-D warnings" cargo test --workspace --locked --all-targets`
  5. `swift test --package-path apps/macos-ui -Xswiftc -warnings-as-errors` (zero external SPM dependencies)
  6. Scrub-grep gate against `.github/scrub-allowlist.txt`
  7. Run `./scripts/bundle-macos.sh` + `ditto` packaging → unzip into temp dir and assert `-x` on all 4 named binaries (`MCPPulse.app/Contents/MacOS/MCPPulse`, `Contents/Helpers/mcp-pulsed`, `Contents/Helpers/mcp-pulse-broker`, `Contents/Helpers/mcp-pulse`) + verify `helpers-manifest.json` SHA-256 match!
  8. On tag `v*`: upload `.zip` + `SHA256SUMS.txt` to GitHub Release with unsigned-app disclaimer.
