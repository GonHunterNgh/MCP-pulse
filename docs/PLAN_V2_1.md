# Implementation Plan — MCP Pulse v2.1 (macOS Public Open-Source Release)

- **Spec:** [SPEC_V2_1.md](SPEC_V2_1.md)
- **Dual-Brain Audit:** Antigravity ↔ Muse AI #2 (`STATUS: UNANIMOUS_CONSENSUS`)
- **Branch:** `develop` (all milestones committed cleanly on `develop`; P6 diff review by Muse AI #2 + User approval before squash merge to `main`)

---

## Milestone 1 (`M-PUB.1`) — Rust Core: Cursor & Windsurf Adapters, Remote Truth Table, Attribution & Schema v3
**Scope:**
1. **Cursor & Windsurf Config Support (`crates/core/src/config/`):**
   - Add `ClientId::Cursor` (`~/.cursor/mcp.json`) and `ClientId::Windsurf` (`~/.codeium/windsurf/mcp_config.json`) using lossless `jsonc_adapter.rs` + `DisableStrategy::StashAndRemove`.
   - Implement deterministic `classify_transport` truth table (`Remote` vs `Stdio` vs `Invalid/Empty`) handling `type`/`transport`, `url`/`serverUrl`/`httpUrl`, non-array `args`, and malformed JSONC safely.
   - Enforce wrap denylist (`opencode serve`, self-wrap `mcp-pulse*`, `Remote` entries) and `ERR_CONFIG_CONFLICT` on restore when server name already exists.
   - Enforce & unit-test macOS Time Machine exclusion xattr on `stash/` and `backups/`.
2. **16-Level Bundle-ID Host Attribution & Denylist (`crates/core/src/model/classifier.rs`, `policy/denylist.rs`):**
   - Increase ancestor walk to 16 levels; resolve & cache `CFBundleIdentifier` from enclosing `.app/Contents/Info.plist` (`com.todesktop.230313mzl4w4u92` for Cursor, `com.exafunction.windsurf` for Windsurf), with restricted `/Applications/` + `~/Applications/` fallback only (rejects `/tmp/evil/Cursor.app/`).
   - Add Cursor & Windsurf host/helper processes to hard denylist.
3. **Dual-Language Catalog & State Schema v3 (`crates/core/src/model/catalog.rs`, `storage/state_db.rs`, `crates/ipc`):**
   - Add English catalog descriptions alongside existing `vi` field (`summary_en`, `summary_vi`).
   - Add `schema_version = 1` to `settings.toml` & `journal.json`; bump `state.db` `PRAGMA user_version = 3` with automatic timestamped `state.db.v2.<ts>.bak` backup BEFORE `ALTER TABLE` adding post-wrap columns (`wrapped_at_ms`, `wrapped_config_version`, `host_was_running_at_wrap`, `host_main_pid_at_wrap`, `host_main_start_abstime_at_wrap`, `restart_banner_dismissed`).
   - Add `tools_count: Option<u32>` & `tools_cached: bool` to snapshot/proxy DTOs, `DismissRestartBanner { client }` RPC, and `--version` flag on `mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`.
4. **Daemon & Broker Integration (`crates/daemon`, `crates/broker`):**
   - Record main-app `(pid, start_abstime)` at wrap time (lowest-depth `.app` process, tie-broken by `CFBundleExecutable`, then oldest `start_abstime`); auto-clear restart state on exact `(pid, abstime)` exit OR broker `BrokerHello` for `(server_id, config_version >= wrapped_config_version)`.
   - Refresh `manifest_cache` automatically on upstream wake answering `tools/list`.

**Verification Gate (`M-PUB.1`):**
- Add ~25 new Rust unit/integration tests covering Cursor/Windsurf JSONC fixtures, remote truth table, restore conflict, Time Machine xattr, 12-level Electron ancestor chains, `/tmp/evil/Cursor.app/` spoof rejection, v2→v3 SQLite backup migration, and main-app PID restart auto-clear.
- `RUSTFLAGS="-D warnings" cargo test --workspace --locked --all-targets` — 100% PASS, zero leaked brokers.

---

## Milestone 2 (`M-PUB.2`) — SwiftUI: Self-Contained Helper Installer, UX Overhaul & Bilingual EN/VI
**Scope:**
1. **`L10n.swift` (`@MainActor` EN Default + VI Toggle):**
   - Create strongly-typed `L10n.swift` (`enum AppLanguage: String { case en, vi }`, `UserDefaults`, live instant switch, plural helpers `serverCount`/`minuteCount`, `ByteCountFormatter`/`NumberFormatter`, exhaustive `switch ErrorCode` with `ErrorCode.unknown(String)` safe fallback).
   - Add `EN | VI` toggle in Dashboard header & Settings.
2. **Atomic `HelperInstaller.swift` (C1, C2, H3):**
   - Translocation gate (`/AppTranslocation/` or `/private/var/folders/`).
   - Exclusive `flock(LOCK_EX | LOCK_NB)` on `~/.local/share/mcp-pulse/install.lock` with friendly `EWOULDBLOCK` message.
   - Manifest SHA-256 + `--version` downgrade guard, staged copy + `chmod 0755` + `fsync` + `removexattr("com.apple.quarantine")`, `launchctl bootout` (current + legacy v2.0) + wait exit BEFORE `rename()`, `.prev` rollback on failure, and 5s post-install `mcp-pulse --version` + `pulse.sock` health check with explicit **"Blocked by macOS Gatekeeper"** copyable fix command.
   - **Uninstall Helper** with mandatory blocking `UnwrapAll` (aborts if any unwrap fails), daemon/broker shutdown wait, plist/socket/epoch cleanup, then binary removal (preserving `backups/`).
3. **UX Polish Across Views (`ProfilesAutoTabView.swift`, `McpTabView.swift`, `DashboardView.swift`, `MenuBarPopoverView.swift`):**
   - **Settings (Tab 3):** Plain-language labels, explicit `SettingsDraft` vs `committed` dirty state machine, 1-click **Use Recommended Setup** with `old → new` diff preview, single sticky bottom **Save Changes / Discard** bar, collapsed *"OpenCode Auto-Sleep (not detected)"* disclosure when absent.
   - **Servers (Tab 1):** Per-client post-wrap restart banner + non-trapping Dismiss + `Restart needed` row pill, `Remote` badge (`0 MB`, Wrap/Sleep disabled), Cursor & Windsurf badges, and `Tools: N` / `Tools: N (cached)` label.
   - **Dashboard & Onboarding:** Blocking **"Background Helper Not Running"** empty state when `!coordinator.isConnected` (with 1-click Install/Start), plus dismissible 3-step first-launch Onboarding sheet (reopenable from Settings).

**Verification Gate (`M-PUB.2`):**
- Add Swift unit tests covering `L10n` EN/VI + plural + `ErrorCode.unknown` fallback, `SettingsDraft` Recommended Setup diff & Discard rollback, `HelperInstaller` translocation & manifest SHA-256 verification, and v2.1 DTO decoding.
- `swift test --package-path apps/macos-ui -Xswiftc -warnings-as-errors` — 100% PASS.

---

## Milestone 3 (`M-PUB.3`) — Inside-Out Packaging, Open-Source Hygiene & GitHub Actions CI
**Scope:**
1. **Inside-Out App Bundling & Release Packaging (`scripts/bundle-macos.sh`, `scripts/package-release.sh`, `scripts/install-local.sh`):**
   - Bundle `mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse` into `MCPPulse.app/Contents/Helpers/`, sign each helper individually (NEVER `--deep`), generate `helpers-manifest.json`, then sign main exe & `.app`.
   - Package release via `ditto -c -k --sequesterRsrc --keepParent` → `dist/MCPPulse-v2.1.0-macos-arm64.zip` + `SHA256SUMS.txt` + automated unzip `+x` self-check on all 4 named binaries.
2. **Personal Scrub & Open-Source Documentation:**
   - Scrub personal paths/usernames from `crates/core/tests/v2_host_attribution_tests.rs` and `docs/{SPEC,PLAN,SPEC_V2,PLAN_V2}.md` (sync `docs/SPEC_V2_1.md` & `docs/PLAN_V2_1.md` with zero personal paths).
   - Add `LICENSE` (MIT), `SECURITY.md` (explicit ad-hoc `UiSession` threat model, `0600` + Time Machine exclusion stash policy, reporting guide), `CONTRIBUTING.md`, polished English `README.md` (with honest macOS 15+ Gatekeeper steps, Build-from-source vs Prebuilt `.zip`, Kill-Switch, Uninstall, comparison vs Moor/lazy-mcp), and `README.vi.md`.
   - Add `.github/scrub-allowlist.txt` and `.github/workflows/ci.yml` (`macos-15`: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `RUSTFLAGS="-D warnings" cargo test --workspace --locked --all-targets`, `swift test --package-path apps/macos-ui -Xswiftc -warnings-as-errors`, scrub-grep gate, `ditto` build + `+x` check on all 4 binaries, tag release job).

**Verification Gate (`M-PUB.3`):**
- Run scrub-grep gate locally (0 unexpected matches), run `./scripts/package-release.sh` and verify unzipped `+x` bits & `codesign --verify --strict` on all 4 binaries + `helpers-manifest.json` SHA-256 parity.

---

## Milestone 4 (`M-PUB.4`) — P6 Fresh-Eyes Review, Live Reinstall & Day-1 Drill
**Scope:**
1. Run full Rust + Swift test suite (`RUSTFLAGS="-D warnings"`, `-Xswiftc -warnings-as-errors`), confirm `ZERO_LEAKED_DEBUG_BROKERS`.
2. Dispatch independent P6 Security & Code Review (plus Muse AI #2 diff review on `develop`), fix any Critical/High findings immediately.
3. Reinstall v2.1 live on this Mac via `./scripts/install-local.sh` AND dry-run the packaged `.zip` unzip/verify drill (verify live RAM footprint, EN↔VI switch, Settings Recommended Setup diff, Cursor/Windsurf config discovery without altering user's real configs).
4. Present final evidence + offer **Squash Merge `develop → main`** for a spotless public GitHub history!

---

## Execution Strategy
- Parallelizable tracks after `M-PUB.1` DTOs stabilize:
  - Track A: Rust `M-PUB.1` (Core + Daemon + Broker + CLI)
  - Track B: SwiftUI `M-PUB.2` (`L10n`, `HelperInstaller`, Tab 3 & Tab 1 UX, Onboarding)
  - Track C: Packaging, Docs & CI `M-PUB.3` (`bundle-macos.sh`, `package-release.sh`, OSS docs, `.github/workflows/ci.yml`, scrub)
- Full test suite + live verification before reporting completion.
