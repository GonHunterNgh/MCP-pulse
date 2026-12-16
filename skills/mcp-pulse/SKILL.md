---
name: mcp-pulse
description: Check macOS RAM, active/duplicate/orphan MCP servers, TCP listening dev ports, and toggle 9-client MCP configs safely via mcp-pulse v2.4.0 CLI instead of ps, lsof, or reading raw config files.
---

# MCP Pulse Agent Tooling (v2.4.0)

1. **Always prefer `mcp-pulse` over `ps`, `lsof`, or reading the 9 client config files (`cursor`, `windsurf`, `claude_desktop`, `claude_code`, `vscode`, `codex`, `opencode`, `antigravity`, `hermes`) directly** (saves ~95% tokens and never exposes env secrets):
   - `mcp-pulse status --compact` — RAM pressure, running/duplicate/orphan counts, reclaimable MB.
   - `mcp-pulse list --compact` — top 10 MCPs with PID, `start`, MB, status, summary (`--since-seq N` for delta).
   - `mcp-pulse apps --compact` — top user `.app` groups.
   - `mcp-pulse ports --compact` — on-demand listening TCP dev/debug ports (`--all` for all same-UID listeners, `--refresh`, `--json`, `--strict` exits `5` on partial scan).
2. **Cleanup & Config Changes (dry-run first):**
   - `mcp-pulse clean --orphans --plan` (alias `--dry-run`) then `mcp-pulse clean --orphans --apply --plan-hash <HASH>`
   - `mcp-pulse mcp disable <client> <server> --dry-run` then `mcp-pulse mcp disable <client> <server>`
   - `mcp-pulse profile list` / `mcp-pulse profile apply <memory_saver|all_enabled|<custom>>`
   - `mcp-pulse profile save <name> [--description <desc>] [--overwrite]` / `mcp-pulse profile delete <name>`
3. **v2.3.0+ Lazy Proxy, Batch Wrap, Cross-App Sync & Kill-Switch (`hermes` is `NO_WRAP_V2`/`NO_SYNC_V2`, remote MCPs never wrapped/synced):**
   - `mcp-pulse proxy list` / `mcp-pulse proxy status` — Shared Pool state (`SLEEPING`/`ACTIVE`), PID, saved MB, Single-Consumer Lock owner.
   - `mcp-pulse proxy wrap <client> <server> [--share-mode isolate_per_cwd|lazy_only|shared_global] [--dry-run]`
   - `mcp-pulse proxy wrap-all [--dry-run]` — batch wrap all safe eligible stdio MCPs.
   - `mcp-pulse proxy sync <source_client> <source_server> --to <c1,c2> [--conflict skip|alias] [--allow-stateful] [--dry-run]`
   - `mcp-pulse proxy unsync <source_server_id> <target_client> <target_server_name> [--dry-run]`
   - `mcp-pulse proxy unwrap <client> <server> [--cascade-links] [--dry-run]`
   - `mcp-pulse proxy break-lock <server_id>` — release Single-Consumer Lock and sleep upstream.
   - `mcp-pulse proxy wake|sleep|refresh <server_id>`
   - `mcp-pulse unwrap --all [--dry-run]` (or create `~/.config/mcp-pulse/disable-v2` to trigger Drain-Mode Kill-Switch).
4. **v2.4.0 Dev Ports Manager (`mcp-pulse ports` & `mcp-pulse kill-port`, zero background polling):**
   - `mcp-pulse ports --compact` — inspect listening TCP ports, bind exposure, `runtime_hint`, protection tier, and collateral ports.
   - `mcp-pulse kill-port <port>` — **dry-run by default** when `--yes` is omitted (returns `--owner <pid>:<start_abstime>` and `--expect-risk <digest>`; multi-owner without `--owner` exits `3`).
   - Execute ONLY with explicit `--owner <pid>:<start_abstime>` and `--yes` (never blind port-only kill; pass `--expect-risk <digest>`, optional `--immediate-kill`, optional `--idempotency-key <key>` — when omitted, `mcp-pulse` prints `idempotency_key=<uuid>` to `stderr` before RPC):
     `mcp-pulse kill-port <port> --owner <pid>:<start_abstime> --expect-risk <digest> --idempotency-key <key> --yes`
   - **Exit codes:** `0` freed (`SameUidComplete`, no `persistence_warning`) or valid unprotected dry-run; `2` `PortProtected` (protected tier or fail-closed `IdentityOrRegistryUnknown`); `3` CLI validation error, `PortNotFound`, `PortMultiOwner`, `PortSnapshotStale`, `PortOwnerChanged`, `PortPartialScan` (`CollateralUnknown`), `PortRateLimited`; `4` idempotency conflict / in-progress / reconcile required / post-signal `persistence_warning`; `5` post-signal non-freed (`StillListeningSameOwner`, `InheritedSocketOwner`, `PartiallyFreed`, `NewOwnerListening`, `UnverifiedPartial`) or `ports --strict` partial scan; `6` transient `PortBusyRetryable` (safe retry with the exact same `--idempotency-key`).
5. **Never bypass `mcp-pulsed`**: `mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`, `MCPPulse.app`, managed MCPs, `opencode-cli serve`, browsers (including Chrome `:9222`), Docker/DBs/IDEs/terminals, and AI hosts (`Cursor.app`, `Windsurf.app`, etc.) cannot be killed via CLI/agents.
