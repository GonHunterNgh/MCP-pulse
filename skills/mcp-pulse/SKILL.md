---
name: mcp-pulse
description: Check macOS RAM, Context Token Tax, active/duplicate/orphan MCP servers, per-tool governance, opt-in Keychain refs, TCP listening dev ports, and toggle 13-client MCP configs safely via mcp-pulse v2.6.1 CLI instead of ps, lsof, or reading raw config files.
---

# MCP Pulse Agent Tooling (v2.6.1)

1. **Always prefer `mcp-pulse` over `ps`, `lsof`, or reading the 13 client config files (`cursor`, `windsurf`, `claude_desktop`, `claude_code`, `vscode`, `vscode_insiders`, `codex`, `opencode`, `antigravity`, `hermes`, `gemini_cli`, `cline`, `roo_code`) directly** (saves ~95% tokens and never exposes env secrets):
   - `mcp-pulse status --compact` — RAM pressure, running/duplicate/orphan counts, reclaimable MB, and Context Token Tax (`tok_total`, `tok_grade`).
   - `mcp-pulse list --compact [--sort tokens|mb|calls] [--limit N]` — active/sleeping/remote MCPs with PID, `start`, MB, `tok`, `grade`, `calls`, `remote_type`, `project` (`--since-seq N` for delta).
   - `mcp-pulse apps --compact` — top user `.app` groups.
   - `mcp-pulse ports --compact` — on-demand listening TCP dev/debug ports (`--all` for all same-UID listeners, `--refresh`, `--json`, `--strict` exits `5` on partial scan).
2. **Cleanup, Config Changes & Remote Probe (dry-run first):**
   - `mcp-pulse clean --orphans --plan` (alias `--dry-run`) then `mcp-pulse clean --orphans --apply --plan-hash <HASH>`
   - `mcp-pulse mcp disable <client> <server> --dry-run` then `mcp-pulse mcp disable <client> <server>`
   - `mcp-pulse mcp probe <client> <server> [--json]` — on-demand remote MCP reachability, transport, deprecated SSE, and RFC 9728 OAuth probe (0 background polling).
   - `mcp-pulse profile list` / `mcp-pulse profile apply <memory_saver|all_enabled|<custom>>`
   - `mcp-pulse profile save <name> [--description <desc>] [--overwrite]` / `mcp-pulse profile delete <name>`
3. **v2.3.0+ Lazy Proxy, Batch Wrap, Cross-App Sync, Call Stats & Kill-Switch (`hermes` is `NO_WRAP_V2`/`NO_SYNC_V2`; remote MCPs are never wrapped into stdio broker but CAN be synced via WAL across compatible clients):**
   - `mcp-pulse proxy list` / `mcp-pulse proxy status` — Shared Pool state (`SLEEPING`/`ACTIVE`), PID, saved MB, Single-Consumer Lock owner.
   - `mcp-pulse proxy stats [--server <id>] [--limit <n>] [--compact]` — metadata-only 24h tool-call counts & recent outcomes (zero args/bodies, zero idle fsyncs).
   - `mcp-pulse proxy sleep-all` — immediately sleep all idle active wrapped proxy instances.
   - `mcp-pulse proxy wrap <client> <server> [--share-mode isolate_per_cwd|lazy_only|shared_global] [--dry-run]`
   - `mcp-pulse proxy wrap-all [--dry-run]` — batch wrap all safe eligible stdio MCPs (skips unexpanded `${VAR}`/`envFile`/`env_vars`; allows `keychain://`).
   - `mcp-pulse proxy sync <source_client> <source_server> --to <c1,c2> [--conflict skip|alias] [--allow-stateful] [--dry-run]`
   - `mcp-pulse proxy unsync <source_server_id> <target_client> <target_server_name> [--dry-run]`
   - `mcp-pulse proxy unwrap <client> <server> [--cascade-links] [--dry-run]`
   - `mcp-pulse proxy break-lock <server_id>` — release Single-Consumer Lock and sleep upstream.
   - `mcp-pulse proxy wake|sleep|refresh <server_id>`
   - `mcp-pulse unwrap --all [--dry-run]` (or create `~/.config/mcp-pulse/disable-v2` to trigger Drain-Mode Kill-Switch).
4. **v2.5.0 Per-Tool Governance, Rug-Pull Pinning & Opt-In macOS Keychain (`mcp-pulse tools` & `mcp-pulse keychain`):**
   - `mcp-pulse tools list <server_id> [--compact|--json]` — inspect cached tools, Token Tax, 24h calls, policy mode, and offline poisoning flags (zero wake).
   - `mcp-pulse tools disable|enable <server_id> <tool1> [tool2...]` — filter tools without waking sleeping servers; pushes live `notifications/tools/list_changed`.
   - `mcp-pulse tools mode <server_id> denylist|allowlist` / `mcp-pulse tools reset <server_id>`
   - `mcp-pulse tools strict-block <server_id> --enabled true|false` — in default Smart TOFU mode (`strict-block=false`), benign zero-risk-flag tool updates auto-advance pins silently; enabling strict mode blocks drifted/added tools (`ERR_TOOL_DRIFT_BLOCKED`) until CAS-approved in `mcp-pulse review list|approve|reject` (poisoning heuristics enqueue review for flagged, unapproved tool sets; captures matching an already-approved JCS pin hash do not re-emit drift).
   - `mcp-pulse keychain list [--service <svc>] [--json]` — local `Security.framework` FFI listing account names only (zero secrets).
   - `mcp-pulse keychain set <name> (--stdin | --env <VAR>) [--service <svc>]` — store locally (NEVER pass secrets as positional CLI args; raw secrets never cross Unix socket IPC).
   - `mcp-pulse keychain delete <name> --yes [--service <svc>]`
   - `mcp-pulse keychain bind <client> <server> <env_key> <keychain://ref> [--dry-run]` — **wrap first** (`mcp-pulse proxy wrap <client> <server>` before binding, since only `mcp-pulse-broker` resolves `keychain://` at spawn time). On an already-wrapped server, `keychain bind` updates the wrapped-server database record (not the client config file); on an unwrapped server, it patches client config via WAL, so if wrapping later fails (e.g. `envFile`), restore the original env value instead of leaving an unresolved `keychain://` reference.
5. **v2.4.0+ Dev Ports Manager (`mcp-pulse ports` & `mcp-pulse kill-port`, zero background polling):**
   - `mcp-pulse ports --compact` — inspect listening TCP ports, bind exposure, `runtime_hint`, sanitized `cwd_snippet`, protection tier, and collateral ports.
   - `mcp-pulse kill-port <port>` — **dry-run by default** when `--yes` is omitted (returns `--owner <pid>:<start_abstime>` and `--expect-risk <digest>`; multi-owner without `--owner` exits `3`).
   - Execute ONLY with explicit `--owner <pid>:<start_abstime>` and `--yes` (never blind port-only kill; pass `--expect-risk <digest>`, optional `--immediate-kill`, optional `--idempotency-key <key>` — when omitted, `mcp-pulse` prints `idempotency_key=<uuid>` to `stderr` before RPC):
     `mcp-pulse kill-port <port> --owner <pid>:<start_abstime> --expect-risk <digest> --idempotency-key <key> --yes`
   - **Exit codes:** `0` freed (`SameUidComplete`, no `persistence_warning`) or valid unprotected dry-run; `2` `PortProtected` (protected tier or fail-closed `IdentityOrRegistryUnknown`); `3` CLI validation error, `PortNotFound`, `PortMultiOwner`, `PortSnapshotStale`, `PortOwnerChanged`, `PortPartialScan` (`CollateralUnknown`), `PortRateLimited`; `4` idempotency conflict / in-progress / reconcile required / post-signal `persistence_warning`; `5` post-signal non-freed (`StillListeningSameOwner`, `InheritedSocketOwner`, `PartiallyFreed`, `NewOwnerListening`, `UnverifiedPartial`) or `ports --strict` partial scan; `6` transient `PortBusyRetryable` (safe retry with the exact same `--idempotency-key`).
6. **Never bypass `mcp-pulsed`**: `mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`, `MCPPulse.app`, managed MCPs, `opencode-cli serve`, browsers (including Chrome `:9222`), Docker/DBs/IDEs/terminals, and AI hosts (`Cursor.app`, `Windsurf.app`, etc.) cannot be killed via CLI/agents.
