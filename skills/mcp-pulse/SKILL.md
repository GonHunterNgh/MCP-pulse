---
name: mcp-pulse
description: Check macOS RAM, active/duplicate/orphan MCP servers, and toggle 9-client MCP configs safely via mcp-pulse CLI instead of ps or reading raw config files.
---

# MCP Pulse Agent Tooling

1. **Always prefer `mcp-pulse` over `ps` or reading the 9 client config files (`cursor`, `windsurf`, `claude_desktop`, `claude_code`, `vscode`, `codex`, `opencode`, `antigravity`, `hermes`) directly** (saves ~95% tokens and never exposes env secrets):
   - `mcp-pulse status --compact` — RAM pressure, running/duplicate/orphan counts, reclaimable MB.
   - `mcp-pulse list --compact` — top 10 MCPs with PID, `start`, MB, status, summary (`--since-seq N` for delta).
   - `mcp-pulse apps --compact` — top user `.app` groups.
2. **Cleanup & Config Changes (dry-run first):**
   - `mcp-pulse clean --orphans --dry-run` then `mcp-pulse clean --orphans`
   - `mcp-pulse mcp disable <client> <server> --dry-run` then `mcp-pulse mcp disable <client> <server>`
   - `mcp-pulse profile list` / `mcp-pulse profile apply <memory_saver|all_enabled|<custom>>`
   - `mcp-pulse profile save <name> [--description <desc>] [--overwrite]` / `mcp-pulse profile delete <name>`
3. **v2.3.0 Lazy Proxy, Batch Wrap, Cross-App Sync & Kill-Switch (`hermes` is `NO_WRAP_V2`/`NO_SYNC_V2`, remote MCPs never wrapped/synced):**
   - `mcp-pulse proxy list` / `mcp-pulse proxy status` — Shared Pool state (`SLEEPING`/`ACTIVE`), PID, saved MB, Single-Consumer Lock owner.
   - `mcp-pulse proxy wrap <client> <server> [--share-mode isolate_per_cwd|lazy_only|shared_global] [--dry-run]`
   - `mcp-pulse proxy wrap-all [--dry-run]` — batch wrap all safe eligible stdio MCPs.
   - `mcp-pulse proxy sync <source_client> <source_server> --to <c1,c2> [--conflict skip|alias] [--allow-stateful] [--dry-run]`
   - `mcp-pulse proxy unsync <source_server_id> <target_client> <target_server_name> [--dry-run]`
   - `mcp-pulse proxy unwrap <client> <server> [--cascade-links] [--dry-run]`
   - `mcp-pulse proxy break-lock <server_id>` — release Single-Consumer Lock and sleep upstream.
   - `mcp-pulse proxy wake|sleep|refresh <server_id>`
   - `mcp-pulse unwrap --all [--dry-run]` (or create `~/.config/mcp-pulse/disable-v2` to trigger Drain-Mode Kill-Switch).
4. **Never bypass `mcp-pulsed`**: `opencode-cli serve` and AI hosts (`Cursor.app`, `Windsurf.app`, etc.) are hard-denied for CLI/agents.
