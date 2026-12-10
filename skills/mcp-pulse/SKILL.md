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
3. **v2.1 Lazy Proxy & Kill-Switch (`cursor` & `windsurf` supported for stdio servers; `hermes` is `NO_WRAP_V2`, remote MCPs never wrapped):**
   - `mcp-pulse proxy list` / `mcp-pulse proxy status` — Shared Pool state (`SLEEPING`/`ACTIVE`), PID, saved MB.
   - `mcp-pulse proxy wrap <client> <server> [--share-mode isolate_per_cwd|lazy_only|shared_global] [--dry-run]`
   - `mcp-pulse proxy unwrap <client> <server> [--dry-run]`
   - `mcp-pulse proxy wake|sleep|refresh <server_id>`
   - `mcp-pulse unwrap --all [--dry-run]` (or create `~/.config/mcp-pulse/disable-v2` to unwrap all via 250ms watcher).
4. **Never bypass `mcp-pulsed`**: `opencode-cli serve` and AI hosts (`Cursor.app`, `Windsurf.app`, etc.) are hard-denied for CLI/agents.
