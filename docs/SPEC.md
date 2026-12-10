# MCP Pulse — Design Specification (v1.0)

- **Trạng thái:** Đã đạt `UNANIMOUS_CONSENSUS` qua 4 vòng Dual-Brain Debate (Antigravity ↔ Muse AI) — Chờ User duyệt Gate #1.
- **Thư mục dự án đề xuất:** `$REPO = <repo-root>/mcp-pulse` (mọi code/template dùng `$HOME` động, không hardcode tên user).
- **Môi trường đích:** macOS 14+ ARM64 (đã xác minh máy chạy macOS 27.2.1 ARM64, 24 GB RAM, `rustc 1.100.1`, `Swift 6.4.2`, `Xcode SDK 27.2`).

---

## 1. Mục Tiêu, Phi-Mục Tiêu & Ranh Giới Cứng

### 1.1 Mục tiêu (Goals)
1. **Hiểu ngay không cần biết kỹ thuật MCP:** Mọi MCP server hiển thị bằng **tên + mô tả tiếng Việt ngắn gọn** (từ điển `server_descriptions_vi.json`, ví dụ: *"Điều khiển Chrome"*, *"Ghi nhớ dài hạn AI"*, *"Lập chỉ mục code"*), kèm client chủ quản, RAM thực tế (`phys_footprint`), và trạng thái (`ACTIVE / IDLE / DUPLICATE / ORPHAN / SUSPECTED_ORPHAN / INDEXING / PROTECTED / HOST_MANAGED`).
2. **Tiết kiệm RAM thực sự — chỉ chạy khi có người dùng:**
   - Phát hiện MCP trùng lặp giữa các AI client (ví dụ Antigravity & OpenCode cùng mở `claude-mem`, `codegraph`), MCP mồ côi, và tiến trình ngủ rảnh.
   - **Chế độ Kill thông minh** (lá trước gốc sau, không giết nhầm Chrome thường hay AI Host, phát hiện vòng lặp respawn) + **Auto-Reap tùy chọn** (tự động tắt khi rảnh theo đa tín hiệu) + **Profiles bật-tắt nhanh** (Tiết kiệm / Code chuẩn / Full).
3. **Quản lý RAM các ứng dụng người dùng:** Thanh áp lực bộ nhớ macOS chuẩn Activity Monitor (`Memory Pressure` Xanh/Vàng/Đỏ), gom nhóm toàn bộ Helper/Renderer theo `.app` bundle (vd: Chrome = 1 dòng có thể mở rộng), ẩn rác daemon hệ thống macOS mặc định.
4. **An toàn tuyệt đối cho 7 file cấu hình đa định dạng:** Bật/Tắt MCP trên Antigravity, OpenCode (`jsonc` + `json`), Claude Desktop, Claude Code, VS Code, Codex (`toml`), Hermes (`yaml`) bằng giao dịch 2 pha có WAL + `F_FULLFSYNC` + giữ nguyên comment + không bao giờ lộ secret.
5. **Tối ưu token cho AI Agent (Antigravity / OpenCode):** Native Rust CLI (`mcp-pulse`) phản hồi `< 20ms`, chế độ `--compact` tốn **~150–200 tokens/lần** (giảm ~95% so với `ps` + đọc 7 config), tốn **0 MB RAM nền** và **0 token tool-schema nền**.

### 1.2 Phi-mục tiêu v1 (Non-Goals)
- **Không** xây MCP Proxy / Multiplexer chia sẻ 1 MCP cho nhiều client (để v2 nếu cần).
- **Không** ghi sửa file config mức dự án (`.mcp.json`, `.vscode/mcp.json`) — v1 chỉ phát hiện & hiển thị chế độ **Read-only kèm badge `"Cấu hình theo dự án"`**.
- **Không** chạy HTTP localhost hay đẻ thêm 1 MCP server luôn bật trong v1.
- **Không** thay thế hoàn toàn Activity Monitor (không giám sát Disk/Network/GPU/400 daemon lõi macOS).

### 1.3 Điều tối kỵ (Anti-Goals)
- App quản lý RAM tự ngốn > 50 MB RAM tổng (Daemon ~10–15 MB + Menu Bar UI ~15–25 MB).
- Làm hỏng, mất comment hoặc làm mất secret trong bất kỳ file config nào của 7 client.
- Giết nhầm AI Host (`opencode-cli serve`, Antigravity, OpenCode, Claude, Codex), trình duyệt Chrome thường của user, hoặc tiến trình bị tái sử dụng PID.

---

## 2. Lựa Chọn Kiến Trúc & Ngôn Ngữ (Approaches)

| Phương án | Ngôn ngữ | RAM tổng (có Dashboard) | Đánh giá |
|---|---|---|---|
| **A. Rust Daemon + SwiftUI Native (CHỌN)** | **Rust 1.100** (Core/Daemon/CLI) + **Swift 6.4 / SwiftUI / AppKit** (UI) qua Unix Socket | **~25–40 MB** | Nhẹ nhất, native macOS 100% (`MenuBarExtra`, `Swift Charts`, `NSWorkspace`, `NSRunningApplication`), **0 FFI boilerplate**, toolchain đã có sẵn full trên máy. |
| B. Rust + Tauri v2 (React/TS) | Rust + TypeScript | ~70–130 MB khi mở cửa sổ | Mâu thuẫn triết lý tiết kiệm RAM khi mở Dashboard; cần cài thêm toolchain Tauri & duy trì Node build. |
| C. Pure Rust GUI (`GPUI`/`iced`) | Rust | ~20–35 MB | Hỗ trợ macOS Menu Bar + Charts/Accessibility còn non, tốn công viết bridge Objective-C thủ công. |

### Sơ đồ Kiến trúc Tổng thể

```mermaid
flowchart LR
    subgraph Clients["Mặt tiền (Thin Clients — 0 logic mutation)"]
        UI["MCPPulse.app<br/>Swift 6.4 + SwiftUI/AppKit<br/>Menu Bar + Dashboard"]
        CLI["mcp-pulse CLI<br/>Rust Binary (~2MB)<br/>Agent --compact & Human"]
        AG["AI Agents<br/>(Antigravity / OpenCode)<br/>via 15-line Skill"]
        AG --> CLI
    end

    subgraph Daemon["mcp-pulsed (LaunchAgent Aqua — Single-Writer Actor ~12MB)"]
        IPC["Unix Domain Socket<br/>0600 in 0700 dir<br/>Len-Prefixed JSON v1<br/>LOCAL_PEERTOKEN Audit"]
        ACT["Single-Owner Actor<br/>control_tx(256) + heartbeat_tx(16)<br/>Semaphore(8) Kill Workers"]
        COL["macOS Telemetry Engine<br/>proc_pid_rusage + host_statistics64<br/>Fingerprint + .app Grouper"]
        POL["Safety Policy & Reaper<br/>Hard Denylist + Circuit Breaker<br/>PID+start_abstime Guard"]
        CFG["Config WAL Engine<br/>7 Client Adapters + 2-Phase Journal<br/>F_FULLFSYNC + FlagVerifier"]
        DB[("state.db (SQLite WAL)<br/>Idempotency 24h + TxId Audit")]
        IPC --> ACT
        ACT --> COL
        ACT --> POL
        ACT --> CFG
        ACT --> DB
    end

    UI <-->|"Unix Socket + 5s Heartbeat"| IPC
    CLI <-->|"Unix Socket (kickstart 10s)"| IPC
```

---

## 3. Thống Nhất Tên, Thư Mục & Vòng Đời Tiến Trình

| Thành phần | Tên / Đường dẫn chuẩn | Quyền & Ghi chú |
|---|---|---|
| **Bundle / Service ID** | `dev.mcppulse.app` / `dev.mcppulse.daemon` | Không bật App Sandbox (bỏ hẳn key `app-sandbox` khỏi entitlements), `LSMinimumSystemVersion = 14.0`, `LSUIElement = true`. |
| **Binaries** | `mcp-pulsed` (daemon), `mcp-pulse` (CLI), `MCPPulse.app` (GUI) | CLI & daemon cài tại `~/.local/bin/`; GUI cài tại `~/Applications/MCPPulse.app`. |
| **Config & Stash** | `~/.config/mcp-pulse/` (`settings.toml`, `profiles.toml`, `stash/<client>__<server>.json`) | Dir `0700`, file `0600`, xattr `com.apple.metadata:com_apple_backup_excludeItem`, ngoài iCloud Drive. |
| **State & Runtime** | `~/.local/share/mcp-pulse/` (`pulse.sock`, `daemon.lock`, `journal.json`, `state.db`, `fingerprint.salt`, `backups/`, `audit/audit-YYYY-MM-DD.jsonl`, `logs/daemon.log`) | Dir `0700`, file `0600`, xattr loại trừ Time Machine. Socket path assert `<= 103` bytes (fallback `/tmp/mcp-pulse-<uid>/pulse.sock`). |
| **LaunchAgent** | `~/Library/LaunchAgents/dev.mcppulse.daemon.plist` | `LimitLoadToSessionType = Aqua`, `RunAtLoad = true`, `KeepAlive = { SuccessfulExit = false }`, `ThrottleInterval = 5`. |

**Thứ tự khởi động Daemon (M1):**
`create_dir_all` ➔ luôn `chmod(0700)` sửa quyền cũ ➔ gắn xattr exclude Time Machine ➔ assert `socket_path.len() <= 103` ➔ giữ exclusive `flock(daemon.lock)` (`EWOULDBLOCK` → exit `ALREADY_RUNNING`) ➔ `recover_journal()` ➔ probe socket cũ qua `connect()` (thành công → exit `ALREADY_RUNNING`; `ECONNREFUSED` → `unlink`) ➔ `bind()` ➔ `chmod(0600)`.

**Thứ tự khởi chạy CLI (R2-H8 / M1):**
Probe socket TRƯỚC ➔ nếu không kết nối được, kiểm tra plist `dev.mcppulse.daemon.plist` (thiếu → trả JSON `NOT_INSTALLED`) ➔ có plist thì chạy `launchctl kickstart gui/<uid>/dev.mcppulse.daemon` + poll backoff tối đa **10s** ➔ timeout trả `DAEMON_DOWN`. **Cấm tuyệt đối CLI đọc/kill bỏ qua daemon.**

---

## 4. Telemetry macOS, Fingerprint & Smart Kill / Auto-Reap

### 4.1 Đo RAM & Áp lực bộ nhớ chuẩn macOS (không root, không tắt SIP)
- **Per-process:** Dùng **`proc_pid_rusage(pid, RUSAGE_INFO_V4)`** làm nguồn chính duy nhất (1 syscall trả `ri_phys_footprint`, `ri_proc_start_abstime`, `ri_user_time`, `ri_system_time`, `ri_diskio_bytesread`, `ri_diskio_byteswritten`). Fallback: `proc_pidinfo(PROC_PIDTASKINFO).pti_resident_size`.
- **Hệ thống:** `host_statistics64(HOST_VM_INFO64)` + `sysctl vm.swapusage` + `sysctl kern.memorystatus_vm_pressure_level` (1=Normal, 2=Warn, 4=Critical).
- **Trung thực về Double-Count (H3):** Hiển thị cả `self_phys_footprint_mb` (từng tiến trình) và `tree_upper_bound_mb` (ghi rõ *"tổng cây — ước tính trên"*). Auto-Reaper chỉ dựa trên per-process `ri_phys_footprint` + xu hướng trượt (poll cố định **2 giây/lần**).

### 4.2 Phân loại 3 Tầng & Công Thức Fingerprint (R3-H2, F4b)
1. **Lớp 1 — MCP Servers (ưu tiên match trước, loại trừ khỏi `.app` group):**
   - Công thức Fingerprint nội bộ:
     `SHA-256(exe_realpath || 0x00 || normalized_args || 0x00 || cwd || 0x00 || sorted_env_descriptors)`
   - Phân loại biến `env` (**Denylist luôn thắng Allowlist**):
     - **Secret Denylist** (`KEY`, `TOKEN`, `SECRET`, `PASS`, `AUTH`, `COOKIE`, `CREDENTIAL`, `PRIVATE`, `CERT`, `BEARER`, hoặc URL có userinfo/query nhạy cảm xác minh qua `url::Url::parse`): tính `HMAC-SHA256(per_machine_salt, key || 0x00 || value)` lấy 16B hex (phân biệt 2 tài khoản cùng command mà không bao giờ leak hay cho phép brute-force!).
     - **Non-Secret Identity Allowlist** (`*_DIR`, `*_PATH`, `*_PROFILE`, `*_CHANNEL`, `*_PORT`, `*_HOST`, `*_MODE`): hash `key=value` (phân biệt chính xác `muse` vs `muse2` chỉ khác `MUSE_PROFILE_DIR`).
     - Các key khác: chỉ hash tên key.
   - **Chromium Headless Attribution (R3-H3):** Duyệt **toàn bộ ancestor chain** chứa MCP PID + match `--headless` / `--headless=*`; **loại trừ tổng quát** mọi Chrome/Chromium/Beta/Canary/Edge/Brave không có `--user-data-dir` hoặc `--user-data-dir` trỏ vào profile bền vững (`~/Library/Application Support/*`, dotdir bền vững trong `$HOME`); chỉ nhận ephemeral dir trong `/tmp`, `/private/tmp`, `/var/folders`, `$TMPDIR`.
2. **Lớp 2 — AI Hosts & Dev Runtimes:** Antigravity, OpenCode (`opencode-cli serve` mặc định `PROTECTED`), Claude, Codex, Hermes, LM Studio, Docker, Node/Bun/Python lẻ.
3. **Lớp 3 — Ứng dụng người dùng (User Apps):** Gom toàn bộ Helper/Renderer theo `.app` bundle (vd: `Google Chrome`). Ẩn tiến trình `/System/...`, `kernel_task`, `launchd`, UID 0 mặc định (có công tắc *"Hiện tiến trình hệ thống"*).

### 4.3 Phát hiện Orphan, Smart Kill & Chống Respawn (R3-H4, F4c)
- **Theo dõi gia phả (`observed_lineage`):** Lưu `(pid, start_abstime) -> first_seen_ppid` để không mất thông tin cha sau khi process bị reparent về PID 1.
- **Điều kiện Orphan (chống false positive):**
  - **Hợp đồng PoC Task 1 (bắt buộc chạy trước trên macOS 27.2):** Kiểm chứng khả năng đọc `PROC_PIDFDPIPEINFO` (`pipe_status`) và `PROC_PIDFDSOCKETINFO` (`soi_state`). Nếu PoC không đọc tin cậy được trên macOS 27.2 ➔ **cứng hóa trong code: stdio và/hoặc HTTP orphan KHÔNG BAO GIỜ auto-kill, chỉ gắn cờ `SUSPECTED_ORPHAN` chờ xác nhận 1-click!**
  - Ngưỡng idle thực tế (không `== 0` tuyệt đối): `cpu_pct < 0.1%` VÀ `disk_io_delta < 4096 B/sample` liên tiếp `5` mẫu (10s cho orphan) hoặc `450` mẫu (15 phút cho Auto-Idle).
  - Loại trừ `SHARED_DAEMON` (ví dụ `claude-mem` bun worker khi còn bất kỳ AI client nào khai báo `claude-mem` đang mở) cho **cả stdio lẫn HTTP/SSE**.
- **Chính sách Kill An Toàn:**
  - **Hard Denylist trong tầng Policy daemon:** `kernel_task`, `launchd`, `WindowServer`, `loginwindow`, `opencode-cli serve`, tiến trình chính của Antigravity/OpenCode/Claude Desktop/Codex, `mcp-pulsed`, `MCPPulse`. Agent CLI **không bao giờ** vượt qua được denylist này.
  - **Override từ UI (F1):** Chỉ kết nối `ui_session` đã xác thực qua `LOCAL_PEERTOKEN` (`audit_token_t`) + `SecCodeCopyGuestWithAttributes(kSecGuestAttributeAuditToken)` + `SecCodeCheckValidity` (`identifier "dev.mcppulse.app"`, pin Team ID khi release) mới được cấp `ui_confirm_nonce` 128-bit single-use (TTL 60s, bind `(pid, start_abstime, action, ui_session_id)`). Hết hạn trả `ERR_NONCE_EXPIRED` để UI xin lại.
  - **PID Reuse Guard (C3):** Ngay trước `SIGTERM` và ngay trước `SIGKILL` cho từng PID (lá trước, gốc sau; chỉ subtree MCP, cấm kill PGID của client host), kiểm tra lại `ri_proc_start_abstime` + `proc_pidpath` + `args_sha256`. Lệch → abort `PID_REUSED`.
  - **Non-blocking Async Kill (R2-H1 / R3-H7 / M3):** Actor không bao giờ await 5s; trả ngay `<50ms` `{ status: "ACCEPTED", job_id }` và đẩy worker vào `tokio::sync::Semaphore(8)`. Hai kill khác `idempotency_key` lên cùng `(pid, start_abstime)` trả `ERR_KILL_IN_PROGRESS`.
  - **Respawn Circuit Breaker:** Tối đa **3 kill / 10 phút / server**. Vượt ngưỡng → khóa Auto-Kill server đó, chuyển trạng thái `HOST_MANAGED` và gợi ý tắt qua Config/Profile.
  - **Foreground Heartbeat (R2-C4):** SwiftUI gửi `foreground_heartbeat` mỗi **5s** qua kênh ưu tiên riêng `heartbeat_tx(16)`. Nếu `(ui_socket disconnect && >15s không heartbeat)` HOẶC `>20s không heartbeat` → `foreground_state = Unknown` và **tự động tạm dừng Auto-Idle Reaper**.
  - **Quit User App:** SwiftUI dùng `NSRunningApplication.terminate()` cho `.app` User Apps (Graceful Quit); mọi MCP/CLI đều kill qua daemon bằng leaf-first `SIGTERM` (5s) → `SIGKILL`.

---

## 5. Ma Trận 7 Client Config & Giao Dịch WAL 2 Pha

### 5.1 Ma trận thực chứng 7 Client trên máy User
| Client | File User-Level | Format | Key Path | Chiến lược Disable v1 |
|---|---|---|---|---|
| **Antigravity** | `~/.gemini/config/mcp_config.json` | JSON | `mcpServers.<name>` | Stash & Remove (`jsonc-parser` CST) |
| **OpenCode (jsonc)** | `~/.config/opencode/opencode.jsonc` | JSONC (comments) | `mcp.servers.<name>` | Canonicalize (`enabled`/`disabled` → `enabled: false` ở cuối object) bằng `jsonc-parser` `CstRootNode::parse` + `FlagVerifier` |
| **OpenCode (json)** | `~/.config/opencode/opencode.json` | JSON | `mcp.<name>` | Native `"enabled": false` + `FlagVerifier` |
| **Claude Desktop** | `~/Library/Application Support/Claude/claude_desktop_config.json` | JSON | `mcpServers.<name>` | Stash & Remove |
| **Claude Code** | `~/.claude.json` | JSON | `mcpServers.<name>` | Stash & Remove *(project `.mcp.json` hiện Read-only)* |
| **VS Code** | `~/Library/Application Support/Code/User/mcp.json` | JSON | `servers.<name>` | Stash & Remove (giữ nguyên `inputs`; workspace `.vscode/mcp.json` Read-only) |
| **Codex** | `~/.codex/config.toml` | TOML | `[mcp_servers.<name>]` + subtables `.*` | Stash & Remove bằng `toml_edit` (cắt nguyên bảng + `.env` subtables) |
| **Hermes** | `~/.hermes/config.yaml` | YAML | `mcp_servers.<name>` | In-place flip `enabled: true ↔ false` + `serde_yaml_ng` validate + `FlagVerifier` |

### 5.2 Giao dịch WAL 5 bước bất biến & Crash Recovery (R3-C2, F2, F3)
- **Single-Tx:** `active_tx: Option<TxId>`, đồng thời chỉ chạy 1 tx (`ERR_TX_IN_PROGRESS`).
- **Atomic Journal:** Mọi lần cập nhật `journal.json` ghi `journal.json.tmp → F_FULLFSYNC → rename → F_FULLFSYNC(dir)`.
- **Atomic Backup (F2):** Ghi `backup.tmp → F_FULLFSYNC → rename → F_FULLFSYNC(dir)` (giữ 20 bản/client; rotate bằng zero-overwrite + `F_FULLFSYNC` + `unlink`).
- **Thứ tự WAL (file + dir `F_FULLFSYNC` TRƯỚC khi nâng state journal):**
  - *Disable:* Pre-validate patch trong RAM → Backup + sync → `PREPARING` → Stash `.tmp` + sync + rename + dir sync → `STASH_WRITTEN` → **CAS check `sha256(target) == sha256_before`** (lệch → abort sạch, xóa stash, trả `ERR_CAS_MISMATCH`!) → `target.tmp` + sync + re-parse validate + rename + dir sync → `TARGET_WRITTEN` → idempotent audit(`tx_id`) + sync → `COMMITTED` → unlink journal + dir sync.
  - *Enable:* Pre-validate → Backup + sync → `PREPARING` → CAS check + `target.tmp` + sync + validate + rename + dir sync → `TARGET_WRITTEN` → zero+sync+unlink stash + dir sync → `STASH_REMOVED` → idempotent audit(`tx_id`) + sync → `COMMITTED` → unlink journal + dir sync.
- **Recovery Startup:** Kiểm tra cả hash đích lẫn kết quả parse `server_exists`:
  - Khớp `before` → rollback sạch; khớp `after` & `server_exists` đúng → hoàn tất `COMMITTED` (audit idempotent theo `tx_id` trong `state.db`).
  - `h ∉ {before, after}` (external edit xen vào lúc crash) → **`NEEDS_MANUAL_REVIEW`** (giữ nguyên cả backup lẫn stash, không bao giờ tự xóa/ghi đè!).
- **Self-Write Watcher Guard (H1):** Debounce 200ms + `recent_writes` (TTL 5s) + so SHA-256.
- **FlagVerifier (R3-H5, F3):** Theo dõi per-server `(client_id, server_name)`, sàn TTL 24h (tự re-arm tối đa 7 ngày nếu config vẫn disabled mà host chưa restart; xóa ngay nếu watcher thấy user bật lại `enabled: true`). Nếu phát hiện process khớp sinh ra với `start_abstime > edited_at + 5s` → ghi `FLAG_IGNORED`, đặt `server_strategy_override[(client, server)] = StashAndRemove` và thông báo user.

---

## 6. Giao Thức IPC & Giao Diện AI Agent (Siêu Tiết Kiệm Token)

### 6.1 Wire Framing Unix Socket (R2-C2, R3-H7)
- Format: `[version: u8 = 0x01][length: u32 BE][UTF-8 JSON payload]`.
- Đọc 5 byte header trước: `ver != 0x01` → `ERR_UNSUPPORTED_VERSION { supported: [1] }` + close; `len > 1_048_576` → `ERR_FRAME_TOO_LARGE` trước khi cấp phát buffer + close.
- Mọi mutation **bắt buộc** `idempotency_key: String` (lưu bền trong SQLite `idempotency_cache`, `synchronous = FULL`, TTL 24h, bản lưu luôn đã redact, 2 request đồng thời cùng key coalesce chờ kết quả — F4a).
- Audit log xoay theo ngày `audit/audit-YYYY-MM-DD.jsonl` (append-only nguyên ngày + `F_FULLFSYNC`, xóa file >30 ngày, struct allowlist cứng không chứa secret).

### 6.2 Hợp Đồng CLI cho AI Agent (`~/.local/bin/mcp-pulse`)
| Lệnh CLI | Token ước tính | Mô tả |
|---|---|---|
| `mcp-pulse status --compact` | **~120–180 tokens** | `{"ram":"14.2/24GB","pressure":"green","mcp_on":6,"dup":2,"dup_mb":210,"orphan":1,"can_free_mb":420,"seq":42,"summary":"2 MCP trùng (~210MB), 1 nghi mồ côi (~90MB)"}` |
| `mcp-pulse list --compact [--fields n,pid,mb,st,vi] [--since-seq N]` | **~150–250 tokens** | Danh sách gọn top 10 MCP/App, bỏ `null`, hỗ trợ poll delta |
| `mcp-pulse apps --compact --limit 10` | **~150 tokens** | Top User Apps đã gom theo `.app` bundle |
| `mcp-pulse kill <pid> --start <abstime> [--dry-run] [--wait]` | **~80 tokens** | Async ack + tùy chọn `--wait` tối đa 10s (từ chối cứng denylist) |
| `mcp-pulse clean --orphans [--dry-run]` | **~100 tokens** | Xem trước hoặc dọn các tiến trình orphan đủ điều kiện |
| `mcp-pulse mcp enable\|disable <client> <server> [--dry-run]` | **~90 tokens** | Bật/tắt qua WAL 2 pha an toàn, tự động sinh `idempotency_key` |
| `mcp-pulse profile list\|apply <name> [--dry-run]` | **~100 tokens** | Áp dụng nhanh preset (`minimal`, `dev`, `full`) |
| `mcp-pulse daemon install\|start\|stop\|status\|uninstall` | **~60 tokens** | Quản lý LaunchAgent `dev.mcppulse.daemon` |

Kèm **Agent Skill 15 dòng** cài tại `~/.gemini/config/skills/mcp-pulse/SKILL.md` (và mirror sang `~/.config/opencode/skills/mcp-pulse/SKILL.md`) để Antigravity & OpenCode tự động dùng `mcp-pulse` thay vì chạy `ps` + đọc 7 config.

---

## 7. Phác Thảo Giao Diện (SwiftUI Native macOS)

### 7.1 Menu Bar Popover (mở tức thì khi bấm icon `62% · 5 MCP`)
```text
┌──────────────────────────────────────────────┐
│  ● RAM: 14.2 / 24 GB (59%)  [Áp lực: Xanh]   │
│  ██████████████░░░░░░░░░░  Swap: 0.4 GB      │
├──────────────────────────────────────────────┤
│  MCP đang chạy: 6 (~480 MB) · 2 trùng lặp    │
│  [ ⚡ Dọn rác ngay (~210 MB) ]               │
├──────────────────────────────────────────────┤
│  Chế độ nhanh: [Tiết kiệm] [● Code] [Full]   │
├──────────────────────────────────────────────┤
│  Top Ứng dụng:                               │
│   • Google Chrome (14 tiến trình)  1.9 GB [✕]│
│   • Antigravity                    1.1 GB    │
│   • OpenCode                       680 MB    │
├──────────────────────────────────────────────┤
│  [ Mở Dashboard đầy đủ ⌘D ]      [ Cài đặt ] │
└──────────────────────────────────────────────┘
```

### 7.2 Cửa sổ Dashboard (4 Tab, giải phóng ViewModel khi đóng, Chart ring buffer 120 mẫu)
1. **Tab 1 — MCP & Tiến trình AI:** Nhóm theo Client hoặc phẳng; mỗi dòng hiện tên MCP, **mô tả tiếng Việt dễ hiểu**, badge trạng thái (`Đang chạy` / `Trùng lặp` / `Nghi mồ côi` / `Host đang giữ` / `Theo dự án`), `self_mb` + `tree_upper_bound_mb`, nút gạt **Bật/Tắt Config**, nút **Dừng (Kill)** (có preview cây con trước khi bấm).
2. **Tab 2 — Ứng dụng (Apps):** Danh sách User Apps gom theo `.app` (bấm mũi tên để bung các Helper/Renderer con), biểu đồ đường RAM 4 phút (`Swift Charts`), nút **Đóng nhẹ (`Quit`)** / **Buộc dừng** / **Bảo vệ (🔒)**, công tắc phụ *"Hiện tiến trình hệ thống"*.
3. **Tab 3 — Profiles & Tự động dọn:** Thẻ preset 1-click (*Tiết kiệm RAM*, *Code chuẩn*, *Full Web/AI* + tạo mới), bảng bật/tắt **Chế độ An toàn (Chỉ nhắc)** vs **Tự động dọn Orphan** vs **Auto-Kill khi rảnh (mặc định 15 phút)**, danh sách ứng dụng được bảo vệ.
4. **Tab 4 — Nhật ký (Audit Log):** Timeline các lần dọn tự động / thao tác từ UI / thao tác từ AI Agent (`caller_exe`, số MB giải phóng, nút **Hoàn tác Config** cho thao tác bật/tắt gần nhất).

---

## 8. Threat Model & Bảo Mật (Trung Thực, Không Security Theatre)
- **Ranh giới quyền:** `mcp-pulsed` chạy cùng UID của user (không root, không tắt SIP). Vì bất kỳ tiến trình nào cùng UID trên macOS vốn đã có thể gọi `kill(2)` và đọc/ghi config plaintext của 7 AI client, Unix Socket (`0700` dir + `0600` socket + `getpeereid()`) không mở rộng bề mặt tấn công.
- **Guardrails chống tai nạn:** Hard Denylist trong daemon + `ui_session` audit-token verification (F1) + single-use target-bound `ui_confirm_nonce` tồn tại để ngăn AI Agent hoặc script chạy nhầm giết mất `opencode-cli serve` hay AI Host.
- **Bảo vệ Secret:** Stash & Backup v1 lưu plaintext local-only `0600` (loại trừ Time Machine qua xattr, ngoài iCloud Drive) — đánh đổi minh bạch để loại bỏ 100% rủi ro mất key cục bộ khi ad-hoc signing; trong RAM dùng `secrecy::SecretString` (`zeroize`), tuyệt đối không bao giờ lọt value vào UI, CLI, IPC, `idempotency_cache`, `audit.jsonl`, hay `daemon.log`.
