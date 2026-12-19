<!-- section:header-badges -->
# MCP Pulse (Tiếng Việt)

[English (README.md)](README.md) · [Chính sách Bảo mật](SECURITY.md) · [Đóng góp](CONTRIBUTING.md) · [Giấy phép MIT](LICENSE)

[![Release v2.6.0](https://img.shields.io/badge/release-v2.6.0-blue.svg)](https://github.com/GonHunterNgh/MCP-pulse/releases/tag/v2.6.0)
[![Platform macOS 14+ Apple Silicon](https://img.shields.io/badge/macOS-14%2B%20Apple%20Silicon%20(arm64)-000000.svg)](#hỗ-trợ-nền-tảng)
[![Stack Rust + Swift 6](https://img.shields.io/badge/stack-Rust%20%2B%20Swift%206-orange.svg)](#tổng-quan-kiến-trúc)
[![License MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Trung tâm quản trị MCP, Context Token Tax, RAM ứng dụng & Dev Ports native cho macOS (Apple Silicon)**, gồm daemon **Rust** single-writer (`mcp-pulsed`), broker cô lập dữ liệu (`mcp-pulse-broker`), CLI siêu tiết kiệm token / stdio stub không Tokio (`mcp-pulse`), và ứng dụng Menu Bar + Dashboard 5 tab **SwiftUI** (`MCPPulse.app`).

---

<!-- section:platform-support -->
## Hỗ trợ Nền tảng

MCP Pulse gọi trực tiếp các API nhân và bảo mật của macOS trên Apple Silicon (`libproc`, `proc_pid_rusage`, `PROC_PIDFDSOCKETINFO`, `PROC_PIDVNODEPATHINFO`, `audit_token_t` / `LOCAL_PEERTOKEN`, FFI Keychain `Security.framework`, `launchd`, và SwiftUI 6). Dự án không hứa hẹn roadmap đa nền tảng.

| Nền tảng | Kiến trúc | Trạng thái | Ghi chú |
|---|---|---|---|
| **macOS 14+ (Sonoma / Sequoia)** | Apple Silicon (`arm64`) | **Hỗ trợ chính thức** | Mục tiêu build, CI (`macos-latest` ARM64) và bản phát hành chính. |
| **macOS (Intel)** | `x86_64` | **Không hỗ trợ / chưa kiểm thử** | Không build, không kiểm chứng và không phát hành cho máy Mac Intel. |
| **Windows** | `x86_64` / `arm64` | **Không hỗ trợ** | Không tương thích kiến trúc kernel macOS và LaunchAgent. |
| **Linux** | `x86_64` / `arm64` | **Không hỗ trợ** | Không áp dụng; không có kế hoạch port sang Linux. |

---

<!-- section:why-mcp-pulse -->
## Tại sao dùng MCP Pulse?

Khi chạy đồng thời nhiều IDE/agent AI (`Cursor`, `Windsurf`, `Claude Desktop`, `Claude Code`, `VS Code`, `VS Code Insiders`, `Codex`, `OpenCode`, `Antigravity`, `Hermes`, `Gemini CLI`, `Cline`, `Roo Code`), hàng loạt tiến trình MCP Node/Python trùng lặp (`filesystem`, `github`, `playwright`...) phình to hàng chục nghìn token ngữ cảnh từ các schema tool không dùng tới, lộ API key dạng văn bản thuần trong config JSON, và để lại các dev server bỏ quên ngốn hàng GB RAM cũng như chiếm giữ cổng localhost.

### Hai Trụ cột Cốt lõi

1. **Quản trị MCP, Token Tax & Lazy Proxy (`mcp-pulse-broker` + WAL 13 client):** Trả lời `initialize`, `tools/list` và MCP `2026-07-28` `server/discover` trong `<50 ms` từ manifest cache `0600` xác thực HMAC (0 wake), tắt từng tool không cần để giảm thuế token ngữ cảnh, ghim schema tool offline chống rug-pull/prompt-injection, nạp secret `keychain://` tùy chọn chỉ tại thời điểm khởi chạy tiến trình con, chỉ đánh thức server thật khi có `tools/call`, tự ngủ khi rảnh (`5–120` phút), và cập nhật 13 config client an toàn qua WAL 2 pha `F_FULLFSYNC` + khóa CAS.
2. **Kiểm soát RAM macOS & Dev Ports (`MCPPulse.app` + `mcp-pulse ports`):** Đo RAM tiến trình thật với nhận diện `.app` Bundle ID tới 16 cấp cha, đồng thời cung cấp **Dev Ports Manager** chạy theo yêu cầu (0 polling nền), hiển thị `cwd_snippet` đã làm sạch, đầy đủ cổng hệ lụy, mở URL loopback an toàn qua **Open in Browser**, **Copy URL / Copy PID**, và dừng cổng theo mô hình 2 pha gắn chặt định danh tiến trình.

### Ai nên dùng / Ai không cần?

| Nhóm người dùng | Độ phù hợp | Lý do |
|---|---|---|
| **Lập trình viên & Power User AI trên Apple Silicon** | **Rất phù hợp** | Dùng từ 2 IDE/agent AI trở lên (`Cursor`, `Claude Code`, `Gemini CLI`, `Codex`, `OpenCode`, `Cline`, `Roo Code`...) cùng nhiều dev server cục bộ (`vite`, `next`, `uvicorn`, Docker, DB) và cần quản lý tập trung RAM, ngân sách token ngữ cảnh, quản trị tool, bảo vệ secret và cổng mạng. |
| **Người dùng macOS phổ thông / 1 client / không dùng ARM64** | **Không cần thiết** | Nếu bạn chỉ bật 1 MCP server trên 1 ứng dụng, ít khi đụng trần RAM/token hay xung đột port, hoặc đang dùng Intel Mac / Windows / Linux, Activity Monitor hoặc chỉnh file config trực tiếp sẽ gọn nhẹ hơn. |

---

<!-- section:features -->
## Tính năng (`v2.3.0` → `v2.6.0`)

- **Tự động Tối ưu RAM (Autopilot), Tối ưu 1 chạm & Chế độ Đơn giản / Chuyên sâu (`v2.6.0`):** `MCPPulse.app` mặc định ở **Chế độ Đơn giản** thân thiện cho mọi người dùng — gom toàn bộ thành **1 công tắc Tự động tối ưu (Autopilot)** tự lưu tức thì (tự ngủ 0 MB sau 10 phút rảnh, tự thu hồi tiến trình mồ côi đã xác minh `VerifiedOrphan` và tiến trình rảnh `IdleReady`, tự ngủ `OpenCode Sidecar` thật sự an toàn đủ 5 tín hiệu không kẹt `Dry-Run`, không cần bấm các nút `"Lưu cấu hình..."`), **1 nút `Tối ưu RAM Ngay`** ngay trên thanh Menu lẫn Dashboard (dọn luôn cả các tiến trình chạy trùng theo yêu cầu, bọc server hợp lệ và cho proxy đang rảnh đi ngủ), và 1 huy hiệu trạng thái dễ hiểu trên mỗi dòng — trong khi **Chế độ Chuyên sâu** vẫn giữ đủ 100% thông số kỹ thuật, hạng Token Tax, tab `Audit` và bộ chỉnh chính sách chi tiết.
- **Smart TOFU Tự ghim Cập nhật Lành tính & Tự chữa Cảnh báo Giả (`v2.6.0`):** Các bản cập nhật mô tả tool thông thường trên server không khóa chặt (`strict_block = false`) và không dính bất kỳ luật nhiễm độc nào (`0` cờ `poison_*`) sẽ tự động cập nhật `tool_pins` ngầm (có ghi nhật ký kiểm toán sạch secret và tải lại pin trực tiếp trên broker), đồng thời tự dọn các cảnh báo drift lành tính tồn đọng từ bản `v2.5.x` ngay khi khởi động — chỉ hiển thị cảnh báo đỏ khi phát hiện dấu hiệu nhiễm độc thật sự hoặc người dùng bật khóa chặt.

- **Sẵn sàng MCP `2026-07-28` Stateless Stdio (`v2.5.0`):** Xử lý `server/discover` không đánh thức server (0 wake) từ cache `server_manifests` đã ký HMAC (gồm cả phản hồi `-32601` cho server v1 không cần wake), truyền `protocolVersion` đàm phán động tới upstream, và bảo toàn nguyên vẹn `_meta` cấp cao nhất lẫn từng mục (gồm `io.modelcontextprotocol/ui` `_meta.ui.resourceUri`) và `capabilities.extensions`.
- **Thước đo Context Token Tax (`v2.5.0`):** Bộ ước lượng số nguyên xác định không phụ thuộc thư viện ngoài, tính số token ngữ cảnh và xếp hạng (`A–F`) cho từng server lẫn tổng từng AI client trên các tool đang bật, `instructions`, `prompts` và `resources` — kèm `saved_tokens` tiết kiệm được khi lọc tool — hiển thị trong `status --compact` (`tok_total`, `tok_grade`), `list --compact --sort tokens|mb|calls` và giao diện macOS.
- **Lọc Allowlist / Denylist Từng Tool (`v2.5.0`):** Luôn lưu manifest gốc chưa lọc để bật/tắt tool tức thì (0 wake). Áp bộ lọc `denylist` hoặc `allowlist` trên mọi đường trả `tools/list`, `server/discover` và `tools/call` (chặn tool đã tắt bằng `-32602` / `ERR_TOOL_DISABLED` mà không đánh thức server đang ngủ), đồng thời đẩy live `notifications/tools/list_changed` tới client đang kết nối.
- **Chống Rug-Pull & Nhiễm độc Tool Offline (`v2.5.0`):** Ghim định nghĩa tool bằng SHA-256 chuẩn JCS (tự ghim `TOFU` ở lần thu sạch đầu tiên) kết hợp 4 luật phát hiện prompt-injection chạy thuần Rust offline (`poison_hidden_unicode`, `poison_concealment_override`, `poison_credential_exfil`, `poison_suspicious_passthrough` — 0 gọi cloud). Khi schema thay đổi, phát mục `tool_drift` vào Review Queue kèm duyệt CAS; chế độ chặn chặt (`tools strict-block --enabled true`) lập tức chặn tool bị sửa/thêm (`ERR_TOOL_DRIFT_BLOCKED`) cho tới khi người dùng duyệt.
- **Tiêm Secret từ macOS Keychain Tùy chọn (`v2.5.0`):** Gọi trực tiếp FFI `Security.framework` (không spawn tiến trình `security`; cờ `kSecUseAuthenticationUIFail` báo lỗi nhanh tránh treo LaunchAgent chạy nền). Các lệnh `mcp-pulse keychain set (--stdin|--env) | list | delete --yes` chạy cục bộ nên secret thô không bao giờ đi qua Unix socket IPC; `keychain bind` ghi tham chiếu `keychain://<item>` hoặc `keychain://<service>/<account>` qua WAL; `mcp-pulse-broker` chỉ giải mã secret lúc khởi chạy tiến trình upstream vào `SecretString`, lọc khỏi stderr và xóa sạch bộ nhớ tạm.
- **Nhật ký Gọi Tool Chỉ Metadata (0 Fsync Khi Rảnh, `v2.5.0`):** Ghi nhận `(ts, client, server_id, tool_name, duration_ms, outcome)` với **0 tham số, 0 nội dung lỗi, 0 dữ liệu phản hồi**. Gom lô ghi trong một giao dịch `BEGIN IMMEDIATE ... COMMIT` vào SQLite v6 (tự cắt giữ `10.000` dòng gần nhất) với **0 ghi đĩa / 0 fsync khi rảnh**, tra cứu qua `mcp-pulse proxy stats` và dòng trạng thái tĩnh trên UI.
- **Remote MCP Hạng nhất, Đồng bộ Đa Client & Thăm dò RFC 9728 (`v2.5.0`):** Phân loại `streamable_http`, `sse` cũ, `http`, `websocket` kèm `remote_url_display` sạch secret (chỉ scheme + host + path). Đồng bộ Remote MCP trực tiếp giữa các client tương thích qua WAL (`remote_synced_links`, không bọc qua stdio broker) và thăm dò theo yêu cầu `mcp-pulse mcp probe <client> <server>` (timeout 5s, giới hạn 64 KiB, 0 polling nền) kiểm tra khả năng kết nối, transport, cảnh báo SSE cũ và siêu dữ liệu OAuth RFC 9728.
- **0 MB RAM MCP khi rảnh & Đồng bộ đa Client:** `mcp-pulse-broker` mặc định cô lập từng phiên (`LAZY_ONLY_NO_SHARE`), hỗ trợ bật tùy chọn `SHARED_GLOBAL` (`proxy sync` / `unsync`) cùng `proxy sleep-all` ngủ nhanh toàn bộ server đang hoạt động, và tự động chặn bọc thủ công các mục chứa biến chưa khai triển (`${VAR}`, `${env:VAR}`, `${input:...}`, `envFile`, `env_vars`) nhưng vẫn cho phép `keychain://...`.
- **Auto-Wrap Safe Mode + Review Queue + Tạm dừng 24h:** Bật riêng từng client (`auto_wrap != auto_share`), chỉ tự động wrap vào `LAZY_ONLY_NO_SHARE` khi thỏa mãn allowlist chặt (Mach-O độc lập + cờ an toàn + env Tier-1). Script, runner (`npx`/`uvx`), env tùy chỉnh và trường hợp mơ hồ đi qua **Review Queue** duyệt 1 chạm (`review list|approve|reject`) gắn `config_hmac`, `binary_sha256` và `approved_arg_hashes_json`, kèm chống vòng lặp tự ghi, circuit breaker và `auto-wrap-pause-24h` toàn cục hoặc từng client.
- **LaunchAgent Live `PATH` Snapshot & `spawn_clean`:** Quét `PATH` chuẩn macOS (kèm tùy chọn probe `<shell> -l -c` không tương tác) lưu vào `daemon_meta['user_path_snapshot']`, đồng bộ xuống LaunchAgent plist và đẩy trực tiếp tới `mcp-pulse-broker` qua `broker-ctl.sock`. Mọi tiến trình con đều khởi chạy qua `spawn_clean` có quét `FD_CLOEXEC`, ánh xạ FD đích và cô lập `setpgid(0, 0)`.
- **Định danh 3 tầng, Daemon Auto-Idle (`5..120` phút) & Nâng cấp SQLite v6 Nguyên tử:** Dùng khóa `hmac.key` quyền `0600` tách miền, chấm điểm tương quan tiến trình `0..100`, ân hạn `120s` sau khi thức dậy, và **SQLite v6** Online Backup 3 kết nối (`BEGIN IMMEDIATE` trên `Connection A`, đọc `Connection B`, sao lưu `O_EXCL` `0600` `.pre-v6.` trên `Connection C`, kiểm chứng fingerprint schema lịch sử, Canonical Logical-Content SHA-256, `foreign_key_check` và `integrity_check`).
- **Dev Ports Manager (`v2.4.0` + `v2.5.0`):**
  - **Khám phá TCP `LISTEN` 0 polling nền:** Dùng trực tiếp `libproc` (không spawn `lsof`; `0` lượt quét nền khi đóng tab `Ports`), bổ sung `cwd_snippet` làm sạch theo yêu cầu (`PROC_PIDVNODEPATHINFO`), **Copy URL** và **Copy PID**.
  - **Quy trình Dừng Cổng 2 Pha Gắn Quyền (`Capability-Bound`):** `ListDevPorts` (`snapshot_id` 60s gắn với caller) → `PrepareKillPort` (ảnh chụp rủi ro từng chủ sở hữu + `risk_digest` chuẩn hóa) → `KillPort` (idempotency replay-first bền vững trên SQLite v6 `idempotency_cache`, khóa reservation trước khi phát tín hiệu, `PreSignalBaseline` + kiểm tra lại bước 8b ngay trước `kill(2)`, hỗ trợ `SIGTERM → 3s → SIGKILL` hoặc `--immediate-kill`, và xác minh sau khi dừng).
  - **Mở Trình duyệt Từng Endpoint & Hộp thoại Xác nhận Đóng băng:** `PortUrlBuilder` chuẩn hóa `0.0.0.0 → http://127.0.0.1:<port>`, `:: → http://[::1]:<port>`, giữ nguyên IP loopback cụ thể (`127.0.0.2`, `::1`), ẩn nút mở trên IP LAN và khóa `KillConfirmationSheet` khi hết hạn cho tới khi bấm Đánh giá lại.
- **Trải nghiệm Power-User macOS & Song ngữ EN / VI 100% (`v2.5.0`):** Dashboard SwiftUI 5 tab (`MCPs`, `Apps`, `Profiles & Auto`, `Audit`, `Ports`) hỗ trợ phím tắt `⌘1–⌘5` đổi tab, `⌘,` Cài đặt, `⌘F` tìm kiếm, `⌘R` làm mới, `⌘S` lưu Cài đặt; 3 kiểu hiển thị Menu Bar (`Full` / `Compact` / `Icon Only` cho MacBook tai thỏ, `~0.0%` CPU khi rảnh); huy hiệu `Review Queue (N)` bấm được trên popover (đỏ khi có `tool_drift`); `ServerToolsSheet`; **Reveal Config in Finder**; **Sleep All Active**; `BadgeFlowLayout` native; và tách rõ nhóm Thao tác tức thì với Chính sách nháp trên tab Settings.

---

<!-- section:supported-clients -->
## Bảng hỗ trợ 13 AI Client

| Client | Đường dẫn Config toàn cục | Định dạng | Chiến lược Tắt | Bọc Lazy Proxy & Đồng bộ Remote |
|---|---|---|---|---|
| **Cursor** | `~/.cursor/mcp.json` | JSONC | `StashAndRemove` | Bọc Stdio + Đồng bộ Remote qua WAL |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` | JSONC | `StashAndRemove` | Bọc Stdio + Đồng bộ Remote qua WAL |
| **Claude Desktop** | `~/Library/Application Support/Claude/claude_desktop_config.json` | JSON | `StashAndRemove` | Chỉ bọc Stdio |
| **Claude Code** | `~/.claude.json` (+ đọc chỉ-xem `projects[...].mcpServers`) | JSON | `StashAndRemove` | Bọc Stdio (toàn cục) + Đồng bộ Remote qua WAL |
| **VS Code** | `~/Library/Application Support/Code/User/mcp.json` | JSONC | `StashAndRemove` (giữ `inputs`) | Bọc Stdio + Đồng bộ Remote qua WAL |
| **VS Code Insiders** | `~/Library/Application Support/Code - Insiders/User/mcp.json` | JSONC | `StashAndRemove` (giữ `inputs`) | Bọc Stdio + Đồng bộ Remote qua WAL |
| **Codex** | `~/.codex/config.toml` | TOML | `StashAndRemove` (`toml_edit`) | Bọc Stdio + Đồng bộ Remote qua WAL (`http_headers`) |
| **OpenCode** | `~/.config/opencode/opencode.jsonc` / `.json` | JSONC / JSON | `enabled: false` gốc (hỗ trợ cả `mcp.<name>` và `mcp.servers.<name>`) | Bọc Stdio (Array-form) + Đồng bộ Remote qua WAL (`type: "remote"`) |
| **Antigravity** | `~/.gemini/config/mcp_config.json` | JSON | `StashAndRemove` | Bọc Stdio + Đồng bộ Remote qua WAL (`serverUrl`) |
| **Gemini CLI** | `~/.gemini/settings.json` | JSON | `StashAndRemove` | Bọc Stdio + Đồng bộ Remote qua WAL (`httpUrl`/`url`) |
| **Cline** | `~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` | JSON | `disabled: true` gốc (`ToggleFlag`) | Bọc Stdio + Đồng bộ Remote qua WAL |
| **Roo Code** | `~/Library/Application Support/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json` | JSON | `disabled: true` gốc (`ToggleFlag`) | Bọc Stdio + Đồng bộ Remote qua WAL |
| **Hermes** | `~/.hermes/config.yaml` | YAML | Bật/tắt `enabled` tại chỗ | **`NO_WRAP_V2`** / **`NO_SYNC_V2`** (chỉ bật/tắt an toàn) |

> **Lưu ý:** Config cấp project (`.cursor/mcp.json`, `.mcp.json`, `.vscode/mcp.json`, `.codex/config.toml`, `.gemini/settings.json`, `.opencode/opencode.jsonc`, `.agents/mcp_config.json`, và `~/.claude.json -> projects[...].mcpServers`) chỉ hiển thị ở chế độ đọc, không bao giờ bị sửa đổi và không quét `$HOME`. Các mục chứa biến chưa khai triển (`${VAR}`, `${env:VAR}`, `${input:...}`, `envFile`, `env_vars`) được chặn bọc thủ công an toàn (riêng tham chiếu `keychain://...` luôn được cho phép).

---

<!-- section:comparison -->
## So sánh Trung thực với Các Công cụ Khác

| Công cụ | Trọng tâm chính | RAM macOS, `.app` & Dev Ports native | Quản lý Config 13 Client + WAL | Token Tax, Lọc Tool, Chống Rug-Pull & Keychain | UI Menu Bar & CLI gọn nhẹ |
|---|---|---|---|---|---|
| **MCP Pulse** | Trung tâm quản trị MCP, RAM & Dev Ports trên macOS | Có (`proc_pid_rusage`, bundle ID 16 cấp, `libproc` `TSI_S_LISTEN`) | Có (JSONC/TOML/YAML + `F_FULLFSYNC` WAL + Auto-Wrap Safe Mode + Đồng bộ Remote) | Có (`server/discover` 0 wake, lọc từng tool, ghim JCS chống rug-pull, FFI Keychain `Security.framework`) | Có (SwiftUI 5 tab + `⌘1–⌘5` + `status`/`list`/`ports --compact`) |
| **Moor** | Proxy/multiplexer MCP đa nền tảng | Không | Tập trung định tuyến proxy, không quản lý WAL đa IDE | Proxy multiplexing | Thiên về CLI/proxy |
| **lazy-mcp** | Tải lười tool/schema theo nhu cầu | Không | Tập trung tải lười tool MCP | Tải lười tool theo nhu cầu | Thiên về CLI/proxy |
| **mcp-gate** | MCP gateway, chính sách & proxy xác thực | Không | Luật gateway, không quản lý config IDE nội bộ | Chính sách gateway phía server | Thiên về gateway/server |

**Tóm lại:** Chọn `Moor`, `lazy-mcp`, hoặc `mcp-gate` nếu bạn cần giải pháp đa nền tảng hoặc gateway phía server. Chọn **MCP Pulse** nếu bạn lập trình trên macOS Apple Silicon với nhiều AI IDE/agent và dev server nội bộ cần kiểm soát tập trung RAM, thuế token ngữ cảnh, chống rug-pull offline, tiêm secret Keychain tùy chọn, cấu hình 13 client qua WAL và cổng mạng.

---

<!-- section:installation -->
## Cài đặt & Hướng dẫn Gatekeeper trên macOS 14+ / 15+

Bản dựng cộng đồng dùng **ad-hoc signing** (chưa công chứng Apple Developer ID). Bạn có 2 cách cài:

### Cách 1: Build từ mã nguồn (Khuyên dùng cho dev — Không vướng Gatekeeper)

Yêu cầu Xcode Command Line Tools (Swift 6.0+) và Rust (`cargo`).

```bash
git clone https://github.com/GonHunterNgh/MCP-pulse.git
cd MCP-pulse
./scripts/install-local.sh
open ~/Applications/MCPPulse.app
```

Binary tự biên dịch trên máy không bị gắn cờ `com.apple.quarantine`, nên Gatekeeper sẽ không chặn `MCPPulse.app` hay các LaunchAgent chạy nền.

### Cách 2: Tải gói `.zip` dựng sẵn (macOS 15+ Gatekeeper)

1. Tải `MCPPulse-v2.6.0-macos-arm64.zip` và `SHA256SUMS.txt` từ [GitHub Releases](https://github.com/GonHunterNgh/MCP-pulse/releases).
2. Kiểm tra checksum (**lưu ý trung thực:** `SHA256SUMS.txt` chỉ kiểm tra toàn vẹn tệp, **không** phải chữ ký mật mã hay Apple Notarization):
   ```bash
   shasum -a 256 -c SHA256SUMS.txt
   ```
3. Giải nén (`ditto -x -k MCPPulse-v2.6.0-macos-arm64.zip .` hoặc nhấp đúp trong Finder) rồi kéo `MCPPulse.app` vào `/Applications` (hoặc `~/Applications`). **Không** chạy trực tiếp từ `~/Downloads` vì macOS App Translocation đẩy app vào đường dẫn ngẫu nhiên chỉ-đọc khiến `HelperInstaller` từ chối cài đặt.
4. **TRƯỚC KHI mở lần đầu**, gỡ cờ quarantine trong Terminal:
   ```bash
   xattr -dr com.apple.quarantine /Applications/MCPPulse.app
   ```
5. Mở `/Applications/MCPPulse.app` và cài đặt/khởi chạy Background Helper.

> **Vì sao bắt buộc chạy `xattr` trên macOS 15+:** Ngay cả khi bạn bấm *System Settings → Privacy & Security → Open Anyway* cho file `.app`, các **LaunchAgent chạy nền** (`mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`) **không** có hộp thoại "Open Anyway" nên sẽ bị hệ điều hành kết thúc ngay (`SIGKILL` / mã thoát `137`) nếu còn cờ quarantine.
>
> **Tuyệt đối không** dùng `sudo spctl --master-disable` hay chạy MCP Pulse với `sudo`.

---

<!-- section:cli-reference -->
## Tham chiếu nhanh CLI (18 Lệnh Cấp cao)

Mọi lệnh CLI giao tiếp với `mcp-pulsed` qua Unix domain socket (trừ `daemon install|uninstall|start|stop|status|resolve-quarantine`, các lệnh cục bộ `keychain set|list|delete`, và stdio stub `proxy` không Tokio) và trả về đầu ra JSON/compact không chứa secret.

### Theo dõi, Token Tax, Dọn dẹp & Dev Ports

```bash
mcp-pulse status --compact                   # Tóm tắt RAM, MCP & Token Tax (`tok_total`, `tok_grade`; hỗ trợ --json)
mcp-pulse list --compact --sort tokens       # Sắp xếp MCP theo `tokens`, `mb`, hoặc `calls` (--fields, --since-seq, --limit)
mcp-pulse apps --compact --limit 10          # Nhóm RAM theo từng .app người dùng (--include-system)
mcp-pulse snapshot                           # Toàn bộ snapshot JSON từ daemon

# Dev Ports Manager (theo yêu cầu, 0 polling nền)
mcp-pulse ports --compact                    # Cổng TCP dev/đáng chú ý đang LISTEN (--all, --refresh, --json, --strict)
mcp-pulse kill-port 3000                     # Mặc định dry-run xem trước (in --owner & --expect-risk)
mcp-pulse kill-port 3000 \
  --owner 42100:987654321 \
  --expect-risk a1b2c3d4e5f60718 \
  --idempotency-key <uuid> \
  --yes                                      # Chạy SIGTERM -> 3s -> SIGKILL (--immediate-kill bỏ qua SIGTERM)

# Dọn tiến trình MCP & mồ côi
mcp-pulse kill <pid> --start <abstime> --dry-run
mcp-pulse clean --orphans --plan             # Tạo kế hoạch dry-run (--plan-hash; có alias --dry-run)
mcp-pulse clean --orphans --apply --plan-hash <HASH>
```

#### Cờ & Mã thoát của `mcp-pulse kill-port`

- `mcp-pulse kill-port <port> [--owner <pid>:<start_abstime> ...] [--expect-risk <digest>] [--idempotency-key <key>] [--yes] [--dry-run] [--immediate-kill] [--json]`
- Khi không truyền `--yes`, `kill-port` luôn chạy ở chế độ xem trước (dry-run). Truyền đồng thời `--dry-run` và `--yes`, hoặc truyền `--yes` mà thiếu `--owner <pid>:<start_abstime>`, sẽ báo lỗi kiểm tra đầu vào ngay lập tức.
- Nếu bỏ qua `--idempotency-key` khi dùng `--yes`, `mcp-pulse` tự sinh UUIDv4 và in `idempotency_key=<uuid>` ra `stderr` **trước** khi gửi RPC (kể cả khi bật `--json`) để bạn retry an toàn sau khi tiến trình gốc đã thoát.

| Mã thoát | Ý nghĩa |
|---|---|
| `0` | `FreedObserved` với `SameUidComplete` và không có `persistence_warning`, hoặc dry-run hợp lệ trên mục không bảo vệ (`ports` bình thường). |
| `2` | `PortProtected` (mục được bảo vệ, dry-run trên mục bảo vệ, hoặc `IdentityOrRegistryUnknown` fail-closed). |
| `3` | Lỗi tham số CLI, `PortNotFound`, `PortMultiOwner` (nhiều chủ sở hữu mà thiếu `--owner`), `PortSnapshotStale`, `PortOwnerChanged` (hoặc lệch `--expect-risk`), `PortPartialScan` (`CollateralUnknown` từ CLI), `PortRateLimited`. |
| `4` | `ERR_IDEMPOTENCY_CONFLICT`, `ERR_IDEMPOTENCY_RECONCILE_REQUIRED`, `ERR_TX_RECONCILE_REQUIRED`, `ERR_TX_IN_PROGRESS`, hoặc có `persistence_warning` sau tín hiệu. |
| `5` | Kết quả sau tín hiệu chưa giải phóng được cổng (`StillListeningSameOwner`, `InheritedSocketOwner`, `PartiallyFreed`, `NewOwnerListening`, `UnverifiedPartial`), hoặc `ports --strict` gặp `SameUidPartial`. |
| `6` | `PortBusyRetryable` (bận DB/worker quét tạm thời trước khi gửi tín hiệu; có thể thử lại an toàn bằng đúng `--idempotency-key` đó). |

### Quản trị Tool, Keychain, Config 13 Client, Lazy Proxy, Review & Daemon

```bash
# Lọc Allowlist/Denylist Từng Tool & Ghim Chống Rug-Pull (v2.5.0)
mcp-pulse tools list <server_id> --compact   # Danh sách tool trong cache, Token Tax, số lượt gọi 24h, mode, cờ độc hại (--json)
mcp-pulse tools disable <server_id> write_file delete_file
mcp-pulse tools enable <server_id> write_file
mcp-pulse tools mode <server_id> allowlist   # Chuyển đổi giữa `denylist` và `allowlist`
mcp-pulse tools reset <server_id>            # Khôi phục bộ lọc tool về mặc định
mcp-pulse tools strict-block <server_id> --enabled true

# Tiêm Secret từ macOS Keychain Tùy chọn (v2.5.0 — FFI cục bộ, CẤM truyền secret qua tham số vị trí)
printf '%s' "$TOKEN" | mcp-pulse keychain set github_token --stdin
mcp-pulse keychain set github_token --env GITHUB_TOKEN
mcp-pulse keychain list                      # Chỉ liệt kê tên tài khoản (0 dữ liệu secret; --service, --json)
mcp-pulse keychain delete github_token --yes
mcp-pulse keychain bind gemini_cli github GITHUB_TOKEN keychain://github_token --dry-run   # Bọc bằng `mcp-pulse proxy wrap` TRƯỚC (chỉ broker giải mã keychain:// lúc spawn)

# Điều khiển Config 13 Client qua WAL & Thăm dò Remote Theo Yêu cầu
mcp-pulse mcp list
mcp-pulse mcp disable cursor context7 --dry-run
mcp-pulse mcp enable gemini_cli github --dry-run
mcp-pulse mcp probe cursor linear --json     # Thăm dò transport & OAuth RFC 9728 cho Remote MCP
mcp-pulse mcp dismiss-restart cursor

# Lazy Proxy, Đồng bộ Đa Client & Thống kê Gọi Tool Chỉ Metadata
mcp-pulse proxy list                         # Trạng thái Shared Pool & khóa (alias: `proxy status`)
mcp-pulse proxy stats --compact              # Thống kê gọi tool 24h chỉ metadata (--server <id>, --limit <n>)
mcp-pulse proxy wrap cursor context7 --dry-run
mcp-pulse proxy wrap-all --targets claude-desktop,cursor --dry-run
mcp-pulse proxy sync cursor context7 --to antigravity,gemini_cli,opencode_jsonc --dry-run
mcp-pulse proxy unsync cursor__context7 antigravity context7 --dry-run
mcp-pulse proxy unwrap cursor context7 --cascade-links --dry-run
mcp-pulse proxy break-lock cursor__context7
mcp-pulse proxy wake <server_id>             # Ngoài ra còn: sleep, refresh
mcp-pulse proxy sleep-all                    # Cho ngủ ngay mọi instance wrapped đang rảnh
mcp-pulse proxy re-resolve cursor context7   # Cập nhật lại hash sau khi nâng cấp binary/runtime
mcp-pulse proxy auto-sleep cursor context7 --eligible true
mcp-pulse unwrap --all --dry-run

# Hàng đợi Review (Auto-Wrap & Tool Drift), Chính sách, Profile, Audit & Daemon
mcp-pulse review list
mcp-pulse review approve <instance_key> --expected-hmac <hmac>
mcp-pulse review reject <instance_key> --expected-hmac <hmac>

mcp-pulse config auto-reap --auto-clean-orphans true --auto-idle-enabled false --idle-minutes 30 --protected-apps Cursor,Claude
mcp-pulse config opencode-sleep --enabled true --idle-minutes 15 --dry-run
mcp-pulse config lazy-proxy --idle-minutes 10
mcp-pulse config auto-wrap --client cursor --enabled true
mcp-pulse config auto-wrap-pause-24h --client cursor

mcp-pulse profile list
mcp-pulse profile save "my-setup" --description "Daily stack"
mcp-pulse profile apply memory_saver --dry-run
mcp-pulse profile delete "my-setup"

mcp-pulse audit list --limit 20
mcp-pulse audit undo <tx_id> --expected-sha256 <sha256> --dry-run

mcp-pulse daemon status                      # Ngoài ra còn: install, uninstall, start, stop, handshake
mcp-pulse daemon refresh-path --probe-shell
mcp-pulse daemon reconcile-idempotency <key>
mcp-pulse daemon resolve-quarantine --confirm
mcp-pulse daemon job-status <job_uuid>
```

---

<!-- section:safety-model -->
## Mô hình An toàn & Đe dọa

Xem chi tiết hai chế độ ký và toàn bộ bất biến bảo mật tại [SECURITY.md](SECURITY.md):

- **`adhoc-oss` so với `release-codesign`:** Bản cộng đồng/tự build dùng ad-hoc signing và vận hành theo mô hình **công cụ cục bộ cùng UID** (`same-UID trust`: bảo vệ theo chiều sâu và chống ghi nhầm, không phải ranh giới mật mã trước tiến trình độc hại chạy cùng UID). Bật `--features release-codesign` sẽ khóa Team ID lúc biên dịch, ép `strict_peer_auth = true`, tự kiểm tra chữ ký khi khởi động và qua cổng hậu kiểm `spctl` + hardened runtime.
- **Bất biến Zero-Secret cho Keychain & Lịch sử Gọi Tool (`v2.5.0`):** `keychain set|list|delete` chạy trực tiếp trong CLI với `Security.framework` (không gửi qua IPC, không nhận secret theo tham số vị trí); `mcp-pulse-broker` chỉ giải mã `keychain://...` lúc spawn upstream với `kSecUseAuthenticationUIFail`, lọc khỏi stderr và xóa bộ nhớ tạm. Bảng `tool_call_activity` chỉ lưu metadata (0 tham số, 0 chuỗi lỗi, 0 nội dung phản hồi).
- **Bảo vệ 3 tầng theo định danh cho Dev Ports (Tính lại tại thời điểm Kill):**
  1. **`AbsoluteHardDeny` (Cấm tuyệt đối ở cả CLI và UI):** `pid <= 1`, `uid != geteuid()` (kể cả `uid == 0`/root), `/System/*`, `/usr/libexec/*`, tự bảo vệ (`mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`, `MCPPulse.app`), tiến trình cha/con của daemon/broker/client kết nối, các MCP server đang được quản lý cùng tiến trình con, và `IdentityOrRegistryUnknown` fail-closed (registry lỗi/cũ, cây cha lỗi/vòng lặp, không đọc được định danh file thực thi — **không caller nào được vượt qua**).
  2. **`ProtectedOverrideableByUi` (CLI luôn từ chối với `ERR_PORT_PROTECTED`; UI bắt buộc `ConfirmNonce` dùng một lần + thông báo hậu quả cụ thể):** Các AI host được bảo vệ, IDE/language server, trình duyệt (`Chrome`, `Edge`, `Safari`, `Firefox`, `Arc`, `Brave` — gồm cả cổng debug `:9222`), container/VM (`Docker Desktop`, `OrbStack`, `Colima`), cơ sở dữ liệu (`postgres`, `mysqld`, `mariadbd`, `mongod`, `redis-server`, `valkey-server`...), terminal/shell, dịch vụ `ConfirmedSupervisor` (`launchd`/Homebrew), và cổng hệ thống `< 1024` (đánh giá trên cả cổng mục tiêu lẫn toàn bộ cổng hệ lụy không cắt xén).
  3. **`Unprotected`:** Runtime dev của người dùng (`node`, `bun`, `deno`, `python`, `ruby`, `java`, `go`, `php`...) không thuộc hai tầng trên và có `protection_completeness == Complete`.
- **Đảm bảo Zero-Secret DTO:** `mcp-pulse`, `mcp-pulsed` và `mcp-pulse-broker` không bao giờ phát `argv`, `env`, `cwd` đầy đủ, đường dẫn script LaunchAgent hay token/nonce thô qua IPC, CLI `--json`/`--compact`, `server_manifests`, `idempotency_cache`, `tool_call_activity`, hoặc `audit-*.jsonl`. `runtime_hint` chỉ dùng enum danh sách tĩnh đóng kín.
- **Phạm vi hiển thị `same_uid_processes`:** Dev Ports chỉ thăm dò các tiến trình chạy dưới `uid == geteuid()`; tiến trình `root` hoặc UID khác bị bỏ qua hoàn toàn và được đếm vào `other_uid_pids_skipped`.
- **Công bố trung thực giới hạn TOCTOU `pidfd` trên macOS:** Khác với `pidfd_send_signal` trên Linux, macOS không có syscall `kill(2)` nguyên tử theo file descriptor. Vẫn tồn tại một cửa sổ TOCTOU cỡ micro-giây giữa bước tái xác thực `(pid, start_abstime, exe_dev, exe_ino)` + socket cuối cùng và lệnh `kill(2)` (được thu hẹp tối đa ngay trước khi phát tín hiệu, không tuyên bố bằng 0).

---

<!-- section:architecture -->
## Tổng quan Kiến trúc

- `crates/ipc`: Framing nhị phân có tiền tố độ dài v1 (`pulse.sock`, giao thức IPC `2.5` thương lượng tương thích ngược `2.3 / 2.4 ↔ 2.5`) và Chunked Binary Framing v2 (`broker.sock`, `broker-ctl.sock`, RAII `BytePermit` 256 MiB).
- `crates/core`: Thu thập thông số macOS (`proc_pid_rusage`, `host_statistics64`, `PROC_PIDLISTFDS`, `PROC_PIDFDSOCKETINFO`, `PROC_PIDVNODEPATHINFO`, `KERN_PROCARGS2`, `LOCAL_PEERTOKEN`), FFI Keychain `Security.framework` (`macos/keychain.rs`), bộ tính Context Token Tax (`model/token_tax.rs`), ghim tool chuẩn JCS & 4 luật phát hiện prompt-injection offline (`model/tool_guard.rs`), nhận diện `.app` Bundle ID 16 cấp, phân loại Remote MCP, adapter 13 client không mất dữ liệu, WAL 2 pha `F_FULLFSYNC`, **SQLite v6** Online Backup 3 kết nối + CAS `idempotency_cache`, `spawn_clean`, chính sách cổng Dev Ports, và `OpenCodeSleepGuard`.
- `crates/broker` (`mcp-pulse-broker`): Data Plane cô lập lỗi phục vụ `server_manifests` `0600` xác thực HMAC (gồm `server/discover` MCP `2026-07-28` 0 wake và `_meta`), thực thi cô lập `LAZY_ONLY_NO_SHARE` / `SHARED_GLOBAL`, lọc allowlist/denylist từng tool & chặn chặt rug-pull, giải mã `keychain://` lúc spawn + lọc stderr, gom lô thống kê gọi tool chỉ metadata, cập nhật `PATH` trực tiếp và đồng bộ grace sau thức dậy.
- `crates/daemon` (`mcp-pulsed`): Control Plane single-writer (`state.db` SQLite v6 với 0 fsync khi rảnh), trình giám sát LaunchAgent, bộ thăm dò Remote RFC 9728 theo yêu cầu (`remote_probe.rs`), bộ điều phối quét/dừng Dev Ports có giới hạn tải, bộ dọn tiến trình mồ côi theo epoch, và trình theo dõi kill-switch `250 ms`.
- `crates/cli` (`mcp-pulse`): CLI 18 lệnh qua socket (`status`, `list`, `ports`, `kill-port`, `tools`, `mcp probe`, `proxy stats|sleep-all`...), lệnh Keychain FFI cục bộ (`keychain set|list|delete`), và stdio stub `mcp-pulse proxy` không Tokio (`std::thread` + `libc::poll`).
- `apps/macos-ui` (`MCPPulse.app`): Ứng dụng Swift 6 / SwiftUI native gồm Menu Bar (`Full` / `Compact` / `Icon Only`) và Dashboard 5 tab (`MCPs`, `Apps`, `Profiles & Auto`, `Audit`, `Ports`) hỗ trợ `⌘1–⌘5`/`⌘,`/`⌘F`/`⌘R`/`⌘S`, `ServerToolsSheet`, `BadgeFlowLayout`, `PortUrlBuilder`, `HelperInstaller` nguyên tử và `L10n` EN/VI tức thì.

---

<!-- section:troubleshooting-faq -->
## Xử lý Sự cố & Hỏi đáp (FAQ)

- **Keychain báo `ERR_KEYCHAIN_LOCKED` hoặc `errSecInteractionNotAllowed`:** `mcp-pulse-broker` gọi `SecItemCopyMatching` với cờ `kSecUseAuthenticationUIFail` để LaunchAgent chạy nền báo lỗi nhanh thay vì treo ở hộp thoại ẩn. Hãy mở khóa login Keychain (hoặc cấp quyền cho binary đã ký trong Keychain Access) rồi gọi lại `tools/call`; lệnh `unwrap` luôn giữ nguyên các mục Keychain.
- **Lệnh gọi tool trả về `ERR_TOOL_DISABLED` hoặc `ERR_TOOL_DRIFT_BLOCKED`:** Tool đang bị tắt qua `mcp-pulse tools disable` / chế độ `allowlist` (kiểm tra bằng `mcp-pulse tools list <server_id>` hoặc đặt lại bằng `mcp-pulse tools reset <server_id>`), hoặc server upstream vừa thay đổi schema tool khi bật `strict-block` — hãy xem chi tiết diff trong Review Queue của `MCPPulse.app` hoặc `mcp-pulse review list` trước khi duyệt.
- **Socket `TIME_WAIT` khác gì với cổng đang `LISTEN`?** `mcp-pulse ports` chỉ quét các socket TCP trạng thái `LISTEN` (`TSI_S_LISTEN`). Sau khi dừng server, các kết nối khách `TIME_WAIT` còn sót có thể hiện tạm thời trong `lsof`/`netstat`; nhân macOS sẽ tự thu hồi và `kill-port` không can thiệp vào socket `ESTABLISHED` hay `TIME_WAIT`.
- **Tiến trình tự khởi động lại ngay sau khi kill (`Respawned` / `NewOwnerListening`):** Nếu tiến trình được quản lý bởi `launchd` (`KeepAlive`), `nodemon`, `vite --watch`, Docker hay Homebrew service, `kill-port` báo `NewOwnerListening` (mã thoát `5`) và cờ `respawn_suspected` sau 1 vòng kiểm tra chứ không lặp vô hạn. Hãy dừng từ supervisor gốc bằng `launchctl bootout`, `brew services stop`, hoặc `docker stop`.
- **CLI từ chối mục được bảo vệ (`ERR_PORT_PROTECTED`, mã thoát `2`):** CLI không được phép dừng các mục `AbsoluteHardDeny`, `IdentityOrRegistryUnknown`, hoặc `ProtectedOverrideableByUi` (như Chrome `:9222`, Docker, database, IDE, AI host). Với nhóm `ProtectedOverrideableByUi`, hãy mở tab **Ports** trong `MCPPulse.app` để xác nhận rủi ro và dùng `ConfirmNonce` một lần.
- **Giới hạn `Same-UID` / quét chưa đủ (`SameUidPartial`, `CollateralUnknown`, `UnverifiedPartial`):** Cổng do `root` (`uid == 0`) hoặc người dùng khác nắm giữ nằm ngoài phạm vi điều khiển userland (`other_uid_pids_skipped`). Nếu tiến trình cùng UID trả `EPERM`, vượt `4096` FD, tổng listener vượt `1024`, hoặc quá `2000 ms`, độ đầy đủ sẽ hạ xuống `SameUidPartial` (CLI thoát mã `3` trước tín hiệu hoặc `5` với `ports --strict` / `UnverifiedPartial` sau tín hiệu).
- **macOS 15+ Gatekeeper giết tiến trình (`SIGKILL`, mã thoát `137`):** Các helper dựng sẵn trong `.zip` (`mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse`) vẫn giữ cờ quarantine nếu bạn mở app trước khi gỡ thuộc tính mở rộng. Hãy chạy `xattr -dr com.apple.quarantine /Applications/MCPPulse.app` hoặc tự build qua `./scripts/install-local.sh` (tuyệt đối không dùng `sudo spctl --master-disable`).

---

<!-- section:kill-switch-uninstall -->
## Kill-Switch & Gỡ cài đặt sạch

### Kill-Switch khẩn cấp toàn cục

Để lập tức hoàn nguyên mọi MCP server đã bọc về lệnh chạy trực tiếp ban đầu:

```bash
touch ~/.config/mcp-pulse/disable-v2
# hoặc gọi trực tiếp qua CLI:
mcp-pulse unwrap --all
```

`mcp-pulsed` kiểm tra `~/.config/mcp-pulse/disable-v2` mỗi **250 ms** (và kiểm tra đồng bộ tại điểm giao dịch wrap/sync) để gỡ toàn bộ wrapper an toàn. Xóa tệp `disable-v2` trước khi bật lại tính năng bọc theo nhu cầu.

### Gỡ cài đặt hoàn toàn

- **Qua UI (Khuyên dùng):** Mở **Settings → Uninstall Background Helper**. MCP Pulse bắt buộc chạy `unwrap --all` thành công **trước** khi dừng daemon hay xóa file thực thi — nếu bất kỳ config client nào phục hồi thất bại, quá trình gỡ sẽ dừng lại để IDE không giữ cấu hình `mcp-pulse proxy` bị treo.
- **Qua CLI:**
  ```bash
  mcp-pulse unwrap --all
  mcp-pulse daemon uninstall
  # Tùy chọn (CHỈ khi muốn xóa sạch toàn bộ — chạy TRƯỚC khi xóa ~/.local/bin/mcp-pulse):
  # mcp-pulse keychain list
  # mcp-pulse keychain delete <name> --yes
  rm -f ~/.local/bin/mcp-pulse ~/.local/bin/mcp-pulsed ~/.local/bin/mcp-pulse-broker
  rm -rf /Applications/MCPPulse.app ~/Applications/MCPPulse.app
  ```
  Thư mục backup `~/.local/share/mcp-pulse/backups/` và các mục macOS Keychain tùy chọn dưới `dev.mcppulse.secrets` được giữ lại mặc định để đảm bảo an toàn. Nếu muốn xóa sạch hoàn toàn, hãy liệt kê và xóa các mục Keychain mong muốn (`mcp-pulse keychain list`, sau đó `mcp-pulse keychain delete <name> --yes`) **trước** khi xóa `~/.local/bin/mcp-pulse`, rồi xóa tay `~/.config/mcp-pulse` và `~/.local/share/mcp-pulse`.
