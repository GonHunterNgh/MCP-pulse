# MCP Pulse (Tiếng Việt)

[English (README.md)](README.md) · [Chính sách Bảo mật](SECURITY.md) · [Đóng góp](CONTRIBUTING.md) · [Giấy phép MIT](LICENSE)

**Trung tâm kiểm soát RAM & MCP native cho macOS (Apple Silicon)**, gồm daemon **Rust** single-writer (`mcp-pulsed`), broker cô lập dữ liệu (`mcp-pulse-broker`), CLI & stdio stub không Tokio (`mcp-pulse`), và ứng dụng Menu Bar + Dashboard **SwiftUI** (`MCPPulse.app`).

---

## Tính năng cốt lõi (v2.3.0)

- **0 MB RAM khi MCP rảnh (Start on Demand):** `mcp-pulse-broker` + `mcp-pulse proxy` trả `initialize` và `tools/list` trong `<50 ms` từ cache `0600` (`Tools: N (cached)`), chỉ bật server thật khi có `tools/call` đầu tiên và tự cho ngủ lại sau 10 phút rảnh (kiểm tra 4 tín hiệu) mà không làm đứt kết nối với IDE.
- **Nhận diện đúng Host cha tới 16 cấp `.app` Bundle ID:** Đọc `CFBundleIdentifier` từ `Info.plist` bao ngoài để phân biệt chuẩn tiến trình thuộc `Cursor`, `Windsurf`, `OpenCode`, `Antigravity`, `Claude`, `Codex`, `VS Code`... kèm gom nhóm trùng lặp 2 tầng và gắn cờ workspace đã xóa (`stale_cwd`).
- **Hỗ trợ 9 AI Client an toàn (WAL 2 pha + `F_FULLFSYNC`):** Bảo toàn comment/formatting khi sửa config, tự động phát hiện và loại trừ **Remote MCP** (`sse`, `http`, `streamable-http`, `ws`) khỏi wrap/auto-reap.
- **Trải nghiệm Day-1 thân thiện (EN mặc định / VI chuyển tức thì):** Cài đặt ngôn ngữ dễ hiểu, nút **Dùng cấu hình khuyến nghị** kèm bảng diff `cũ → mới` trước khi lưu, banner nhắc khởi động lại từng app sau khi wrap, hướng dẫn 3 bước lần đầu, và màn hình chặn rõ ràng khi Helper chưa chạy.
- **100% Local, 0 Telemetry, 0 Đọc/Log Secret:** Không gửi dữ liệu ra ngoài. Giá trị `env`/`headers` nhạy cảm không bao giờ đi qua IPC, `--compact` CLI, `manifest_cache`, hay file log.

---

## Bảng hỗ trợ 9 AI Client

| Client | Đường dẫn Config toàn cục | Định dạng | Chiến lược Tắt | Bọc Lazy Proxy |
|---|---|---|---|---|
| **Cursor** | `~/.cursor/mcp.json` | JSONC | `StashAndRemove` | Chỉ Stdio (`Remote` loại trừ) |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` | JSONC | `StashAndRemove` | Chỉ Stdio (`Remote` loại trừ) |
| **Claude Desktop** | `~/Library/Application Support/Claude/claude_desktop_config.json` | JSON | `StashAndRemove` | Chỉ Stdio |
| **Claude Code** | `~/.claude.json` | JSON | `StashAndRemove` | Chỉ Stdio |
| **VS Code** | `~/Library/Application Support/Code/User/mcp.json` | JSON | `StashAndRemove` (giữ `inputs`) | Chỉ Stdio |
| **Codex** | `~/.codex/config.toml` | TOML | `StashAndRemove` (`toml_edit`) | Chỉ Stdio |
| **OpenCode** | `~/.config/opencode/opencode.jsonc` / `.json` | JSONC / JSON | `enabled: false` gốc | Chỉ Stdio (Array-form) |
| **Antigravity** | `~/.gemini/config/mcp_config.json` | JSON | `StashAndRemove` | Chỉ Stdio |
| **Hermes** | `~/.hermes/config.yaml` | YAML | Bật/tắt `enabled` tại chỗ | **`NO_WRAP_V2`** (chỉ bật/tắt an toàn) |

---

## So sánh trung thực với các công cụ khác

- **`Moor` / `lazy-mcp`:** Tập trung vào proxy/lazy-loading cross-platform ở tầng MCP protocol, không theo dõi RAM macOS theo `.app` bundle hay quản lý file config của 9 IDE/agent nội bộ qua WAL.
- **`mcp-gate`:** Tập trung làm gateway kiểm soát chính sách/xác thực truy cập MCP, không phải trình quản lý RAM và cấu hình máy trạm macOS.
- **MCP Pulse:** Thiết kế riêng cho macOS Apple Silicon để vừa giám sát RAM tiến trình thật (`proc_pid_rusage`), dọn tiến trình mồ côi an toàn theo denylist, vừa bọc/gỡ Lazy Proxy có thể hoàn tác trên 9 client cục bộ.

---

## Cài đặt & Hướng dẫn Gatekeeper trên macOS 15+

Bản dựng cộng đồng dùng **ad-hoc signing** (chưa công chứng Apple Developer ID). Có 2 cách cài:

### Cách 1: Build từ mã nguồn (Khuyên dùng cho dev — Không vướng Gatekeeper)
Yêu cầu Xcode Command Line Tools (Swift 6.0+) và Rust (`cargo`):

```bash
git clone https://github.com/GonHunterNgh/MCP-pulse.git
cd MCP-pulse
./scripts/install-local.sh
open ~/Applications/MCPPulse.app
```

### Cách 2: Tải gói `.zip` dựng sẵn (macOS 15+ Gatekeeper)
1. Tải `MCPPulse-v2.3.0-macos-arm64.zip` và `SHA256SUMS.txt` từ mục [GitHub Releases](https://github.com/GonHunterNgh/MCP-pulse/releases).
2. Kiểm tra checksum (**lưu ý trung thực:** `SHA256SUMS.txt` chỉ là mã kiểm tra toàn vẹn file, **không** phải chữ ký mật mã hay Apple Notarization):
   ```bash
   shasum -a 256 -c SHA256SUMS.txt
   ```
3. Giải nén (nhấp đúp trong Finder hoặc chạy `ditto -x -k MCPPulse-v2.3.0-macos-arm64.zip .`) và kéo `MCPPulse.app` vào `/Applications` (hoặc `~/Applications`) — **không** mở trực tiếp từ `~/Downloads` để tránh macOS App Translocation.
4. **TRƯỚC KHI mở lần đầu**, xóa cờ quarantine bằng Terminal:
   ```bash
   xattr -dr com.apple.quarantine /Applications/MCPPulse.app
   ```
   *(Trên macOS 15+, các LaunchAgent chạy nền như `mcp-pulsed`, `mcp-pulse-broker`, `mcp-pulse` **không** có hộp thoại "Open Anyway" trong System Settings; nếu còn quarantine chúng sẽ bị hệ điều hành kill ngay với mã `137`.)*
5. Mở `/Applications/MCPPulse.app` và bấm cài Background Helper.

> **Tuyệt đối không** dùng `sudo spctl --master-disable` hay chạy MCP Pulse bằng `sudo`.

---

## Kill-Switch & Gỡ cài đặt sạch

- **Kill-Switch khẩn cấp (gỡ mọi proxy về chạy trực tiếp):**
  ```bash
  touch ~/.config/mcp-pulse/disable-v2
  # hoặc chạy trực tiếp:
  mcp-pulse unwrap --all
  ```
  `mcp-pulsed` kiểm tra file `disable-v2` mỗi **250 ms** và gỡ toàn bộ wrapper ngay lập tức.
- **Gỡ cài đặt hoàn toàn:**
  - Qua UI (**khuyên dùng**): **Settings → Uninstall Background Helper** (luôn chạy `unwrap --all` bắt buộc trước; nếu có server lỗi unwrap sẽ dừng lại để không làm hỏng config IDE).
  - Qua CLI:
    ```bash
    mcp-pulse unwrap --all
    mcp-pulse daemon uninstall
    rm -f ~/.local/bin/mcp-pulse ~/.local/bin/mcp-pulsed ~/.local/bin/mcp-pulse-broker
    rm -rf /Applications/MCPPulse.app ~/Applications/MCPPulse.app
    ```
  - Thư mục backup `~/.local/share/mcp-pulse/backups/` được giữ lại để an toàn; có thể xóa tay `~/.config/mcp-pulse` và `~/.local/share/mcp-pulse` nếu muốn xóa sạch toàn bộ.
