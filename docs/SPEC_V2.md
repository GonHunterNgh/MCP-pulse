# MCP Pulse v2.0 Upgrade — Design Specification

- **Trạng thái:** Đạt **`UNANIMOUS_CONSENSUS`** sau 3 vòng Dual-Brain Debate (Antigravity ↔ Muse AI) — Chờ User duyệt Gate #1.
- **Nền tảng kế thừa:** Xây nối tiếp trực tiếp trên **MCP Pulse v1.0** tại `$REPO` (nhánh `develop`, 76/76 tests PASS, daemon ~12 MB + SwiftUI ~18 MB).
- **Triết lý v2.0:** *"Không làm AI Host nặng hơn — làm MCP lười thực sự (0 MB khi không ai gọi, đánh thức tức thì khi cần, tự ngủ sau X phút rảnh), và chỉ dùng chung những gì vượt qua đủ 6 bài kiểm tra an toàn."*

---

## 1. Bốn Trụ Cột Nâng Cấp v2.0

1. **Sửa tận gốc Host Attribution & Trùng lặp 2 tầng (v1 → v2):**
   - Quy thuộc mỗi MCP đang chạy về **đúng tiến trình Host cha thực tế** (`OpenCode`, `Antigravity`, `Hermes`, `Claude`, `Codex`, `Unknown`) bằng duyệt ngược cây `ppid` / `observed_lineage` — chấm dứt lỗi gán nhầm MCP của OpenCode sang Antigravity.
   - **Fingerprint 2 tầng:** `logical_fingerprint` (gom nhóm như `codegraph ×8 — 486 MB`, `claude-mem ×11 — 379 MB`, `muse ×8 — 377 MB`) + `instance_fingerprint` (phân biệt từng `cwd`/profile + gắn cờ **`stale_cwd`** cho workspace đã đóng/không tồn tại).
2. **Tự Ngủ Thông Minh cho `opencode-cli serve` (~1.7 GB giải phóng tự động):**
   - Chỉ kích hoạt khi đủ **5 điều kiện an toàn** + **2 lần xác minh cách nhau 60s** + bảo vệ tuyệt đối `opencode_bridge.py` & terminal CLI (`ctty`/shell parent) + mặc định **Dry-Run** khi mới bật.
3. **On-Demand Lazy MCP Proxy & Multiplexer (`mcp-pulse-broker` + `mcp-pulse proxy`):**
   - Tách **Data Plane (`mcp-pulse-broker`, ~8–12 MB)** khỏi **Control Plane (`mcp-pulsed`, ~12 MB)** để crash/block JSON-RPC không bao giờ ảnh hưởng WAL/telemetry.
   - IDE/AI Host khởi động gọi `initialize` + `tools/list` được trả `< 50ms` từ **Manifest Cache** — **0 MB RAM cho Node/Python khi chưa ai gọi tool!**
   - Đúng lúc có `tools/call` thật: broker đánh thức MCP thật trong nền; sau **10 phút rảnh (4 tín hiệu)** tự tắt MCP thật về 0 MB trong khi stub `stdio` vẫn sống (AI Host không bao giờ lỗi hay respawn vòng lặp!).
   - Mặc định **KHÔNG Share** (`ISOLATE_PER_CWD` / `LAZY_ONLY_NO_SHARE`); chỉ mở `SHARED_GLOBAL` khi vượt qua **6 bài test an toàn** (Stateless, No-Cwd, No-Profile, Roots/Sampling-safe, No-SideEffect, Same-Secret/Auth-Scope).
4. **Wrap / Unwrap Phẫu Thuật An Toàn (6/7 Client) + Kill-Switch Toàn Cục:**
   - Bọc/gỡ từng server độc lập qua v1 **2-Phase WAL + `F_FULLFSYNC` + CAS** (không làm mất MCP user mới cài sau ngày wrap, không bao giờ lộ secret vào file config đã wrap).
   - **Hermes (`config.yaml`):** Trung thực đánh dấu **`NO_WRAP_V2`** (giữ nguyên bật/tắt 1 dòng an toàn của v1 vì Rust chưa có YAML CST lossless bảo toàn anchor/comment).
   - **Kill-switch tức thì:** Tạo `~/.config/mcp-pulse/disable-v2` hoặc bấm tắt trong Dashboard → tự unwrap toàn bộ về v1 trong `< 30s`.

---

## 2. Kiến Trúc Tách Control Plane & Data Plane

```mermaid
flowchart TB
    subgraph Hosts["AI Clients (Antigravity / OpenCode / Claude / VS Code / Codex)"]
        S1["mcp-pulse proxy<br/>Zero-Tokio std::thread + poll<br/>Reads manifest_cache (0600)"]
        S2["mcp-pulse proxy<br/>Zero-Tokio std::thread + poll"]
    end

    subgraph ControlPlane["mcp-pulsed (Control Plane ~12MB — Single-Writer state.db)"]
        ACT["Actor + 2s Telemetry + 2-Tier Classifier<br/>+ opencode-cli Auto-Sleep Guard<br/>+ Broker Supervisor & Orphan Reaper"]
        WAL["v1 2-Phase WAL (F_FULLFSYNC)<br/>Surgical Wrap/Unwrap (6 Clients)"]
        DB[("state.db (SQLite WAL)<br/>wrapped_servers, server_manifests")]
        MC["manifest_cache/<id>.json (0600)<br/>Atomic tmp -> F_FULLFSYNC -> rename"]
        ACT --> WAL --> DB
        ACT --> MC
    end

    subgraph DataPlane["mcp-pulse-broker (Data Plane ~10MB — RO SQLite WAL)"]
        CTL["Dedicated Control Task<br/>broker-ctl.sock (Chunked v2)<br/>Ack < 100ms, InvalidateConfig"]
        BRK["JSON-RPC 2.0 NDJSON Router<br/>broker.sock (Chunked v2, 256MiB Budget)<br/>Challenge-Response + Kernel CWD"]
        POOL["Pool Manager (Lazy Wake + 4-Signal Idle Sleep)<br/>ISOLATE_PER_CWD | LAZY_ONLY | SHARED_GLOBAL"]
        STD["Dedicated stderr Drain (256KB ring/server)"]
        EP["epochs/broker-epoch-<uuid>.json (F_FULLFSYNC)"]
        BRK --> POOL --> STD
        POOL --> EP
    end

    S1 <-->|"Chunked v2 (broker.sock)"| BRK
    S2 <-->|"Chunked v2 (broker.sock)"| BRK
    ACT <-->|"broker-ctl.sock"| CTL
    POOL -.->|"Read-Only WAL"| DB
    S1 -.->|"Read-Only Disk Fallback"| MC
```

---

## 3. Đặc Tả Kỹ Thuật Đã Chốt (Bao Gồm 7 Footnotes VF1–VF7)

### 3.1 Framing Cả 3 Socket & Chống OOM (RC2, VF2)
| Socket | Path | Framing | Giới hạn |
|---|---|---|---|
| **Control v1** | `~/.local/share/mcp-pulse/pulse.sock` | `[0x01][len: u32 BE][JSON]` | Max `1 MiB` (giữ nguyên v1) |
| **Data Plane v2** | `~/.local/share/mcp-pulse/broker.sock` | **Chunked v2:** `[ver=0x02][flags: u8][stream_id: u32 BE][len: u32 BE][chunk]` (`0x01=FIN`, `0x02=CONTROL`, `0x04=JSONRPC`) | Chunk max `1 MiB` (check trước alloc); message mặc định `32 MiB` (cấu hình theo server, trần cứng `128 MiB`); **Global Broker Budget = `256 MiB`** (RAII `BytePermit`, backpressure tối đa `15s` → abort `-32000`, timeout `15s` nếu thiếu `FIN`; `stream_id` theo `(stub, downstream_id)` tái sử dụng sau `FIN`) |
| **Daemon ↔ Broker** | `~/.local/share/mcp-pulse/broker-ctl.sock` | **Chunked v2** (như trên) | Max `32 MiB` (đảm bảo `ManifestCaptured` lớn của `codegraph` không bao giờ bị cắt!) |

### 3.2 Kết Nối An Toàn & State Machine trên `broker.sock` (C5, RM1, RM3)
1. `CONNECT` → Broker check `getpeereid()` (`peer_uid == geteuid()`), lấy `LOCAL_PEERPID` (`stub_pid`) + `LOCAL_PEERTOKEN`.
2. **State `AWAIT_HELLO`:** Broker gửi **`BrokerChallenge { nonce: [u8; 16], ttl_ms: 30_000 }`** TRƯỚC (`flags=CONTROL`). Bất kỳ frame nào stub gửi trước khi nhận Challenge bị từ chối cứng `ERR_PROTOCOL_ORDER` & đóng socket.
3. Stub nhận Challenge → gửi `BrokerHello { server_id, client, session_id, challenge_echo }` (tự retry reconnect 1 lần nếu `ERR_CHALLENGE_EXPIRED`).
4. Broker xác minh:
   - `nonce` khớp & chưa hết hạn (single-use);
   - `proc_pidpath(stub_pid)` khớp realpath binary `mcp-pulse`;
   - `KERN_PROCARGS2(stub_pid)` chứa `proxy --server-id <server_id> --client <client>` khớp Hello;
   - **Đọc `cwd` thật trực tiếp từ kernel qua `PROC_PIDVNODEPATHINFO(stub_pid)`** (KHÔNG tin field `cwd` tự khai báo!).
5. Broker gửi `BrokerHelloAck { session_id, manifest_path }` → chuyển sang **`ACTIVE_STREAM`**.

### 3.3 Chuẩn MCP JSON-RPC 2.0 & Pool Lifecycle
- **Cold-start Zero-Wake (`initialize` / `tools/list` / `resources/list` / `prompts/list` / `ping`):**
  - Trả tức thì `< 50ms` từ `manifest_cache/<server_id>.json` (file atomic `0600` chứa `schema_version, server_id, config_fingerprint, protocol_version, captured_at, capabilities, tools, prompts, resources` — **VF5**; LRU giữ tối đa 2 `protocolVersion` mới nhất / server).
  - Bỏ hẳn `nextCursor` (pagination gom đủ khi cold-capture). Nếu client đòi `protocolVersion` chưa có trong cache, hoặc gọi tool không có trong cache → wake upstream 1 lần để thương lượng/refresh thật.
- **Multiplexing & Routing (H1, H7, RH1, RM4):**
  - Map `upstream_id: u64 <-> (session_id, downstream_id, method, progress_token)`. Max 8 in-flight calls/instance (FIFO queue).
  - Upstream `initialize` dùng `clientInfo = "mcp-pulse-broker/2.0.0"` + `capabilities = safe_intersection`. Broker duy trì bảng live `HashMap<SessionId, ClientCapabilities>` để kiểm tra trực tiếp capability của **đúng client sở hữu call** khi route `sampling/createMessage`, `elicitation/create`, `roots/list`. Không khớp capability → trả `-32601` ngay; `roots/list` khác nhau giữa các client → trả `[]` + tự tách `ISOLATE` + cảnh báo Dashboard. **Tuyệt đối không log body của `sampling`/`elicitation` (chỉ log metadata)**.
  - `ping` từ upstream → trả `{}` ngay.
- **Cancellation & Progress-Liveness Timeout (RH3):**
  - Chuẩn MCP `notifications/cancelled` (kèm alias phòng thủ `$/cancelRequest`): trong queue → hủy & trả `-32800` ngay không wake; đang wake 1 waiter → hủy & kill boot; đã gửi upstream → forward `notifications/cancelled` + đánh dấu slot `cancelled = true`.
  - Cold-wake chậm (`npx`, Edge): chỉ gửi `notifications/progress` mỗi 5s khi request gốc có `_meta.progressToken`; quá 30s trả retryable error & giữ process warming nền.
  - Timeout `tools/call`: mặc định `120s` (cấu hình riêng theo server, vd `muse = 300s`). Gia hạn `+60s` (trần `600s`) **CHỈ KHI** `notifications/progress` có giá trị `progress` **tăng đơn điệu** hoặc `total`/`message` thay đổi (KHÔNG dùng CPU toàn process để gia hạn!).
- **`stderr` Drain & Redaction (C3, RM2):**
  - Mỗi upstream child có task drain `stderr` độc lập vào ring buffer `256 KB/server` (đếm `dropped_lines`), lọc qua **redactor trung tâm của `mcp-pulse-core`** (`SecretString` denylist + `sk-*`/`Bearer *`/`key=*` + chuẩn hóa `$HOME`) rồi ghi `logs/broker-stderr.log` (5 MB × 3).
- **4-Signal Idle Sleep (H4, RH4):**
  - Ngủ đông upstream sau `idle_minutes` (mặc định **10 phút**) khi ĐỦ CẢ 4 liên tục: (1) `in_flight == 0` & không có RPC mới; (2) upstream `cpu_pct < 0.2%` & `disk_io_delta < 4096 B/sample`; (3) không có server notification; (4) **mọi hậu duệ trong cây con** đều có `cpu_pct <= 0.2%` và `disk_io_delta <= 4096 B/sample` (đo qua `proc_pid_rusage`).
- **Broker Crash Recovery & Warm Invalidation (RC1, RC3, VF1, VF3, VF6):**
  - Trước khi spawn child đầu tiên (và mỗi lần thêm server), broker ghi nguyên tử `epochs/broker-epoch-<epoch_uuid>.json` (`F_FULLFSYNC`) chứa `(epoch, broker_pid, broker_start_abstime, expected_servers)` và gắn `MCP_PULSE_BROKER_EPOCH=<epoch_uuid>` cho child (đã PoC thật trên macOS 27.2.1: `KERN_PROCARGS2` đọc chuẩn!).
  - **Khi broker crash HOẶC khi `mcp-pulsed` khởi động lại sau crash (VF6):** `mcp-pulsed` đọc toàn bộ `epochs/broker-epoch-*.json` cũ, reap sạch các process khớp đồng thời `(epoch env)` **AND** `(logical_fingerprint MCP, trừ hard denylist / Chrome persistent)` (fallback: `logical_fingerprint + start_abstime >= broker_start_abstime + ppid == 1`), xóa file epoch cũ RỒI MỚI spawn broker mới!
  - **Warm Invalidation (RC3, VF3):** Task control độc lập trên `broker-ctl.sock` trả `Ack < 100ms` (timeout `2s`). Instance warm bị đánh dấu `dirty_draining = true` (chặn call mới); nếu `in_flight == 0` kill ngay; nếu đang có call thường thì drain tối đa `30s`; **nếu đang có call dài có `progress` tiến triển thì chờ tới khi xong hoặc hết progress timeout 600s (VF3)**. Nếu không nhận `Ack` sau `2s` → daemon reap epoch & restart broker.
- **Stub `mcp-pulse proxy` (RH5):**
  - Chạy bằng `std::thread` + `libc::poll` (**0 Tokio runtime**), chỉ dùng `serde_json` parse nhẹ `"method"` + `"id"` để phục vụ fallback discovery từ đĩa `manifest_cache/<server_id>.json` khi broker đang restart; không bao giờ tự exit làm host lỗi; nếu broker down `> 5s` thì fail-fast `-32000` (queue tối đa 8 call trong 5s đầu).

### 3.4 Phân Loại 6 Bài Test Share & Ma Trận Wrap 7 Client
- **6 bài test bắt buộc để vào `SHARED_GLOBAL` (mặc định OFF):** (1) Stateless, (2) No-Cwd, (3) No-Profile, (4) Roots/Sampling-safe, (5) No-SideEffect, (6) **Same Auth/Secret Digest**.
- **Mặc định trên máy User:**
  - `codegraph`: `ISOLATE_PER_CWD` (Lazy-Wake + 10m Auto-Sleep)
  - `muse`, `muse2`, `chatgpt`, `chrome-devtools`: `LAZY_ONLY_NO_SHARE` (Lazy-Wake + 10m Auto-Sleep, giữ riêng browser/profile)
  - `claude-mem`, `skill-manager`: `ISOLATE_PER_CWD` mặc định (có thể opt-in `SHARED_GLOBAL` sau audit)
  - Server tra cứu thuần không auth (hoặc cùng auth digest): ứng viên `SHARED_GLOBAL`.
- **Ma trận Wrap / Unwrap (C4, H8, RH6, VF7):**
  - Mỗi `(client, server)` là 1 WAL transaction độc lập (cho phép trạng thái nửa wrap).
  - **Antigravity, Claude Desktop, Claude Code, VS Code (`jsonc-parser 0.34.2` `CstRootNode::parse`), Codex (`toml_edit`), OpenCode `opencode.jsonc` & `opencode.json` (Array-Form `command: ["<expanded_home>/.local/bin/mcp-pulse", "proxy", "--server-id", "<id>", "--client", "opencode"]` — VF7, loại file `jsonc`/`json` lưu trong `state.db`, KHÔNG để lại args/secret gốc trong config đã wrap!)**: hỗ trợ đầy đủ Wrap + Surgical Unwrap (giữ 100% comment & các server thêm sau).
  - **Hermes (`config.yaml`):** `NO_WRAP_V2` (giữ v1 toggle + giám sát RAM).

### 3.5 Guarded Auto-Sleep `opencode-cli serve` (H2, H3, RH2, VF4)
- **5 điều kiện bắt buộc + xác nhận 2 lần cách nhau 60s** (mặc định **Dry-Run** lúc mới bật, idle **15 phút**):
  1. Không có tiến trình `OpenCode.app` nào đang chạy.
  2. Quét **MỌI** TCP & Unix socket của `serve` qua `PROC_PIDFDSOCKETINFO`: 0 kết nối `ESTABLISHED` (**`TIME_WAIT` chỉ ghi nhận, KHÔNG chặn sleep — VF4**).
  3. **Tích lũy CPU (`ri_user_time + ri_system_time`) & Disk I/O delta** của chính `serve` và toàn bộ MCP con dưới ngưỡng idle suốt cửa sổ 15 phút (bắt cả RPC ngắn 0.5s chạm vào `serve`!).
  4. Không có controlling terminal (`ctty`), parent không phải shell (`zsh`/`bash`/`fish`), argv đúng dạng `opencode-cli serve --service`.
  5. Lịch sử trượt **5 phút** (poll 2s) không ghi nhận `opencode_bridge.py` hoặc phiên `opencode` CLI interactive nào. *(Ghi nhận residual risk: tác vụ bridge siêu ngắn `< 2s` không chạm CPU/IO `serve` có thể lọt giữa 2 nhịp poll).*
- **Thứ tự Kill (H3):** Pre-snapshot toàn bộ cây con ➔ `SIGTERM opencode-cli serve` ➔ chờ `3s` ➔ **quét lại lần 2** bắt mọi con sinh muộn (`observed_lineage` hoặc `start_abstime >= pre_snapshot_ts` + MCP fingerprint + `ppid == 1`) ➔ kill lá-trước-gốc-sau với kiểm tra `start_abstime` (`SIGTERM → 3s → SIGKILL`).

### 3.6 Phân Bổ RAM Trên Dashboard v2 (M5)
- **Tab 1 (MCP & Lazy Proxy):**
  - Khu vực **"Dùng chung (Shared Pool)"** hiển thị 1 dòng duy nhất cho mỗi shared instance (không nhân đôi RAM), kèm badge các client đang gắn (`Antigravity · OpenCode — 42 MB`).
  - Nhóm theo **Host cha thực tế** (`OpenCode`, `Antigravity`, `Hermes`...), gom nhóm duplicate 2 tầng (`codegraph ×6 — 486 MB`, bấm bung thấy từng `cwd` + badge `Workspace cũ`), badge `Ngủ đông (0 MB)` / `Đang chạy` / `Trực tiếp`, nút 1-click **Bọc Lazy Proxy / Gỡ Proxy**, **Đánh thức / Cho ngủ**, **Refresh Cache**.
- **Tab 3 (Profiles & Tự động):** Thêm công tắc **Kill-Switch v2 (Gỡ toàn bộ Proxy)**, thanh chỉnh **Lazy Idle Sleep (mặc định 10 phút)**, công tắc **Tự ngủ OpenCode Sidecar (Dry-Run / Bật thật, 15 phút)**.
