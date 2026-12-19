import Foundation

@MainActor
public enum AppLanguage: String, CaseIterable, Sendable, Identifiable {
    case en
    case vi

    public static let userDefaultsKey = "mcp_pulse.language"

    public nonisolated var id: String { rawValue }

    public var shortLabel: String {
        switch self {
        case .en: return "EN"
        case .vi: return "VI"
        }
    }

    public var displayName: String {
        switch self {
        case .en: return "English"
        case .vi: return "Tiếng Việt"
        }
    }

    public static func resolveInitial(
        defaults: UserDefaults = .standard,
        preferredLanguages: [String] = Locale.preferredLanguages
    ) -> AppLanguage {
        if let stored = defaults.string(forKey: userDefaultsKey),
           let parsed = AppLanguage(rawValue: stored) {
            return parsed
        }
        if let first = preferredLanguages.first?.lowercased(), first.hasPrefix("vi") {
            return .vi
        }
        return .en
    }
}

@MainActor
public struct L10n: Sendable {
    public let language: AppLanguage

    public init(_ language: AppLanguage) {
        self.language = language
    }

    public func t(_ en: String, _ vi: String) -> String {
        language == .en ? en : vi
    }

    // MARK: - Cached MainActor Formatters (zero per-render ICU allocations)

    private struct DecimalFormatterKey: Hashable {
        let language: AppLanguage
        let fractionDigits: Int
    }

    private static var intFormatters: [AppLanguage: NumberFormatter] = [:]
    private static var decimalFormatters: [DecimalFormatterKey: NumberFormatter] = [:]
    private static var timeFormatters: [AppLanguage: DateFormatter] = [:]
    private static var shortDateTimeFormatters: [AppLanguage: DateFormatter] = [:]
    private static let sharedByteCountFormatter: ByteCountFormatter = {
        let formatter = ByteCountFormatter()
        formatter.allowedUnits = [.useMB, .useGB]
        formatter.countStyle = .memory
        formatter.includesUnit = true
        formatter.isAdaptive = true
        return formatter
    }()

    private static func locale(for language: AppLanguage) -> Locale {
        Locale(identifier: language == .en ? "en_US" : "vi_VN")
    }

    internal static func cachedIntFormatter(for language: AppLanguage) -> NumberFormatter {
        if let existing = intFormatters[language] {
            return existing
        }
        let formatter = NumberFormatter()
        formatter.numberStyle = .decimal
        formatter.locale = locale(for: language)
        intFormatters[language] = formatter
        return formatter
    }

    internal static func cachedDecimalFormatter(for language: AppLanguage, fractionDigits: Int) -> NumberFormatter {
        let key = DecimalFormatterKey(language: language, fractionDigits: fractionDigits)
        if let existing = decimalFormatters[key] {
            return existing
        }
        let formatter = NumberFormatter()
        formatter.numberStyle = .decimal
        formatter.minimumFractionDigits = fractionDigits
        formatter.maximumFractionDigits = fractionDigits
        formatter.locale = locale(for: language)
        decimalFormatters[key] = formatter
        return formatter
    }

    internal static func cachedByteCountFormatter() -> ByteCountFormatter {
        sharedByteCountFormatter
    }

    internal static func cachedTimeFormatter(for language: AppLanguage) -> DateFormatter {
        if let existing = timeFormatters[language] {
            return existing
        }
        let formatter = DateFormatter()
        formatter.locale = locale(for: language)
        formatter.dateFormat = "HH:mm:ss"
        timeFormatters[language] = formatter
        return formatter
    }

    internal static func cachedShortDateTimeFormatter(for language: AppLanguage) -> DateFormatter {
        if let existing = shortDateTimeFormatters[language] {
            return existing
        }
        let formatter = DateFormatter()
        formatter.locale = locale(for: language)
        formatter.dateStyle = .short
        formatter.timeStyle = .short
        shortDateTimeFormatters[language] = formatter
        return formatter
    }

    // MARK: - Formatters & Plurals

    public func formatInt(_ value: Int) -> String {
        let formatter = Self.cachedIntFormatter(for: language)
        return formatter.string(from: NSNumber(value: value)) ?? "\(value)"
    }

    public func formatDecimal(_ value: Double, fractionDigits: Int = 1) -> String {
        let formatter = Self.cachedDecimalFormatter(for: language, fractionDigits: fractionDigits)
        return formatter.string(from: NSNumber(value: value))
            ?? String(format: "%.\(fractionDigits)f", value)
    }

    public func formatByteCount(_ bytes: UInt64) -> String {
        let formatter = Self.cachedByteCountFormatter()
        let clamped = bytes > UInt64(Int64.max) ? Int64.max : Int64(bytes)
        return formatter.string(fromByteCount: clamped)
    }

    public func formatMemoryMB(_ mb: UInt64) -> String {
        if mb >= 1024 {
            let gb = Double(mb) / 1024.0
            return "\(formatDecimal(gb, fractionDigits: 1)) GB"
        }
        return "\(formatInt(Int(mb))) MB"
    }

    public func formatTime(unixMs: UInt64) -> String {
        let formatter = Self.cachedTimeFormatter(for: language)
        let date = Date(timeIntervalSince1970: Double(unixMs) / 1000.0)
        return formatter.string(from: date)
    }

    public func serverCount(_ n: Int) -> String {
        let formatted = formatInt(n)
        if language == .en {
            return n == 1 ? "\(formatted) server" : "\(formatted) servers"
        }
        return "\(formatted) server"
    }

    public func minuteCount(_ n: Int) -> String {
        let formatted = formatInt(n)
        if language == .en {
            return n == 1 ? "\(formatted) minute" : "\(formatted) minutes"
        }
        return "\(formatted) phút"
    }

    public func shortMinuteCount(_ n: Int) -> String {
        t("\(n)m", "\(n)p")
    }

    public func processCount(_ n: Int) -> String {
        let formatted = formatInt(n)
        if language == .en {
            return n == 1 ? "\(formatted) process" : "\(formatted) processes"
        }
        return "\(formatted) tiến trình"
    }

    public func instanceCount(_ n: Int) -> String {
        let formatted = formatInt(n)
        if language == .en {
            return n == 1 ? "\(formatted) instance" : "\(formatted) instances"
        }
        return "\(formatted) instance"
    }

    public func duplicateOrOrphanBadge(_ n: Int) -> String {
        let formatted = formatInt(n)
        if language == .en {
            return n == 1 ? "\(formatted) duplicate/orphan" : "\(formatted) duplicates/orphans"
        }
        return "\(formatted) trùng/mồ côi"
    }

    public func duplicateSummary(
        duplicateCount: Int,
        orphanCount: Int,
        cleanableMb: UInt64
    ) -> String {
        let total = duplicateCount + orphanCount
        let mem = formatMemoryMB(cleanableMb)
        if language == .en {
            let dupLabel = duplicateCount == 1 ? "1 duplicate" : "\(formatInt(duplicateCount)) duplicates"
            let orpLabel = orphanCount == 1 ? "1 orphan" : "\(formatInt(orphanCount)) orphans"
            if total == 0 {
                return "No duplicates or orphans"
            }
            return "\(dupLabel), \(orpLabel) (~\(mem) reclaimable)"
        } else {
            if total == 0 {
                return "Không có server trùng hoặc sót lại"
            }
            return "\(formatInt(duplicateCount)) trùng lặp, \(formatInt(orphanCount)) sót lại (có thể dọn ~\(mem))"
        }
    }

    public func sampleCount(_ count: Int, max: Int) -> String {
        t("\(count)/\(max) samples", "\(count)/\(max) mẫu")
    }

    public func toolCount(_ count: UInt32, cached: Bool) -> String {
        if cached {
            return t("Tools: \(count) (cached)", "Tools: \(count) (đã lưu đệm)")
        }
        return "Tools: \(count)"
    }

    // MARK: - Client & DTO Display Helpers

    public func clientDisplayName(_ raw: String) -> String {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "antigravity": return "Antigravity"
        case "opencode": return "OpenCode"
        case "opencode_jsonc", "opencode-jsonc": return "OpenCode (JSONC)"
        case "opencode_json", "opencode-json": return "OpenCode (JSON)"
        case "hermes": return "Hermes"
        case "orca": return "Orca"
        case "claude": return "Claude"
        case "claude-desktop", "claude_desktop": return "Claude Desktop"
        case "claude-code", "claude_code": return "Claude Code"
        case "vscode", "vs-code", "vs code": return "VS Code"
        case "vscode_insiders", "vscode-insiders", "vs-code-insiders", "vs code insiders", "vscode insiders":
            return "VS Code Insiders"
        case "codex": return "Codex"
        case "cursor": return "Cursor"
        case "windsurf": return "Windsurf"
        case "gemini_cli", "gemini-cli", "gemini cli", "gemini": return "Gemini CLI"
        case "cline": return "Cline"
        case "roo_code", "roo-code", "roo code", "roocode": return "Roo Code"
        default: return raw
        }
    }

    public func formatUnixDate(_ unixSeconds: Int64) -> String {
        let formatter = Self.cachedShortDateTimeFormatter(for: language)
        let date = Date(timeIntervalSince1970: TimeInterval(unixSeconds))
        return formatter.string(from: date)
    }

    public func mcpDescription(_ entry: McpEntryDto) -> String {
        if language == .en {
            if !entry.descriptionEn.isEmpty { return entry.descriptionEn }
            if !entry.descriptionVi.isEmpty { return entry.descriptionVi }
            return "MCP server"
        } else {
            if !entry.descriptionVi.isEmpty { return entry.descriptionVi }
            if !entry.descriptionEn.isEmpty { return entry.descriptionEn }
            return "MCP server"
        }
    }

    public func profileDisplayName(_ profile: ProfileDto) -> String {
        if language == .en {
            return profile.displayNameEn.isEmpty
                ? (profile.displayNameVi.isEmpty ? profile.name : profile.displayNameVi)
                : profile.displayNameEn
        }
        return profile.displayNameVi.isEmpty
            ? (profile.displayNameEn.isEmpty ? profile.name : profile.displayNameEn)
            : profile.displayNameVi
    }

    public func profileDescription(_ profile: ProfileDto) -> String {
        if language == .en {
            return profile.descriptionEn.isEmpty ? profile.descriptionVi : profile.descriptionEn
        }
        return profile.descriptionVi.isEmpty ? profile.descriptionEn : profile.descriptionVi
    }

    public func pressureLabel(_ pressure: MemoryPressureDto) -> String {
        switch pressure {
        case .normal: return t("Normal", "Xanh")
        case .warn: return t("Elevated", "Vàng")
        case .critical: return t("Critical", "Đỏ")
        case .unknown: return t("Unknown", "Không rõ")
        }
    }

    public func mcpStatusLabel(_ status: McpStatusDto) -> String {
        switch status {
        case .active: return t("Running", "Đang chạy")
        case .idle: return t("Idle", "Đang rảnh")
        case .duplicate: return t("Duplicate", "Trùng lặp")
        case .orphan: return t("Left-over", "Sót lại")
        case .suspectedOrphan: return t("Suspected Left-over", "Nghi sót lại")
        case .indexing: return t("Indexing", "Đang lập chỉ mục")
        case .protected: return t("Protected", "Được bảo vệ")
        case .hostManaged: return t("Host Managed", "Host đang giữ")
        case .stopped: return t("Stopped", "Đã dừng")
        case .unknown(let raw): return raw.isEmpty ? t("Unknown", "Không rõ") : raw
        }
    }

    public func proxyStateLabel(_ state: ProxyInstanceStateDto) -> String {
        switch state {
        case .sleeping: return t("Sleeping (0 MB)", "Đang ngủ (0 MB)")
        case .warming: return t("Starting", "Đang khởi động")
        case .active: return t("On Demand (Active)", "Đang chạy")
        case .dirtyDraining: return t("Stopping", "Đang dừng")
        case .unhealthy: return t("Needs Attention", "Cần kiểm tra")
        case .direct: return t("Direct", "Trực tiếp")
        case .unknown(let raw): return raw.isEmpty ? t("Unknown", "Không rõ") : raw
        }
    }

    // MARK: - Exhaustive Error Localization

    public func errorMessage(for code: ErrorCode, fallback: String) -> String {
        let suffix = fallback.isEmpty ? "" : ": \(fallback)"
        switch code {
        case .errUnsupportedVersion:
            return t(
                "IPC protocol version mismatch between app and background helper.",
                "Phiên bản giao thức IPC không tương thích với trình nền."
            )
        case .errFrameTooLarge:
            return t(
                "IPC message exceeded the maximum allowed frame size.",
                "Gói tin IPC vượt quá kích thước tối đa cho phép."
            )
        case .errInvalidJson:
            return t(
                "Invalid JSON payload sent to background helper\(suffix)",
                "Dữ liệu JSON gửi tới trình nền không hợp lệ\(suffix)"
            )
        case .errBusy:
            return t(
                "Background helper is busy with another request. Please retry.",
                "Trình nền đang bận xử lý yêu cầu khác. Vui lòng thử lại."
            )
        case .errMissingIdempotencyKey:
            return t(
                "Missing safety idempotency key for mutation request.",
                "Thiếu khóa an toàn idempotency_key cho thao tác thay đổi."
            )
        case .errTxInProgress:
            return t(
                "Another configuration update is currently in progress. Please wait.",
                "Đang có một cập nhật cấu hình khác chạy dở. Vui lòng đợi."
            )
        case .errCasMismatch:
            return t(
                "The AI client config file changed on disk while updating. Please refresh and retry.",
                "File cấu hình AI đã thay đổi trên ổ đĩa trong lúc cập nhật. Hãy làm mới và thử lại."
            )
        case .errConfigConflict:
            return t(
                "Configuration conflict detected\(suffix)",
                "Phát hiện xung đột cấu hình\(suffix)"
            )
        case .errConfigParse:
            return t(
                "Failed to parse client MCP config file\(suffix)",
                "Không đọc được file cấu hình MCP\(suffix)"
            )
        case .errNeedsManualReview:
            return t(
                "A previous configuration transaction needs manual review\(suffix)",
                "Giao dịch cấu hình trước cần kiểm tra thủ công\(suffix)"
            )
        case .errForbiddenProtectedTarget:
            return t(
                "Protected app or system process cannot be stopped automatically.",
                "Ứng dụng hoặc tiến trình được bảo vệ không thể bị dừng tự động."
            )
        case .errNonceExpired:
            return t(
                "Confirmation code expired (60s). Request a new code to continue.",
                "Mã xác nhận đã hết hạn (60 giây). Vui lòng cấp lại mã mới."
            )
        case .errKillInProgress:
            return t(
                "A stop operation for this process is already running.",
                "Tiến trình này đang được xử lý dừng."
            )
        case .errPidReused:
            return t(
                "Process exited or its PID was reused before action completed. Refreshing view.",
                "Tiến trình đã thoát hoặc PID bị tái sử dụng. Đang làm mới."
            )
        case .errNotFound:
            return t(
                "Requested server or target was not found\(suffix)",
                "Không tìm thấy server hoặc mục tiêu yêu cầu\(suffix)"
            )
        case .errDaemonDown:
            return t(
                "Background helper is offline.",
                "Trình nền Background Helper đang ngoại tuyến."
            )
        case .errNotInstalled:
            return t(
                "Background helper is not installed yet.",
                "Trình nền Background Helper chưa được cài đặt."
            )
        case .errInternal:
            return t(
                "Background helper encountered an internal error\(suffix)",
                "Trình nền gặp lỗi nội bộ\(suffix)"
            )
        case .errProtocolOrder:
            return t(
                "Background broker handshake protocol error.",
                "Lỗi thứ tự giao thức kết nối broker."
            )
        case .errChallengeExpired:
            return t(
                "Background helper session challenge expired. Please retry.",
                "Phiên xác thực broker đã hết hạn, vui lòng thử lại."
            )
        case .errBrokerUnavailable:
            return t(
                "Background helper proxy is temporarily unavailable\(suffix)",
                "Trình nền proxy tạm thời chưa sẵn sàng\(suffix)"
            )
        case .errBrokerBudgetExceeded:
            return t(
                "Background helper memory budget (256 MB) exceeded. Please sleep unused servers.",
                "Trình nền proxy vượt giới hạn bộ nhớ 256 MB, vui lòng thử lại sau."
            )
        case .errStreamTimeout:
            return t(
                "Timed out waiting for response from Start on Demand proxy.",
                "Hết thời gian chờ phản hồi từ Khởi động khi cần."
            )
        case .errUnsupportedWrap:
            return t(
                "This server or client does not support Start on Demand wrapping (only toggle supported).",
                "Client hoặc server này không hỗ trợ bọc Khởi động khi cần (chỉ hỗ trợ bật/tắt)."
            )
        case .errAlreadyWrapped:
            return t(
                "This MCP server already has Start on Demand enabled.",
                "MCP này đã được bật Khởi động khi cần rồi."
            )
        case .errNotWrapped:
            return t(
                "This MCP server is currently running directly (not wrapped).",
                "MCP này đang chạy trực tiếp (chưa bọc)."
            )
        case .errTxTimeout:
            return t(
                "Config transaction timed out after 30s and was safely rolled back.",
                "Giao dịch ghi cấu hình quá 30 giây và đã được hoàn tác an toàn."
            )
        case .errKillSwitchActive:
            return t(
                "Start on Demand Kill-Switch is currently active. Turn it off before wrapping.",
                "Công tắc ngắt Khởi động khi cần đang bật. Hãy tắt công tắc này trước khi bọc."
            )
        case .errPlanMismatch:
            return t(
                "Cleanup plan hash is out of date because active processes changed. Please preview again.",
                "Kế hoạch dọn dẹp đã thay đổi do tiến trình vừa biến động. Vui lòng xem lại."
            )
        case .errBinaryChanged:
            return t(
                "Wrapped server binary changed on disk or failed hash verification. Use Re-Resolve Binary to update.",
                "File thực thi của server đã thay đổi trên ổ đĩa hoặc lệch mã kiểm tra. Hãy bấm Cập nhật binary."
            )
        case .errConfigDrift:
            return t(
                "Client configuration drifted from HMAC baseline and requires manual review.",
                "Cấu hình client bị lệch khỏi bản ghi gốc và cần được duyệt thủ công."
            )
        case .errStubClientMismatch:
            return t(
                "Proxy stub client identifier did not match expected configuration target.",
                "Định danh client của proxy stub không khớp mục tiêu cấu hình."
            )
        case .errIdempotencyReconcileRequired:
            return t(
                "An older pending operation requires confirmation to reconcile before continuing\(suffix)",
                "Có giao dịch cũ cần xác nhận đối soát trước khi tiếp tục\(suffix)"
            )
        case .errTxReconcileRequired:
            return t(
                "An interrupted configuration transaction requires reconciliation before continuing\(suffix)",
                "Có giao dịch cấu hình bị gián đoạn cần đối soát trước khi tiếp tục\(suffix)"
            )
        case .errUnsupportedCommand:
            return t(
                "This background helper version does not support that command.",
                "Phiên bản trình nền hiện tại chưa hỗ trợ lệnh này."
            )
        case .errInvalidArgument:
            return t(
                "Invalid request arguments\(suffix)",
                "Tham số yêu cầu không hợp lệ\(suffix)"
            )
        case .errIdempotencyConflict:
            return t(
                "Idempotency key conflicts with another port operation. Re-review before retrying.",
                "Khóa an toàn idempotency bị xung đột với một thao tác cổng khác. Hãy xem lại trước khi thử lại."
            )
        case .errPortSnapshotStale:
            return t(
                "Port snapshot expired or belongs to another session. Refresh Ports and review again.",
                "Dữ liệu danh sách cổng đã cũ hoặc hết hạn. Hãy làm mới tab Cổng Dev và kiểm tra lại."
            )
        case .errPortOwnerChanged:
            return t(
                "Process ownership, protection, or listening endpoints changed before stopping. Please re-review.",
                "Tiến trình chủ, mức bảo vệ hoặc địa chỉ nghe trên cổng đã thay đổi trước khi dừng. Vui lòng xem lại."
            )
        case .errPortMultiOwner:
            return t(
                "Multiple processes are listening on this port. Select specific owners to stop.",
                "Nhiều tiến trình đang cùng nghe trên cổng này. Hãy chọn chính xác tiến trình muốn dừng."
            )
        case .errPortProtected:
            return t(
                "Target process is protected and cannot be stopped with the current authorization\(suffix)",
                "Tiến trình mục tiêu đang được bảo vệ và không thể dừng với quyền hiện tại\(suffix)"
            )
        case .errPortNotFound:
            return t(
                "No matching listening process was found on that port.",
                "Không tìm thấy tiến trình đang nghe phù hợp trên cổng này."
            )
        case .errPortPartialScan:
            return t(
                "Port scan was incomplete and could not verify all collateral sockets safely.",
                "Quá trình quét cổng chưa đầy đủ nên chưa thể xác minh an toàn các cổng liên đới."
            )
        case .errPortRateLimited:
            return t(
                "Too many Dev Ports requests in a short period. Wait a moment and retry.",
                "Quá nhiều yêu cầu Cổng Dev trong thời gian ngắn. Vui lòng đợi một lát rồi thử lại."
            )
        case .errPortBusyRetryable:
            return t(
                "Background helper is temporarily busy verifying sockets. You can safely retry with the same confirmation.",
                "Trình nền đang tạm bận xác minh socket. Bạn có thể bấm thử lại an toàn với cùng phiên xác nhận này."
            )
        case .errToolDisabled:
            return t(
                "This tool is disabled by your per-server tool filter policy\(suffix)",
                "Tool này đang bị tắt theo bộ lọc tool của server\(suffix)"
            )
        case .errToolDriftBlocked:
            return t(
                "Tool call blocked because server tool definitions changed (Rug-Pull Guard). Review and approve in Review Queue\(suffix)",
                "Lệnh gọi tool bị chặn vì định nghĩa tool vừa thay đổi (Chống Rug-Pull). Hãy kiểm tra và duyệt trong Hàng đợi cần duyệt\(suffix)"
            )
        case .errKeychainUnavailable:
            return t(
                "macOS Keychain secret could not be accessed\(suffix)",
                "Không thể truy cập bí mật trong macOS Keychain\(suffix)"
            )
        case .errKeychainLocked:
            return t(
                "macOS Keychain is locked. Unlock your login Keychain and retry\(suffix)",
                "macOS Keychain đang bị khóa. Hãy mở khóa Keychain đăng nhập và thử lại\(suffix)"
            )
        case .errRemoteProbeFailed:
            return t(
                "Remote MCP endpoint probe failed\(suffix)",
                "Kiểm tra kết nối máy chủ MCP từ xa thất bại\(suffix)"
            )
        case .unknown(let raw):
            if fallback.isEmpty {
                return t("Unknown error (\(raw))", "Lỗi không xác định (\(raw))")
            }
            return "[\(raw)] \(fallback)"
        }
    }

    public func friendlyError(_ error: Error) -> String {
        if let apiError = error as? ApiError {
            let combined: String
            if let hint = apiError.hint, !hint.isEmpty {
                combined = "\(apiError.message) (\(hint))"
            } else {
                combined = apiError.message
            }
            return errorMessage(for: apiError.code, fallback: combined)
        }
        if let sockErr = error as? SocketClientError {
            switch sockErr {
            case .connectionFailed(_, let msg):
                return t(
                    "Background helper offline (\(msg))",
                    "Trình nền ngoại tuyến (\(msg))"
                )
            case .notConnected:
                return t(
                    "Not connected to background helper.",
                    "Chưa kết nối tới trình nền."
                )
            case .socketPathTooLong(let path):
                return t("Socket path too long: \(path)", "Đường dẫn socket quá dài: \(path)")
            case .missingIdempotencyKey:
                return t("Missing safety idempotency key.", "Thiếu idempotency_key.")
            case .invalidResponse:
                return t("Invalid IPC response.", "Phản hồi IPC không hợp lệ.")
            case .peerVerificationFailed(let reason):
                return t(
                    "Background helper security verification failed (\(reason))",
                    "Xác minh bảo mật trình nền thất bại (\(reason))"
                )
            case .handshakeRejected(let major, let minor, let message):
                return t(
                    "Protocol version v\(major).\(minor) rejected: \(message)",
                    "Phiên bản giao thức v\(major).\(minor) bị từ chối: \(message)"
                )
            }
        }
        if let frameErr = error as? FrameError {
            switch frameErr {
            case .unsupportedVersion(let ver):
                return t(
                    "Unsupported IPC frame version (\(ver)).",
                    "Phiên bản khung truyền IPC không được hỗ trợ (\(ver))."
                )
            case .frameTooLarge(let bytes):
                return t(
                    "IPC payload too large (\(bytes) bytes).",
                    "Gói tin IPC quá lớn (\(bytes) byte)."
                )
            case .unexpectedEOF:
                return t(
                    "Background helper connection closed unexpectedly.",
                    "Kết nối tới trình nền bị đóng đột ngột."
                )
            case .posixIO(let code, let msg):
                return t(
                    "Socket I/O error (\(code)): \(msg)",
                    "Lỗi đọc/ghi socket (\(code)): \(msg)"
                )
            }
        }
        if let installerErr = error as? HelperInstallerError {
            return installerErr.localizedDescription(locale: language == .vi ? .vi : .en)
        }
        if let termErr = error as? AppTerminatorError {
            return appTerminatorError(termErr)
        }
        return error.localizedDescription
    }

    public func appTerminatorError(_ err: AppTerminatorError) -> String {
        switch err {
        case .emptyBundleId:
            return t(
                "Missing bundle identifier for host app.",
                "Thiếu bundle ID của ứng dụng AI."
            )
        case .unallowedRestartTarget(let target):
            return t(
                "Restart target \"\(target)\" is outside the allowed GUI host list.",
                "Mục tiêu khởi động lại \"\(target)\" không nằm trong danh sách GUI host cho phép."
            )
        case .cliHostCannotRestartGui(let client):
            return t(
                "\(clientDisplayName(client)) is a CLI host — reload inside its terminal instead of restarting desktop apps.",
                "\(clientDisplayName(client)) là công cụ dòng lệnh (CLI) — hãy tải lại ngay trong terminal, không đóng ứng dụng desktop."
            )
        case .appNotFound(let bundleId):
            return t(
                "Could not locate application \(bundleId) in /Applications.",
                "Không tìm thấy ứng dụng \(bundleId) trong thư mục /Applications."
            )
        case .unsafeBundlePath(let path):
            return t(
                "Refused to relaunch application from unsafe path: \(path)",
                "Từ chối mở lại ứng dụng từ đường dẫn không an toàn: \(path)"
            )
        case .invalidCodeSignature(let path, let status):
            return t(
                "Application signature verification failed for \(path) (OSStatus \(status)).",
                "Xác minh chữ ký ứng dụng thất bại tại \(path) (OSStatus \(status))."
            )
        }
    }

    // MARK: - Tabs & Grouping

    public func tabTitle(_ tab: DashboardTab) -> String {
        switch tab {
        case .mcp: return t("MCP Servers", "MCP & AI")
        case .apps: return t("Apps", "Ứng dụng")
        case .profiles: return t("Settings", "Cài đặt")
        case .audit: return t("Audit Log", "Nhật ký")
        case .ports: return t("Ports", "Cổng Dev")
        }
    }

    public func tabTitle(_ tab: DashboardTab, simpleMode: Bool) -> String {
        guard simpleMode else { return tabTitle(tab) }
        switch tab {
        case .mcp: return t("AI Tools", "Công cụ AI")
        case .apps: return t("RAM Apps", "Ứng dụng RAM")
        case .profiles: return t("Autopilot", "Tự động hóa")
        case .audit: return t("Audit Log", "Nhật ký")
        case .ports: return t("Ports", "Cổng mạng")
        }
    }

    public func groupingTitle(_ mode: McpGroupingMode) -> String {
        switch mode {
        case .byRealHost: return t("By Host App", "Theo Host thật")
        case .byDuplicateGroup: return t("By Duplicate", "Theo nhóm trùng")
        case .all: return t("All", "Tất cả")
        }
    }

    // MARK: - Kill Confirmation

    public var killConfirmPhrase: String {
        t("CONFIRM", "XÁC NHẬN")
    }

    public var killSheetTitle: String { t("Confirm Stop Process", "Xác nhận dừng tiến trình") }
    public var killDryRunTitle: String { t("Process Tree Preview (Dry-Run)", "Xem trước cây tiến trình (Mô phỏng)") }
    public func killRootPid(_ pid: UInt32, start: UInt64) -> String {
        t("Root PID: \(pid) · Start: \(start)", "PID gốc: \(pid) · Start: \(start)")
    }
    public func killTargetCount(_ count: Int, pids: String) -> String {
        t("Processes to stop: \(count) (\(pids))", "Số tiến trình sẽ dừng: \(count) (\(pids))")
    }
    public func killEstimatedFree(_ mb: UInt64) -> String {
        t("Estimated memory freed: ~\(formatMemoryMB(mb))", "Ước tính giải phóng: ~\(formatMemoryMB(mb))")
    }
    public var killForceToggle: String { t("Force stop immediately (SIGKILL if needed)", "Buộc dừng ngay (SIGKILL nếu cần)") }
    public var killProtectedGroupTitle: String { t("Step 2: Confirm PROTECTED Target", "Bước 2: Xác nhận mục tiêu ĐƯỢC BẢO VỆ") }
    public var killNonceExpiredMessage: String {
        t(
            "One-time confirmation code expired or missing.",
            "Mã xác nhận 1 lần đã hết hạn hoặc chưa được cấp."
        )
    }
    public var killReissueNonce: String { t("Re-issue Confirmation Code", "Cấp lại mã xác nhận") }
    public func killTypePhrasePrompt(_ phrase: String) -> String {
        t(
            "This process is protected. Type \"\(phrase)\" exactly to unlock:",
            "Tiến trình này nằm trong danh sách bảo vệ. Nhập chính xác \"\(phrase)\" để mở khóa:"
        )
    }
    public func killMustTypeExact(_ phrase: String) -> String {
        t(
            "Please type \"\(phrase)\" exactly to continue.",
            "Vui lòng nhập chính xác \"\(phrase)\" để tiếp tục."
        )
    }
    public var killNonceExpiredRetry: String {
        t(
            "Confirmation code expired (60s). Click \"Re-issue Confirmation Code\" and confirm again.",
            "Mã xác nhận đã hết hạn (60 giây). Bấm \"Cấp lại mã xác nhận\" rồi xác nhận lại."
        )
    }
    public var cancel: String { t("Cancel", "Hủy") }
    public var confirmStop: String { t("Confirm Stop", "Xác nhận Dừng") }

    // MARK: - Dashboard Header & Disconnected / Helper Installer

    public var initializingDashboard: String { t("Initializing Dashboard...", "Đang khởi tạo Dashboard...") }
    public var refreshDataHelp: String { t("Refresh snapshot & audit log", "Làm mới dữ liệu") }
    public var setupGuideButton: String { t("Setup Guide", "Hướng dẫn") }
    public var autoIdlePausedBanner: String {
        t(
            "Unused-server sleep is paused while the active foreground app cannot be detected.",
            "Tự dừng server khi rảnh đang tạm dừng vì chưa xác định được ứng dụng đang hoạt động."
        )
    }
    public var disconnectedHeadline: String {
        t("Background Helper Not Running", "Trình nền Background Helper chưa chạy")
    }
    public var disconnectedSubtitle: String {
        t(
            "MCP Pulse needs its local background helper (mcp-pulsed) running to monitor MCP memory usage, clean up duplicates, and enable Start on Demand.",
            "MCP Pulse cần trình nền cục bộ (mcp-pulsed) chạy để theo dõi RAM MCP, dọn tiến trình trùng lặp và bật Khởi động khi cần."
        )
    }
    public func reconnectAttemptCaption(_ attempt: Int) -> String {
        t("Waiting for background helper (retry #\(attempt))...", "Đang chờ trình nền kết nối lại (lần #\(attempt))...")
    }
    public var installStartHelperCTA: String {
        t("Install / Start Background Helper", "Cài đặt / Khởi động Background Helper")
    }
    public var helperInstallingText: String {
        t("Installing and starting background helper...", "Đang cài đặt và khởi động trình nền...")
    }
    public var helperUninstallingText: String {
        t("Restoring wrapped configs and removing background helper...", "Đang khôi phục cấu hình và gỡ trình nền...")
    }
    public var helperAlreadyInProgressText: String {
        t(
            "Another installation is already in progress — please wait.",
            "Một tiến trình cài đặt khác đang chạy — vui lòng đợi."
        )
    }
    public var translocatedTitle: String {
        t("Move MCPPulse.app to Applications First", "Hãy chuyển MCPPulse.app vào thư mục Applications")
    }
    public func translocatedBody(_ path: String) -> String {
        t(
            "macOS App Translocation is running MCPPulse.app from a temporary folder (\(path)). Move MCPPulse.app to /Applications (or ~/Applications), then reopen it before installing the background helper.",
            "macOS App Translocation đang chạy app từ thư mục tạm (\(path)). Hãy kéo MCPPulse.app vào /Applications (hoặc ~/Applications) rồi mở lại trước khi cài đặt."
        )
    }
    public var openApplicationsFolder: String { t("Open /Applications", "Mở /Applications") }
    public var downgradeTitle: String {
        t("Newer Background Helper Detected", "Phát hiện phiên bản trình nền mới hơn")
    }
    public func downgradeBody(installed: String, bundled: String) -> String {
        t(
            "Installed helper version v\(installed) is newer than bundled v\(bundled). Overwrite with bundled v\(bundled)?",
            "Phiên bản đang cài (v\(installed)) mới hơn bản đi kèm (v\(bundled)). Bạn có muốn ghi đè bằng v\(bundled) không?"
        )
    }
    public func overwriteWithVersion(_ version: String) -> String {
        t("Overwrite with v\(version)", "Ghi đè bằng v\(version)")
    }
    public var gatekeeperTitle: String {
        t("Blocked by macOS Gatekeeper", "Bị chặn bởi macOS Gatekeeper")
    }
    public var gatekeeperBody: String {
        t(
            "macOS blocked the unsigned background helper binary. Run this command in Terminal to clear the quarantine flag and start the helper:",
            "macOS đã chặn tệp trình nền chưa công chứng. Hãy chạy lệnh sau trong Terminal để gỡ cờ quarantine và khởi động trình nền:"
        )
    }
    public var copyCommand: String { t("Copy Command", "Sao chép lệnh") }
    public var copiedNotice: String { t("Command copied to clipboard.", "Đã sao chép lệnh vào clipboard.") }
    public var checkAgain: String { t("Check Again", "Kiểm tra lại") }
    public var retryInstall: String { t("Retry", "Thử lại") }
    public func helperInstalledNotice(version: String) -> String {
        t(
            "Background helper v\(version) is installed and running.",
            "Đã cài đặt và khởi động trình nền v\(version)."
        )
    }
    public var helperUninstalledNotice: String {
        t(
            "All wrapped configs were restored and the background helper was removed.",
            "Đã khôi phục toàn bộ cấu hình và gỡ bỏ trình nền."
        )
    }

    // MARK: - Onboarding Sheet

    public var onboardingHeaderTitle: String { t("Welcome to MCP Pulse", "Chào mừng đến với MCP Pulse") }
    public var onboardingSkip: String { t("Skip", "Bỏ qua") }
    public var onboardingBack: String { t("Back", "Quay lại") }
    public var onboardingNext: String { t("Next", "Tiếp theo") }
    public var onboardingDone: String { t("Get Started", "Bắt đầu sử dụng") }
    public func onboardingStepIndicator(_ step: Int, total: Int) -> String {
        t("Step \(step) of \(total)", "Bước \(step) / \(total)")
    }
    public var onboardingStep1Title: String {
        t("1. Enable the Background Helper", "1. Bật Trình nền Background Helper")
    }
    public var onboardingStep1Body: String {
        t(
            "MCP Pulse monitors RAM used by AI tools and MCP servers locally on your Mac. The lightweight background helper (mcp-pulsed) reads process memory, cleans up leftovers, and runs Start on Demand — zero telemetry, 100% local.",
            "MCP Pulse theo dõi RAM của các công cụ AI và MCP server ngay trên máy Mac của bạn. Trình nền nhẹ (mcp-pulsed) giúp đo RAM, dọn tiến trình sót lại và chạy Khởi động khi cần — 100% cục bộ."
        )
    }
    public var onboardingHelperRunningBadge: String {
        t("Background Helper is Running", "Trình nền đang hoạt động")
    }
    public var onboardingHelperOfflineBadge: String {
        t("Background Helper is Not Running", "Trình nền chưa chạy")
    }
    public var onboardingStep2Title: String {
        t("2. Choose Recommended Setup or Custom", "2. Chọn Cấu hình Khuyên dùng hoặc Tùy chỉnh")
    }
    public var onboardingStep2Body: String {
        t(
            "Recommended Setup starts MCP servers on demand (10 min sleep), cleans up verified left-over processes automatically, leaves direct servers running, and keeps OpenCode Auto-Sleep in safe Preview-only mode.",
            "Cấu hình Khuyên dùng sẽ bật Khởi động khi cần (ngủ sau 10 phút), tự dọn tiến trình sót lại đã xác minh, không tự tắt server chạy trực tiếp, và đặt Tự ngủ OpenCode ở chế độ Chỉ mô phỏng an toàn."
        )
    }
    public var onboardingApplyRecommendedCTA: String {
        t("Apply Recommended Setup", "Áp dụng Cấu hình Khuyên dùng")
    }
    public var onboardingCustomizeSettingsCTA: String {
        t("Customize in Settings", "Tự chỉnh trong Cài đặt")
    }
    public var onboardingRecommendedAppliedNote: String {
        t("Recommended Setup applied.", "Đã áp dụng Cấu hình Khuyên dùng.")
    }
    public var onboardingStep3Title: String {
        t("3. Safe Optimization", "3. Tối ưu an toàn")
    }
    public var onboardingStep3Body: String {
        t(
            "Optionally wrap safe standalone Mach-O servers into Start on Demand or opt into Auto-Wrap Safe Mode for specific hosts.",
            "Bạn có thể bọc trước các server Mach-O an toàn vào Khởi động khi cần hoặc chọn bật Tự động bọc an toàn cho từng ứng dụng."
        )
    }

    // MARK: - Menu Bar Popover

    public var menuHelperOnline: String { t("Background Helper Active", "Trình nền đang hoạt động") }
    public func menuDaemonSelfMb(_ mb: UInt64) -> String { t("Helper \(mb) MB", "Trình nền \(mb) MB") }
    public var menuConnecting: String { t("Connecting to background helper...", "Đang kết nối trình nền...") }
    public func menuReconnecting(_ attempt: Int) -> String {
        t("Background helper offline (retry #\(attempt))", "Trình nền ngoại tuyến (thử lại #\(attempt))")
    }
    public var menuReconnectingHint: String {
        t("Open Dashboard to start Background Helper", "Mở Dashboard để khởi động Trình nền")
    }
    public var menuDisconnected: String { t("Background helper disconnected", "Chưa kết nối trình nền") }
    public func menuPressure(_ pressure: MemoryPressureDto) -> String {
        t("Pressure: \(pressureLabel(pressure))", "Áp lực: \(pressureLabel(pressure))")
    }
    public var menuAutoSleepPaused: String { t("Idle sleep paused", "Tạm dừng tự ngủ") }
    public func menuRunningMcps(count: Int, mb: UInt64) -> String {
        t(
            "Running MCPs: \(count) (~\(formatMemoryMB(mb)))",
            "MCP đang chạy: \(count) (~\(formatMemoryMB(mb)))"
        )
    }
    public func menuSleepingSummary(count: Int, savedMb: UInt64) -> String {
        t(
            "Sleeping: \(count) · Saved ~\(formatMemoryMB(savedMb))",
            "Đang ngủ: \(count) · Tiết kiệm ~\(formatMemoryMB(savedMb))"
        )
    }
    public var menuKillSwitchPill: String { t("Kill-Switch On", "Kill-Switch Bật") }
    public var menuHelperOnDemandActive: String { t("On Demand: Active", "Khởi động khi cần: Bật") }
    public var menuHelperOnDemandStandby: String { t("On Demand: Standby", "Khởi động khi cần: Chờ") }
    public func menuCleanNow(mb: UInt64) -> String {
        if mb > 0 {
            return t("Clean Duplicates Now (~\(formatMemoryMB(mb)))", "Dọn trùng/sót ngay (~\(formatMemoryMB(mb)))")
        }
        return t("Clean Duplicates Now", "Dọn trùng/sót ngay")
    }
    public var menuQuickProfiles: String { t("Quick Profiles", "Chế độ nhanh") }
    public var menuTopApps: String { t("Top Apps", "Top Ứng dụng") }
    public var menuNoAppsData: String { t("No app data yet", "Chưa có dữ liệu ứng dụng") }
    public var menuWaitingHelper: String { t("Waiting for background helper...", "Chờ kết nối trình nền...") }
    public func menuGracefulQuitHelp(_ name: String) -> String { t("Quit \(name)", "Đóng nhẹ \(name)") }
    public var menuOpenDashboard: String { t("Open Dashboard", "Mở Dashboard") }
    public var menuQuitApp: String { t("Quit", "Thoát") }

    // MARK: - MCP Tab

    public var mcpSearchPlaceholder: String {
        t("Search MCP, host, client, or folder...", "Tìm MCP, host, client hoặc thư mục...")
    }
    public var mcpCleanDuplicatesButton: String {
        t("Clean Duplicates & Left-overs", "Dọn trùng & sót lại")
    }
    public var mcpEmptyTitle: String { t("No MCP servers found", "Không có MCP server nào") }
    public var mcpEmptyFiltered: String {
        t("No MCP servers match the current search filter.", "Không tìm thấy MCP khớp bộ lọc hiện tại.")
    }
    public var mcpEmptyWaiting: String {
        t("Waiting for background helper connection.", "Đang chờ kết nối tới trình nền.")
    }
    public var mcpSharedPoolTitle: String {
        t("Shared On-Demand Pool", "Nhóm Dùng chung (Shared Pool)")
    }
    public func mcpSavedBadge(_ mb: UInt64) -> String {
        t("Saved ~\(formatMemoryMB(mb))", "Tiết kiệm ~\(formatMemoryMB(mb))")
    }
    public func mcpStaleWorkspaceBadge(_ count: Int) -> String {
        t("\(count) Stale Workspace", "\(count) Workspace cũ")
    }
    public var mcpStaleWorkspaceSingle: String { t("Stale Workspace", "Workspace cũ") }
    public var mcpProjectScopedBadge: String { t("Project-Scoped", "Theo dự án") }
    public var mcpRemoteBadge: String { t("Remote", "Từ xa (Remote)") }
    public var mcpRemoteMemoryLabel: String { t("0 MB (Remote)", "0 MB (Từ xa)") }
    public var mcpToggleOnlyBadge: String { t("Toggle only (No Wrap)", "Chỉ bật/tắt") }
    public var mcpRestartNeededPill: String { t("Restart needed", "Cần mở lại app") }
    public var mcpDismissButton: String { t("Dismiss", "Ẩn") }
    public func mcpPendingRestartBanner(clientDisplay: String, serverCount count: Int, hostWasRunning: Bool) -> String {
        if hostWasRunning {
            return t(
                "Quit & reopen \(clientDisplay) (Cmd+Q) to activate Start on Demand for \(serverCount(count)).",
                "Thoát hẳn \(clientDisplay) (Cmd+Q) và mở lại để kích hoạt Khởi động khi cần cho \(serverCount(count))."
            )
        }
        return t(
            "Ready — starts on demand next time you open \(clientDisplay) (\(serverCount(count))).",
            "Sẵn sàng — sẽ tự khởi động khi cần vào lần tới bạn mở \(clientDisplay) (\(serverCount(count)))."
        )
    }
    public func mcpSelfMb(_ mb: UInt64) -> String { t("Self: \(formatMemoryMB(mb))", "Bản thân: \(formatMemoryMB(mb))") }
    public func mcpTreeMb(_ mb: UInt64) -> String { t("Tree max: \(formatMemoryMB(mb))", "Tổng cây (ước tính): \(formatMemoryMB(mb))") }
    public func mcpInFlightCalls(_ count: Int) -> String {
        t("\(count) active call(s)", "\(count) call đang chạy")
    }
    public var mcpManifestCached: String { t("Tools cached", "Đã lưu danh sách tool") }
    public var mcpWakeButton: String { t("Wake", "Đánh thức") }
    public var mcpSleepButton: String { t("Sleep", "Cho ngủ") }
    public var mcpRefreshToolsButton: String { t("Refresh Tools", "Làm mới Tool") }
    public var mcpEnableStartOnDemand: String { t("Enable Start on Demand", "Bật Khởi động khi cần") }
    public var mcpUseDirectMode: String { t("Switch to Direct", "Chuyển về trực tiếp") }
    public var mcpStopProcessButton: String { t("Stop", "Dừng") }
    public var mcpRemoteTooltip: String {
        t(
            "Remote MCP server (SSE/HTTP) runs externally and uses 0 MB local RAM. Wrapping and sleep do not apply.",
            "MCP từ xa (SSE/HTTP) chạy ngoài máy và dùng 0 MB RAM cục bộ. Không áp dụng bọc hay ngủ."
        )
    }
    public var mcpWrapTooltip: String {
        t(
            "Start on Demand keeps this server at 0 MB RAM until a tool is called.",
            "Khởi động khi cần giữ server này ở 0 MB RAM cho tới khi có tool được gọi."
        )
    }
    public var mcpProjectScopedHelp: String {
        t("Project-scoped config (read-only)", "Cấu hình theo dự án (chỉ đọc)")
    }
    public func mcpToggleConfigHelp(_ client: String) -> String {
        t("Enable or disable this server in \(client) config", "Bật / tắt server này trong cấu hình của \(client)")
    }

    // MARK: - Apps Tab

    public var appsChartTitle: String { t("RAM Usage (Last 4 Minutes)", "Biểu đồ RAM 4 phút gần nhất") }
    public var appsCollectingSamples: String { t("Collecting RAM samples...", "Đang thu thập mẫu RAM...") }
    public var appsSearchPlaceholder: String { t("Search app or bundle ID...", "Tìm ứng dụng hoặc bundle ID...") }
    public var appsShowSystem: String { t("Show system processes", "Hiện tiến trình hệ thống") }
    public func appsGroupCount(_ n: Int) -> String {
        t("\(formatInt(n)) app group(s)", "\(formatInt(n)) nhóm ứng dụng")
    }
    public var appsEmptyTitle: String { t("No app data available", "Chưa có dữ liệu ứng dụng") }
    public var appsEmptyFiltered: String { t("No apps match your filter.", "Không có ứng dụng khớp bộ lọc.") }
    public var appsNoChildProcesses: String { t("No separate child processes", "Không có tiến trình con tách biệt") }
    public var appsTagAiHost: String { "AI Host" }
    public var appsTagProtected: String { t("Protected", "Bảo vệ") }
    public var appsTagSystem: String { t("System", "Hệ thống") }
    public var appsProtectHelpAdd: String { t("Add to protected list", "Thêm vào danh sách bảo vệ") }
    public var appsProtectHelpRemove: String { t("Remove protection", "Bỏ bảo vệ") }
    public var appsQuitButton: String { t("Quit", "Đóng") }
    public var appsForceStopButton: String { t("Force Stop", "Buộc dừng") }

    // MARK: - Settings Tab (ProfilesAutoTabView)

    public var settingsUseRecommendedButton: String {
        t("Use Recommended Setup", "Dùng Cấu hình Khuyên dùng")
    }
    public var settingsRecommendedSubtitle: String {
        t(
            "Safe, zero-surprise defaults: Start on Demand (10m), clean left-over servers, keep direct servers untouched, OpenCode Preview-only (15m).",
            "Thiết lập an toàn khuyên dùng: Khởi động khi cần (10p), tự dọn server sót lại, giữ nguyên server trực tiếp, OpenCode Chỉ mô phỏng (15p)."
        )
    }
    public var settingsAlreadyRecommendedNote: String {
        t("Already matching Recommended Setup.", "Đang đúng với Cấu hình Khuyên dùng.")
    }
    public var settingsDiffCardTitle: String {
        t("Pending Changes Preview", "Xem trước các thay đổi sẽ lưu")
    }
    public var settingsSaveChanges: String { t("Save Changes", "Lưu thay đổi") }
    public var settingsDiscardChanges: String { t("Discard", "Hủy thay đổi") }
    public var settingsUnsavedIndicator: String {
        t("Unsaved changes", "Có thay đổi chưa lưu")
    }
    public var settingsSavedIndicator: String {
        t("All changes saved", "Mọi thay đổi đã được lưu")
    }

    public var settingsProfilesSectionTitle: String {
        t("Quick Profiles (1-click)", "Profiles bật/tắt nhanh (1-click)")
    }
    public var settingsNoProfiles: String {
        t("No profiles loaded from background helper.", "Chưa có profile từ trình nền.")
    }
    public var settingsProfileActiveBadge: String { t("Active", "Đang dùng") }
    public var settingsProfileApply: String { t("Apply", "Áp dụng") }
    public func settingsProfileCounts(enabled: Int, disabled: Int) -> String {
        t("On \(enabled) · Off \(disabled)", "Bật \(enabled) · Tắt \(disabled)")
    }

    public var settingsStartOnDemandTitle: String {
        t("Start on Demand", "Khởi động khi cần")
    }
    public var settingsKillSwitchActiveLabel: String {
        t("Start on Demand is paused (Kill-Switch active — all servers run directly)", "Đang tạm dừng (Kill-Switch bật — toàn bộ chạy trực tiếp)")
    }
    public var settingsStartOnDemandReadyLabel: String {
        t("Background Helper is active (sleeps unused wrapped servers)", "Trình nền đang hoạt động (tự cho server bọc ngủ khi rảnh)")
    }
    public var settingsStartOnDemandWaitingLabel: String {
        t("Background Helper is ready to activate when you wrap a server", "Trình nền sẵn sàng kích hoạt khi bạn bọc server")
    }
    public var settingsResumeStartOnDemand: String {
        t("Resume Start on Demand", "Bật lại Khởi động khi cần")
    }
    public var settingsPauseAllDirect: String {
        t("Pause & Switch All to Direct", "Tạm dừng & Gỡ toàn bộ về trực tiếp")
    }
    public var settingsKillSwitchDialogTitle: String {
        t("Switch all servers back to direct mode?", "Gỡ toàn bộ server về chế độ trực tiếp?")
    }
    public var settingsKillSwitchDialogConfirm: String {
        t("Switch All to Direct & Activate Kill-Switch", "Xác nhận Gỡ toàn bộ & Bật Kill-Switch")
    }
    public var settingsKillSwitchDialogMessage: String {
        t(
            "All wrapped MCP servers will be restored to their original direct configs and Start on Demand will stay paused until you resume it.",
            "Toàn bộ MCP đang bọc sẽ được khôi phục về cấu hình trực tiếp và tạm khóa cơ chế bọc cho đến khi bạn bật lại."
        )
    }
    public var settingsLazyIdleLabel: String {
        t("Sleep wrapped servers after being idle for:", "Cho server bọc ngủ sau thời gian rảnh:")
    }
    public var settingsLazyIdleFootnote: String {
        t(
            "Default 10 minutes · Frees RAM to 0 MB while tools are unused.",
            "Mặc định 10 phút · Trả 0 MB RAM cho Node/Python khi không gọi tool."
        )
    }

    public var settingsCleanupTitle: String {
        t("Clean Up & Protection", "Tự động dọn RAM & Bảo vệ")
    }
    public var settingsSafeModeLabel: String {
        t("Safe mode: Notify only, do not stop running servers automatically", "Chế độ An toàn: Chỉ nhắc, không tự động dừng")
    }
    public var settingsAutoModeLabel: String {
        t("Automatic cleanup is enabled", "Chế độ Tự động đang bật")
    }
    public var settingsUseSafeModeButton: String { t("Use Safe Mode", "Chọn Chế độ An toàn") }
    public var settingsCleanOrphansToggle: String {
        t("Clean up left-over servers after app quit", "Tự dọn server sót lại sau khi đóng app")
    }
    public var settingsStopDirectIdleToggle: String {
        t("Stop unused direct servers automatically", "Tự dừng server chưa bọc khi rảnh")
    }
    public func settingsAutoIdleStepper(_ minutes: Int) -> String {
        t(
            "Idle threshold before stopping: \(minuteCount(minutes))",
            "Ngưỡng rảnh trước khi dừng: \(minuteCount(minutes))"
        )
    }

    public var settingsProtectedAppsTitle: String {
        t("Protected Apps & Processes", "Ứng dụng & Tiến trình được bảo vệ")
    }
    public var settingsProtectedAppsPlaceholder: String {
        t("Enter Bundle ID or name (e.g. com.google.Chrome)", "Nhập Bundle ID hoặc tên (vd: com.google.Chrome)")
    }
    public var settingsAddButton: String { t("Add", "Thêm") }
    public var settingsProtectedEmpty: String {
        t(
            "No custom entries added (built-in system & AI host protections are always active).",
            "Chưa có mục nào được thêm thủ công (các ứng dụng AI & hệ thống luôn được bảo vệ mặc định)."
        )
    }

    public var settingsOpenCodeTitle: String {
        t("OpenCode Auto-Sleep", "Tự ngủ OpenCode khi rảnh")
    }
    public var settingsOpenCodeNotDetectedTitle: String {
        t("OpenCode Auto-Sleep (not detected)", "Tự ngủ OpenCode (chưa phát hiện)")
    }
    public var settingsOpenCodeEnableToggle: String {
        t("Enable OpenCode Auto-Sleep when idle", "Bật tự ngủ OpenCode khi rảnh")
    }
    public var settingsOpenCodePreviewOnlyToggle: String {
        t("Preview only (no changes — simulates without stopping)", "Chỉ mô phỏng, chưa tắt thật (Preview only)")
    }
    public func settingsOpenCodeStepper(_ minutes: Int) -> String {
        t(
            "Idle threshold before sleep: \(minuteCount(minutes))",
            "Ngưỡng rảnh trước khi ngủ: \(minuteCount(minutes))"
        )
    }
    public var settingsOpenCodeFootnote: String {
        t(
            "Sleeps only when 5 safety checks pass + confirmed twice 60s apart (protects active terminal sessions).",
            "Chỉ ngủ khi đủ 5 điều kiện an toàn + xác nhận 2 lần cách nhau 60 giây (bảo vệ phiên terminal đang chạy)."
        )
    }
    public func settingsOpenCodeLastNote(_ note: String) -> String {
        t("Latest preview/run note: \(note)", "Ghi nhận gần nhất: \(note)")
    }
    public func settingsOpenCodeLastFreed(_ mb: UInt64) -> String {
        t("Freed in last sleep: ~\(formatMemoryMB(mb))", "Đã giải phóng ở lần tự ngủ gần nhất: ~\(formatMemoryMB(mb))")
    }
    public var settingsOpenCodeNoHistory: String {
        t("No preview or sleep activity recorded yet.", "Chưa có ghi nhận mô phỏng hoặc tự ngủ gần đây.")
    }

    public var settingsHelperCardTitle: String {
        t("Background Helper & Uninstall", "Trình nền Background Helper & Gỡ cài đặt")
    }
    public var settingsHelperStatusConnected: String { t("Running", "Đang chạy") }
    public var settingsHelperStatusOffline: String { t("Not Running", "Chưa chạy") }
    public func settingsHelperVersionLabel(_ version: String) -> String {
        let display = version.isEmpty ? "—" : version
        return t("Version: \(display)", "Phiên bản: \(display)")
    }
    public func settingsWrappedCountLabel(_ count: Int) -> String {
        t("Start on Demand active for: \(serverCount(count))", "Đang bật Khởi động khi cần: \(serverCount(count))")
    }
    public var settingsReinstallHelperButton: String {
        t("Reinstall / Update Helper", "Cài lại / Cập nhật Helper")
    }
    public var settingsUninstallHelperButton: String {
        t("Uninstall Background Helper", "Gỡ cài đặt Background Helper")
    }
    public var settingsUninstallDialogTitle: String {
        t("Uninstall Background Helper?", "Gỡ cài đặt Background Helper?")
    }
    public func settingsUninstallDialogMessage(wrappedCount: Int) -> String {
        if language == .en {
            return "Restore \(serverCount(wrappedCount)) to original configs, stop the background helper, and remove CLI/daemon binaries? Your config backups in ~/.local/share/mcp-pulse/backups/ will be kept."
        }
        return "Khôi phục \(serverCount(wrappedCount)) về cấu hình gốc, dừng trình nền và xóa các file CLI/daemon? Bản sao lưu cấu hình trong ~/.local/share/mcp-pulse/backups/ vẫn được giữ nguyên."
    }
    public var settingsUninstallConfirmButton: String {
        t("Restore Configs & Uninstall", "Khôi phục & Gỡ cài đặt")
    }

    // MARK: - Settings Diff Values

    public var diffOn: String { t("ON", "BẬT") }
    public var diffOff: String { t("OFF", "TẮT") }
    public var diffOpenCodePreview: String { t("Preview only", "Chỉ mô phỏng") }
    public var diffOpenCodeActive: String { t("Active", "Bật thật") }
    public var diffLabelStartOnDemand: String { t("Start on Demand", "Khởi động khi cần") }
    public var diffLabelStartOnDemandIdle: String { t("Start on Demand sleep timer", "Thời gian ngủ Khởi động khi cần") }
    public var diffLabelCleanOrphans: String { t("Clean up left-over servers", "Dọn server sót lại") }
    public var diffLabelStopDirectIdle: String { t("Stop unused direct servers", "Tự dừng server chưa bọc") }
    public var diffLabelStopDirectIdleTimer: String { t("Direct server idle timer", "Ngưỡng rảnh server chưa bọc") }
    public var diffLabelProtectedApps: String { t("Protected apps list", "Danh sách ứng dụng bảo vệ") }
    public var diffLabelOpenCodeMode: String { t("OpenCode Auto-Sleep", "Tự ngủ OpenCode") }
    public var diffLabelOpenCodeTimer: String { t("OpenCode idle timer", "Ngưỡng rảnh OpenCode") }
    public func diffLabelAutoWrapClient(_ client: String) -> String {
        t("Auto-Wrap Safe Mode (\(clientDisplayName(client)))", "Tự động bọc an toàn (\(clientDisplayName(client)))")
    }

    // MARK: - Audit Tab

    public var auditHeaderTitle: String { t("Activity & Cleanup Audit Log", "Nhật ký giao dịch & dọn dẹp") }
    public var auditRefreshButton: String { t("Refresh", "Làm mới") }
    public var auditEmptyTitle: String { t("No activity recorded yet", "Chưa có nhật ký hoạt động") }
    public var auditLoadingText: String { t("Loading audit log...", "Đang tải nhật ký...") }
    public var auditEmptyDescription: String {
        t(
            "Cleanups, stopped processes, and config toggles will appear here.",
            "Các thao tác dọn rác, dừng tiến trình và bật/tắt config sẽ xuất hiện ở đây."
        )
    }
    public var auditPreviewBadge: String { t("Preview", "Xem trước") }
    public var auditUndoButton: String { t("Undo Config", "Hoàn tác Config") }
    public var auditAutoCleanupBadge: String { t("Auto-Cleanup", "Tự động dọn") }

    // MARK: - Coordinator Action Notices

    public func noticeKillCompleted(pid: UInt32, freedMb: UInt64) -> String {
        t(
            "Stopped PID \(pid), freed ~\(formatMemoryMB(freedMb))",
            "Đã dừng PID \(pid), giải phóng ~\(formatMemoryMB(freedMb))"
        )
    }
    public func noticeKillingPid(pid: UInt32, jobPrefix: String) -> String {
        t("Stopping PID \(pid) (Job \(jobPrefix))", "Đang dừng PID \(pid) (Job \(jobPrefix))")
    }
    public func noticeConfigChanged(client: String, server: String, enabled: Bool) -> String {
        let state = enabled ? t("Enabled", "Đã bật") : t("Disabled", "Đã tắt")
        return "\(state) \(server) (\(clientDisplayName(client)))"
    }
    public func noticeAutoCleanup(reason: String, count: Int, freedMb: UInt64) -> String {
        t(
            "Auto-Cleanup (\(reason)): stopped \(processCount(count)) (~\(formatMemoryMB(freedMb)))",
            "Tự động dọn (\(reason)): đã dọn \(processCount(count)) (~\(formatMemoryMB(freedMb)))"
        )
    }
    public func noticeFlagIgnored(client: String, server: String, reason: String) -> String {
        t(
            "\(clientDisplayName(client))/\(server) ignored disable flag (\(reason)) — stash required",
            "\(clientDisplayName(client))/\(server) bỏ qua cờ tắt (\(reason)) — cần Stash"
        )
    }
    public func noticeCleanedTrash(freedMb: UInt64?) -> String {
        if let freedMb {
            return t(
                "Cleanup finished, freed ~\(formatMemoryMB(freedMb))",
                "Đã dọn rác, giải phóng ~\(formatMemoryMB(freedMb))"
            )
        }
        return t(
            "Sent cleanup command for duplicate/left-over MCPs",
            "Đã gửi lệnh dọn MCP trùng lặp / sót lại"
        )
    }
    public func noticeProfileApplied(_ name: String) -> String {
        t("Applied profile \(name)", "Đã áp dụng profile \(name)")
    }
    public var noticeSettingsSaved: String {
        t("Settings saved.", "Đã lưu cấu hình.")
    }
    public func noticeGracefulQuitSent(_ name: String) -> String {
        t("Sent quit request to \(name)", "Đã gửi yêu cầu đóng nhẹ tới \(name)")
    }
    public func errorGracefulQuitFailed(_ name: String) -> String {
        t(
            "Could not quit \(name) gracefully (may not be a .app bundle or PID changed)",
            "Không thể đóng nhẹ \(name) (có thể không phải .app hoặc PID đã đổi)"
        )
    }
    public func noticeWrap(client: String, server: String, dryRun: Bool) -> String {
        if dryRun {
            return t(
                "Previewed Start on Demand for \(server) (\(clientDisplayName(client)))",
                "Xem trước Khởi động khi cần cho \(server) (\(clientDisplayName(client)))"
            )
        }
        return t(
            "Enabled Start on Demand for \(server) (\(clientDisplayName(client)))",
            "Đã bật Khởi động khi cần cho \(server) (\(clientDisplayName(client)))"
        )
    }
    public func noticeUnwrap(client: String, server: String, dryRun: Bool) -> String {
        if dryRun {
            return t(
                "Previewed switching \(server) (\(clientDisplayName(client))) to direct mode",
                "Xem trước chuyển \(server) (\(clientDisplayName(client))) về trực tiếp"
            )
        }
        return t(
            "Switched \(server) (\(clientDisplayName(client))) back to direct mode",
            "Đã chuyển \(server) (\(clientDisplayName(client))) về trực tiếp"
        )
    }
    public func noticeUnwrapAll(count: UInt64?, dryRun: Bool) -> String {
        if dryRun {
            return count.map {
                t("Preview: would switch \($0) wrapped server(s) to direct", "Xem trước: sẽ chuyển \($0) MCP về trực tiếp")
            } ?? t("Previewed switching all servers to direct", "Đã xem trước chuyển toàn bộ về trực tiếp")
        }
        return count.map {
            t("Switched \($0) wrapped server(s) back to direct", "Đã chuyển \($0) MCP về trực tiếp")
        } ?? t("Switched all wrapped servers back to direct", "Đã chuyển toàn bộ MCP về trực tiếp")
    }
    public func noticeProxyWake(_ serverId: String) -> String {
        t("Waking \(serverId)...", "Đang đánh thức \(serverId)...")
    }
    public func noticeProxySleep(_ serverId: String) -> String {
        t("Put \(serverId) to sleep (0 MB)", "Đã cho \(serverId) ngủ (0 MB)")
    }
    public func noticeProxyRefresh(_ serverId: String) -> String {
        t("Refreshed tool list cache for \(serverId)", "Đã làm mới danh sách tool cho \(serverId)")
    }
    public func noticeDismissedRestartBanner(_ client: String) -> String {
        t(
            "Dismissed restart reminder for \(clientDisplayName(client))",
            "Đã ẩn nhắc mở lại cho \(clientDisplayName(client))"
        )
    }
    public func noticeOpenCodeAutoSleep(enabled: Bool, dryRun: Bool, idleMinutes: UInt32) -> String {
        guard enabled else {
            return t("Disabled OpenCode Auto-Sleep", "Đã tắt Tự ngủ OpenCode")
        }
        let mode = dryRun ? diffOpenCodePreview : diffOpenCodeActive
        return t(
            "Saved OpenCode Auto-Sleep (\(mode), \(minuteCount(Int(idleMinutes))))",
            "Đã lưu Tự ngủ OpenCode (\(mode), \(minuteCount(Int(idleMinutes))))"
        )
    }
    public func noticeLazyProxyConfig(idleMinutes: UInt32, killSwitch: Bool) -> String {
        if killSwitch {
            return t(
                "Kill-Switch activated — switched all servers back to direct mode",
                "Đã kích hoạt Kill-Switch — gỡ toàn bộ về trực tiếp"
            )
        }
        return t(
            "Saved Start on Demand settings (sleep after \(minuteCount(Int(idleMinutes))))",
            "Đã lưu Khởi động khi cần (ngủ sau \(minuteCount(Int(idleMinutes))))"
        )
    }

    // MARK: - v2.2 Tab 1 Filters, WrapAllSafe, Restart Banner & Cross-App Sync

    public var mcpFilterRunning: String { t("Running", "Đang chạy") }
    public var mcpFilterStartOnDemand: String { t("Start on Demand", "Khởi động khi cần") }
    public var mcpFilterDirect: String { t("Direct", "Trực tiếp") }
    public var mcpFilterAll: String { t("All", "Tất cả") }
    public var mcpClientFilterAllApps: String { t("All Apps", "Tất cả ứng dụng") }

    public func mcpWrapAllSafeButton(count: Int) -> String {
        t(
            "Enable Start on Demand for All Safe (\(count))",
            "Bật Khởi động khi cần cho tất cả mục an toàn (\(count))"
        )
    }
    public var wrapAllSafeModalTitle: String {
        t("Enable Start on Demand for All Safe", "Bật Khởi động khi cần cho các server an toàn")
    }
    public func wrapAllSafeCounts(toWrap: Int, alreadyWrapped: Int, excluded: Int) -> String {
        t(
            "\(toWrap) to wrap / \(alreadyWrapped) already wrapped (skip) / \(excluded) excluded",
            "\(toWrap) sẽ bọc / \(alreadyWrapped) đã bọc (bỏ qua) / \(excluded) loại trừ"
        )
    }
    public func safetyClassLabel(_ safetyClass: String) -> String {
        switch safetyClass.lowercased() {
        case "browser": return t("Browser", "Trình duyệt")
        case "stateful": return t("Stateful", "Có trạng thái")
        default: return t("Stateless", "Không trạng thái")
        }
    }
    public var wrapAllSafeHasEnvBadge: String {
        t("Env secrets (0600 local)", "Biến môi trường (0600 cục bộ)")
    }
    public var wrapAllSafeCandidatesTitle: String {
        t("Eligible Servers to Enable", "Các server đủ điều kiện sẽ bọc")
    }
    public var wrapAllSafeExcludedTitle: String {
        t("Excluded Targets", "Các mục được loại trừ")
    }
    public var wrapAllSafeNoCandidates: String {
        t("No eligible unwrapped stdio servers found.", "Không có server stdio nào cần bọc thêm.")
    }
    public var wrapAllSafeConfirmCheckbox: String {
        t(
            "I understand these servers will start on demand and running apps will need a restart.",
            "Tôi hiểu các server này sẽ khởi động khi cần và các ứng dụng đang chạy cần được mở lại."
        )
    }
    public func wrapAllSafeExecuteButton(count: Int) -> String {
        t("Enable Start on Demand (\(count))", "Bật Khởi động khi cần (\(count))")
    }
    public func wrapAllSafePartialFailureTitle(wrapped: Int, failed: Int) -> String {
        t(
            "Partial failure: \(wrapped) wrapped, \(failed) failed",
            "Thất bại một phần: \(wrapped) thành công, \(failed) lỗi"
        )
    }
    public func wrapAllSafePartialFailureSummary(wrapped: Int, failed: Int) -> String {
        t(
            "Wrap All Safe finished with errors: \(wrapped) wrapped, \(failed) failed.",
            "Bật hàng loạt gặp lỗi: \(wrapped) thành công, \(failed) thất bại."
        )
    }
    public func wrapAllSafeSuccessSummary(wrapped: Int, skipped: Int) -> String {
        t(
            "Enabled Start on Demand for \(wrapped) server(s) (\(skipped) already wrapped).",
            "Đã bật Khởi động khi cần cho \(wrapped) server (\(skipped) đã bọc sẵn)."
        )
    }
    public var wrapAllSafeRetryFailedOnly: String {
        t("Retry Failed Only", "Thử lại các mục lỗi")
    }
    public var wrapAllSafeColumnClient: String { t("Client", "Ứng dụng") }
    public var wrapAllSafeColumnServer: String { t("Server", "Server") }
    public var wrapAllSafeColumnError: String { t("Error", "Lỗi") }
    public var done: String { t("Done", "Xong") }

    public func mcpAggregateRestartBanner(count: Int) -> String {
        t(
            "Restart \(count) apps to activate Start on Demand",
            "Khởi động lại \(count) ứng dụng để kích hoạt Khởi động khi cần"
        )
    }

    public func mcpConfigSourceBadge(_ clientDisplayName: String) -> String {
        t("Config: \(clientDisplayName)", "Cấu hình: \(clientDisplayName)")
    }

    public func portKillRiskDigestLabel(_ digest: String) -> String {
        t("Risk: \(digest)", "Rủi ro: \(digest)")
    }
    public var mcpPendingFirstLaunchPill: String {
        t("Pending first launch", "Chờ mở lần đầu")
    }
    public var mcpQuitAppButton: String { t("Quit App", "Đóng ứng dụng") }

    public var mcpShareToAppsButton: String { t("Share to Apps…", "Chia sẻ sang app khác…") }
    public var mcpCopyProxyCommandButton: String { t("Copy Proxy Command", "Sao chép lệnh Proxy") }
    public var mcpInstallHelperFirstTooltip: String {
        t("Install Background Helper first", "Hãy cài đặt Background Helper trước")
    }
    public var mcpCopiedProxyCommand: String {
        t("Copied proxy command", "Đã sao chép lệnh proxy")
    }
    public var mcpReleaseLockSleepNowButton: String {
        t("Release Lock / Sleep Now", "Gỡ khóa / Cho ngủ ngay")
    }
    public func mcpLockedByLabel(host: String, pid: UInt32) -> String {
        t("Locked by \(host) (PID \(pid))", "Đang khóa bởi \(host) (PID \(pid))")
    }
    public func noticeBreakServerLock(_ serverId: String) -> String {
        t(
            "Released consumer lock and put \(serverId) to sleep",
            "Đã gỡ khóa và cho \(serverId) ngủ"
        )
    }

    public func shareSheetTitle(server: String) -> String {
        t("Share \"\(server)\" to AI Apps", "Chia sẻ \"\(server)\" sang các AI App")
    }
    public func shareSheetSubtitle(sourceClient: String) -> String {
        t(
            "Source: \(clientDisplayName(sourceClient)) — injects lightweight proxy stub only (zero secrets copied).",
            "Nguồn: \(clientDisplayName(sourceClient)) — chỉ chèn proxy stub nhẹ (không sao chép secret)."
        )
    }
    public var shareTargetAppsTitle: String {
        t("Select Target Configs", "Chọn cấu hình đích")
    }
    public var shareAlreadySyncedBadge: String {
        t("Synced", "Đã đồng bộ")
    }
    public var shareHermesUnsupportedNote: String {
        t(
            "Hermes uses YAML config (toggle only — syncing is not supported).",
            "Hermes dùng cấu hình YAML (chỉ hỗ trợ bật/tắt — không hỗ trợ đồng bộ)."
        )
    }
    public var shareStatefulWarningTitle: String {
        t("Single-Consumer Lock Warning", "Cảnh báo Khóa Đơn Tiêu Thụ")
    }
    public func shareStatefulWarningBody(safetyClass: String) -> String {
        t(
            "This \(safetyClassLabel(safetyClass)) server maintains stateful sessions or a browser profile, so only one AI app can hold it active at a time. Contending apps receive a busy lock until idle or released.",
            "Server \(safetyClassLabel(safetyClass)) này giữ phiên trạng thái hoặc hồ sơ trình duyệt, nên chỉ một ứng dụng AI được chạy tại một thời điểm. Ứng dụng khác sẽ nhận báo bận cho tới khi được nhả khóa."
        )
    }
    public var shareStatefulConfirmToggle: String {
        t(
            "I understand only one AI app can hold an active session lock at a time",
            "Tôi hiểu mỗi thời điểm chỉ có một ứng dụng AI được giữ khóa hoạt động"
        )
    }
    public func shareConfirmSyncButton(count: Int) -> String {
        t("Share to \(count) App(s)", "Chia sẻ tới \(count) App")
    }
    public var shareConflictDialogTitle: String {
        t("Target Name Conflict", "Xung đột tên ở ứng dụng đích")
    }
    public func shareConflictMessage(conflict: ConflictDetail) -> String {
        let clientName = clientDisplayName(conflict.targetClient)
        if conflict.existingKind == "other_pulse_link" {
            return t(
                "\(clientName) already has a server named \"\(conflict.targetServerName)\" linked from another Pulse source (\(conflict.existingSourceId ?? "unknown")).",
                "\(clientName) đã có server tên \"\(conflict.targetServerName)\" đang liên kết từ một nguồn Pulse khác (\(conflict.existingSourceId ?? "không rõ"))."
            )
        }
        return t(
            "\(clientName) already defines its own server named \"\(conflict.targetServerName)\". Skip this target or create a shared alias?",
            "\(clientName) đã có sẵn server riêng tên \"\(conflict.targetServerName)\". Bỏ qua app này hay tạo tên thay thế?"
        )
    }
    public var shareConflictSkipButton: String { t("Skip", "Bỏ qua") }
    public func shareConflictUseAliasButton(alias: String) -> String {
        t("Use Alias (\(alias))", "Dùng tên thay thế (\(alias))")
    }
    public func mcpUnsyncTooltip(client: String, server: String) -> String {
        t(
            "Remove synced link \"\(server)\" from \(clientDisplayName(client))",
            "Gỡ liên kết \"\(server)\" khỏi \(clientDisplayName(client))"
        )
    }
    public func noticeSyncCompleted(count: Int, server: String, dryRun: Bool) -> String {
        if dryRun {
            return t(
                "Previewed sharing \(server) to \(count) app(s)",
                "Đã xem trước chia sẻ \(server) tới \(count) ứng dụng"
            )
        }
        return t(
            "Shared \(server) to \(count) app(s)",
            "Đã chia sẻ \(server) tới \(count) ứng dụng"
        )
    }
    public func noticeUnsyncCompleted(client: String, server: String) -> String {
        t(
            "Removed synced link \(server) from \(clientDisplayName(client))",
            "Đã gỡ liên kết \(server) khỏi \(clientDisplayName(client))"
        )
    }

    public func unwrapCascadeDialogTitle(server: String) -> String {
        t(
            "Unwrap \"\(server)\" and Remove Synced Links?",
            "Gỡ bọc \"\(server)\" và xóa các liên kết đồng bộ?"
        )
    }
    public func unwrapCascadeDialogMessage(server: String, clients: [String]) -> String {
        let list = clients.map { clientDisplayName($0) }.joined(separator: ", ")
        return t(
            "\"\(server)\" is currently shared to: \(list). Switching to Direct will remove those synced proxy entries from all linked apps first.",
            "\"\(server)\" đang được chia sẻ tới: \(list). Chuyển về chạy trực tiếp sẽ gỡ các proxy đồng bộ khỏi những ứng dụng đó trước."
        )
    }
    public var unwrapCascadeConfirmButton: String {
        t("Switch to Direct & Unlink", "Chuyển về trực tiếp & Gỡ liên kết")
    }

    // MARK: - v2.2 Tab 3 Profiles & User Snapshots

    public var settingsSaveCurrentProfileButton: String {
        t("Save Current Setup as Profile", "Lưu thiết lập hiện tại thành Profile")
    }
    public var settingsBuiltinProfilesTitle: String {
        t("Universal Presets", "Bộ cấu hình có sẵn")
    }
    public var settingsUserSnapshotsTitle: String {
        t("Saved Snapshots", "Ảnh chụp cấu hình đã lưu")
    }
    public var settingsNoUserSnapshots: String {
        t(
            "No saved snapshots yet. Capture your current setup to switch configurations cleanly.",
            "Chưa có snapshot nào. Lưu cấu hình hiện tại để chuyển đổi nhanh khi cần."
        )
    }
    public func settingsProfileEntryCount(_ count: Int) -> String {
        t("\(formatInt(count)) entries", "\(formatInt(count)) mục")
    }
    public var settingsDeleteProfileButton: String { t("Delete", "Xóa") }
    public func settingsDeleteProfileConfirmTitle(name: String) -> String {
        t("Delete Profile \"\(name)\"?", "Xóa Profile \"\(name)\"?")
    }
    public func settingsDeleteProfileConfirmMessage(name: String) -> String {
        t(
            "Remove saved snapshot \"\(name)\" from user_profiles.toml? Active MCP configs on disk will not be modified.",
            "Xóa snapshot \"\(name)\" khỏi user_profiles.toml? Các cấu hình MCP đang chạy sẽ không bị thay đổi."
        )
    }
    public var saveProfileSheetTitle: String {
        t("Save Current Setup as Profile", "Lưu thiết lập hiện tại thành Profile")
    }
    public var saveProfileNameLabel: String { t("Profile Name", "Tên Profile") }
    public var saveProfileNamePlaceholder: String { t("e.g. coding-minimal", "vd: coding-minimal") }
    public var saveProfileDescriptionLabel: String { t("Description (optional)", "Mô tả (không bắt buộc)") }
    public var saveProfileDescriptionPlaceholder: String {
        t("What this setup is optimized for", "Ghi chú cho cấu hình này")
    }
    public var saveProfileSaveButton: String { t("Save Profile", "Lưu Profile") }
    public func saveProfileOverwritePrompt(name: String) -> String {
        t(
            "A profile named \"\(name)\" already exists. Overwrite it?",
            "Đã có profile tên \"\(name)\". Bạn có muốn ghi đè không?"
        )
    }
    public var saveProfileOverwriteConfirmButton: String { t("Overwrite", "Ghi đè") }
    public func noticeProfileSaved(name: String) -> String {
        t("Saved current setup as profile \"\(name)\"", "Đã lưu thiết lập hiện tại thành profile \"\(name)\"")
    }
    public func noticeProfileDeleted(name: String) -> String {
        t("Deleted profile \"\(name)\"", "Đã xóa profile \"\(name)\"")
    }
    public var profileMemorySaverNoChanges: String {
        t("No heavy browser MCPs detected (0 changes)", "Không phát hiện MCP trình duyệt nặng nào (0 thay đổi)")
    }
    public func profileRestoreAppliedSummary(profile: String, count: Int) -> String {
        t(
            "Applied profile \"\(profile)\" (\(count) change(s))",
            "Đã áp dụng profile \"\(profile)\" (\(count) thay đổi)"
        )
    }
    public func profileRestoreMissingWarning(profile: String, applied: Int, missingCount: Int) -> String {
        t(
            "Applied \"\(profile)\" (\(applied) change(s)), skipped \(missingCount) missing server(s).",
            "Đã áp dụng \"\(profile)\" (\(applied) thay đổi), bỏ qua \(missingCount) server không còn tồn tại."
        )
    }
    public var profileRestoreMissingListTitle: String {
        t("Missing servers skipped during restore:", "Các server không còn tồn tại đã được bỏ qua:")
    }
    public var profileRestoreWarningsTitle: String {
        t("Warnings:", "Cảnh báo:")
    }

    // MARK: - v2.3 Handshake, Quarantine, Reconcile & Security Notices

    public func handshakeMajorMismatch(daemonMajor: Int, daemonMinor: Int) -> String {
        t(
            "Incompatible background helper protocol v\(daemonMajor).\(daemonMinor) (expected v2.x). Reinstall helpers from Onboarding or Settings.",
            "Giao thức trình nền v\(daemonMajor).\(daemonMinor) không tương thích (yêu cầu v2.x). Hãy cài đặt lại helper trong Cài đặt."
        )
    }

    public func handshakeMinorCompatibilityNotice(daemonVersion: String) -> String {
        t(
            "Connected to older v\(daemonVersion) helper in compatibility mode — some v2.5 controls may be unavailable.",
            "Đang kết nối trình nền cũ v\(daemonVersion) ở chế độ tương thích — một số tính năng v2.5 có thể chưa khả dụng."
        )
    }

    public var quarantineTitle: String {
        t("Daemon Startup Quarantine", "Trình nền đang bị cách ly khởi động")
    }
    public var quarantineResolveCommandHint: String {
        "mcp-pulse daemon resolve-quarantine --confirm"
    }
    public func quarantinePathLabel(_ path: String) -> String {
        t("Quarantine artifact: \(path)", "Tệp cách ly: \(path)")
    }
    public var quarantineResolveGuide: String {
        t(
            "Run the recovery command in Terminal after reviewing the quarantined file, then kickstart the helper:",
            "Hãy kiểm tra tệp cách ly, chạy lệnh khôi phục trong Terminal rồi nhấn Khởi động lại helper:"
        )
    }
    public var kickstartDaemonButton: String {
        t("Kickstart Helper", "Khởi động lại Helper")
    }
    public var reconcileModalTitle: String {
        t("Reconcile Pending Transaction", "Đối soát giao dịch đang chờ")
    }
    public var reconcileConfirmButton: String {
        t("Reconcile & Continue", "Xác nhận đối soát")
    }
    public var reconcileCancelButton: String {
        t("Dismiss", "Đóng")
    }
    public func reconcilePromptBody(key: String, opHint: String?, targetHint: String?) -> String {
        let detail = [opHint, targetHint].compactMap { $0 }.joined(separator: " · ")
        if detail.isEmpty {
            return t(
                "Transaction key \"\(key)\" needs explicit reconciliation before retrying.",
                "Khóa giao dịch \"\(key)\" cần được đối soát trước khi thử lại."
            )
        }
        return t(
            "Transaction \"\(key)\" (\(detail)) needs explicit reconciliation before retrying.",
            "Giao dịch \"\(key)\" (\(detail)) cần được đối soát trước khi thử lại."
        )
    }
    public func noticeReconcileCompleted(_ key: String) -> String {
        t(
            "Reconciled transaction key \"\(key)\". You can retry the action now.",
            "Đã đối soát khóa giao dịch \"\(key)\". Bạn có thể thử lại thao tác."
        )
    }
    public func noticeHostRestarted(_ client: String) -> String {
        t("Restarted \(clientDisplayName(client))", "Đã khởi động lại \(clientDisplayName(client))")
    }
    public func noticeCliReloadHint(_ client: String) -> String {
        t(
            "Reload \(clientDisplayName(client)) in its terminal session (GUI apps were left untouched).",
            "Hãy tải lại \(clientDisplayName(client)) ngay trong terminal (không tự đóng ứng dụng desktop)."
        )
    }
    public func noticeUndoAuditCompleted(_ txId: String) -> String {
        t(
            "Safely restored config for transaction \(String(txId.prefix(8))).",
            "Đã hoàn tác cấu hình an toàn cho giao dịch \(String(txId.prefix(8)))."
        )
    }
    public func noticeAutoWrapUpdated(_ client: String) -> String {
        t(
            "Updated Auto-Wrap Safe Mode for \(clientDisplayName(client))",
            "Đã cập nhật Tự động bọc an toàn cho \(clientDisplayName(client))"
        )
    }
    public var noticeAutoWrapPaused24h: String {
        t("Paused Auto-Wrap for 24 hours", "Đã tạm dừng Tự động bọc trong 24 giờ")
    }
    public var noticeAutoWrapResumed: String {
        t("Resumed Auto-Wrap Safe Mode", "Đã bật lại Tự động bọc an toàn")
    }
    public func noticeReviewApproved(_ instanceKey: String) -> String {
        t("Approved and queued wrap for \(instanceKey)", "Đã duyệt bọc cho \(instanceKey)")
    }
    public func noticeReviewRejected(_ instanceKey: String) -> String {
        t("Rejected & opted out \(instanceKey)", "Đã từ chối và loại trừ \(instanceKey)")
    }
    public func noticeReviewSupersededByNewerDrift(_ target: String) -> String {
        t(
            "Superseded by newer tool drift for \(target) — please review the latest item in Review Queue.",
            "Đã có thay đổi tool mới hơn cho \(target) — vui lòng duyệt mục mới nhất trong Hàng đợi cần duyệt."
        )
    }
    public func noticeReviewNotResolved(_ target: String) -> String {
        t(
            "Review item for \(target) was not resolved — queue refreshed.",
            "Mục cần duyệt cho \(target) chưa được chốt — đã làm mới hàng đợi."
        )
    }
    public func noticeBinaryReResolved(_ server: String) -> String {
        t("Re-resolved binary digest for \(server)", "Đã cập nhật lại dấu vết binary cho \(server)")
    }
    public func noticeAutoSleepEligibilityUpdated(_ server: String, eligible: Bool) -> String {
        eligible
            ? t("Enabled Auto-Sleep for \(server)", "Đã bật Tự ngủ cho \(server)")
            : t("Pinned \(server) awake (Auto-Sleep disabled)", "Đã giữ \(server) luôn thức (tắt Tự ngủ)")
    }
    public var noticePathSnapshotRefreshed: String {
        t("Refreshed Shell PATH snapshot", "Đã làm mới ảnh chụp Shell PATH")
    }
    public func errorLegacyProcessGone(pid: UInt32) -> String {
        t("Process PID \(pid) is no longer running.", "Tiến trình PID \(pid) không còn chạy.")
    }

    // MARK: - v2.3 Labels (System Groups, Caller Kind, Match State, Reason Codes, Restart, Binary Health)

    public func systemGroupLabel(_ kind: String?) -> String {
        switch kind {
        case "macos_system": return t("macOS System", "Hệ thống macOS")
        case "ai_host": return t("AI Host", "Ứng dụng AI")
        case "user_app": return t("User App", "Ứng dụng người dùng")
        default: return t("System", "Hệ thống")
        }
    }

    public func callerKindBadge(_ callerKind: String, fallbackCaller: String) -> String {
        switch callerKind {
        case "ui": return t("UI", "Giao diện")
        case "cli": return "CLI"
        case "auto_reaper": return t("Auto-Reap", "Tự động dọn")
        case "auto_wrap": return t("Auto-Wrap", "Tự động bọc")
        case "broker": return t("Proxy", "Proxy")
        default:
            let lower = fallbackCaller.lowercased()
            if lower.contains("auto") { return t("Auto-Reap", "Tự động dọn") }
            if lower.contains("cli") { return "CLI" }
            if !callerKind.isEmpty { return callerKind }
            return t("UI", "Giao diện")
        }
    }

    public func profileMatchBadge(_ matchState: String, active: Bool) -> (label: String, isMatched: Bool) {
        switch matchState {
        case "exact", "matched":
            return (t("Matched", "Đang khớp"), true)
        case "partial", "modified":
            return (t("Modified", "Đã chỉnh sửa"), false)
        case "mismatch", "empty", "not_active":
            return (t("Not Active", "Chưa áp dụng"), false)
        default:
            return active ? (t("Matched", "Đang khớp"), true) : (t("Not Active", "Chưa áp dụng"), false)
        }
    }

    public func blockedReasonLabel(_ code: String, fallback: String? = nil) -> String {
        switch code {
        case "hermes_no_wrap_v2":
            return t("Hermes uses toggle only (wrapping disabled in v2).", "Hermes chỉ hỗ trợ bật/tắt (chưa hỗ trợ bọc).")
        case "remote_transport_no_wrap":
            return t("Remote HTTP/SSE endpoint — no local process to wrap.", "Máy chủ HTTP/SSE từ xa — không có tiến trình cục bộ để bọc.")
        case "non_wrappable_entry":
            return t("Entry format cannot be wrapped safely.", "Định dạng mục này không thể bọc an toàn.")
        case "disabled_before_wrap":
            return t("Server is currently disabled — enable it before wrapping.", "Server đang tắt — hãy bật trước khi bọc.")
        case "denylist":
            return t("Excluded by safety denylist.", "Nằm trong danh sách loại trừ an toàn.")
        case "kill_switch_active":
            return t("Kill-Switch v2 is currently active.", "Công tắc ngắt v2 đang bật.")
        case "already_wrapped":
            return t("Already running on Start on Demand.", "Đã bật Khởi động khi cần.")
        case "project_scoped_read_only":
            return t("Project-scoped config is read-only here.", "Cấu hình theo dự án chỉ đọc tại đây.")
        case "synced_stub":
            return t("Linked from another app (manage on primary host).", "Liên kết đồng bộ từ app khác (quản lý ở host chính).")
        case "missing_command":
            return t("Missing executable command in config.", "Thiếu lệnh thực thi trong cấu hình.")
        case "unexpanded_host_vars", "unexpanded_variable", "unexpanded_env_var":
            return t("Contains unexpanded variable/placeholder (${VAR}) — cannot wrap safely.", "Chứa biến chưa giải giá trị (${VAR}) — không thể bọc an toàn.")
        case "unsupported_env_file", "env_file_unsupported":
            return t("Uses envFile directive — wrap disabled to avoid losing variables.", "Dùng chỉ thị envFile — tắt bọc để tránh mất biến môi trường.")
        case "unsupported_codex_env_vars", "codex_env_vars_unsupported":
            return t("Uses Codex env_vars pass-through — cannot wrap safely.", "Dùng env_vars của Codex — không thể bọc an toàn.")
        default:
            return fallback ?? code
        }
    }

    public func reviewReasonLabel(_ code: String) -> String {
        switch code {
        case "ambiguous_opencode_schema":
            return t("Ambiguous OpenCode schema", "Cấu hình OpenCode không rõ ràng")
        case "package_runner_or_container":
            return t("Uses package runner / container (npx/uvx/docker)", "Chạy qua bộ nạp gói / container (npx/uvx/docker)")
        case "relative_command_path":
            return t("Relative executable path", "Đường dẫn lệnh tương đối")
        case "host_path_mismatch":
            return t("Shell PATH differs from snapshot", "Shell PATH khác với ảnh chụp an toàn")
        case "script_or_shebang":
            return t("Script / shebang instead of Mach-O binary", "Là script / shebang thay vì Mach-O thuần")
        case "not_standalone_macho":
            return t("Not a standalone Mach-O executable", "Không phải file thực thi Mach-O độc lập")
        case "interpreter_or_runner_binary":
            return t("Interpreter or runtime launcher", "Chạy thông qua trình thông dịch")
        case "interpreter_signing_id":
            return t("Runtime signing ID flagged for review", "Chữ ký trình chạy cần kiểm tra thủ công")
        case "unresolved_executable":
            return t("Executable not found in PATH snapshot", "Không tìm thấy file thực thi trong Shell PATH")
        case "non_allowlisted_arg":
            return t("Arguments outside safe allowlist", "Tham số nằm ngoài danh sách cho phép an toàn")
        case "relative_path_arg":
            return t("Relative path argument", "Tham số chứa đường dẫn tương đối")
        case "non_tier1_env":
            return t("Contains environment variables requiring review", "Chứa biến môi trường cần duyệt thủ công")
        case "browser_or_stateful_safety_class":
            return t("Browser or stateful MCP server", "MCP dạng trình duyệt hoặc có trạng thái riêng")
        case "tool_drift", "tool_definition_drift":
            return t("Tool definitions changed since last approved pin", "Định nghĩa tool đã thay đổi so với bản ghim trước")
        case "poison_hidden_unicode", "poison_concealment_override", "poison_credential_exfil", "poison_suspicious_passthrough":
            return serverToolsPoisonFlagLabel(code)
        default:
            return code
        }
    }

    public func binaryHealthBadge(_ health: String) -> String {
        switch health {
        case "ok", "healthy", "":
            return t("Binary OK", "Binary chuẩn")
        case "changed":
            return t("Binary Changed", "Binary đã thay đổi")
        case "missing":
            return t("Binary Missing", "Thiếu binary")
        default:
            return health
        }
    }

    public func correlationBadge(_ status: String) -> String {
        switch status {
        case "exact": return t("Exact", "Chính xác")
        case "strong": return t("Strong", "Tin cậy cao")
        case "ambiguous": return t("Ambiguous", "Mơ hồ")
        default: return status
        }
    }

    public func restartActionButtonLabel(_ actionKind: String?, client: String) -> String {
        if actionKind == "cli_reload_hint" || AppTerminator.cliOnlyClientSlugs.contains(client.lowercased()) {
            return t("Reload CLI", "Tải lại CLI")
        }
        return t("Restart Host", "Khởi động lại App")
    }

    // MARK: - v2.3 UI Copy (Countdown, Review Queue, Auto-Wrap, PATH Snapshot, Onboarding Step 3)

    public func idleCountdownLabel(remainingSeconds: Int) -> String {
        let clamped = max(0, remainingSeconds)
        let mins = clamped / 60
        let secs = clamped % 60
        let clock = String(format: "%d:%02d", mins, secs)
        return t("Sleeps in \(clock)", "Ngủ sau \(clock)")
    }
    public var autoSleepToggleLabel: String { t("Auto-Sleep", "Tự ngủ") }
    public var reResolveBinaryButton: String { t("Re-Resolve Binary", "Cập nhật Binary") }
    public var killLegacyDirectButton: String { t("Stop Old Direct PID", "Dừng PID trực tiếp cũ") }
    public var duplicateActiveWarningTitle: String {
        t("Duplicate direct process still running", "Tiến trình trực tiếp cũ vẫn đang chạy song song")
    }
    public var restoreFailedWarningTitle: String {
        t("Unwrap restore failed — retry needed", "Khôi phục cấu hình gốc thất bại — cần thử lại")
    }
    public var retryUnwrapButton: String { t("Retry Unwrap", "Thử lại Bỏ bọc") }
    public var pendingUnwrapRestartsTitle: String {
        t("Hosts needing restart after Unwrap", "Ứng dụng cần khởi động lại sau khi Bỏ bọc")
    }
    public func crossClientGroupLabel(_ group: String) -> String {
        t("Shared group: \(group)", "Nhóm chung: \(group)")
    }
    public var wrapAllSafeDetailsButton: String { t("Excluded", "Bị loại trừ") }
    public var wrapAllSafeDetailsTitle: String { t("Excluded Targets", "Mục bị loại trừ khi Bọc an toàn") }
    public var reviewQueueSectionTitle: String {
        t("Review Queue", "Hàng đợi cần duyệt")
    }
    public func reviewQueueSummary(_ count: Int) -> String {
        t(
            "\(count) server(s) need manual review before wrapping.",
            "Có \(count) server cần bạn duyệt thủ công trước khi bọc."
        )
    }
    public var reviewApproveButton: String { t("Approve & Wrap", "Duyệt & Bọc") }
    public var reviewRejectButton: String { t("Reject (Opt Out)", "Từ chối (Bỏ qua)") }
    public var reviewCommandLabel: String { t("Command", "Lệnh") }
    public var reviewArgsLabel: String { t("Args", "Tham số") }
    public var reviewEnvKeysLabel: String { t("Env keys", "Khóa Env") }

    // Settings / Profiles v2.3
    public var useRecommendedSavedNotice: String {
        t("Recommended setup saved and applied.", "Đã lưu và áp dụng thiết lập khuyến nghị.")
    }
    public var autoWrapSectionTitle: String {
        t("Auto-Wrap Safe Mode", "Tự động bọc chế độ an toàn")
    }
    public var autoWrapSectionDescription: String {
        t(
            "Opt-in per AI host: only standalone Mach-O binaries wrap automatically into Start on Demand (no sharing). Scripts, package runners, and env secrets always go to Review Queue.",
            "Chọn bật cho từng ứng dụng AI: chỉ tự động bọc file Mach-O độc lập (không tự chia sẻ giữa app). Script, npx/uvx và biến môi trường luôn đưa vào Hàng đợi cần duyệt."
        )
    }
    public var autoWrapPause24hButton: String { t("Pause 24h", "Tạm dừng 24 giờ") }
    public var autoWrapResumeButton: String { t("Resume Auto-Wrap", "Tiếp tục Tự bọc") }
    public func autoWrapPausedUntilLabel(_ timestampUnix: Int64) -> String {
        let formatted = formatUnixDate(timestampUnix)
        return t("Paused until \(formatted)", "Đang tạm dừng tới \(formatted)")
    }
    public var autoWrapCircuitBreakerBadge: String { t("Circuit Breaker Tripped", "Đã ngắt mạch an toàn") }
    public var autoWrapResetBreakerButton: String { t("Reset", "Đặt lại") }
    public var autoWrapOptOutSectionTitle: String { t("Opted-Out / Rejected Servers", "Server đã từ chối tự bọc") }
    public var autoWrapUndoOptOutButton: String { t("Undo Opt-Out", "Gỡ loại trừ") }

    public var pathSnapshotSectionTitle: String { t("Shell PATH Snapshot", "Ảnh chụp Shell PATH") }
    public func pathSnapshotMetaLabel(source: String, updatedUnix: Int64) -> String {
        let formatted = formatUnixDate(updatedUnix)
        return t("Source: \(source) · Updated \(formatted)", "Nguồn: \(source) · Cập nhật \(formatted)")
    }
    public var pathSnapshotEmpty: String {
        t("No Shell PATH entries recorded yet.", "Chưa ghi nhận đường dẫn Shell PATH nào.")
    }
    public var detectShellPathButton: String { t("Detect Shell PATH", "Quét Shell PATH") }

    // Onboarding Step 3
    public var onboardingStep3Subtitle: String {
        t(
            "Optionally wrap safe standalone servers into Start on Demand or opt into Auto-Wrap Safe Mode.",
            "Bạn có thể bọc trước các server Mach-O an toàn hoặc bật Tự động bọc an toàn cho từng ứng dụng."
        )
    }
    public var onboardingStep3SkipButton: String { t("Skip for now", "Bỏ qua lúc này") }
    public var onboardingStep3DoneButton: String { t("Finish Setup", "Hoàn tất thiết lập") }
    public var onboardingWrapAllNowButton: String { t("Wrap All Safe Now", "Bọc an toàn tất cả ngay") }
    public func wrapAllSafePreviewReady(count: Int) -> String {
        t("\(count) server(s) ready to wrap safely.", "Có \(count) server sẵn sàng bọc an toàn.")
    }

    // Menu Bar additions
    public var menuBarStartHelperButton: String { t("Install / Start Helper", "Cài đặt / Bật Helper") }
    public var menuBarWrapAllSafeButton: String { t("Wrap All Safe", "Bọc an toàn") }
    public var menuBarPause24hButton: String { t("Pause Auto-Wrap 24h", "Tạm dừng bọc 24h") }
    public var menuBarResumeAutoWrapButton: String { t("Resume Auto-Wrap", "Bật lại Tự bọc") }
    public func menuBarPendingRestartsBadge(_ count: Int) -> String {
        t("\(count) restart(s) pending", "\(count) app cần khởi động lại")
    }
    public var shareAlreadySyncedTag: String { t("Already synced", "Đã đồng bộ") }
    public var shareConflictPromptTitle: String {
        t("Conflict on target host", "Phát hiện trùng tên trên ứng dụng đích")
    }

    // MARK: - v2.4 Dev Ports Tab, Safe URL Builder & Frozen Kill Sheet

    public var menuDevPortsLink: String {
        t("Dev Ports", "Cổng Dev")
    }
    public func menuDevPortsCachedCount(_ count: Int) -> String {
        let formatted = formatInt(count)
        return t("\(formatted) active", "\(formatted) cổng")
    }
    public func a11yMenuDevPortsLink(cachedCount: Int?) -> String {
        if let cachedCount {
            return t(
                "Open Dev Ports tab (\(formatInt(cachedCount)) cached ports)",
                "Mở tab Cổng Dev (đang lưu \(formatInt(cachedCount)) cổng)"
            )
        }
        return t("Open Dev Ports tab", "Mở tab Cổng Dev")
    }

    public var portsRequiresDaemonV24Title: String {
        t("Dev Ports requires daemon v2.4+", "Cổng Dev yêu cầu trình nền v2.4+")
    }
    public func portsRequiresDaemonV24Body(daemonVersion: String) -> String {
        let ver = daemonVersion.isEmpty ? "v2.3" : "v\(daemonVersion)"
        return t(
            "Your background helper is currently running \(ver). Upgrade the helper to inspect and safely stop listening TCP dev ports.",
            "Trình nền hiện đang chạy phiên bản \(ver). Hãy cập nhật trình nền để xem và dừng an toàn các cổng TCP đang lắng nghe."
        )
    }
    public var portsUpgradeHelperCTA: String {
        t("Upgrade Background Helper", "Cập nhật Trình nền")
    }

    public var portsSearchPlaceholder: String {
        t("Search port, process, runtime, or bind IP...", "Tìm cổng, tiến trình, runtime hoặc IP nghe...")
    }
    public var portsFilterDevDebug: String {
        t("Dev & Debug", "Dev & Debug")
    }
    public var portsFilterAllListening: String {
        t("Show All Listening", "Hiện tất cả cổng nghe")
    }
    public var portsRefreshButton: String {
        t("Refresh", "Làm mới")
    }
    public var portsLoadingText: String {
        t("Scanning your listening TCP ports...", "Đang quét các cổng TCP đang lắng nghe...")
    }
    public var portsEmptyTitle: String {
        t("No matching listening ports", "Không có cổng đang lắng nghe phù hợp")
    }
    public var portsEmptyDevFiltered: String {
        t(
            "No dev or debug TCP ports matched your current filter. Toggle \"Show All Listening\" to inspect all your user processes.",
            "Không tìm thấy cổng dev/debug nào khớp bộ lọc. Bật \"Hiện tất cả cổng nghe\" để xem toàn bộ cổng của bạn."
        )
    }
    public var portsEmptyInitial: String {
        t("Click Refresh to scan your user listening TCP ports.", "Nhấn Làm mới để quét các cổng TCP của người dùng hiện tại.")
    }
    public func portsGroupCount(_ count: Int) -> String {
        let formatted = formatInt(count)
        if language == .en {
            return count == 1 ? "\(formatted) port" : "\(formatted) ports"
        }
        return "\(formatted) cổng"
    }
    public func portsScopeCaption(otherUidSkipped: Int) -> String {
        t(
            "Scope: Same-UID processes only · \(formatInt(otherUidSkipped)) root/other-UID PIDs skipped",
            "Phạm vi: Chỉ tiến trình cùng UID · Đã bỏ qua \(formatInt(otherUidSkipped)) PID của root/UID khác"
        )
    }
    public func portsPartialScanBanner(reasons: [PartialScanReasonDto]) -> String {
        if reasons.isEmpty {
            return t(
                "Partial scan: some same-user processes could not be fully inspected.",
                "Quét chưa đầy đủ: một số tiến trình cùng người dùng không thể kiểm tra trọn vẹn."
            )
        }
        let reasonList = reasons.map { partialScanReasonLabel($0) }.joined(separator: ", ")
        return t(
            "Partial scan (\(reasonList)): socket visibility may be incomplete.",
            "Quét chưa đầy đủ (\(reasonList)): danh sách cổng có thể còn thiếu."
        )
    }
    public func partialScanReasonLabel(_ reason: PartialScanReasonDto) -> String {
        switch reason {
        case .sameUidEperm:
            return t("permission denied on a process", "từ chối quyền ở một tiến trình")
        case .fdCapExceeded:
            return t("file descriptor limit reached", "vượt ngưỡng số lượng FD")
        case .listenerCapExceeded:
            return t("listener cap reached", "vượt ngưỡng số lượng cổng nghe")
        case .scanTimeout:
            return t("scan timed out", "hết thời gian quét")
        case .processExitedDuringScan:
            return t("process exited during scan", "tiến trình thoát khi đang quét")
        case .unknown(let raw):
            return raw
        }
    }
    public var portsKnownDevHintBadge: String {
        t("Dev Port", "Cổng Dev")
    }
    public func portExposureBadge(_ exposure: BindExposureDto) -> String {
        switch exposure {
        case .loopback:
            return t("Loopback", "Nội bộ (Loopback)")
        case .allInterfaces:
            return t("LAN Exposed (All)", "Mở mạng LAN (Tất cả)")
        case .specificInterface:
            return t("LAN Exposed", "Mở mạng LAN")
        case .unknown(let raw):
            return raw.isEmpty ? t("Unknown", "Không rõ") : raw
        }
    }
    public var portsLanExposedGroupBadge: String {
        t("LAN Exposed", "Mở mạng LAN")
    }
    public var portsOpenInBrowserButton: String {
        t("Open in Browser", "Mở trình duyệt")
    }
    public func a11yOpenInBrowser(urlString: String, port: UInt16) -> String {
        t(
            "Open \(urlString) for port \(port) in default browser",
            "Mở \(urlString) cho cổng \(port) bằng trình duyệt mặc định"
        )
    }
    public func portUptime(_ seconds: UInt64) -> String {
        if seconds < 60 {
            return t("\(seconds)s", "\(seconds) giây")
        }
        if seconds < 3600 {
            let mins = seconds / 60
            return t("\(mins)m", "\(mins) phút")
        }
        let hours = seconds / 3600
        let mins = (seconds % 3600) / 60
        if mins == 0 {
            return t("\(hours)h", "\(hours) giờ")
        }
        return t("\(hours)h \(mins)m", "\(hours) giờ \(mins) phút")
    }
    public func portParentInGroupBadge(parentPid: UInt32) -> String {
        t("Child of PID \(parentPid)", "Con của PID \(parentPid)")
    }
    public func portStopOwnerButton() -> String {
        t("Stop", "Dừng")
    }
    public func a11yStopPortOwner(exe: String, pid: UInt32, port: UInt16) -> String {
        t(
            "Stop \(exe) PID \(pid) listening on port \(port)",
            "Dừng \(exe) PID \(pid) đang nghe trên cổng \(port)"
        )
    }
    public func portStopAllOwnersButton(count: Int) -> String {
        t("Stop all \(formatInt(count)) owners", "Dừng cả \(formatInt(count)) tiến trình")
    }
    public func a11yStopAllPortOwners(count: Int, port: UInt16) -> String {
        t(
            "Stop all \(formatInt(count)) processes listening on port \(port)",
            "Dừng tất cả \(formatInt(count)) tiến trình đang nghe trên cổng \(port)"
        )
    }
    public var portHardDeniedTooltip: String {
        t(
            "Protected system, self, or Managed MCP process — cannot be stopped here.",
            "Tiến trình hệ thống, tự bảo vệ hoặc MCP được quản lý — không thể dừng tại đây."
        )
    }
    public var portGroupHardDeniedTooltip: String {
        t(
            "One or more owners on this port are hard-protected and cannot be stopped together.",
            "Có ít nhất một tiến trình trên cổng này bị khóa cứng nên không thể dừng hàng loạt."
        )
    }

    public func portRuntimeHintLabel(_ hint: RuntimeHintDto) -> String {
        switch hint {
        case .node: return "Node"
        case .bun: return "Bun"
        case .deno: return "Deno"
        case .python: return "Python"
        case .ruby: return "Ruby"
        case .java: return "Java"
        case .go: return "Go"
        case .php: return "PHP"
        case .vite: return "Vite"
        case .next: return "Next.js"
        case .nuxt: return "Nuxt"
        case .webpack: return "Webpack"
        case .esbuild: return "esbuild"
        case .tsx: return "tsx"
        case .uvicorn: return "Uvicorn"
        case .gunicorn: return "Gunicorn"
        case .django: return "Django"
        case .flask: return "Flask"
        case .fastapi: return "FastAPI"
        case .rails: return "Rails"
        case .cargo: return "Cargo"
        case .spring: return "Spring"
        case .postgres: return "PostgreSQL"
        case .mysql: return "MySQL"
        case .redis: return "Redis"
        case .mongo: return "MongoDB"
        case .docker: return "Docker"
        case .chrome: return "Chrome"
        case .unknown: return t("Process", "Tiến trình")
        case .other(let raw): return raw
        }
    }

    public func portProtectionBadge(_ tier: ProtectionTierDto) -> String {
        switch tier {
        case .absoluteHardDeny:
            return t("Hard Protected", "Khóa cứng")
        case .protectedOverrideableByUi:
            return t("Protected", "Được bảo vệ")
        case .unprotected:
            return t("Dev / Unprotected", "Tiến trình Dev")
        case .unknown(let raw):
            return raw.isEmpty ? t("Unknown", "Không rõ") : raw
        }
    }

    public func portProtectionCompletenessBadge(_ completeness: ProtectionCompletenessDto) -> String {
        switch completeness {
        case .complete:
            return t("Verified", "Đã xác minh")
        case .collateralUnknown:
            return t("Collateral Unknown", "Chưa rõ cổng liên đới")
        case .identityOrRegistryUnknown:
            return t("Unverified Identity", "Chưa xác minh danh tính")
        case .unknown(let raw):
            return raw.isEmpty ? t("Unknown", "Không rõ") : raw
        }
    }

    public func portSupervisorBadge(_ tier: SupervisorTierDto) -> String? {
        switch tier {
        case .normal:
            return nil
        case .orphanDevCandidate:
            return t("Orphan Dev (ppid 1)", "Tiến trình nền dev (ppid 1)")
        case .suspectedSupervisor:
            return t("Suspected Service", "Nghi ngờ dịch vụ nền")
        case .confirmedSupervisor:
            return t("Managed Service", "Dịch vụ hệ thống")
        case .unknown(let raw):
            return raw.isEmpty ? nil : raw
        }
    }

    public func portOtherListeningPortsSummary(displayed: [UInt16], totalCount: Int, truncated: Bool) -> String {
        let portList = displayed.map { ":\($0)" }.joined(separator: ", ")
        if truncated || totalCount > displayed.count {
            return t(
                "Other listening ports (\(formatInt(totalCount)) total — showing \(displayed.count)): \(portList)",
                "Các cổng khác đang nghe (tổng \(formatInt(totalCount)) — hiển thị \(displayed.count)): \(portList)"
            )
        }
        return t(
            "Other listening ports (\(formatInt(totalCount))): \(portList)",
            "Các cổng khác đang nghe (\(formatInt(totalCount))): \(portList)"
        )
    }

    // MARK: - Frozen Port Kill Confirmation Sheet

    public func portKillSheetTitle(port: UInt16) -> String {
        t("Review Stop Process on :\(port)", "Kiểm tra trước khi dừng cổng :\(port)")
    }
    public func portKillPlanExpiresIn(_ seconds: Int) -> String {
        t("Snapshot locked · expires in \(max(0, seconds))s", "Bản kiểm tra đã khóa · hết hạn sau \(max(0, seconds))s")
    }
    public var portKillPlanExpiredBanner: String {
        t(
            "This frozen safety review has expired. Confirm is locked until you explicitly Re-Review live state.",
            "Bản kiểm tra an toàn đã hết hạn. Nút xác nhận đã bị khóa cho đến khi bạn bấm Kiểm tra lại."
        )
    }
    public var portKillReReviewButton: String {
        t("Re-Review", "Kiểm tra lại")
    }
    public var portKillRePrepareButton: String {
        t("Re-Prepare Plan", "Chuẩn bị lại kế hoạch")
    }
    public var portKillImmediateToggle: String {
        t("Immediate SIGKILL (skip graceful SIGTERM)", "Gửi SIGKILL ngay lập tức (bỏ qua SIGTERM)")
    }
    public var portKillImmediateWarning: String {
        t(
            "Immediate SIGKILL skips graceful shutdown (SIGTERM) and terminates immediately without cleanup hooks.",
            "Chế độ SIGKILL ngay bỏ qua bước tắt êm (SIGTERM) và kết thúc tiến trình tức thì không chờ dọn dẹp."
        )
    }
    public var portKillImmediateChangedNotice: String {
        t(
            "Shutdown mode changed. Re-Prepare the plan because immediate_kill is cryptographically locked into the review nonce.",
            "Chế độ dừng vừa thay đổi. Hãy bấm Chuẩn bị lại kế hoạch vì tùy chọn SIGKILL ngay được khóa vào mã xác nhận."
        )
    }
    public var portKillHardBlockedBanner: String {
        t(
            "Blocked by safety policy: one or more selected processes are hard-protected or could not verify identity/registry.",
            "Bị chặn bởi chính sách an toàn: có tiến trình thuộc diện khóa cứng hoặc chưa xác minh được danh tính/sổ đăng ký."
        )
    }
    public var portKillCollateralUnknownBanner: String {
        t(
            "Collateral listening ports could not be fully enumerated for one or more owners. Stopping may close unverified listeners.",
            "Không thể liệt kê đầy đủ các cổng liên đới của tiến trình. Dừng tiến trình có thể ảnh hưởng tới cổng chưa xác minh."
        )
    }
    public func portKillSubsetWarningBanner(port: UInt16) -> String {
        t(
            "Partial selection: other owners remain on :\(port), so this port will NOT be completely freed.",
            "Chọn một phần: vẫn còn tiến trình khác giữ cổng :\(port), nên cổng này sẽ CHƯA được giải phóng hoàn toàn."
        )
    }
    public var portKillTargetEndpointsLabel: String {
        t("Target listening endpoints:", "Các địa chỉ đang nghe mục tiêu:")
    }
    public func portKillCollateralHeader(totalCount: Int) -> String {
        t(
            "Collateral listening ports on same process: \(formatInt(totalCount))",
            "Cổng liên đới trên cùng tiến trình: \(formatInt(totalCount))"
        )
    }
    public func portKillProtectedCollateralAlert(_ ports: [UInt16]) -> String {
        let list = ports.map { ":\($0)" }.joined(separator: ", ")
        return t(
            "Protected collateral ports affected: \(list)",
            "Cảnh báo cổng liên đới được bảo vệ bị ảnh hưởng: \(list)"
        )
    }
    public func portKillTruncationNotice(shown: Int, total: Int) -> String {
        t(
            "Display truncated to \(shown) of \(formatInt(total)) collateral ports.",
            "Danh sách hiển thị rút gọn còn \(shown)/\(formatInt(total)) cổng liên đới."
        )
    }
    public func portKillConsequenceNotice(for owner: VerifiedPortOwnerDto, warningCode: String?) -> String? {
        if owner.protectionReasonCode == "managed_mcp_use_mcp_tab" {
            return t(
                "This is a Managed MCP server — stop or sleep it from the MCP Servers tab instead.",
                "Đây là MCP server đang được quản lý — hãy dừng hoặc cho ngủ từ tab MCP & AI."
            )
        }
        let exeLower = owner.exeBasename.lowercased()
        let bundleLower = (owner.bundleId ?? "").lowercased()
        if owner.runtimeHint == .chrome
            || owner.protectionReasonCode == "browser_or_debug_port"
            || exeLower.contains("chrome")
            || exeLower.contains("safari")
            || exeLower.contains("firefox")
            || exeLower.contains("arc")
            || exeLower.contains("brave")
            || bundleLower.contains("chrome")
        {
            return t(
                "Stopping this browser process closes your active browser session and open tabs.",
                "Dừng tiến trình trình duyệt này sẽ đóng phiên trình duyệt và toàn bộ tab đang mở."
            )
        }
        if owner.supervisorHintCode == "use_docker_stop" || owner.runtimeHint == .docker {
            return t(
                "Container/VM runtime — prefer `docker stop <container>` instead of killing the host daemon.",
                "Trình chạy Container/VM — nên dùng `docker stop <container>` thay vì dừng tiến trình máy chủ."
            )
        }
        if owner.supervisorHintCode == "use_brew_services_stop"
            || owner.runtimeHint == .postgres
            || owner.runtimeHint == .mysql
            || owner.runtimeHint == .redis
            || owner.runtimeHint == .mongo
        {
            return t(
                "Database service — stopping abruptly risks uncommitted writes. Prefer `brew services stop`.",
                "Dịch vụ cơ sở dữ liệu — dừng đột ngột có thể mất dữ liệu chưa ghi. Nên dùng `brew services stop`."
            )
        }
        if owner.supervisorHintCode == "use_launchctl_bootout" || owner.supervisorTier == .confirmedSupervisor {
            return t(
                "Managed launchd/system service — it may automatically respawn. Prefer `launchctl bootout`.",
                "Dịch vụ được quản lý bởi launchd — tiến trình có thể tự bật lại. Nên dùng `launchctl bootout`."
            )
        }
        if owner.protection == .protectedOverrideableByUi {
            return t(
                "Protected app, IDE, or terminal session — stopping this process will terminate active workspaces.",
                "Ứng dụng, IDE hoặc phiên terminal được bảo vệ — dừng tiến trình này sẽ đóng các phiên đang làm việc."
            )
        }
        if owner.supervisorTier == .suspectedSupervisor || warningCode == "suspected_supervisor" {
            return t(
                "Detached background process (ppid 1) without terminal — verify it is safe to stop.",
                "Tiến trình nền tách khỏi terminal (ppid 1) — hãy kiểm tra kỹ trước khi dừng."
            )
        }
        return nil
    }
    public func portKillConfirmButton(count: Int, port: UInt16) -> String {
        if language == .en {
            let noun = count == 1 ? "process" : "processes"
            return "Kill \(formatInt(count)) \(noun) on :\(port)"
        }
        return "Dừng \(formatInt(count)) tiến trình trên :\(port)"
    }
    public func a11yPortKillConfirmButton(count: Int, port: UInt16) -> String {
        portKillConfirmButton(count: count, port: port)
    }
    public var portKillRetrySameKeyHint: String {
        t(
            "Your frozen confirmation and safety key are preserved — click Kill again to retry.",
            "Bản xác nhận và khóa an toàn vẫn được giữ nguyên — bạn có thể bấm lại để thử lại."
        )
    }

    // MARK: - Port Kill Outcomes & Warnings

    public func portKillOutcomeTitle(_ outcome: KillPortOutcomeDto) -> String {
        switch outcome {
        case .freedObserved:
            return t("Port Freed", "Đã giải phóng cổng")
        case .stillListeningSameOwner:
            return t("Port Still Listening (Same Owner)", "Cổng vẫn đang nghe (cùng tiến trình)")
        case .inheritedSocketOwner:
            return t("Socket Inherited by Child Process", "Socket được tiến trình con kế thừa")
        case .partiallyFreed:
            return t("Port Partially Freed", "Cổng chỉ được giải phóng một phần")
        case .newOwnerListening:
            return t("New Process Now Listening", "Có tiến trình mới đang nghe thay thế")
        case .unverifiedPartial:
            return t("Stopped — Post-Kill Scan Incomplete", "Đã gửi lệnh dừng — chưa quét hết sau dừng")
        case .unknown(let raw):
            return t("Outcome: \(raw)", "Kết quả: \(raw)")
        }
    }

    public func portKillOutcomeBannerText(_ response: KillPortResponse) -> String {
        var parts: [String] = []
        switch response.outcome {
        case .freedObserved:
            parts.append(
                t(
                    "Port :\(response.port) freed (target RSS ~\(formatMemoryMB(response.targetRssMb))).",
                    "Đã giải phóng cổng :\(response.port) (RAM mục tiêu ~\(formatMemoryMB(response.targetRssMb)))."
                )
            )
        case .stillListeningSameOwner:
            parts.append(
                t(
                    "Port :\(response.port) is still held by the targeted process.",
                    "Cổng :\(response.port) vẫn đang bị giữ bởi tiến trình mục tiêu."
                )
            )
        case .inheritedSocketOwner:
            parts.append(
                t(
                    "Target stopped, but a child process inherited the listening socket on :\(response.port) (not auto-killed).",
                    "Tiến trình mục tiêu đã dừng, nhưng tiến trình con kế thừa socket trên :\(response.port) (không tự động diệt)."
                )
            )
        case .partiallyFreed:
            parts.append(
                t(
                    "Targeted owner(s) stopped, but other listeners remain active on :\(response.port).",
                    "Đã dừng mục tiêu đã chọn, nhưng vẫn còn tiến trình khác đang nghe trên :\(response.port)."
                )
            )
        case .newOwnerListening:
            if response.respawnSuspected {
                parts.append(
                    t(
                        "A new process is listening on :\(response.port) — auto-respawn suspected.",
                        "Có tiến trình mới đang nghe trên :\(response.port) — nghi ngờ dịch vụ tự khởi động lại."
                    )
                )
            } else {
                parts.append(
                    t(
                        "Target stopped, and a new process is now listening on :\(response.port).",
                        "Đã dừng mục tiêu, nhưng có tiến trình mới đang nghe trên :\(response.port)."
                    )
                )
            }
        case .unverifiedPartial:
            parts.append(
                t(
                    "Signals sent for :\(response.port), but post-kill verification was incomplete (same-UID partial scan).",
                    "Đã gửi tín hiệu dừng :\(response.port), nhưng bước xác minh sau dừng chưa đầy đủ (quét cục bộ bị thiếu)."
                )
            )
        case .unknown(let raw):
            parts.append(t("Port :\(response.port) outcome: \(raw).", "Kết quả cổng :\(response.port): \(raw)."))
        }

        if response.respawnSuspected && response.outcome != .newOwnerListening {
            parts.append(t("Auto-respawn suspected.", "Nghi ngờ tự khởi động lại."))
        }
        if let persistenceWarning = response.persistenceWarning, !persistenceWarning.isEmpty {
            parts.append(
                t(
                    "Idempotency persistence warning (\(persistenceWarning)) — future retries require reconciliation.",
                    "Cảnh báo lưu khóa an toàn (\(persistenceWarning)) — lần thử lại sau cần đối soát."
                )
            )
        }
        if let auditWarning = response.auditWarning, !auditWarning.isEmpty {
            parts.append(
                t(
                    "Audit log warning (\(auditWarning)).",
                    "Cảnh báo ghi nhật ký (\(auditWarning))."
                )
            )
        }
        return parts.joined(separator: " ")
    }

    public func portOwnerSignalResultLabel(_ result: OwnerSignalResultDto) -> String {
        switch result {
        case .signaledTerm: return t("Sent SIGTERM", "Đã gửi SIGTERM")
        case .signaledKill: return t("Sent SIGKILL", "Đã gửi SIGKILL")
        case .alreadyExited: return t("Already exited", "Đã thoát sẵn")
        case .permissionDenied: return t("Permission denied", "Không đủ quyền")
        case .skippedAfterAbort: return t("Skipped after error", "Bỏ qua sau khi lỗi")
        case .socketClosedBeforeKill: return t("Socket closed before kill", "Đã đóng cổng trước khi diệt")
        case .unknownBeforeKill: return t("Skipped (incomplete probe)", "Bỏ qua (chưa xác minh đủ)")
        case .identityChangedBeforeKill: return t("Skipped (identity changed)", "Bỏ qua (đổi tiến trình)")
        case .unknown(let raw): return raw
        }
    }

    // MARK: - v2.5 Token Tax, Tool Governance, Rug-Pull Drift, Remote Probes & Power-User UX

    public func formatTokenCount(_ tokens: UInt32) -> String {
        if tokens >= 1000 {
            let k = Double(tokens) / 1000.0
            return "\(formatDecimal(k, fractionDigits: 1))k"
        }
        return formatInt(Int(tokens))
    }

    public func tokenTaxPillLabel(
        toolsCount: UInt32?,
        disabledCount: UInt32,
        estimatedTokens: UInt32?,
        grade: String?,
        cached: Bool
    ) -> String {
        var parts: [String] = []
        if let total = toolsCount {
            if disabledCount > 0 {
                let enabled = total > disabledCount ? (total - disabledCount) : 0
                parts.append(t("\(enabled)/\(total) tools", "\(enabled)/\(total) tool"))
            } else {
                parts.append(t("\(total) tools", "\(total) tool"))
            }
        }
        if let tokens = estimatedTokens {
            parts.append("~\(formatTokenCount(tokens)) tok")
        }
        if let grade, !grade.isEmpty {
            parts.append(grade)
        }
        if parts.isEmpty {
            return toolCount(toolsCount ?? 0, cached: cached)
        }
        return parts.joined(separator: " · ")
    }

    public func tokenSavedShortLabel(_ savedTokens: UInt32) -> String {
        t("-\(formatTokenCount(savedTokens)) tok saved", "giảm \(formatTokenCount(savedTokens)) tok")
    }

    public func tokenGradeLabel(_ grade: String) -> String {
        t("Grade \(grade)", "Hạng \(grade)")
    }

    public func clientTokenTaxSummary(_ tax: ClientTokenTaxDto) -> String {
        let base = "~\(formatTokenCount(tax.estimatedTokens)) tok"
        if !tax.grade.isEmpty {
            return "\(base) · \(tokenGradeLabel(tax.grade))"
        }
        return base
    }

    public func formatRelativeAge(fromUnixMs: UInt64, nowUnixMs: UInt64) -> String {
        let diffSecs: UInt64 = nowUnixMs > fromUnixMs ? (nowUnixMs - fromUnixMs) / 1000 : 0
        if diffSecs < 60 {
            return t("just now", "vừa xong")
        }
        if diffSecs < 3600 {
            let mins = diffSecs / 60
            return t("\(mins)m ago", "\(mins)p trước")
        }
        if diffSecs < 86_400 {
            let hours = diffSecs / 3600
            return t("\(hours)h ago", "\(hours)g trước")
        }
        let days = diffSecs / 86_400
        return t("\(days)d ago", "\(days)ng trước")
    }

    public func toolCallActivityCaption(
        calls24h: UInt32,
        lastCallUnixMs: UInt64?,
        referenceUnixMs: UInt64
    ) -> String {
        let callsText: String = {
            if language == .en {
                return calls24h == 1 ? "1 call" : "\(formatInt(Int(calls24h))) calls"
            }
            return "\(formatInt(Int(calls24h))) lượt gọi"
        }()
        if let lastCallUnixMs, lastCallUnixMs > 0 {
            let age = formatRelativeAge(fromUnixMs: lastCallUnixMs, nowUnixMs: referenceUnixMs)
            return "\(callsText) · \(age)"
        }
        return callsText
    }

    public var serverToolsClickHint: String {
        t("Click to inspect, filter tools, and configure Rug-Pull guard", "Nhấn để xem chi tiết, lọc từng tool và cấu hình chống Rug-Pull")
    }

    public func serverToolsSheetTitle(serverName: String) -> String {
        t("Tools & Token Tax — \(serverName)", "Tool & Chi phí Token — \(serverName)")
    }
    public var serverToolsSearchPlaceholder: String {
        t("Search tool name or description...", "Tìm tên tool hoặc mô tả...")
    }
    public var serverToolsSortLabel: String { t("Sort", "Sắp xếp") }
    public var serverToolsSortTokens: String { t("Token Cost", "Chi phí Token") }
    public var serverToolsSortCalls: String { t("Calls (24h)", "Lượt gọi (24g)") }
    public var serverToolsSortName: String { t("Name", "Tên") }
    public var serverToolsModeLabel: String { t("Filter Mode", "Chế độ lọc") }
    public var serverToolsModeDenylist: String { t("Denylist (allow new)", "Chặn chọn lọc (mở tool mới)") }
    public var serverToolsModeAllowlist: String { t("Allowlist (block new)", "Chỉ cho phép (khóa tool mới)") }
    public var serverToolsStrictBlockToggle: String {
        t("Strict Rug-Pull Block", "Chặn cứng Rug-Pull")
    }
    public var serverToolsStrictBlockHint: String {
        t(
            "Automatically block calls to added or modified tools until approved in Review Queue.",
            "Tự động chặn lệnh gọi các tool mới thêm hoặc bị sửa đổi cho đến khi bạn duyệt trong Hàng đợi."
        )
    }
    public var serverToolsResetButton: String { t("Reset Policy", "Đặt lại mặc định") }
    public var serverToolsRefreshButton: String { t("Refresh", "Làm mới") }
    public var serverToolsReloadNowButton: String { t("Reload Tools", "Tải lại danh sách") }
    public var serverToolsRetryBrokerSyncButton: String { t("Retry Broker Sync", "Thử đồng bộ Broker") }
    public var serverToolsBrokerOfflineSyncPendingWarning: String {
        t(
            "Saved in state DB, but background broker did not acknowledge live reload (broker offline or unavailable). Click Retry Broker Sync once the broker is running.",
            "Đã lưu vào cơ sở dữ liệu, nhưng trình nền broker chưa xác nhận tải lại trực tiếp (broker đang tắt hoặc chưa sẵn sàng). Nhấn Thử đồng bộ Broker khi broker hoạt động lại."
        )
    }
    public func serverToolsReloadRequiredError(detail: String) -> String {
        t(
            "Policy change was saved, but reloading current tool state failed (\(detail)). Controls are locked until you reload.",
            "Thay đổi bộ lọc đã được lưu, nhưng tải lại trạng thái tool thất bại (\(detail)). Các nút chỉnh tạm khóa cho tới khi tải lại."
        )
    }
    public func serverToolsWriteErrorReloadFailed(writeWarning: String, reloadDetail: String) -> String {
        t(
            "\(writeWarning) Reloading current tool state also failed (\(reloadDetail)). Controls are locked until you reload.",
            "\(writeWarning) Tải lại trạng thái tool cũng thất bại (\(reloadDetail)). Các nút chỉnh tạm khóa cho tới khi tải lại."
        )
    }
    public var serverToolsLoading: String { t("Loading server tools...", "Đang tải danh sách tool...") }
    public var serverToolsEmpty: String {
        t("No cached tools available for this server yet. Wake or refresh the server first.", "Chưa có danh sách tool lưu đệm cho server này. Hãy đánh thức hoặc làm mới server trước.")
    }
    public var serverToolsNoMatches: String {
        t("No tools match your search query.", "Không có tool nào khớp từ khóa tìm kiếm.")
    }
    public func serverToolsSummaryTokens(enabled: UInt32, raw: UInt32, saved: UInt32) -> String {
        if saved > 0 {
            return t(
                "Active: ~\(formatTokenCount(enabled)) tok (raw ~\(formatTokenCount(raw)) · saved ~\(formatTokenCount(saved)))",
                "Đang dùng: ~\(formatTokenCount(enabled)) tok (gốc ~\(formatTokenCount(raw)) · giảm ~\(formatTokenCount(saved)))"
            )
        }
        return t(
            "Active context cost: ~\(formatTokenCount(enabled)) tok",
            "Chi phí ngữ cảnh: ~\(formatTokenCount(enabled)) tok"
        )
    }
    public func serverToolsEnabledCount(enabled: Int, total: Int) -> String {
        t("\(enabled)/\(total) enabled", "Đang bật \(enabled)/\(total)")
    }
    public func serverToolsDriftBanner(state: String) -> String {
        switch state.lowercased() {
        case "blocked":
            return t(
                "Tool definitions drifted and calls are currently BLOCKED under Strict Rug-Pull mode. Review and approve in MCP Review Queue.",
                "Định nghĩa tool đã bị biến đổi và lệnh gọi đang BỊ CHẶN ở chế độ Chống Rug-Pull. Hãy duyệt trong Hàng đợi cần duyệt."
            )
        default:
            return t(
                "Tool definitions drifted from pinned baseline. Review the diff in MCP Review Queue.",
                "Định nghĩa tool đã thay đổi so với bản gốc đã ghim. Hãy kiểm tra trong Hàng đợi cần duyệt."
            )
        }
    }
    public func serverToolsPinStatusLabel(_ status: String) -> String {
        switch status.lowercased() {
        case "clean", "pinned", "": return t("Pinned", "Đã ghim")
        case "added": return t("New Tool", "Tool mới")
        case "modified", "drifted": return t("Modified", "Đã bị sửa")
        case "blocked": return t("Blocked", "Đang khóa")
        default: return status
        }
    }
    public func serverToolsPoisonFlagLabel(_ flag: String) -> String {
        switch flag {
        case "poison_hidden_unicode":
            return t("Hidden Unicode / BiDi", "Ký tự Unicode ẩn / BiDi")
        case "poison_concealment_override":
            return t("Prompt Override / Concealment", "Ghi đè chỉ dẫn / Che giấu")
        case "poison_credential_exfil":
            return t("Credential Exfil Pattern", "Nghi vấn lộ bí mật")
        case "poison_suspicious_passthrough":
            return t("Suspicious Context Param", "Tham số hút ngữ cảnh khả nghi")
        default:
            return flag
        }
    }
    public func noticeToolPolicyUpdated(serverName: String) -> String {
        t("Updated tool filter policy for \(serverName)", "Đã cập nhật bộ lọc tool cho \(serverName)")
    }
    public func noticeToolPolicySynced(serverName: String) -> String {
        t("Synced tool filter policy with broker for \(serverName)", "Đã đồng bộ bộ lọc tool với broker cho \(serverName)")
    }
    public func noticeToolPinSynced(serverName: String) -> String {
        t("Synced tool pin guard with broker for \(serverName)", "Đã đồng bộ cấu hình ghim tool với broker cho \(serverName)")
    }
    public func noticeToolPolicyReset(serverName: String) -> String {
        t("Reset tool filter policy for \(serverName)", "Đã đặt lại bộ lọc tool về mặc định cho \(serverName)")
    }
    public func noticeStrictBlockUpdated(serverName: String, enabled: Bool) -> String {
        enabled
            ? t("Enabled Strict Rug-Pull Block for \(serverName)", "Đã bật Chặn cứng Rug-Pull cho \(serverName)")
            : t("Disabled Strict Rug-Pull Block for \(serverName)", "Đã tắt Chặn cứng Rug-Pull cho \(serverName)")
    }

    // Rug-Pull Drift & Review Queue
    public var reviewDriftCardTitle: String {
        t("Rug-Pull / Tool Drift Alert", "Cảnh báo Biến đổi Tool (Rug-Pull)")
    }
    public var reviewDriftApproveButton: String {
        t("Approve Pin", "Duyệt bản mới")
    }
    public var reviewDriftBlockButton: String {
        t("Block", "Chặn")
    }
    public var reviewDriftStrictBlockedBadge: String {
        t("Strict Blocked", "Đã chặn cứng")
    }
    public func reviewDriftAddedLabel(_ tools: [String]) -> String {
        t("Added (\(tools.count)): \(tools.joined(separator: ", "))", "Thêm mới (\(tools.count)): \(tools.joined(separator: ", "))")
    }
    public func reviewDriftModifiedLabel(_ tools: [String]) -> String {
        t("Modified (\(tools.count)): \(tools.joined(separator: ", "))", "Bị chỉnh sửa (\(tools.count)): \(tools.joined(separator: ", "))")
    }
    public func reviewDriftRemovedLabel(_ tools: [String]) -> String {
        t("Removed (\(tools.count)): \(tools.joined(separator: ", "))", "Đã xóa (\(tools.count)): \(tools.joined(separator: ", "))")
    }
    public func reviewDriftHashDiff(prev: String, observed: String) -> String {
        let p = prev.isEmpty ? "none" : String(prev.prefix(8))
        let o = observed.isEmpty ? "none" : String(observed.prefix(8))
        return t("Pin SHA-256: \(p) → \(o)", "Mã ghim SHA-256: \(p) → \(o)")
    }
    public func mcpDriftBadge(_ status: String) -> String {
        switch status.lowercased() {
        case "blocked": return t("Drift Blocked", "Khóa Drift")
        case "drifted": return t("Tool Drift", "Tool thay đổi")
        default: return status
        }
    }
    public func mcpKeychainBadge(count: Int) -> String {
        t("Keychain: \(count)", "Keychain: \(count)")
    }
    public func menuBarReviewQueueBadge(count: Int, hasDrift: Bool) -> String {
        if hasDrift {
            return t("Tool Drift (\(count))", "Cảnh báo Drift (\(count))")
        }
        return t("Review Queue (\(count))", "Cần duyệt (\(count))")
    }

    // Remote MCP Hygiene & Probe
    public func remoteTransportBadge(_ transport: String) -> String {
        switch transport.lowercased() {
        case "streamable_http": return "Streamable HTTP"
        case "sse_deprecated", "sse": return t("SSE (Deprecated)", "SSE (Lỗi thời)")
        case "http", "http_generic": return "HTTP"
        case "websocket", "ws": return "WebSocket"
        default: return transport
        }
    }
    public var remoteHeadersBadge: String { t("Auth Headers", "Header xác thực") }
    public var remoteProbeButton: String { t("Probe", "Kiểm tra") }
    public var remoteProbingLabel: String { t("Probing...", "Đang kiểm tra...") }
    public var remoteProbeReachable: String { t("Reachable", "Kết nối OK") }
    public var remoteProbeUnreachable: String { t("Unreachable", "Không kết nối được") }
    public var remoteProbeDeprecatedSseWarning: String {
        t("Deprecated HTTP+SSE transport detected — consider migrating to Streamable HTTP.", "Phát hiện giao thức HTTP+SSE đã lỗi thời — nên chuyển sang Streamable HTTP.")
    }
    public var remoteProbeOAuthRequired: String {
        t("OAuth Required (RFC 9728)", "Yêu cầu OAuth (RFC 9728)")
    }
    public func remoteProbeAuthServers(_ servers: [String]) -> String {
        t("Auth servers: \(servers.joined(separator: ", "))", "Máy chủ xác thực: \(servers.joined(separator: ", "))")
    }
    public func remoteProbeScopes(_ scopes: [String]) -> String {
        t("Scopes: \(scopes.joined(separator: ", "))", "Phạm vi quyền: \(scopes.joined(separator: ", "))")
    }

    // MCP Tab Reveal & Sleep All
    public var mcpRevealConfigButton: String { t("Reveal Config", "Mở tệp cấu hình") }
    public func mcpRevealConfigHelp(_ path: String) -> String {
        t("Reveal in Finder: \(path)", "Hiển thị trong Finder: \(path)")
    }
    public func mcpSleepAllActiveButton(count: Int) -> String {
        t("Sleep All Active (\(formatInt(count)))", "Cho ngủ tất cả (\(formatInt(count)))")
    }
    public var mcpSleepAllIdleButton: String {
        t("Sleep Idle Active", "Cho ngủ server rảnh")
    }
    public var mcpSleepAllIdleHelp: String {
        t(
            "Best-effort: puts active wrapped servers with no in-flight work to sleep; warming and busy servers are safely skipped.",
            "Nỗ lực tối đa: cho ngủ các MCP server đang chạy nhưng không bận; server đang khởi động hoặc đang có lệnh chạy sẽ được bỏ qua an toàn."
        )
    }
    public func noticeProxySleepAll(count: UInt64?) -> String {
        if let count {
            return t("Put \(formatInt(Int(count))) active MCP server(s) to sleep", "Đã cho ngủ \(formatInt(Int(count))) MCP server đang hoạt động")
        }
        return t("Sent sleep signal to all active MCP servers", "Đã gửi lệnh cho ngủ tới toàn bộ MCP server đang chạy")
    }

    // Ports Tab Copy URL, Copy PID & CWD
    public var portsCopyUrlButton: String { t("Copy URL", "Chép URL") }
    public func portsCopyUrlHelp(_ url: String) -> String {
        t("Copy \(url)", "Sao chép \(url)")
    }
    public func portsCopyPidHelp(_ pid: UInt32) -> String {
        t("Copy PID \(pid)", "Sao chép PID \(pid)")
    }
    public func portsCopiedPidNotice(_ pid: UInt32) -> String {
        t("Copied PID \(pid)", "Đã sao chép PID \(pid)")
    }
    public func portsCopiedUrlNotice(_ url: String) -> String {
        t("Copied \(url)", "Đã sao chép \(url)")
    }
    public func portsCwdHelp(_ cwd: String) -> String {
        t("Working directory: \(cwd)", "Thư mục làm việc: \(cwd)")
    }

    // Keyboard Shortcuts Menu
    public var menuNavigateTitle: String { t("Navigate", "Điều hướng") }
    public var menuShortcutSettings: String { t("Settings...", "Cài đặt...") }
    public var menuShortcutFocusSearch: String { t("Focus Search", "Tìm kiếm") }
    public var menuShortcutRefresh: String { t("Refresh Current Tab", "Làm mới tab hiện tại") }
    public var menuShortcutSaveSettings: String { t("Save Policy Settings", "Lưu cài đặt chính sách") }

    // Menu Bar Style & Settings Draft vs Instant Separation
    public var settingsMenuBarStyleTitle: String { t("Menu Bar Display Style", "Kiểu hiển thị trên thanh Menu") }
    public var settingsMenuBarStyleSubtitle: String {
        t(
            "Choose a tighter layout for notched MacBook menu bars. Applies immediately.",
            "Chọn kiểu gọn hơn cho thanh menu trên MacBook có tai thỏ. Áp dụng ngay lập tức."
        )
    }
    public var settingsMenuBarPreviewLabel: String { t("Preview:", "Xem trước:") }
    public func menuBarStyleLabel(_ style: MenuBarDisplayStyle) -> String {
        switch style {
        case .full: return t("Full", "Đầy đủ")
        case .compact: return t("Compact", "Gọn")
        case .iconOnly: return t("Icon Only", "Chỉ biểu tượng")
        }
    }

    public var settingsInstantSectionHeader: String {
        t("Instant Actions & Preferences", "Thao tác tức thì & Tùy chọn hiển thị")
    }
    public var settingsInstantSectionBadge: String {
        t("Applies Immediately", "Áp dụng ngay")
    }
    public var settingsInstantSectionSubtitle: String {
        t(
            "Recommended setup, menu bar style, profiles, auto-wrap pause/reset, Shell PATH, and helper controls take effect right away.",
            "Thiết lập khuyến nghị, kiểu thanh Menu, profile, tạm dừng/đặt lại tự bọc, Shell PATH và quản lý helper có hiệu lực ngay lập tức."
        )
    }
    public var settingsDraftSectionHeader: String {
        t("Policy Settings · Draft (⌘S)", "Cài đặt chính sách · Bản nháp (⌘S)")
    }
    public var settingsDraftSectionBadge: String {
        t("Requires Save", "Cần bấm Lưu")
    }
    public var settingsDraftSectionSubtitle: String {
        t(
            "Edits below stay in draft until you click Save Changes or press ⌘S.",
            "Các thay đổi bên dưới được giữ ở bản nháp cho tới khi bạn bấm Lưu hoặc nhấn ⌘S."
        )
    }
    public var settingsAutoWrapQuickTitle: String {
        t("Auto-Wrap Controls & Opt-Outs", "Điều khiển nhanh Tự động bọc")
    }
    public var settingsAutoWrapDraftTitle: String {
        t("Auto-Wrap Per-Client Policy (Draft)", "Bật Tự động bọc theo từng ứng dụng (Nháp)")
    }
    public func settingsDraftUnsavedBar(count: Int) -> String {
        t("Policy Draft: \(formatInt(count)) unsaved change(s) · ⌘S to Save", "Bản nháp chính sách: \(formatInt(count)) thay đổi chưa lưu · ⌘S để lưu")
    }
    public var settingsDraftSavedBar: String {
        t("All policy settings saved", "Đã lưu toàn bộ cài đặt chính sách")
    }

    // MARK: - v2.6.0 Autopilot & Simple Mode

    public func uiModeLabel(_ mode: UiExperienceMode) -> String {
        switch mode {
        case .simple: return t("Simple", "Đơn giản")
        case .pro: return t("Pro", "Chuyên sâu")
        }
    }

    public var uiModePickerHelp: String {
        t(
            "Switch between Simple mode (hands-off RAM optimization) and Pro mode (full diagnostics & controls).",
            "Chuyển giữa chế độ Đơn giản (tối ưu RAM rảnh tay) và Chuyên sâu (đầy đủ thông số & tùy chỉnh)."
        )
    }

    public var settingsUiModeTitle: String {
        t("Interface Mode", "Chế độ giao diện")
    }

    public var settingsUiModeSubtitle: String {
        t(
            "Simple hides technical jargon and keeps everything one click away. Pro unlocks all diagnostics and policies.",
            "Đơn giản ẩn bớt thuật ngữ kỹ thuật, gói gọn trong một nút bấm. Chuyên sâu mở toàn bộ thông số và chính sách."
        )
    }

    public var settingsLanguageLabel: String {
        t("Language", "Ngôn ngữ")
    }

    public var autopilotToggleTitle: String {
        t("Autopilot", "Tự động (Autopilot)")
    }

    public var autopilotToggleSubtitle: String {
        t(
            "Auto-sleep idle tools to 0 MB and clean stray RAM automatically.",
            "Tự ngủ 0 MB và tự dọn RAM thừa rảnh tay."
        )
    }

    public var autopilotOptimizeNowButton: String {
        t("Optimize RAM Now", "Tối ưu RAM Ngay")
    }

    public var autopilotEnabledNotice: String {
        t(
            "Autopilot is on — tools now sleep at 0 MB when idle and stray RAM is cleaned automatically.",
            "Đã bật Tự động — công cụ sẽ tự ngủ về 0 MB khi rảnh và RAM thừa được dọn tự động."
        )
    }

    public var autopilotDisabledNotice: String {
        t(
            "Autopilot is paused — automatic cleanup and auto-sleep are turned off.",
            "Đã tạm tắt Tự động — ngừng tự ngủ và tự dọn RAM."
        )
    }

    public func autopilotOptimizeSummary(
        freedMb: UInt64,
        wrappedCount: Int,
        sleptCount: Int,
        totalSavedMb: UInt64
    ) -> String {
        var parts: [String] = []
        if freedMb > 0 {
            parts.append(t("freed \(formatMemoryMB(freedMb))", "giải phóng \(formatMemoryMB(freedMb))"))
        }
        if wrappedCount > 0 {
            parts.append(t("set \(formatInt(wrappedCount)) tool(s) to auto-sleep", "bật tự ngủ cho \(formatInt(wrappedCount)) công cụ"))
        }
        if sleptCount > 0 {
            parts.append(t("put \(formatInt(sleptCount)) idle tool(s) to sleep", "cho ngủ \(formatInt(sleptCount)) công cụ đang rảnh"))
        }
        if parts.isEmpty {
            if totalSavedMb > 0 {
                return t(
                    "Everything is already tidy · saving ~\(formatMemoryMB(totalSavedMb)) RAM.",
                    "Mọi thứ đều gọn gàng · đang tiết kiệm ~\(formatMemoryMB(totalSavedMb)) RAM."
                )
            }
            return t(
                "Everything is already optimized — no stray RAM found.",
                "Máy đang tối ưu sẵn — không có RAM thừa cần dọn."
            )
        }
        let summary = parts.joined(separator: " · ")
        if totalSavedMb > 0 {
            return t(
                "Done: \(summary) · saving ~\(formatMemoryMB(totalSavedMb)) total.",
                "Xong: \(summary) · tổng đang tiết kiệm ~\(formatMemoryMB(totalSavedMb))."
            )
        }
        return t("Done: \(summary).", "Xong: \(summary).")
    }

    public func autopilotHeroActionNeeded(cleanableMb: UInt64, wrapCount: Int) -> String {
        if cleanableMb > 0 && wrapCount > 0 {
            return t(
                "~\(formatMemoryMB(cleanableMb)) of stray RAM & \(formatInt(wrapCount)) tool(s) ready for 0 MB Auto-Sleep",
                "Có ~\(formatMemoryMB(cleanableMb)) RAM chạy trùng & \(formatInt(wrapCount)) công cụ có thể chuyển sang Tự ngủ 0 MB"
            )
        }
        if cleanableMb > 0 {
            return t(
                "~\(formatMemoryMB(cleanableMb)) of duplicate or leftover RAM ready to clean",
                "Có ~\(formatMemoryMB(cleanableMb)) RAM chạy trùng hoặc sót lại có thể dọn ngay"
            )
        }
        return t(
            "\(formatInt(wrapCount)) tool(s) can switch to 0 MB Auto-Sleep",
            "Có \(formatInt(wrapCount)) công cụ có thể chuyển sang Tự ngủ 0 MB"
        )
    }

    public func autopilotHeroActive(savedMb: UInt64, sleepingCount: Int) -> String {
        if savedMb > 0 || sleepingCount > 0 {
            return t(
                "Autopilot is on · Saving ~\(formatMemoryMB(savedMb)) RAM (\(formatInt(sleepingCount)) sleeping at 0 MB)",
                "Tự động tối ưu đang bật · Đang tiết kiệm ~\(formatMemoryMB(savedMb)) RAM (\(formatInt(sleepingCount)) công cụ đang ngủ 0 MB)"
            )
        }
        return t(
            "Autopilot is on · Watching idle tools and stray RAM automatically",
            "Tự động tối ưu đang bật · Ứng dụng đang tự theo dõi và giữ RAM gọn nhẹ"
        )
    }

    public var autopilotHeroPaused: String {
        t(
            "Turn on Autopilot to auto-sleep idle tools to 0 MB and keep RAM clean hands-free",
            "Bật Tự động để ứng dụng tự cho công cụ ngủ về 0 MB và tự dọn RAM rảnh tay"
        )
    }

    public var autopilotCardTitle: String {
        t("Automatic RAM Optimization", "Tự động tối ưu RAM")
    }

    public var autopilotBulletSleep: String {
        t(
            "Puts idle AI tools to sleep at 0 MB and wakes them instantly when you need them.",
            "Tự cho công cụ AI ngủ về 0 MB khi rảnh và thức dậy tức thì khi bạn cần dùng."
        )
    }

    public var autopilotBulletClean: String {
        t(
            "Automatically cleans duplicate or leftover processes and idle OpenCode helpers.",
            "Tự dọn tiến trình chạy trùng, sót lại và helper OpenCode khi không còn dùng."
        )
    }

    public var autopilotBulletProtect: String {
        t(
            "Auto-enables safe Auto-Sleep for newly added tools and alerts you only on suspicious changes.",
            "Tự bảo vệ và bật Tự ngủ an toàn cho công cụ mới, chỉ cảnh báo khi có thay đổi đáng ngờ."
        )
    }

    public var autopilotPresetLabel: String {
        t("RAM Saving Level", "Mức độ tiết kiệm RAM")
    }

    public var autopilotPresetHelp: String {
        t(
            "Applies immediately — no Save button needed.",
            "Áp dụng và lưu ngay khi chọn, không cần bấm Lưu."
        )
    }

    public func autopilotPresetOption(minutes: Int) -> String {
        switch minutes {
        case 5: return t("5 min (Max)", "5 phút (Tối đa)")
        case 10: return t("10 min (Recommended)", "10 phút (Khuyên dùng)")
        case 20: return t("20 min (Relaxed)", "20 phút (Thoải mái)")
        default: return minuteCount(minutes)
        }
    }

    public var settingsSimplePreferencesTitle: String {
        t("Display & Preferences", "Giao diện & Tùy chọn")
    }

    public var settingsSimpleProtectedSubtitle: String {
        t(
            "Apps listed here are never stopped automatically. Changes save right away.",
            "Các ứng dụng trong danh sách sẽ không bao giờ bị tự dừng. Thay đổi lưu ngay."
        )
    }

    // Benign vs Security Drift
    public var reviewDriftSecurityAlertTitle: String {
        t("Security Alert: Suspicious Tool Change", "Cảnh báo Bảo mật: Tool có dấu hiệu bất thường")
    }

    public var reviewDriftBenignUpdateTitle: String {
        t("Tool Definition Updated", "Công cụ vừa có bản cập nhật mới")
    }

    public var reviewDriftApproveBenignButton: String {
        t("Approve Update", "Xác nhận cập nhật")
    }

    // Simple Mode Filters & Rows
    public var simpleFilterAll: String { t("All", "Tất cả") }
    public var simpleFilterRunning: String { t("Running", "Đang chạy") }
    public var simpleFilterDuplicates: String { t("Duplicates", "Chạy trùng") }

    public var simpleStatusRemote: String { t("Remote (Cloud) · 0 MB", "Từ xa (Cloud) · 0 MB") }
    public var simpleStatusOff: String { t("Off", "Đang tắt") }
    public func simpleStatusDuplicate(count: Int, mb: UInt64) -> String {
        t("Duplicate ×\(count) · \(formatMemoryMB(mb))", "Chạy trùng ×\(count) · \(formatMemoryMB(mb))")
    }
    public func simpleStatusOrphan(mb: UInt64) -> String {
        t("Leftover · \(formatMemoryMB(mb))", "Tiến trình thừa · \(formatMemoryMB(mb))")
    }
    public var simpleStatusSleeping: String { t("Sleeping · 0 MB", "Đang ngủ · 0 MB") }
    public func simpleStatusRunning(mb: UInt64) -> String {
        t("Running · \(formatMemoryMB(mb))", "Đang chạy · \(formatMemoryMB(mb))")
    }
    public var simpleStatusStandby: String { t("Standby · 0 MB", "Sẵn sàng · 0 MB") }

    public func simpleSavedPill(_ mb: UInt64) -> String {
        t("Saving ~\(formatMemoryMB(mb))", "Tiết kiệm ~\(formatMemoryMB(mb))")
    }

    public var simpleSubtitleRemote: String {
        t("Connected via Cloud · Uses no RAM on your Mac", "Kết nối qua Cloud · Không tốn RAM trên máy Mac")
    }
    public var simpleSubtitleDisabled: String {
        t("Turned off in app settings", "Đang tắt trong cấu hình ứng dụng")
    }
    public var simpleSubtitleDuplicate: String {
        t("Extra copy running in the background — safe to clean up", "Có bản chạy trùng hoặc sót lại ở nền — dọn được ngay")
    }
    public var simpleSubtitleWrapped: String {
        t("Wakes up when AI needs it · Sleeps at 0 MB when idle", "Tự thức dậy khi AI cần · Tự ngủ 0 MB tiết kiệm RAM khi rảnh")
    }
    public var simpleSubtitleCanWrap: String {
        t("Running in legacy mode · Turn on Auto-Sleep to free RAM when idle", "Đang chạy kiểu cũ · Bật Tự ngủ để trả về 0 MB khi rảnh")
    }
    public var simpleSubtitleDirectToggleOnly: String {
        t("Managed directly by the app · Toggle on or off anytime", "Do ứng dụng tự quản lý · Có thể bật/tắt bất cứ lúc nào")
    }

    public var simpleEnableAutoSleepButton: String { t("Enable Auto-Sleep", "Bật Tự ngủ") }
    public var simpleCleanButton: String { t("Clean", "Dọn") }
    public var simpleMoreActionsHelp: String { t("More actions", "Thêm tùy chọn") }
    public var simpleMenuWake: String { t("Wake Now", "Đánh thức ngay") }
    public var simpleMenuSleep: String { t("Put to Sleep", "Cho ngủ ngay") }
    public var simpleMenuShare: String { t("Share to Other AI Apps", "Chia sẻ sang app AI khác") }
    public var simpleMenuTools: String { t("View & Filter Tools", "Xem & lọc công cụ") }
    public var simpleMenuRevealConfig: String { t("Reveal Config in Finder", "Mở tệp cấu hình trong Finder") }
    public var simpleMenuUnwrap: String { t("Switch Back to Direct Mode", "Chuyển về chạy trực tiếp") }
    public var simpleWarningBroken: String { t("Needs Repair", "Cần sửa lỗi") }
    public var simpleWarningBlocked: String { t("Paused for Review", "Đang tạm khóa") }
}
