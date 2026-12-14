import Foundation

private extension UUID {
    var lowercasedWireString: String {
        uuidString.lowercased()
    }
}

// MARK: - Arbitrary Lossless JSON Value

public enum JSONValue: Sendable, Codable, Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    case uint(UInt64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let bool = try? container.decode(Bool.self) {
            self = .bool(bool)
        } else if let int = try? container.decode(Int64.self) {
            self = .int(int)
        } else if let uint = try? container.decode(UInt64.self) {
            self = .uint(uint)
        } else if let double = try? container.decode(Double.self) {
            self = .double(double)
        } else if let string = try? container.decode(String.self) {
            self = .string(string)
        } else if let array = try? container.decode([JSONValue].self) {
            self = .array(array)
        } else if let object = try? container.decode([String: JSONValue].self) {
            self = .object(object)
        } else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unsupported JSON value"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null:
            try container.encodeNil()
        case .bool(let v):
            try container.encode(v)
        case .int(let v):
            try container.encode(v)
        case .uint(let v):
            try container.encode(v)
        case .double(let v):
            try container.encode(v)
        case .string(let v):
            try container.encode(v)
        case .array(let v):
            try container.encode(v)
        case .object(let v):
            try container.encode(v)
        }
    }

    public subscript(key: String) -> JSONValue? {
        guard case .object(let dict) = self else { return nil }
        return dict[key]
    }

    public var stringValue: String? {
        guard case .string(let s) = self else { return nil }
        return s
    }

    public var uint64Value: UInt64? {
        switch self {
        case .uint(let v): return v
        case .int(let v) where v >= 0: return UInt64(v)
        default: return nil
        }
    }
}

// MARK: - Error Codes & ApiError (crates/ipc/src/errors.rs)

public enum ErrorCode: RawRepresentable, Sendable, Codable, Equatable {
    case errUnsupportedVersion
    case errFrameTooLarge
    case errInvalidJson
    case errBusy
    case errMissingIdempotencyKey
    case errTxInProgress
    case errCasMismatch
    case errConfigConflict
    case errConfigParse
    case errNeedsManualReview
    case errForbiddenProtectedTarget
    case errNonceExpired
    case errKillInProgress
    case errPidReused
    case errNotFound
    case errDaemonDown
    case errNotInstalled
    case errInternal
    case errProtocolOrder
    case errChallengeExpired
    case errBrokerUnavailable
    case errBrokerBudgetExceeded
    case errStreamTimeout
    case errUnsupportedWrap
    case errAlreadyWrapped
    case errNotWrapped
    case errTxTimeout
    case unknown(String)

    public init(wireValue: String) {
        switch wireValue {
        case "ERR_UNSUPPORTED_VERSION": self = .errUnsupportedVersion
        case "ERR_FRAME_TOO_LARGE": self = .errFrameTooLarge
        case "ERR_INVALID_JSON": self = .errInvalidJson
        case "ERR_BUSY": self = .errBusy
        case "ERR_MISSING_IDEMPOTENCY_KEY": self = .errMissingIdempotencyKey
        case "ERR_TX_IN_PROGRESS": self = .errTxInProgress
        case "ERR_CAS_MISMATCH": self = .errCasMismatch
        case "ERR_CONFIG_CONFLICT": self = .errConfigConflict
        case "ERR_CONFIG_PARSE": self = .errConfigParse
        case "ERR_NEEDS_MANUAL_REVIEW": self = .errNeedsManualReview
        case "ERR_FORBIDDEN_PROTECTED_TARGET": self = .errForbiddenProtectedTarget
        case "ERR_NONCE_EXPIRED": self = .errNonceExpired
        case "ERR_KILL_IN_PROGRESS": self = .errKillInProgress
        case "ERR_PID_REUSED": self = .errPidReused
        case "ERR_NOT_FOUND": self = .errNotFound
        case "ERR_DAEMON_DOWN": self = .errDaemonDown
        case "ERR_NOT_INSTALLED": self = .errNotInstalled
        case "ERR_INTERNAL": self = .errInternal
        case "ERR_PROTOCOL_ORDER": self = .errProtocolOrder
        case "ERR_CHALLENGE_EXPIRED": self = .errChallengeExpired
        case "ERR_BROKER_UNAVAILABLE": self = .errBrokerUnavailable
        case "ERR_BROKER_BUDGET_EXCEEDED": self = .errBrokerBudgetExceeded
        case "ERR_STREAM_TIMEOUT": self = .errStreamTimeout
        case "ERR_UNSUPPORTED_WRAP": self = .errUnsupportedWrap
        case "ERR_ALREADY_WRAPPED": self = .errAlreadyWrapped
        case "ERR_NOT_WRAPPED": self = .errNotWrapped
        case "ERR_TX_TIMEOUT": self = .errTxTimeout
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .errUnsupportedVersion: return "ERR_UNSUPPORTED_VERSION"
        case .errFrameTooLarge: return "ERR_FRAME_TOO_LARGE"
        case .errInvalidJson: return "ERR_INVALID_JSON"
        case .errBusy: return "ERR_BUSY"
        case .errMissingIdempotencyKey: return "ERR_MISSING_IDEMPOTENCY_KEY"
        case .errTxInProgress: return "ERR_TX_IN_PROGRESS"
        case .errCasMismatch: return "ERR_CAS_MISMATCH"
        case .errConfigConflict: return "ERR_CONFIG_CONFLICT"
        case .errConfigParse: return "ERR_CONFIG_PARSE"
        case .errNeedsManualReview: return "ERR_NEEDS_MANUAL_REVIEW"
        case .errForbiddenProtectedTarget: return "ERR_FORBIDDEN_PROTECTED_TARGET"
        case .errNonceExpired: return "ERR_NONCE_EXPIRED"
        case .errKillInProgress: return "ERR_KILL_IN_PROGRESS"
        case .errPidReused: return "ERR_PID_REUSED"
        case .errNotFound: return "ERR_NOT_FOUND"
        case .errDaemonDown: return "ERR_DAEMON_DOWN"
        case .errNotInstalled: return "ERR_NOT_INSTALLED"
        case .errInternal: return "ERR_INTERNAL"
        case .errProtocolOrder: return "ERR_PROTOCOL_ORDER"
        case .errChallengeExpired: return "ERR_CHALLENGE_EXPIRED"
        case .errBrokerUnavailable: return "ERR_BROKER_UNAVAILABLE"
        case .errBrokerBudgetExceeded: return "ERR_BROKER_BUDGET_EXCEEDED"
        case .errStreamTimeout: return "ERR_STREAM_TIMEOUT"
        case .errUnsupportedWrap: return "ERR_UNSUPPORTED_WRAP"
        case .errAlreadyWrapped: return "ERR_ALREADY_WRAPPED"
        case .errNotWrapped: return "ERR_NOT_WRAPPED"
        case .errTxTimeout: return "ERR_TX_TIMEOUT"
        case .unknown(let raw): return raw
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        self.init(wireValue: raw)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public struct ConflictDetail: Sendable, Codable, Equatable {
    public let targetClient: String
    public let targetServerName: String
    public let existingKind: String
    public let existingSourceId: String?

    public enum CodingKeys: String, CodingKey {
        case targetClient = "target_client"
        case targetServerName = "target_server_name"
        case existingKind = "existing_kind"
        case existingSourceId = "existing_source_id"
    }

    public init(
        targetClient: String,
        targetServerName: String,
        existingKind: String,
        existingSourceId: String? = nil
    ) {
        self.targetClient = targetClient
        self.targetServerName = targetServerName
        self.existingKind = existingKind
        self.existingSourceId = existingSourceId
    }
}

public struct ApiError: Error, Sendable, Codable, Equatable {
    public let code: ErrorCode
    public let message: String
    public let hint: String?
    public let supportedVersions: [UInt8]?
    public let conflict: ConflictDetail?

    public enum CodingKeys: String, CodingKey {
        case code
        case message
        case hint
        case supportedVersions = "supported_versions"
        case conflict
    }

    public init(
        code: ErrorCode,
        message: String,
        hint: String? = nil,
        supportedVersions: [UInt8]? = nil,
        conflict: ConflictDetail? = nil
    ) {
        self.code = code
        self.message = message
        self.hint = hint
        self.supportedVersions = supportedVersions
        self.conflict = conflict
    }
}

// MARK: - Request Envelope & Command (crates/ipc/src/protocol.rs)

public struct RequestEnvelope: Sendable, Codable, Equatable {
    public let requestId: UUID
    public let idempotencyKey: String?
    public let command: Command

    public enum CodingKeys: String, CodingKey {
        case requestId = "request_id"
        case idempotencyKey = "idempotency_key"
        case command
    }

    public init(requestId: UUID = UUID(), idempotencyKey: String? = nil, command: Command) {
        self.requestId = requestId
        self.idempotencyKey = idempotencyKey
        self.command = command
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(requestId.lowercasedWireString, forKey: .requestId)
        try container.encodeIfPresent(idempotencyKey, forKey: .idempotencyKey)
        try container.encode(command, forKey: .command)
    }
}

public enum Command: Sendable, Codable, Equatable {
    case status(compact: Bool)
    case listMcps(compact: Bool, fields: [String]?, sinceSeq: UInt64?, limit: Int?)
    case listApps(compact: Bool, includeSystem: Bool, limit: Int?)
    case getSnapshot
    case subscribeEvents
    case foregroundHeartbeat(bundleId: String, pid: UInt32, tsUnixMs: UInt64)
    case requestUiConfirmNonce(pid: UInt32, startAbstime: UInt64, action: String)
    case killProcess(
        pid: UInt32,
        startAbstime: UInt64,
        force: Bool,
        dryRun: Bool,
        confirmNonce: String?
    )
    case jobStatus(jobId: UUID)
    case clean(orphans: Bool, idle: Bool, dryRun: Bool)
    case setMcp(client: String, server: String, enabled: Bool, dryRun: Bool)
    case listProfiles
    case applyProfile(name: String, dryRun: Bool)
    case getAudit(limit: Int)
    case updateAutoReap(
        autoCleanOrphans: Bool,
        autoIdleEnabled: Bool,
        idleMinutes: UInt32,
        protectedApps: [String]
    )
    case wrapMcp(client: String, server: String, shareMode: String?, dryRun: Bool)
    case unwrapMcp(client: String, server: String, dryRun: Bool = false, cascadeLinks: Bool = false)
    case unwrapAll(dryRun: Bool)
    case proxyList
    case proxyWake(serverId: String)
    case proxySleep(serverId: String)
    case proxyRefresh(serverId: String)
    case updateOpenCodeAutoSleep(enabled: Bool, dryRun: Bool, idleMinutes: UInt32)
    case updateLazyProxyConfig(idleMinutes: UInt32, killSwitch: Bool)
    case dismissRestartBanner(client: String)
    case saveCurrentProfile(name: String, description: String = "", overwrite: Bool = false)
    case deleteProfile(name: String)
    case wrapAllSafe(dryRun: Bool = false, targets: [[String]]? = nil)
    case syncServerToClients(
        sourceClient: String,
        sourceServer: String,
        targetClients: [String],
        conflictPolicy: String = "skip",
        allowStatefulSync: Bool = false,
        dryRun: Bool = false
    )
    case unsyncServer(
        sourceServerId: String,
        targetClient: String,
        targetServerName: String,
        dryRun: Bool = false
    )
    case breakServerLock(serverId: String)

    public var isMutation: Bool {
        switch self {
        case .killProcess(_, _, _, let dryRun, _),
             .clean(_, _, let dryRun),
             .setMcp(_, _, _, let dryRun),
             .applyProfile(_, let dryRun),
             .wrapMcp(_, _, _, let dryRun),
             .unwrapMcp(_, _, let dryRun, _),
             .unwrapAll(let dryRun),
             .wrapAllSafe(let dryRun, _),
             .syncServerToClients(_, _, _, _, _, let dryRun),
             .unsyncServer(_, _, _, let dryRun):
            return !dryRun
        case .updateAutoReap,
             .proxyWake,
             .proxySleep,
             .proxyRefresh,
             .updateOpenCodeAutoSleep,
             .updateLazyProxyConfig,
             .dismissRestartBanner,
             .saveCurrentProfile,
             .deleteProfile,
             .breakServerLock:
            return true
        case .status,
             .listMcps,
             .listApps,
             .getSnapshot,
             .subscribeEvents,
             .foregroundHeartbeat,
             .requestUiConfirmNonce,
             .jobStatus,
             .listProfiles,
             .getAudit,
             .proxyList:
            return false
        }
    }

    private enum CodingKeys: String, CodingKey {
        case type
        case compact
        case fields
        case sinceSeq = "since_seq"
        case limit
        case includeSystem = "include_system"
        case bundleId = "bundle_id"
        case pid
        case tsUnixMs = "ts_unix_ms"
        case startAbstime = "start_abstime"
        case action
        case force
        case dryRun = "dry_run"
        case confirmNonce = "confirm_nonce"
        case jobId = "job_id"
        case orphans
        case idle
        case client
        case server
        case enabled
        case name
        case autoCleanOrphans = "auto_clean_orphans"
        case autoIdleEnabled = "auto_idle_enabled"
        case idleMinutes = "idle_minutes"
        case protectedApps = "protected_apps"
        case shareMode = "share_mode"
        case serverId = "server_id"
        case killSwitch = "kill_switch"
        case cascadeLinks = "cascade_links"
        case description
        case overwrite
        case targets
        case sourceClient = "source_client"
        case sourceServer = "source_server"
        case targetClients = "target_clients"
        case conflictPolicy = "conflict_policy"
        case allowStatefulSync = "allow_stateful_sync"
        case sourceServerId = "source_server_id"
        case targetClient = "target_client"
        case targetServerName = "target_server_name"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let typeTag = try c.decode(String.self, forKey: .type)
        switch typeTag {
        case "status":
            let compact = try c.decodeIfPresent(Bool.self, forKey: .compact) ?? false
            self = .status(compact: compact)
        case "list_mcps":
            self = .listMcps(
                compact: try c.decodeIfPresent(Bool.self, forKey: .compact) ?? false,
                fields: try c.decodeIfPresent([String].self, forKey: .fields),
                sinceSeq: try c.decodeIfPresent(UInt64.self, forKey: .sinceSeq),
                limit: try c.decodeIfPresent(Int.self, forKey: .limit)
            )
        case "list_apps":
            self = .listApps(
                compact: try c.decodeIfPresent(Bool.self, forKey: .compact) ?? false,
                includeSystem: try c.decodeIfPresent(Bool.self, forKey: .includeSystem) ?? false,
                limit: try c.decodeIfPresent(Int.self, forKey: .limit)
            )
        case "get_snapshot":
            self = .getSnapshot
        case "subscribe_events":
            self = .subscribeEvents
        case "foreground_heartbeat":
            self = .foregroundHeartbeat(
                bundleId: try c.decode(String.self, forKey: .bundleId),
                pid: try c.decode(UInt32.self, forKey: .pid),
                tsUnixMs: try c.decode(UInt64.self, forKey: .tsUnixMs)
            )
        case "request_ui_confirm_nonce":
            self = .requestUiConfirmNonce(
                pid: try c.decode(UInt32.self, forKey: .pid),
                startAbstime: try c.decode(UInt64.self, forKey: .startAbstime),
                action: try c.decode(String.self, forKey: .action)
            )
        case "kill_process":
            self = .killProcess(
                pid: try c.decode(UInt32.self, forKey: .pid),
                startAbstime: try c.decode(UInt64.self, forKey: .startAbstime),
                force: try c.decodeIfPresent(Bool.self, forKey: .force) ?? false,
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false,
                confirmNonce: try c.decodeIfPresent(String.self, forKey: .confirmNonce)
            )
        case "job_status":
            self = .jobStatus(jobId: try c.decode(UUID.self, forKey: .jobId))
        case "clean":
            self = .clean(
                orphans: try c.decodeIfPresent(Bool.self, forKey: .orphans) ?? false,
                idle: try c.decodeIfPresent(Bool.self, forKey: .idle) ?? false,
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
            )
        case "set_mcp":
            self = .setMcp(
                client: try c.decode(String.self, forKey: .client),
                server: try c.decode(String.self, forKey: .server),
                enabled: try c.decode(Bool.self, forKey: .enabled),
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
            )
        case "list_profiles":
            self = .listProfiles
        case "apply_profile":
            self = .applyProfile(
                name: try c.decode(String.self, forKey: .name),
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
            )
        case "get_audit":
            self = .getAudit(limit: try c.decode(Int.self, forKey: .limit))
        case "update_auto_reap":
            self = .updateAutoReap(
                autoCleanOrphans: try c.decode(Bool.self, forKey: .autoCleanOrphans),
                autoIdleEnabled: try c.decode(Bool.self, forKey: .autoIdleEnabled),
                idleMinutes: try c.decode(UInt32.self, forKey: .idleMinutes),
                protectedApps: try c.decode([String].self, forKey: .protectedApps)
            )
        case "wrap_mcp":
            self = .wrapMcp(
                client: try c.decode(String.self, forKey: .client),
                server: try c.decode(String.self, forKey: .server),
                shareMode: try c.decodeIfPresent(String.self, forKey: .shareMode),
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
            )
        case "unwrap_mcp":
            self = .unwrapMcp(
                client: try c.decode(String.self, forKey: .client),
                server: try c.decode(String.self, forKey: .server),
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false,
                cascadeLinks: try c.decodeIfPresent(Bool.self, forKey: .cascadeLinks) ?? false
            )
        case "unwrap_all":
            self = .unwrapAll(
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
            )
        case "proxy_list":
            self = .proxyList
        case "proxy_wake":
            self = .proxyWake(serverId: try c.decode(String.self, forKey: .serverId))
        case "proxy_sleep":
            self = .proxySleep(serverId: try c.decode(String.self, forKey: .serverId))
        case "proxy_refresh":
            self = .proxyRefresh(serverId: try c.decode(String.self, forKey: .serverId))
        case "update_open_code_auto_sleep":
            self = .updateOpenCodeAutoSleep(
                enabled: try c.decode(Bool.self, forKey: .enabled),
                dryRun: try c.decode(Bool.self, forKey: .dryRun),
                idleMinutes: try c.decode(UInt32.self, forKey: .idleMinutes)
            )
        case "update_lazy_proxy_config":
            self = .updateLazyProxyConfig(
                idleMinutes: try c.decode(UInt32.self, forKey: .idleMinutes),
                killSwitch: try c.decode(Bool.self, forKey: .killSwitch)
            )
        case "dismiss_restart_banner":
            self = .dismissRestartBanner(client: try c.decode(String.self, forKey: .client))
        case "save_current_profile":
            self = .saveCurrentProfile(
                name: try c.decode(String.self, forKey: .name),
                description: try c.decodeIfPresent(String.self, forKey: .description) ?? "",
                overwrite: try c.decodeIfPresent(Bool.self, forKey: .overwrite) ?? false
            )
        case "delete_profile":
            self = .deleteProfile(name: try c.decode(String.self, forKey: .name))
        case "wrap_all_safe":
            self = .wrapAllSafe(
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false,
                targets: try c.decodeIfPresent([[String]].self, forKey: .targets)
            )
        case "sync_server_to_clients":
            self = .syncServerToClients(
                sourceClient: try c.decode(String.self, forKey: .sourceClient),
                sourceServer: try c.decode(String.self, forKey: .sourceServer),
                targetClients: try c.decode([String].self, forKey: .targetClients),
                conflictPolicy: try c.decodeIfPresent(String.self, forKey: .conflictPolicy) ?? "skip",
                allowStatefulSync: try c.decodeIfPresent(Bool.self, forKey: .allowStatefulSync) ?? false,
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
            )
        case "unsync_server":
            self = .unsyncServer(
                sourceServerId: try c.decode(String.self, forKey: .sourceServerId),
                targetClient: try c.decode(String.self, forKey: .targetClient),
                targetServerName: try c.decode(String.self, forKey: .targetServerName),
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
            )
        case "break_server_lock":
            self = .breakServerLock(serverId: try c.decode(String.self, forKey: .serverId))
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .type,
                in: c,
                debugDescription: "Unknown command type: \(typeTag)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .status(let compact):
            try c.encode("status", forKey: .type)
            try c.encode(compact, forKey: .compact)
        case .listMcps(let compact, let fields, let sinceSeq, let limit):
            try c.encode("list_mcps", forKey: .type)
            try c.encode(compact, forKey: .compact)
            try c.encodeIfPresent(fields, forKey: .fields)
            try c.encodeIfPresent(sinceSeq, forKey: .sinceSeq)
            try c.encodeIfPresent(limit, forKey: .limit)
        case .listApps(let compact, let includeSystem, let limit):
            try c.encode("list_apps", forKey: .type)
            try c.encode(compact, forKey: .compact)
            try c.encode(includeSystem, forKey: .includeSystem)
            try c.encodeIfPresent(limit, forKey: .limit)
        case .getSnapshot:
            try c.encode("get_snapshot", forKey: .type)
        case .subscribeEvents:
            try c.encode("subscribe_events", forKey: .type)
        case .foregroundHeartbeat(let bundleId, let pid, let tsUnixMs):
            try c.encode("foreground_heartbeat", forKey: .type)
            try c.encode(bundleId, forKey: .bundleId)
            try c.encode(pid, forKey: .pid)
            try c.encode(tsUnixMs, forKey: .tsUnixMs)
        case .requestUiConfirmNonce(let pid, let startAbstime, let action):
            try c.encode("request_ui_confirm_nonce", forKey: .type)
            try c.encode(pid, forKey: .pid)
            try c.encode(startAbstime, forKey: .startAbstime)
            try c.encode(action, forKey: .action)
        case .killProcess(let pid, let startAbstime, let force, let dryRun, let confirmNonce):
            try c.encode("kill_process", forKey: .type)
            try c.encode(pid, forKey: .pid)
            try c.encode(startAbstime, forKey: .startAbstime)
            try c.encode(force, forKey: .force)
            try c.encode(dryRun, forKey: .dryRun)
            try c.encodeIfPresent(confirmNonce, forKey: .confirmNonce)
        case .jobStatus(let jobId):
            try c.encode("job_status", forKey: .type)
            try c.encode(jobId.lowercasedWireString, forKey: .jobId)
        case .clean(let orphans, let idle, let dryRun):
            try c.encode("clean", forKey: .type)
            try c.encode(orphans, forKey: .orphans)
            try c.encode(idle, forKey: .idle)
            try c.encode(dryRun, forKey: .dryRun)
        case .setMcp(let client, let server, let enabled, let dryRun):
            try c.encode("set_mcp", forKey: .type)
            try c.encode(client, forKey: .client)
            try c.encode(server, forKey: .server)
            try c.encode(enabled, forKey: .enabled)
            try c.encode(dryRun, forKey: .dryRun)
        case .listProfiles:
            try c.encode("list_profiles", forKey: .type)
        case .applyProfile(let name, let dryRun):
            try c.encode("apply_profile", forKey: .type)
            try c.encode(name, forKey: .name)
            try c.encode(dryRun, forKey: .dryRun)
        case .getAudit(let limit):
            try c.encode("get_audit", forKey: .type)
            try c.encode(limit, forKey: .limit)
        case .updateAutoReap(
            let autoCleanOrphans,
            let autoIdleEnabled,
            let idleMinutes,
            let protectedApps
        ):
            try c.encode("update_auto_reap", forKey: .type)
            try c.encode(autoCleanOrphans, forKey: .autoCleanOrphans)
            try c.encode(autoIdleEnabled, forKey: .autoIdleEnabled)
            try c.encode(idleMinutes, forKey: .idleMinutes)
            try c.encode(protectedApps, forKey: .protectedApps)
        case .wrapMcp(let client, let server, let shareMode, let dryRun):
            try c.encode("wrap_mcp", forKey: .type)
            try c.encode(client, forKey: .client)
            try c.encode(server, forKey: .server)
            try c.encodeIfPresent(shareMode, forKey: .shareMode)
            try c.encode(dryRun, forKey: .dryRun)
        case .unwrapMcp(let client, let server, let dryRun, let cascadeLinks):
            try c.encode("unwrap_mcp", forKey: .type)
            try c.encode(client, forKey: .client)
            try c.encode(server, forKey: .server)
            try c.encode(dryRun, forKey: .dryRun)
            try c.encode(cascadeLinks, forKey: .cascadeLinks)
        case .unwrapAll(let dryRun):
            try c.encode("unwrap_all", forKey: .type)
            try c.encode(dryRun, forKey: .dryRun)
        case .proxyList:
            try c.encode("proxy_list", forKey: .type)
        case .proxyWake(let serverId):
            try c.encode("proxy_wake", forKey: .type)
            try c.encode(serverId, forKey: .serverId)
        case .proxySleep(let serverId):
            try c.encode("proxy_sleep", forKey: .type)
            try c.encode(serverId, forKey: .serverId)
        case .proxyRefresh(let serverId):
            try c.encode("proxy_refresh", forKey: .type)
            try c.encode(serverId, forKey: .serverId)
        case .updateOpenCodeAutoSleep(let enabled, let dryRun, let idleMinutes):
            // Matches Rust serde `#[serde(rename_all = "snake_case")]` on `UpdateOpenCodeAutoSleep`.
            try c.encode("update_open_code_auto_sleep", forKey: .type)
            try c.encode(enabled, forKey: .enabled)
            try c.encode(dryRun, forKey: .dryRun)
            try c.encode(idleMinutes, forKey: .idleMinutes)
        case .updateLazyProxyConfig(let idleMinutes, let killSwitch):
            try c.encode("update_lazy_proxy_config", forKey: .type)
            try c.encode(idleMinutes, forKey: .idleMinutes)
            try c.encode(killSwitch, forKey: .killSwitch)
        case .dismissRestartBanner(let client):
            try c.encode("dismiss_restart_banner", forKey: .type)
            try c.encode(client, forKey: .client)
        case .saveCurrentProfile(let name, let description, let overwrite):
            try c.encode("save_current_profile", forKey: .type)
            try c.encode(name, forKey: .name)
            try c.encode(description, forKey: .description)
            try c.encode(overwrite, forKey: .overwrite)
        case .deleteProfile(let name):
            try c.encode("delete_profile", forKey: .type)
            try c.encode(name, forKey: .name)
        case .wrapAllSafe(let dryRun, let targets):
            try c.encode("wrap_all_safe", forKey: .type)
            try c.encode(dryRun, forKey: .dryRun)
            try c.encodeIfPresent(targets, forKey: .targets)
        case .syncServerToClients(
            let sourceClient,
            let sourceServer,
            let targetClients,
            let conflictPolicy,
            let allowStatefulSync,
            let dryRun
        ):
            try c.encode("sync_server_to_clients", forKey: .type)
            try c.encode(sourceClient, forKey: .sourceClient)
            try c.encode(sourceServer, forKey: .sourceServer)
            try c.encode(targetClients, forKey: .targetClients)
            try c.encode(conflictPolicy, forKey: .conflictPolicy)
            try c.encode(allowStatefulSync, forKey: .allowStatefulSync)
            try c.encode(dryRun, forKey: .dryRun)
        case .unsyncServer(let sourceServerId, let targetClient, let targetServerName, let dryRun):
            try c.encode("unsync_server", forKey: .type)
            try c.encode(sourceServerId, forKey: .sourceServerId)
            try c.encode(targetClient, forKey: .targetClient)
            try c.encode(targetServerName, forKey: .targetServerName)
            try c.encode(dryRun, forKey: .dryRun)
        case .breakServerLock(let serverId):
            try c.encode("break_server_lock", forKey: .type)
            try c.encode(serverId, forKey: .serverId)
        }
    }
}

// MARK: - Response Envelope & Payloads

public struct ResponseEnvelope: Sendable, Codable, Equatable {
    public let requestId: UUID
    public let replayed: Bool
    public let payload: ResponsePayload

    public enum CodingKeys: String, CodingKey {
        case requestId = "request_id"
        case replayed
        case payload
    }

    public init(requestId: UUID, replayed: Bool, payload: ResponsePayload) {
        self.requestId = requestId
        self.replayed = replayed
        self.payload = payload
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(requestId.lowercasedWireString, forKey: .requestId)
        try c.encode(replayed, forKey: .replayed)
        try c.encode(payload, forKey: .payload)
    }
}

public enum ResponsePayload: Sendable, Codable, Equatable {
    case ok(JSONValue)
    case error(ApiError)

    private enum CodingKeys: String, CodingKey {
        case ok
        case error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        if c.contains(.ok) {
            self = .ok(try c.decode(JSONValue.self, forKey: .ok))
        } else if c.contains(.error) {
            self = .error(try c.decode(ApiError.self, forKey: .error))
        } else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "ResponsePayload must contain 'ok' or 'error'"
                )
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .ok(let value):
            try c.encode(value, forKey: .ok)
        case .error(let err):
            try c.encode(err, forKey: .error)
        }
    }
}

public struct TypedResponseEnvelope<T: Decodable & Sendable>: Decodable, Sendable {
    public let requestId: UUID
    public let replayed: Bool
    public let payload: TypedResponsePayload<T>

    public enum CodingKeys: String, CodingKey {
        case requestId = "request_id"
        case replayed
        case payload
    }
}

public enum TypedResponsePayload<T: Decodable & Sendable>: Decodable, Sendable {
    case ok(T)
    case error(ApiError)

    private enum CodingKeys: String, CodingKey {
        case ok
        case error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        if c.contains(.ok) {
            self = .ok(try c.decode(T.self, forKey: .ok))
        } else if c.contains(.error) {
            self = .error(try c.decode(ApiError.self, forKey: .error))
        } else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "TypedResponsePayload must contain 'ok' or 'error'"
                )
            )
        }
    }
}

// MARK: - Compact & Job DTOs

public struct CompactStatus: Sendable, Codable, Equatable {
    public let ram: String
    public let pressure: String
    public let mcpOn: Int
    public let dup: Int
    public let dupMb: UInt64
    public let orphan: Int
    public let canFreeMb: UInt64
    public let seq: UInt64
    public let summary: String

    public enum CodingKeys: String, CodingKey {
        case ram
        case pressure
        case mcpOn = "mcp_on"
        case dup
        case dupMb = "dup_mb"
        case orphan
        case canFreeMb = "can_free_mb"
        case seq
        case summary
    }
}

public struct CompactMcpItem: Sendable, Codable, Equatable {
    public let n: String
    public let client: String?
    public let pid: UInt32?
    public let start: UInt64?
    public let mb: UInt64?
    public let treeMb: UInt64?
    public let st: String?
    public let vi: String?

    public enum CodingKeys: String, CodingKey {
        case n
        case client
        case pid
        case start
        case mb
        case treeMb = "tree_mb"
        case st
        case vi
    }
}

public struct CompactAppItem: Sendable, Codable, Equatable {
    public let name: String
    public let bundleId: String?
    public let pid: UInt32
    public let procs: Int
    public let selfMb: UInt64
    public let treeMb: UInt64
    public let protected: Bool

    public enum CodingKeys: String, CodingKey {
        case name
        case bundleId = "bundle_id"
        case pid
        case procs
        case selfMb = "self_mb"
        case treeMb = "tree_mb"
        case protected
    }
}

public struct KillJobAccepted: Sendable, Codable, Equatable {
    public let jobId: UUID
    public let status: String
    public let pid: UInt32
    public let startAbstime: UInt64
    public let dryRun: Bool
    public let targetPids: [UInt32]
    public let estimatedFreeMb: UInt64?

    public enum CodingKeys: String, CodingKey {
        case jobId = "job_id"
        case status
        case pid
        case startAbstime = "start_abstime"
        case dryRun = "dry_run"
        case targetPids = "target_pids"
        case estimatedFreeMb = "estimated_free_mb"
    }

    public init(
        jobId: UUID,
        status: String,
        pid: UInt32,
        startAbstime: UInt64,
        dryRun: Bool,
        targetPids: [UInt32] = [],
        estimatedFreeMb: UInt64? = nil
    ) {
        self.jobId = jobId
        self.status = status
        self.pid = pid
        self.startAbstime = startAbstime
        self.dryRun = dryRun
        self.targetPids = targetPids
        self.estimatedFreeMb = estimatedFreeMb
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        jobId = try c.decode(UUID.self, forKey: .jobId)
        status = try c.decode(String.self, forKey: .status)
        pid = try c.decode(UInt32.self, forKey: .pid)
        startAbstime = try c.decode(UInt64.self, forKey: .startAbstime)
        dryRun = try c.decode(Bool.self, forKey: .dryRun)
        targetPids = try c.decodeIfPresent([UInt32].self, forKey: .targetPids) ?? []
        estimatedFreeMb = try c.decodeIfPresent(UInt64.self, forKey: .estimatedFreeMb)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(jobId.lowercasedWireString, forKey: .jobId)
        try c.encode(status, forKey: .status)
        try c.encode(pid, forKey: .pid)
        try c.encode(startAbstime, forKey: .startAbstime)
        try c.encode(dryRun, forKey: .dryRun)
        if !targetPids.isEmpty {
            try c.encode(targetPids, forKey: .targetPids)
        }
        try c.encodeIfPresent(estimatedFreeMb, forKey: .estimatedFreeMb)
    }
}

public enum KillJobState: String, Sendable, Codable, Equatable {
    case pending = "PENDING"
    case running = "RUNNING"
    case completed = "COMPLETED"
    case failed = "FAILED"
    case dryRun = "DRY_RUN"
}

public struct KillJobResult: Sendable, Codable, Equatable {
    public let jobId: UUID
    public let state: KillJobState
    public let pid: UInt32
    public let startAbstime: UInt64
    public let killedPids: [UInt32]
    public let freedMb: UInt64
    public let error: ApiError?

    public enum CodingKeys: String, CodingKey {
        case jobId = "job_id"
        case state
        case pid
        case startAbstime = "start_abstime"
        case killedPids = "killed_pids"
        case freedMb = "freed_mb"
        case error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        jobId = try c.decode(UUID.self, forKey: .jobId)
        state = try c.decode(KillJobState.self, forKey: .state)
        pid = try c.decode(UInt32.self, forKey: .pid)
        startAbstime = try c.decode(UInt64.self, forKey: .startAbstime)
        killedPids = try c.decodeIfPresent([UInt32].self, forKey: .killedPids) ?? []
        freedMb = try c.decode(UInt64.self, forKey: .freedMb)
        error = try c.decodeIfPresent(ApiError.self, forKey: .error)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(jobId.lowercasedWireString, forKey: .jobId)
        try c.encode(state, forKey: .state)
        try c.encode(pid, forKey: .pid)
        try c.encode(startAbstime, forKey: .startAbstime)
        if !killedPids.isEmpty {
            try c.encode(killedPids, forKey: .killedPids)
        }
        try c.encode(freedMb, forKey: .freedMb)
        try c.encodeIfPresent(error, forKey: .error)
    }
}

public struct UiConfirmNonceDto: Sendable, Codable, Equatable {
    public let nonce: String
    public let pid: UInt32
    public let startAbstime: UInt64
    public let action: String
    public let expiresAtUnixMs: UInt64

    public enum CodingKeys: String, CodingKey {
        case nonce
        case pid
        case startAbstime = "start_abstime"
        case action
        case expiresAtUnixMs = "expires_at_unix_ms"
    }
}

// MARK: - DaemonEvent (tagged "event", snake_case)

public enum DaemonEvent: Sendable, Codable, Equatable {
    case snapshotUpdated(seq: UInt64)
    case killCompleted(result: KillJobResult)
    case configChanged(client: String, server: String, enabled: Bool)
    case autoReapTriggered(reason: String, pids: [UInt32], freedMb: UInt64)
    case flagIgnored(client: String, server: String, reason: String)
    case foregroundStateChanged(bundleId: String?, unknown: Bool)

    private enum CodingKeys: String, CodingKey {
        case event
        case seq
        case result
        case client
        case server
        case enabled
        case reason
        case pids
        case freedMb = "freed_mb"
        case bundleId = "bundle_id"
        case unknown
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .event)
        switch kind {
        case "snapshot_updated":
            self = .snapshotUpdated(seq: try c.decode(UInt64.self, forKey: .seq))
        case "kill_completed":
            self = .killCompleted(result: try c.decode(KillJobResult.self, forKey: .result))
        case "config_changed":
            self = .configChanged(
                client: try c.decode(String.self, forKey: .client),
                server: try c.decode(String.self, forKey: .server),
                enabled: try c.decode(Bool.self, forKey: .enabled)
            )
        case "auto_reap_triggered":
            self = .autoReapTriggered(
                reason: try c.decode(String.self, forKey: .reason),
                pids: try c.decode([UInt32].self, forKey: .pids),
                freedMb: try c.decode(UInt64.self, forKey: .freedMb)
            )
        case "flag_ignored":
            self = .flagIgnored(
                client: try c.decode(String.self, forKey: .client),
                server: try c.decode(String.self, forKey: .server),
                reason: try c.decode(String.self, forKey: .reason)
            )
        case "foreground_state_changed":
            self = .foregroundStateChanged(
                bundleId: try c.decodeIfPresent(String.self, forKey: .bundleId),
                unknown: try c.decode(Bool.self, forKey: .unknown)
            )
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .event,
                in: c,
                debugDescription: "Unknown DaemonEvent kind: \(kind)"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .snapshotUpdated(let seq):
            try c.encode("snapshot_updated", forKey: .event)
            try c.encode(seq, forKey: .seq)
        case .killCompleted(let result):
            try c.encode("kill_completed", forKey: .event)
            try c.encode(result, forKey: .result)
        case .configChanged(let client, let server, let enabled):
            try c.encode("config_changed", forKey: .event)
            try c.encode(client, forKey: .client)
            try c.encode(server, forKey: .server)
            try c.encode(enabled, forKey: .enabled)
        case .autoReapTriggered(let reason, let pids, let freedMb):
            try c.encode("auto_reap_triggered", forKey: .event)
            try c.encode(reason, forKey: .reason)
            try c.encode(pids, forKey: .pids)
            try c.encode(freedMb, forKey: .freedMb)
        case .flagIgnored(let client, let server, let reason):
            try c.encode("flag_ignored", forKey: .event)
            try c.encode(client, forKey: .client)
            try c.encode(server, forKey: .server)
            try c.encode(reason, forKey: .reason)
        case .foregroundStateChanged(let bundleId, let unknown):
            try c.encode("foreground_state_changed", forKey: .event)
            try c.encode(bundleId, forKey: .bundleId)
            try c.encode(unknown, forKey: .unknown)
        }
    }
}

// MARK: - Broker & v2 Snapshot DTOs (crates/ipc/src/broker_protocol.rs)

public struct LockOwnerDto: Sendable, Codable, Equatable {
    public let ownerHostLabel: String
    public let ownerStubPid: UInt32
    public let acquiredAtUnixMs: UInt64
    public let lastActivityUnixMs: UInt64
    public let inFlightCalls: Int

    public enum CodingKeys: String, CodingKey {
        case ownerHostLabel = "owner_host_label"
        case ownerStubPid = "owner_stub_pid"
        case acquiredAtUnixMs = "acquired_at_unix_ms"
        case lastActivityUnixMs = "last_activity_unix_ms"
        case inFlightCalls = "in_flight_calls"
    }

    public init(
        ownerHostLabel: String,
        ownerStubPid: UInt32,
        acquiredAtUnixMs: UInt64,
        lastActivityUnixMs: UInt64,
        inFlightCalls: Int = 0
    ) {
        self.ownerHostLabel = ownerHostLabel
        self.ownerStubPid = ownerStubPid
        self.acquiredAtUnixMs = acquiredAtUnixMs
        self.lastActivityUnixMs = lastActivityUnixMs
        self.inFlightCalls = inFlightCalls
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ownerHostLabel = try c.decode(String.self, forKey: .ownerHostLabel)
        ownerStubPid = try c.decode(UInt32.self, forKey: .ownerStubPid)
        acquiredAtUnixMs = try c.decode(UInt64.self, forKey: .acquiredAtUnixMs)
        lastActivityUnixMs = try c.decode(UInt64.self, forKey: .lastActivityUnixMs)
        inFlightCalls = try c.decodeIfPresent(Int.self, forKey: .inFlightCalls) ?? 0
    }
}

public struct SyncedLinkDto: Sendable, Codable, Equatable, Identifiable {
    public let linkId: String
    public let sourceServerId: String
    public let targetClient: String
    public let targetServerName: String
    public let createdAt: Int64

    public var id: String { linkId }

    public enum CodingKeys: String, CodingKey {
        case linkId = "link_id"
        case sourceServerId = "source_server_id"
        case targetClient = "target_client"
        case targetServerName = "target_server_name"
        case createdAt = "created_at"
    }

    public init(
        linkId: String,
        sourceServerId: String,
        targetClient: String,
        targetServerName: String,
        createdAt: Int64
    ) {
        self.linkId = linkId
        self.sourceServerId = sourceServerId
        self.targetClient = targetClient
        self.targetServerName = targetServerName
        self.createdAt = createdAt
    }
}

public struct ApplyProfileResult: Sendable, Codable, Equatable {
    public let profile: String
    public let appliedCount: Int
    public let dryRun: Bool
    public let skippedMissing: [[String]]
    public let warnings: [String]

    public enum CodingKeys: String, CodingKey {
        case profile
        case appliedCount = "applied_count"
        case dryRun = "dry_run"
        case skippedMissing = "skipped_missing"
        case warnings
    }

    public init(
        profile: String,
        appliedCount: Int,
        dryRun: Bool = false,
        skippedMissing: [[String]] = [],
        warnings: [String] = []
    ) {
        self.profile = profile
        self.appliedCount = appliedCount
        self.dryRun = dryRun
        self.skippedMissing = skippedMissing
        self.warnings = warnings
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        profile = try c.decode(String.self, forKey: .profile)
        appliedCount = try c.decode(Int.self, forKey: .appliedCount)
        dryRun = try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
        skippedMissing = try c.decodeIfPresent([[String]].self, forKey: .skippedMissing) ?? []
        warnings = try c.decodeIfPresent([String].self, forKey: .warnings) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(profile, forKey: .profile)
        try c.encode(appliedCount, forKey: .appliedCount)
        try c.encode(dryRun, forKey: .dryRun)
        if !skippedMissing.isEmpty {
            try c.encode(skippedMissing, forKey: .skippedMissing)
        }
        if !warnings.isEmpty {
            try c.encode(warnings, forKey: .warnings)
        }
    }
}

public struct WrapAllSafeCandidateDto: Sendable, Codable, Equatable, Identifiable {
    public let client: String
    public let serverName: String
    public let safetyClass: String
    public let hasEnv: Bool
    public let excludedReason: String?

    public var id: String { "\(client)::\(serverName)" }

    public enum CodingKeys: String, CodingKey {
        case client
        case serverName = "server_name"
        case safetyClass = "safety_class"
        case hasEnv = "has_env"
        case excludedReason = "excluded_reason"
    }

    public init(
        client: String,
        serverName: String,
        safetyClass: String,
        hasEnv: Bool = false,
        excludedReason: String? = nil
    ) {
        self.client = client
        self.serverName = serverName
        self.safetyClass = safetyClass
        self.hasEnv = hasEnv
        self.excludedReason = excludedReason
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        client = try c.decode(String.self, forKey: .client)
        serverName = try c.decode(String.self, forKey: .serverName)
        safetyClass = try c.decode(String.self, forKey: .safetyClass)
        hasEnv = try c.decodeIfPresent(Bool.self, forKey: .hasEnv) ?? false
        excludedReason = try c.decodeIfPresent(String.self, forKey: .excludedReason)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(client, forKey: .client)
        try c.encode(serverName, forKey: .serverName)
        try c.encode(safetyClass, forKey: .safetyClass)
        try c.encode(hasEnv, forKey: .hasEnv)
        try c.encodeIfPresent(excludedReason, forKey: .excludedReason)
    }
}

public struct WrapAllSafeFailureDto: Sendable, Codable, Equatable, Identifiable {
    public let client: String
    public let serverName: String
    public let error: String

    public var id: String { "\(client)::\(serverName)" }

    public enum CodingKeys: String, CodingKey {
        case client
        case serverName = "server_name"
        case error
    }

    public init(client: String, serverName: String, error: String) {
        self.client = client
        self.serverName = serverName
        self.error = error
    }
}

public struct WrapAllSafeResult: Sendable, Codable, Equatable {
    public let dryRun: Bool
    public let wrapped: [[String]]
    public let skipped: [[String]]
    public let failed: [WrapAllSafeFailureDto]
    public let candidates: [WrapAllSafeCandidateDto]
    public let excluded: [WrapAllSafeCandidateDto]

    public enum CodingKeys: String, CodingKey {
        case dryRun = "dry_run"
        case wrapped
        case skipped
        case failed
        case candidates
        case excluded
    }

    public init(
        dryRun: Bool = false,
        wrapped: [[String]] = [],
        skipped: [[String]] = [],
        failed: [WrapAllSafeFailureDto] = [],
        candidates: [WrapAllSafeCandidateDto] = [],
        excluded: [WrapAllSafeCandidateDto] = []
    ) {
        self.dryRun = dryRun
        self.wrapped = wrapped
        self.skipped = skipped
        self.failed = failed
        self.candidates = candidates
        self.excluded = excluded
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        dryRun = try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
        wrapped = try c.decodeIfPresent([[String]].self, forKey: .wrapped) ?? []
        skipped = try c.decodeIfPresent([[String]].self, forKey: .skipped) ?? []
        failed = try c.decodeIfPresent([WrapAllSafeFailureDto].self, forKey: .failed) ?? []
        candidates = try c.decodeIfPresent([WrapAllSafeCandidateDto].self, forKey: .candidates) ?? []
        excluded = try c.decodeIfPresent([WrapAllSafeCandidateDto].self, forKey: .excluded) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(dryRun, forKey: .dryRun)
        try c.encode(wrapped, forKey: .wrapped)
        try c.encode(skipped, forKey: .skipped)
        try c.encode(failed, forKey: .failed)
        if !candidates.isEmpty {
            try c.encode(candidates, forKey: .candidates)
        }
        if !excluded.isEmpty {
            try c.encode(excluded, forKey: .excluded)
        }
    }
}

public struct SyncServerResult: Sendable, Codable, Equatable {
    public let dryRun: Bool
    public let sourceServerId: String
    public let safetyClass: String
    public let synced: [SyncedLinkDto]
    public let skippedConflicts: [ConflictDetail]
    public let warnings: [String]

    public enum CodingKeys: String, CodingKey {
        case dryRun = "dry_run"
        case sourceServerId = "source_server_id"
        case safetyClass = "safety_class"
        case synced
        case skippedConflicts = "skipped_conflicts"
        case warnings
    }

    public init(
        dryRun: Bool = false,
        sourceServerId: String,
        safetyClass: String,
        synced: [SyncedLinkDto] = [],
        skippedConflicts: [ConflictDetail] = [],
        warnings: [String] = []
    ) {
        self.dryRun = dryRun
        self.sourceServerId = sourceServerId
        self.safetyClass = safetyClass
        self.synced = synced
        self.skippedConflicts = skippedConflicts
        self.warnings = warnings
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        dryRun = try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
        sourceServerId = try c.decode(String.self, forKey: .sourceServerId)
        safetyClass = try c.decode(String.self, forKey: .safetyClass)
        synced = try c.decodeIfPresent([SyncedLinkDto].self, forKey: .synced) ?? []
        skippedConflicts = try c.decodeIfPresent([ConflictDetail].self, forKey: .skippedConflicts) ?? []
        warnings = try c.decodeIfPresent([String].self, forKey: .warnings) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(dryRun, forKey: .dryRun)
        try c.encode(sourceServerId, forKey: .sourceServerId)
        try c.encode(safetyClass, forKey: .safetyClass)
        try c.encode(synced, forKey: .synced)
        if !skippedConflicts.isEmpty {
            try c.encode(skippedConflicts, forKey: .skippedConflicts)
        }
        if !warnings.isEmpty {
            try c.encode(warnings, forKey: .warnings)
        }
    }
}

public enum SyncClientTarget: Sendable, Equatable {
    public struct TargetInfo: Sendable, Equatable, Identifiable {
        public let slug: String
        public let displayName: String
        public let proxyClientFlag: String

        public var id: String { slug }

        public init(slug: String, displayName: String, proxyClientFlag: String) {
            self.slug = slug
            self.displayName = displayName
            self.proxyClientFlag = proxyClientFlag
        }
    }

    /// All 9 wrappable/syncable config targets matching `crates/core/src/config/mod.rs`.
    public static let wrappableTargets: [TargetInfo] = [
        TargetInfo(slug: "antigravity", displayName: "Antigravity", proxyClientFlag: "antigravity"),
        TargetInfo(slug: "opencode_jsonc", displayName: "OpenCode (JSONC)", proxyClientFlag: "opencode"),
        TargetInfo(slug: "opencode_json", displayName: "OpenCode (JSON)", proxyClientFlag: "opencode"),
        TargetInfo(slug: "cursor", displayName: "Cursor", proxyClientFlag: "cursor"),
        TargetInfo(slug: "windsurf", displayName: "Windsurf", proxyClientFlag: "windsurf"),
        TargetInfo(slug: "claude_desktop", displayName: "Claude Desktop", proxyClientFlag: "claude_desktop"),
        TargetInfo(slug: "claude_code", displayName: "Claude Code", proxyClientFlag: "claude_code"),
        TargetInfo(slug: "vscode", displayName: "VS Code", proxyClientFlag: "vscode"),
        TargetInfo(slug: "codex", displayName: "Codex", proxyClientFlag: "codex"),
    ]

    public static func canonicalSlug(_ raw: String) -> String {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "claude-desktop", "claude desktop": return "claude_desktop"
        case "claude-code", "claude code": return "claude_code"
        case "opencode-jsonc": return "opencode_jsonc"
        case "opencode-json": return "opencode_json"
        case "vs-code", "vs code": return "vscode"
        default: return raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        }
    }

    public static func availableTargets(excluding sourceClient: String) -> [TargetInfo] {
        let normalized = canonicalSlug(sourceClient)
        return wrappableTargets.filter { target in
            if normalized == "opencode" {
                return target.slug != "opencode_jsonc" && target.slug != "opencode_json"
            }
            return target.slug != normalized
        }
    }

    public static func proxyClientFlag(for client: String) -> String {
        let normalized = canonicalSlug(client)
        if normalized == "opencode" { return "opencode" }
        if let found = wrappableTargets.first(where: { $0.slug == normalized }) {
            return found.proxyClientFlag
        }
        return client
    }

    public static func suggestedAlias(for baseName: String) -> String {
        "\(baseName)-shared"
    }
}

public enum ProxyInstanceStateDto: String, Sendable, Codable, Equatable {
    case sleeping = "SLEEPING"
    case warming = "WARMING"
    case active = "ACTIVE"
    case dirtyDraining = "DIRTY_DRAINING"
    case unhealthy = "UNHEALTHY"
    case direct = "DIRECT"
}

public struct SharedPoolEntryDto: Sendable, Codable, Equatable, Identifiable {
    public let serverId: String
    public let serverName: String
    public let shareMode: String
    public let state: ProxyInstanceStateDto
    public let attachedClients: [String]
    public let cwd: String?
    public let pid: UInt32?
    public let physFootprintMb: UInt64
    public let savedMb: UInt64
    public let inFlightCalls: Int
    public let lastCallUnixMs: UInt64?
    public let idleSecondsRemaining: UInt64?
    public let manifestCached: Bool
    public let unhealthyReason: String?
    public let safetyClass: String
    public let lockOwner: LockOwnerDto?

    public var id: String {
        if let cwd, !cwd.isEmpty {
            return "\(serverId):\(cwd)"
        }
        return serverId
    }

    public enum CodingKeys: String, CodingKey {
        case serverId = "server_id"
        case serverName = "server_name"
        case shareMode = "share_mode"
        case state
        case attachedClients = "attached_clients"
        case cwd
        case pid
        case physFootprintMb = "phys_footprint_mb"
        case savedMb = "saved_mb"
        case inFlightCalls = "in_flight_calls"
        case lastCallUnixMs = "last_call_unix_ms"
        case idleSecondsRemaining = "idle_seconds_remaining"
        case manifestCached = "manifest_cached"
        case unhealthyReason = "unhealthy_reason"
        case safetyClass = "safety_class"
        case lockOwner = "lock_owner"
    }

    public init(
        serverId: String,
        serverName: String,
        shareMode: String,
        state: ProxyInstanceStateDto = .direct,
        attachedClients: [String] = [],
        cwd: String? = nil,
        pid: UInt32? = nil,
        physFootprintMb: UInt64 = 0,
        savedMb: UInt64 = 0,
        inFlightCalls: Int = 0,
        lastCallUnixMs: UInt64? = nil,
        idleSecondsRemaining: UInt64? = nil,
        manifestCached: Bool = false,
        unhealthyReason: String? = nil,
        safetyClass: String = "",
        lockOwner: LockOwnerDto? = nil
    ) {
        self.serverId = serverId
        self.serverName = serverName
        self.shareMode = shareMode
        self.state = state
        self.attachedClients = attachedClients
        self.cwd = cwd
        self.pid = pid
        self.physFootprintMb = physFootprintMb
        self.savedMb = savedMb
        self.inFlightCalls = inFlightCalls
        self.lastCallUnixMs = lastCallUnixMs
        self.idleSecondsRemaining = idleSecondsRemaining
        self.manifestCached = manifestCached
        self.unhealthyReason = unhealthyReason
        self.safetyClass = safetyClass
        self.lockOwner = lockOwner
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        serverId = try c.decode(String.self, forKey: .serverId)
        serverName = try c.decode(String.self, forKey: .serverName)
        shareMode = try c.decode(String.self, forKey: .shareMode)
        state = try c.decodeIfPresent(ProxyInstanceStateDto.self, forKey: .state) ?? .direct
        attachedClients = try c.decodeIfPresent([String].self, forKey: .attachedClients) ?? []
        cwd = try c.decodeIfPresent(String.self, forKey: .cwd)
        pid = try c.decodeIfPresent(UInt32.self, forKey: .pid)
        physFootprintMb = try c.decodeIfPresent(UInt64.self, forKey: .physFootprintMb) ?? 0
        savedMb = try c.decodeIfPresent(UInt64.self, forKey: .savedMb) ?? 0
        inFlightCalls = try c.decodeIfPresent(Int.self, forKey: .inFlightCalls) ?? 0
        lastCallUnixMs = try c.decodeIfPresent(UInt64.self, forKey: .lastCallUnixMs)
        idleSecondsRemaining = try c.decodeIfPresent(UInt64.self, forKey: .idleSecondsRemaining)
        manifestCached = try c.decodeIfPresent(Bool.self, forKey: .manifestCached) ?? false
        unhealthyReason = try c.decodeIfPresent(String.self, forKey: .unhealthyReason)
        safetyClass = try c.decodeIfPresent(String.self, forKey: .safetyClass) ?? ""
        lockOwner = try c.decodeIfPresent(LockOwnerDto.self, forKey: .lockOwner)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(serverId, forKey: .serverId)
        try c.encode(serverName, forKey: .serverName)
        try c.encode(shareMode, forKey: .shareMode)
        try c.encode(state, forKey: .state)
        if !attachedClients.isEmpty {
            try c.encode(attachedClients, forKey: .attachedClients)
        }
        try c.encodeIfPresent(cwd, forKey: .cwd)
        try c.encodeIfPresent(pid, forKey: .pid)
        try c.encode(physFootprintMb, forKey: .physFootprintMb)
        try c.encode(savedMb, forKey: .savedMb)
        try c.encode(inFlightCalls, forKey: .inFlightCalls)
        try c.encodeIfPresent(lastCallUnixMs, forKey: .lastCallUnixMs)
        try c.encodeIfPresent(idleSecondsRemaining, forKey: .idleSecondsRemaining)
        try c.encode(manifestCached, forKey: .manifestCached)
        try c.encodeIfPresent(unhealthyReason, forKey: .unhealthyReason)
        if !safetyClass.isEmpty {
            try c.encode(safetyClass, forKey: .safetyClass)
        }
        try c.encodeIfPresent(lockOwner, forKey: .lockOwner)
    }
}

public struct OpenCodeAutoSleepConfigDto: Sendable, Codable, Equatable {
    public let enabled: Bool
    public let dryRun: Bool
    public let idleMinutes: UInt32
    public let lastDryRunNote: String?
    public let lastSleepFreedMb: UInt64?

    public enum CodingKeys: String, CodingKey {
        case enabled
        case dryRun = "dry_run"
        case idleMinutes = "idle_minutes"
        case lastDryRunNote = "last_dry_run_note"
        case lastSleepFreedMb = "last_sleep_freed_mb"
    }

    public init(
        enabled: Bool = false,
        dryRun: Bool = true,
        idleMinutes: UInt32 = 15,
        lastDryRunNote: String? = nil,
        lastSleepFreedMb: UInt64? = nil
    ) {
        self.enabled = enabled
        self.dryRun = dryRun
        self.idleMinutes = idleMinutes
        self.lastDryRunNote = lastDryRunNote
        self.lastSleepFreedMb = lastSleepFreedMb
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        dryRun = try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? true
        idleMinutes = try c.decodeIfPresent(UInt32.self, forKey: .idleMinutes) ?? 15
        lastDryRunNote = try c.decodeIfPresent(String.self, forKey: .lastDryRunNote)
        lastSleepFreedMb = try c.decodeIfPresent(UInt64.self, forKey: .lastSleepFreedMb)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(enabled, forKey: .enabled)
        try c.encode(dryRun, forKey: .dryRun)
        try c.encode(idleMinutes, forKey: .idleMinutes)
        try c.encodeIfPresent(lastDryRunNote, forKey: .lastDryRunNote)
        try c.encodeIfPresent(lastSleepFreedMb, forKey: .lastSleepFreedMb)
    }
}

// MARK: - Snapshot & Dashboard DTOs

public struct PendingClientRestartDto: Sendable, Codable, Equatable, Identifiable {
    public let client: String
    public let clientDisplayName: String
    public let serverCount: Int
    public let hostWasRunning: Bool
    public let hostStillRunning: Bool
    public let bannerDismissed: Bool

    public var id: String { client }

    public enum CodingKeys: String, CodingKey {
        case client
        case clientDisplayName = "client_display_name"
        case serverCount = "server_count"
        case hostWasRunning = "host_was_running"
        case hostStillRunning = "host_still_running"
        case bannerDismissed = "banner_dismissed"
    }

    public init(
        client: String,
        clientDisplayName: String = "",
        serverCount: Int = 0,
        hostWasRunning: Bool = false,
        hostStillRunning: Bool = false,
        bannerDismissed: Bool = false
    ) {
        self.client = client
        self.clientDisplayName = clientDisplayName
        self.serverCount = serverCount
        self.hostWasRunning = hostWasRunning
        self.hostStillRunning = hostStillRunning
        self.bannerDismissed = bannerDismissed
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        client = try c.decode(String.self, forKey: .client)
        clientDisplayName = try c.decodeIfPresent(String.self, forKey: .clientDisplayName) ?? ""
        serverCount = try c.decodeIfPresent(Int.self, forKey: .serverCount) ?? 0
        hostWasRunning = try c.decodeIfPresent(Bool.self, forKey: .hostWasRunning) ?? false
        hostStillRunning = try c.decodeIfPresent(Bool.self, forKey: .hostStillRunning) ?? false
        bannerDismissed = try c.decodeIfPresent(Bool.self, forKey: .bannerDismissed) ?? false
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(client, forKey: .client)
        try c.encode(clientDisplayName, forKey: .clientDisplayName)
        try c.encode(serverCount, forKey: .serverCount)
        try c.encode(hostWasRunning, forKey: .hostWasRunning)
        try c.encode(hostStillRunning, forKey: .hostStillRunning)
        try c.encode(bannerDismissed, forKey: .bannerDismissed)
    }
}

public struct FullSnapshotDto: Sendable, Codable, Equatable {
    public let seq: UInt64
    public let timestampUnixMs: UInt64
    public let systemMemory: SystemMemoryDto
    public let mcps: [McpEntryDto]
    public let apps: [AppGroupDto]
    public let profiles: [ProfileDto]
    public let autoReapSettings: AutoReapConfigDto
    public let daemonPid: UInt32
    public let daemonSelfMb: UInt64
    public let foregroundStateUnknown: Bool
    public let sharedPool: [SharedPoolEntryDto]
    public let opencodeAutoSleep: OpenCodeAutoSleepConfigDto
    public let v2KillSwitchActive: Bool
    public let brokerAlive: Bool
    public let lazyIdleMinutes: UInt32
    public let pendingRestarts: [PendingClientRestartDto]
    public let opencodeDetected: Bool
    public let daemonVersion: String

    public enum CodingKeys: String, CodingKey {
        case seq
        case timestampUnixMs = "timestamp_unix_ms"
        case systemMemory = "system_memory"
        case mcps
        case apps
        case profiles
        case autoReapSettings = "auto_reap_settings"
        case daemonPid = "daemon_pid"
        case daemonSelfMb = "daemon_self_mb"
        case foregroundStateUnknown = "foreground_state_unknown"
        case sharedPool = "shared_pool"
        case opencodeAutoSleep = "opencode_auto_sleep"
        case v2KillSwitchActive = "v2_kill_switch_active"
        case brokerAlive = "broker_alive"
        case lazyIdleMinutes = "lazy_idle_minutes"
        case pendingRestarts = "pending_restarts"
        case opencodeDetected = "opencode_detected"
        case daemonVersion = "daemon_version"
    }

    public init(
        seq: UInt64,
        timestampUnixMs: UInt64,
        systemMemory: SystemMemoryDto,
        mcps: [McpEntryDto],
        apps: [AppGroupDto],
        profiles: [ProfileDto],
        autoReapSettings: AutoReapConfigDto,
        daemonPid: UInt32,
        daemonSelfMb: UInt64,
        foregroundStateUnknown: Bool,
        sharedPool: [SharedPoolEntryDto] = [],
        opencodeAutoSleep: OpenCodeAutoSleepConfigDto = OpenCodeAutoSleepConfigDto(),
        v2KillSwitchActive: Bool = false,
        brokerAlive: Bool = false,
        lazyIdleMinutes: UInt32 = 10,
        pendingRestarts: [PendingClientRestartDto] = [],
        opencodeDetected: Bool = false,
        daemonVersion: String = ""
    ) {
        self.seq = seq
        self.timestampUnixMs = timestampUnixMs
        self.systemMemory = systemMemory
        self.mcps = mcps
        self.apps = apps
        self.profiles = profiles
        self.autoReapSettings = autoReapSettings
        self.daemonPid = daemonPid
        self.daemonSelfMb = daemonSelfMb
        self.foregroundStateUnknown = foregroundStateUnknown
        self.sharedPool = sharedPool
        self.opencodeAutoSleep = opencodeAutoSleep
        self.v2KillSwitchActive = v2KillSwitchActive
        self.brokerAlive = brokerAlive
        self.lazyIdleMinutes = lazyIdleMinutes
        self.pendingRestarts = pendingRestarts
        self.opencodeDetected = opencodeDetected
        self.daemonVersion = daemonVersion
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        seq = try c.decode(UInt64.self, forKey: .seq)
        timestampUnixMs = try c.decode(UInt64.self, forKey: .timestampUnixMs)
        systemMemory = try c.decode(SystemMemoryDto.self, forKey: .systemMemory)
        mcps = try c.decode([McpEntryDto].self, forKey: .mcps)
        apps = try c.decode([AppGroupDto].self, forKey: .apps)
        profiles = try c.decode([ProfileDto].self, forKey: .profiles)
        autoReapSettings = try c.decode(AutoReapConfigDto.self, forKey: .autoReapSettings)
        daemonPid = try c.decode(UInt32.self, forKey: .daemonPid)
        daemonSelfMb = try c.decode(UInt64.self, forKey: .daemonSelfMb)
        foregroundStateUnknown = try c.decode(Bool.self, forKey: .foregroundStateUnknown)
        sharedPool = try c.decodeIfPresent([SharedPoolEntryDto].self, forKey: .sharedPool) ?? []
        opencodeAutoSleep =
            try c.decodeIfPresent(OpenCodeAutoSleepConfigDto.self, forKey: .opencodeAutoSleep)
            ?? OpenCodeAutoSleepConfigDto()
        v2KillSwitchActive = try c.decodeIfPresent(Bool.self, forKey: .v2KillSwitchActive) ?? false
        brokerAlive = try c.decodeIfPresent(Bool.self, forKey: .brokerAlive) ?? false
        lazyIdleMinutes = try c.decodeIfPresent(UInt32.self, forKey: .lazyIdleMinutes) ?? 10
        pendingRestarts =
            try c.decodeIfPresent([PendingClientRestartDto].self, forKey: .pendingRestarts) ?? []
        opencodeDetected = try c.decodeIfPresent(Bool.self, forKey: .opencodeDetected) ?? false
        daemonVersion = try c.decodeIfPresent(String.self, forKey: .daemonVersion) ?? ""
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(seq, forKey: .seq)
        try c.encode(timestampUnixMs, forKey: .timestampUnixMs)
        try c.encode(systemMemory, forKey: .systemMemory)
        try c.encode(mcps, forKey: .mcps)
        try c.encode(apps, forKey: .apps)
        try c.encode(profiles, forKey: .profiles)
        try c.encode(autoReapSettings, forKey: .autoReapSettings)
        try c.encode(daemonPid, forKey: .daemonPid)
        try c.encode(daemonSelfMb, forKey: .daemonSelfMb)
        try c.encode(foregroundStateUnknown, forKey: .foregroundStateUnknown)
        try c.encode(sharedPool, forKey: .sharedPool)
        try c.encode(opencodeAutoSleep, forKey: .opencodeAutoSleep)
        try c.encode(v2KillSwitchActive, forKey: .v2KillSwitchActive)
        try c.encode(brokerAlive, forKey: .brokerAlive)
        try c.encode(lazyIdleMinutes, forKey: .lazyIdleMinutes)
        if !pendingRestarts.isEmpty {
            try c.encode(pendingRestarts, forKey: .pendingRestarts)
        }
        try c.encode(opencodeDetected, forKey: .opencodeDetected)
        try c.encode(daemonVersion, forKey: .daemonVersion)
    }
}

public enum MemoryPressureDto: String, Sendable, Codable, Equatable {
    case normal
    case warn
    case critical
    case unknown
}

public struct SystemMemoryDto: Sendable, Codable, Equatable {
    public let totalBytes: UInt64
    public let usedBytes: UInt64
    public let wiredBytes: UInt64
    public let compressedBytes: UInt64
    public let activeBytes: UInt64
    public let inactiveBytes: UInt64
    public let freeBytes: UInt64
    public let swapTotalBytes: UInt64
    public let swapUsedBytes: UInt64
    public let pressure: MemoryPressureDto
    public let pressureRaw: UInt32?

    public enum CodingKeys: String, CodingKey {
        case totalBytes = "total_bytes"
        case usedBytes = "used_bytes"
        case wiredBytes = "wired_bytes"
        case compressedBytes = "compressed_bytes"
        case activeBytes = "active_bytes"
        case inactiveBytes = "inactive_bytes"
        case freeBytes = "free_bytes"
        case swapTotalBytes = "swap_total_bytes"
        case swapUsedBytes = "swap_used_bytes"
        case pressure
        case pressureRaw = "pressure_raw"
    }
}

public enum McpStatusDto: String, Sendable, Codable, Equatable {
    case active = "ACTIVE"
    case idle = "IDLE"
    case duplicate = "DUPLICATE"
    case orphan = "ORPHAN"
    case suspectedOrphan = "SUSPECTED_ORPHAN"
    case indexing = "INDEXING"
    case protected = "PROTECTED"
    case hostManaged = "HOST_MANAGED"
    case stopped = "STOPPED"
}

public struct McpEntryDto: Sendable, Codable, Equatable, Identifiable {
    public let name: String
    public let client: String
    public let descriptionVi: String
    public let descriptionEn: String
    public let status: McpStatusDto
    public let configuredEnabled: Bool
    public let projectScoped: Bool
    public let projectConfigPath: String?
    public let pid: UInt32?
    public let startAbstime: UInt64?
    public let selfPhysFootprintMb: UInt64
    public let treeUpperBoundMb: UInt64
    public let fingerprintPrefix: String?
    public let childPids: [UInt32]
    public let protected: Bool
    public let canToggle: Bool
    public let canKill: Bool
    public let realHost: String
    public let logicalFingerprint: String
    public let logicalDuplicateCount: Int
    public let staleCwd: Bool
    public let proxyState: ProxyInstanceStateDto
    public let shareMode: String
    public let canWrap: Bool
    public let wrapBlockedReason: String?
    public let serverId: String?
    public let isRemote: Bool
    public let toolsCount: UInt32?
    public let toolsCached: Bool
    public let restartRequired: Bool
    public let envRefs: [String]
    public let safetyClass: String
    public let syncedLinks: [SyncedLinkDto]
    public let lockOwner: LockOwnerDto?
    public let pendingFirstLaunch: Bool

    public var id: String {
        "\(client):\(name):\(serverId ?? ""):\(projectConfigPath ?? ""):\(pid ?? 0):\(startAbstime ?? 0)"
    }

    public enum CodingKeys: String, CodingKey {
        case name
        case client
        case descriptionVi = "description_vi"
        case descriptionEn = "description_en"
        case status
        case configuredEnabled = "configured_enabled"
        case projectScoped = "project_scoped"
        case projectConfigPath = "project_config_path"
        case pid
        case startAbstime = "start_abstime"
        case selfPhysFootprintMb = "self_phys_footprint_mb"
        case treeUpperBoundMb = "tree_upper_bound_mb"
        case fingerprintPrefix = "fingerprint_prefix"
        case childPids = "child_pids"
        case protected
        case canToggle = "can_toggle"
        case canKill = "can_kill"
        case realHost = "real_host"
        case logicalFingerprint = "logical_fingerprint"
        case logicalDuplicateCount = "logical_duplicate_count"
        case staleCwd = "stale_cwd"
        case proxyState = "proxy_state"
        case shareMode = "share_mode"
        case canWrap = "can_wrap"
        case wrapBlockedReason = "wrap_blocked_reason"
        case serverId = "server_id"
        case isRemote = "is_remote"
        case toolsCount = "tools_count"
        case toolsCached = "tools_cached"
        case restartRequired = "restart_required"
        case envRefs = "env_refs"
        case safetyClass = "safety_class"
        case syncedLinks = "synced_links"
        case lockOwner = "lock_owner"
        case pendingFirstLaunch = "pending_first_launch"
    }

    public init(
        name: String,
        client: String,
        descriptionVi: String = "",
        descriptionEn: String = "",
        status: McpStatusDto,
        configuredEnabled: Bool,
        projectScoped: Bool,
        projectConfigPath: String? = nil,
        pid: UInt32? = nil,
        startAbstime: UInt64? = nil,
        selfPhysFootprintMb: UInt64,
        treeUpperBoundMb: UInt64,
        fingerprintPrefix: String? = nil,
        childPids: [UInt32] = [],
        protected: Bool,
        canToggle: Bool,
        canKill: Bool,
        realHost: String = "",
        logicalFingerprint: String = "",
        logicalDuplicateCount: Int = 0,
        staleCwd: Bool = false,
        proxyState: ProxyInstanceStateDto = .direct,
        shareMode: String = "",
        canWrap: Bool = false,
        wrapBlockedReason: String? = nil,
        serverId: String? = nil,
        isRemote: Bool = false,
        toolsCount: UInt32? = nil,
        toolsCached: Bool = false,
        restartRequired: Bool = false,
        envRefs: [String] = [],
        safetyClass: String = "",
        syncedLinks: [SyncedLinkDto] = [],
        lockOwner: LockOwnerDto? = nil,
        pendingFirstLaunch: Bool = false
    ) {
        self.name = name
        self.client = client
        self.descriptionVi = descriptionVi
        self.descriptionEn = descriptionEn
        self.status = status
        self.configuredEnabled = configuredEnabled
        self.projectScoped = projectScoped
        self.projectConfigPath = projectConfigPath
        self.pid = pid
        self.startAbstime = startAbstime
        self.selfPhysFootprintMb = selfPhysFootprintMb
        self.treeUpperBoundMb = treeUpperBoundMb
        self.fingerprintPrefix = fingerprintPrefix
        self.childPids = childPids
        self.protected = protected
        self.canToggle = canToggle
        self.canKill = canKill
        self.realHost = realHost
        self.logicalFingerprint = logicalFingerprint
        self.logicalDuplicateCount = logicalDuplicateCount
        self.staleCwd = staleCwd
        self.proxyState = proxyState
        self.shareMode = shareMode
        self.canWrap = canWrap
        self.wrapBlockedReason = wrapBlockedReason
        self.serverId = serverId
        self.isRemote = isRemote
        self.toolsCount = toolsCount
        self.toolsCached = toolsCached
        self.restartRequired = restartRequired
        self.envRefs = envRefs
        self.safetyClass = safetyClass
        self.syncedLinks = syncedLinks
        self.lockOwner = lockOwner
        self.pendingFirstLaunch = pendingFirstLaunch
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        client = try c.decode(String.self, forKey: .client)
        descriptionVi = try c.decodeIfPresent(String.self, forKey: .descriptionVi) ?? ""
        descriptionEn = try c.decodeIfPresent(String.self, forKey: .descriptionEn) ?? ""
        status = try c.decode(McpStatusDto.self, forKey: .status)
        configuredEnabled = try c.decode(Bool.self, forKey: .configuredEnabled)
        projectScoped = try c.decode(Bool.self, forKey: .projectScoped)
        projectConfigPath = try c.decodeIfPresent(String.self, forKey: .projectConfigPath)
        pid = try c.decodeIfPresent(UInt32.self, forKey: .pid)
        startAbstime = try c.decodeIfPresent(UInt64.self, forKey: .startAbstime)
        selfPhysFootprintMb = try c.decode(UInt64.self, forKey: .selfPhysFootprintMb)
        treeUpperBoundMb = try c.decode(UInt64.self, forKey: .treeUpperBoundMb)
        fingerprintPrefix = try c.decodeIfPresent(String.self, forKey: .fingerprintPrefix)
        childPids = try c.decodeIfPresent([UInt32].self, forKey: .childPids) ?? []
        protected = try c.decode(Bool.self, forKey: .protected)
        canToggle = try c.decode(Bool.self, forKey: .canToggle)
        canKill = try c.decode(Bool.self, forKey: .canKill)
        realHost = try c.decodeIfPresent(String.self, forKey: .realHost) ?? ""
        logicalFingerprint = try c.decodeIfPresent(String.self, forKey: .logicalFingerprint) ?? ""
        logicalDuplicateCount = try c.decodeIfPresent(Int.self, forKey: .logicalDuplicateCount) ?? 0
        staleCwd = try c.decodeIfPresent(Bool.self, forKey: .staleCwd) ?? false
        proxyState = try c.decodeIfPresent(ProxyInstanceStateDto.self, forKey: .proxyState) ?? .direct
        shareMode = try c.decodeIfPresent(String.self, forKey: .shareMode) ?? ""
        canWrap = try c.decodeIfPresent(Bool.self, forKey: .canWrap) ?? false
        wrapBlockedReason = try c.decodeIfPresent(String.self, forKey: .wrapBlockedReason)
        serverId = try c.decodeIfPresent(String.self, forKey: .serverId)
        isRemote = try c.decodeIfPresent(Bool.self, forKey: .isRemote) ?? false
        toolsCount = try c.decodeIfPresent(UInt32.self, forKey: .toolsCount)
        toolsCached = try c.decodeIfPresent(Bool.self, forKey: .toolsCached) ?? false
        restartRequired = try c.decodeIfPresent(Bool.self, forKey: .restartRequired) ?? false
        envRefs = try c.decodeIfPresent([String].self, forKey: .envRefs) ?? []
        safetyClass = try c.decodeIfPresent(String.self, forKey: .safetyClass) ?? ""
        syncedLinks = try c.decodeIfPresent([SyncedLinkDto].self, forKey: .syncedLinks) ?? []
        lockOwner = try c.decodeIfPresent(LockOwnerDto.self, forKey: .lockOwner)
        pendingFirstLaunch = try c.decodeIfPresent(Bool.self, forKey: .pendingFirstLaunch) ?? false
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(name, forKey: .name)
        try c.encode(client, forKey: .client)
        try c.encode(descriptionVi, forKey: .descriptionVi)
        try c.encode(descriptionEn, forKey: .descriptionEn)
        try c.encode(status, forKey: .status)
        try c.encode(configuredEnabled, forKey: .configuredEnabled)
        try c.encode(projectScoped, forKey: .projectScoped)
        try c.encodeIfPresent(projectConfigPath, forKey: .projectConfigPath)
        try c.encodeIfPresent(pid, forKey: .pid)
        try c.encodeIfPresent(startAbstime, forKey: .startAbstime)
        try c.encode(selfPhysFootprintMb, forKey: .selfPhysFootprintMb)
        try c.encode(treeUpperBoundMb, forKey: .treeUpperBoundMb)
        try c.encodeIfPresent(fingerprintPrefix, forKey: .fingerprintPrefix)
        if !childPids.isEmpty {
            try c.encode(childPids, forKey: .childPids)
        }
        try c.encode(protected, forKey: .protected)
        try c.encode(canToggle, forKey: .canToggle)
        try c.encode(canKill, forKey: .canKill)
        try c.encode(realHost, forKey: .realHost)
        try c.encode(logicalFingerprint, forKey: .logicalFingerprint)
        try c.encode(logicalDuplicateCount, forKey: .logicalDuplicateCount)
        try c.encode(staleCwd, forKey: .staleCwd)
        try c.encode(proxyState, forKey: .proxyState)
        try c.encode(shareMode, forKey: .shareMode)
        try c.encode(canWrap, forKey: .canWrap)
        try c.encodeIfPresent(wrapBlockedReason, forKey: .wrapBlockedReason)
        try c.encodeIfPresent(serverId, forKey: .serverId)
        try c.encode(isRemote, forKey: .isRemote)
        try c.encodeIfPresent(toolsCount, forKey: .toolsCount)
        try c.encode(toolsCached, forKey: .toolsCached)
        try c.encode(restartRequired, forKey: .restartRequired)
        if !envRefs.isEmpty {
            try c.encode(envRefs, forKey: .envRefs)
        }
        if !safetyClass.isEmpty {
            try c.encode(safetyClass, forKey: .safetyClass)
        }
        if !syncedLinks.isEmpty {
            try c.encode(syncedLinks, forKey: .syncedLinks)
        }
        try c.encodeIfPresent(lockOwner, forKey: .lockOwner)
        if pendingFirstLaunch {
            try c.encode(pendingFirstLaunch, forKey: .pendingFirstLaunch)
        }
    }
}

public struct AppChildProcDto: Sendable, Codable, Equatable, Identifiable {
    public let pid: UInt32
    public let startAbstime: UInt64
    public let name: String
    public let selfPhysFootprintMb: UInt64

    public var id: String { "\(pid):\(startAbstime)" }

    public enum CodingKeys: String, CodingKey {
        case pid
        case startAbstime = "start_abstime"
        case name
        case selfPhysFootprintMb = "self_phys_footprint_mb"
    }
}

public struct AppGroupDto: Sendable, Codable, Equatable, Identifiable {
    public let name: String
    public let bundleId: String?
    public let bundlePath: String?
    public let rootPid: UInt32
    public let rootStartAbstime: UInt64
    public let processCount: Int
    public let selfPhysFootprintMb: UInt64
    public let treeUpperBoundMb: UInt64
    public let isSystem: Bool
    public let isAiHost: Bool
    public let protected: Bool
    public let children: [AppChildProcDto]

    public var id: String { "\(rootPid):\(rootStartAbstime)" }

    public enum CodingKeys: String, CodingKey {
        case name
        case bundleId = "bundle_id"
        case bundlePath = "bundle_path"
        case rootPid = "root_pid"
        case rootStartAbstime = "root_start_abstime"
        case processCount = "process_count"
        case selfPhysFootprintMb = "self_phys_footprint_mb"
        case treeUpperBoundMb = "tree_upper_bound_mb"
        case isSystem = "is_system"
        case isAiHost = "is_ai_host"
        case protected
        case children
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        bundleId = try c.decodeIfPresent(String.self, forKey: .bundleId)
        bundlePath = try c.decodeIfPresent(String.self, forKey: .bundlePath)
        rootPid = try c.decode(UInt32.self, forKey: .rootPid)
        rootStartAbstime = try c.decode(UInt64.self, forKey: .rootStartAbstime)
        processCount = try c.decode(Int.self, forKey: .processCount)
        selfPhysFootprintMb = try c.decode(UInt64.self, forKey: .selfPhysFootprintMb)
        treeUpperBoundMb = try c.decode(UInt64.self, forKey: .treeUpperBoundMb)
        isSystem = try c.decode(Bool.self, forKey: .isSystem)
        isAiHost = try c.decode(Bool.self, forKey: .isAiHost)
        protected = try c.decode(Bool.self, forKey: .protected)
        children = try c.decodeIfPresent([AppChildProcDto].self, forKey: .children) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(name, forKey: .name)
        try c.encodeIfPresent(bundleId, forKey: .bundleId)
        try c.encodeIfPresent(bundlePath, forKey: .bundlePath)
        try c.encode(rootPid, forKey: .rootPid)
        try c.encode(rootStartAbstime, forKey: .rootStartAbstime)
        try c.encode(processCount, forKey: .processCount)
        try c.encode(selfPhysFootprintMb, forKey: .selfPhysFootprintMb)
        try c.encode(treeUpperBoundMb, forKey: .treeUpperBoundMb)
        try c.encode(isSystem, forKey: .isSystem)
        try c.encode(isAiHost, forKey: .isAiHost)
        try c.encode(protected, forKey: .protected)
        if !children.isEmpty {
            try c.encode(children, forKey: .children)
        }
    }
}

public struct ProfileDto: Sendable, Codable, Equatable, Identifiable {
    public let name: String
    public let displayNameVi: String
    public let descriptionVi: String
    public let displayNameEn: String
    public let descriptionEn: String
    public let builtin: Bool
    public let active: Bool
    public let enabledServers: [String]
    public let disabledServers: [String]
    public let createdAtUnix: Int64?
    public let entryCount: Int
    public let isUserSnapshot: Bool

    public var id: String { name }

    public enum CodingKeys: String, CodingKey {
        case name
        case displayNameVi = "display_name_vi"
        case descriptionVi = "description_vi"
        case displayNameEn = "display_name_en"
        case descriptionEn = "description_en"
        case builtin
        case active
        case enabledServers = "enabled_servers"
        case disabledServers = "disabled_servers"
        case createdAtUnix = "created_at_unix"
        case entryCount = "entry_count"
        case isUserSnapshot = "is_user_snapshot"
    }

    public init(
        name: String,
        displayNameVi: String = "",
        descriptionVi: String = "",
        displayNameEn: String = "",
        descriptionEn: String = "",
        builtin: Bool,
        active: Bool,
        enabledServers: [String] = [],
        disabledServers: [String] = [],
        createdAtUnix: Int64? = nil,
        entryCount: Int = 0,
        isUserSnapshot: Bool = false
    ) {
        self.name = name
        self.displayNameVi = displayNameVi
        self.descriptionVi = descriptionVi
        self.displayNameEn = displayNameEn
        self.descriptionEn = descriptionEn
        self.builtin = builtin
        self.active = active
        self.enabledServers = enabledServers
        self.disabledServers = disabledServers
        self.createdAtUnix = createdAtUnix
        self.entryCount = entryCount
        self.isUserSnapshot = isUserSnapshot
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        displayNameVi = try c.decodeIfPresent(String.self, forKey: .displayNameVi) ?? ""
        descriptionVi = try c.decodeIfPresent(String.self, forKey: .descriptionVi) ?? ""
        displayNameEn = try c.decodeIfPresent(String.self, forKey: .displayNameEn) ?? ""
        descriptionEn = try c.decodeIfPresent(String.self, forKey: .descriptionEn) ?? ""
        builtin = try c.decode(Bool.self, forKey: .builtin)
        active = try c.decode(Bool.self, forKey: .active)
        enabledServers = try c.decodeIfPresent([String].self, forKey: .enabledServers) ?? []
        disabledServers = try c.decodeIfPresent([String].self, forKey: .disabledServers) ?? []
        createdAtUnix = try c.decodeIfPresent(Int64.self, forKey: .createdAtUnix)
        entryCount = try c.decodeIfPresent(Int.self, forKey: .entryCount) ?? 0
        isUserSnapshot = try c.decodeIfPresent(Bool.self, forKey: .isUserSnapshot) ?? false
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(name, forKey: .name)
        try c.encode(displayNameVi, forKey: .displayNameVi)
        try c.encode(descriptionVi, forKey: .descriptionVi)
        try c.encode(displayNameEn, forKey: .displayNameEn)
        try c.encode(descriptionEn, forKey: .descriptionEn)
        try c.encode(builtin, forKey: .builtin)
        try c.encode(active, forKey: .active)
        if !enabledServers.isEmpty {
            try c.encode(enabledServers, forKey: .enabledServers)
        }
        if !disabledServers.isEmpty {
            try c.encode(disabledServers, forKey: .disabledServers)
        }
        try c.encodeIfPresent(createdAtUnix, forKey: .createdAtUnix)
        try c.encode(entryCount, forKey: .entryCount)
        if isUserSnapshot {
            try c.encode(isUserSnapshot, forKey: .isUserSnapshot)
        }
    }
}

public struct AutoReapConfigDto: Sendable, Codable, Equatable {
    public let autoCleanOrphans: Bool
    public let autoIdleEnabled: Bool
    public let idleMinutes: UInt32
    public let protectedApps: [String]

    public enum CodingKeys: String, CodingKey {
        case autoCleanOrphans = "auto_clean_orphans"
        case autoIdleEnabled = "auto_idle_enabled"
        case idleMinutes = "idle_minutes"
        case protectedApps = "protected_apps"
    }

    public init(
        autoCleanOrphans: Bool,
        autoIdleEnabled: Bool,
        idleMinutes: UInt32,
        protectedApps: [String]
    ) {
        self.autoCleanOrphans = autoCleanOrphans
        self.autoIdleEnabled = autoIdleEnabled
        self.idleMinutes = idleMinutes
        self.protectedApps = protectedApps
    }
}

public struct AuditRecordDto: Sendable, Codable, Equatable, Identifiable {
    public let txId: String
    public let timestampUnixMs: UInt64
    public let caller: String
    public let callerExe: String?
    public let action: String
    public let target: String
    public let client: String?
    public let server: String?
    public let freedMb: UInt64
    public let dryRun: Bool
    public let undoable: Bool
    public let summary: String

    public var id: String { txId }

    public enum CodingKeys: String, CodingKey {
        case txId = "tx_id"
        case timestampUnixMs = "timestamp_unix_ms"
        case caller
        case callerExe = "caller_exe"
        case action
        case target
        case client
        case server
        case freedMb = "freed_mb"
        case dryRun = "dry_run"
        case undoable
        case summary
    }
}
