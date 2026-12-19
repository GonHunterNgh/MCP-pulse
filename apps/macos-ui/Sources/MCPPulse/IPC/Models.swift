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

    public var boolValue: Bool? {
        guard case .bool(let b) = self else { return nil }
        return b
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

public enum ErrorCode: RawRepresentable, Sendable, Codable, Equatable, Hashable {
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
    case errKillSwitchActive
    case errPlanMismatch
    case errBinaryChanged
    case errConfigDrift
    case errStubClientMismatch
    case errIdempotencyReconcileRequired
    case errTxReconcileRequired
    case errUnsupportedCommand
    case errInvalidArgument
    case errIdempotencyConflict
    case errPortSnapshotStale
    case errPortOwnerChanged
    case errPortMultiOwner
    case errPortProtected
    case errPortNotFound
    case errPortPartialScan
    case errPortRateLimited
    case errPortBusyRetryable
    case errToolDisabled
    case errToolDriftBlocked
    case errKeychainUnavailable
    case errKeychainLocked
    case errRemoteProbeFailed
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
        case "ERR_KILL_SWITCH_ACTIVE": self = .errKillSwitchActive
        case "ERR_PLAN_MISMATCH": self = .errPlanMismatch
        case "ERR_BINARY_CHANGED": self = .errBinaryChanged
        case "ERR_CONFIG_DRIFT": self = .errConfigDrift
        case "ERR_STUB_CLIENT_MISMATCH": self = .errStubClientMismatch
        case "ERR_IDEMPOTENCY_RECONCILE_REQUIRED": self = .errIdempotencyReconcileRequired
        case "ERR_TX_RECONCILE_REQUIRED": self = .errTxReconcileRequired
        case "ERR_UNSUPPORTED_COMMAND": self = .errUnsupportedCommand
        case "ERR_INVALID_ARGUMENT": self = .errInvalidArgument
        case "ERR_IDEMPOTENCY_CONFLICT": self = .errIdempotencyConflict
        case "ERR_PORT_SNAPSHOT_STALE": self = .errPortSnapshotStale
        case "ERR_PORT_OWNER_CHANGED": self = .errPortOwnerChanged
        case "ERR_PORT_MULTI_OWNER": self = .errPortMultiOwner
        case "ERR_PORT_PROTECTED": self = .errPortProtected
        case "ERR_PORT_NOT_FOUND": self = .errPortNotFound
        case "ERR_PORT_PARTIAL_SCAN": self = .errPortPartialScan
        case "ERR_PORT_RATE_LIMITED": self = .errPortRateLimited
        case "ERR_PORT_BUSY_RETRYABLE": self = .errPortBusyRetryable
        case "ERR_TOOL_DISABLED": self = .errToolDisabled
        case "ERR_TOOL_DRIFT_BLOCKED": self = .errToolDriftBlocked
        case "ERR_KEYCHAIN_UNAVAILABLE": self = .errKeychainUnavailable
        case "ERR_KEYCHAIN_LOCKED": self = .errKeychainLocked
        case "ERR_REMOTE_PROBE_FAILED": self = .errRemoteProbeFailed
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
        case .errKillSwitchActive: return "ERR_KILL_SWITCH_ACTIVE"
        case .errPlanMismatch: return "ERR_PLAN_MISMATCH"
        case .errBinaryChanged: return "ERR_BINARY_CHANGED"
        case .errConfigDrift: return "ERR_CONFIG_DRIFT"
        case .errStubClientMismatch: return "ERR_STUB_CLIENT_MISMATCH"
        case .errIdempotencyReconcileRequired: return "ERR_IDEMPOTENCY_RECONCILE_REQUIRED"
        case .errTxReconcileRequired: return "ERR_TX_RECONCILE_REQUIRED"
        case .errUnsupportedCommand: return "ERR_UNSUPPORTED_COMMAND"
        case .errInvalidArgument: return "ERR_INVALID_ARGUMENT"
        case .errIdempotencyConflict: return "ERR_IDEMPOTENCY_CONFLICT"
        case .errPortSnapshotStale: return "ERR_PORT_SNAPSHOT_STALE"
        case .errPortOwnerChanged: return "ERR_PORT_OWNER_CHANGED"
        case .errPortMultiOwner: return "ERR_PORT_MULTI_OWNER"
        case .errPortProtected: return "ERR_PORT_PROTECTED"
        case .errPortNotFound: return "ERR_PORT_NOT_FOUND"
        case .errPortPartialScan: return "ERR_PORT_PARTIAL_SCAN"
        case .errPortRateLimited: return "ERR_PORT_RATE_LIMITED"
        case .errPortBusyRetryable: return "ERR_PORT_BUSY_RETRYABLE"
        case .errToolDisabled: return "ERR_TOOL_DISABLED"
        case .errToolDriftBlocked: return "ERR_TOOL_DRIFT_BLOCKED"
        case .errKeychainUnavailable: return "ERR_KEYCHAIN_UNAVAILABLE"
        case .errKeychainLocked: return "ERR_KEYCHAIN_LOCKED"
        case .errRemoteProbeFailed: return "ERR_REMOTE_PROBE_FAILED"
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
    public let reconcileSummary: JSONValue?

    public enum CodingKeys: String, CodingKey {
        case code
        case message
        case hint
        case supportedVersions = "supported_versions"
        case conflict
        case reconcileSummary = "reconcile_summary"
    }

    public init(
        code: ErrorCode,
        message: String,
        hint: String? = nil,
        supportedVersions: [UInt8]? = nil,
        conflict: ConflictDetail? = nil,
        reconcileSummary: JSONValue? = nil
    ) {
        self.code = code
        self.message = message
        self.hint = hint
        self.supportedVersions = supportedVersions
        self.conflict = conflict
        self.reconcileSummary = reconcileSummary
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
    case clean(
        orphans: Bool,
        idle: Bool,
        dryRun: Bool,
        apply: Bool = false,
        planHash: String? = nil
    )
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
    case handshake(clientMajor: UInt16, clientMinor: UInt16, clientVersion: String)
    case updateAutoWrapPolicy(
        client: String,
        enabled: Bool,
        resetCircuitBreaker: Bool = false,
        clearOptOutInstanceKey: String? = nil,
        idempotencyKey: String? = nil
    )
    case pauseAutoWrap24h(
        client: String? = nil,
        resume: Bool = false,
        idempotencyKey: String? = nil
    )
    case resolveReviewItem(
        instanceKey: String,
        approve: Bool,
        expectedConfigHmac: String,
        idempotencyKey: String? = nil
    )
    case reResolveWrappedBinary(
        client: String,
        serverName: String,
        idempotencyKey: String? = nil
    )
    case setServerAutoSleepEligible(
        client: String,
        serverName: String,
        eligible: Bool,
        idempotencyKey: String? = nil
    )
    case refreshPathSnapshot(
        probeShell: Bool = false,
        confirmEntries: [String]? = nil,
        idempotencyKey: String? = nil
    )
    case reconcileLegacyIdempotency(
        key: String,
        expectedStateHash: String? = nil
    )
    case undoAuditEntry(
        txId: String,
        expectedSha256: String? = nil,
        dryRun: Bool = false
    )
    case listDevPorts(
        refresh: Bool = false,
        includeAll: Bool = false
    )
    case prepareKillPort(
        snapshotId: String? = nil,
        port: UInt16,
        targetOwners: [PortOwnerRef] = [],
        immediateKill: Bool = false,
        dryRun: Bool = false,
        replayProbeOnly: Bool = false,
        expectRiskDigest: String? = nil
    )
    case killPort(
        planId: String,
        confirmNonce: String? = nil
    )
    case listServerTools(serverId: String)
    case setServerToolPolicy(
        serverId: String,
        mode: String? = nil,
        setTools: [ToolPolicyEntryDto] = [],
        reset: Bool = false
    )
    case setToolPinStrictBlock(serverId: String, strictBlock: Bool, reloadOnly: Bool = false)
    case proxySleepAll
    case getToolCallStats(serverId: String? = nil, limit: UInt32? = nil)
    case probeRemoteMcp(client: String, serverName: String)
    case bindKeychainEnv(
        client: String,
        serverName: String,
        envKey: String,
        keychainRef: String,
        dryRun: Bool = false
    )

    public var isMutation: Bool {
        switch self {
        case .killProcess(_, _, _, let dryRun, _),
             .clean(_, _, let dryRun, _, _),
             .setMcp(_, _, _, let dryRun),
             .applyProfile(_, let dryRun),
             .wrapMcp(_, _, _, let dryRun),
             .unwrapMcp(_, _, let dryRun, _),
             .unwrapAll(let dryRun),
             .wrapAllSafe(let dryRun, _),
             .syncServerToClients(_, _, _, _, _, let dryRun),
             .unsyncServer(_, _, _, let dryRun),
             .undoAuditEntry(_, _, let dryRun),
             .bindKeychainEnv(_, _, _, _, let dryRun):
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
             .breakServerLock,
             .updateAutoWrapPolicy,
             .pauseAutoWrap24h,
             .resolveReviewItem,
             .reResolveWrappedBinary,
             .setServerAutoSleepEligible,
             .refreshPathSnapshot,
             .reconcileLegacyIdempotency,
             .killPort,
             .setServerToolPolicy,
             .setToolPinStrictBlock,
             .proxySleepAll:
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
             .proxyList,
             .handshake,
             .listDevPorts,
             .prepareKillPort,
             .listServerTools,
             .getToolCallStats,
             .probeRemoteMcp:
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
        case apply
        case planHash = "plan_hash"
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
        case clientMajor = "client_major"
        case clientMinor = "client_minor"
        case clientVersion = "client_version"
        case resetCircuitBreaker = "reset_circuit_breaker"
        case clearOptOutInstanceKey = "clear_opt_out_instance_key"
        case idempotencyKey = "idempotency_key"
        case resume
        case instanceKey = "instance_key"
        case approve
        case expectedConfigHmac = "expected_config_hmac"
        case serverName = "server_name"
        case eligible
        case probeShell = "probe_shell"
        case confirmEntries = "confirm_entries"
        case key
        case expectedStateHash = "expected_state_hash"
        case txId = "tx_id"
        case expectedSha256 = "expected_sha256"
        case refresh
        case includeAll = "include_all"
        case snapshotId = "snapshot_id"
        case port
        case targetOwners = "target_owners"
        case immediateKill = "immediate_kill"
        case replayProbeOnly = "replay_probe_only"
        case expectRiskDigest = "expect_risk_digest"
        case planId = "plan_id"
        case mode
        case setTools = "set_tools"
        case reset
        case strictBlock = "strict_block"
        case reloadOnly = "reload_only"
        case envKey = "env_key"
        case keychainRef = "keychain_ref"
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
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false,
                apply: try c.decodeIfPresent(Bool.self, forKey: .apply) ?? false,
                planHash: try c.decodeIfPresent(String.self, forKey: .planHash)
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
        case "handshake":
            self = .handshake(
                clientMajor: try c.decode(UInt16.self, forKey: .clientMajor),
                clientMinor: try c.decode(UInt16.self, forKey: .clientMinor),
                clientVersion: try c.decode(String.self, forKey: .clientVersion)
            )
        case "update_auto_wrap_policy":
            self = .updateAutoWrapPolicy(
                client: try c.decode(String.self, forKey: .client),
                enabled: try c.decode(Bool.self, forKey: .enabled),
                resetCircuitBreaker: try c.decodeIfPresent(Bool.self, forKey: .resetCircuitBreaker) ?? false,
                clearOptOutInstanceKey: try c.decodeIfPresent(String.self, forKey: .clearOptOutInstanceKey),
                idempotencyKey: try c.decodeIfPresent(String.self, forKey: .idempotencyKey)
            )
        case "pause_auto_wrap24h":
            self = .pauseAutoWrap24h(
                client: try c.decodeIfPresent(String.self, forKey: .client),
                resume: try c.decodeIfPresent(Bool.self, forKey: .resume) ?? false,
                idempotencyKey: try c.decodeIfPresent(String.self, forKey: .idempotencyKey)
            )
        case "resolve_review_item":
            self = .resolveReviewItem(
                instanceKey: try c.decode(String.self, forKey: .instanceKey),
                approve: try c.decode(Bool.self, forKey: .approve),
                expectedConfigHmac: try c.decode(String.self, forKey: .expectedConfigHmac),
                idempotencyKey: try c.decodeIfPresent(String.self, forKey: .idempotencyKey)
            )
        case "re_resolve_wrapped_binary":
            self = .reResolveWrappedBinary(
                client: try c.decode(String.self, forKey: .client),
                serverName: try c.decode(String.self, forKey: .serverName),
                idempotencyKey: try c.decodeIfPresent(String.self, forKey: .idempotencyKey)
            )
        case "set_server_auto_sleep_eligible":
            self = .setServerAutoSleepEligible(
                client: try c.decode(String.self, forKey: .client),
                serverName: try c.decode(String.self, forKey: .serverName),
                eligible: try c.decode(Bool.self, forKey: .eligible),
                idempotencyKey: try c.decodeIfPresent(String.self, forKey: .idempotencyKey)
            )
        case "refresh_path_snapshot":
            self = .refreshPathSnapshot(
                probeShell: try c.decodeIfPresent(Bool.self, forKey: .probeShell) ?? false,
                confirmEntries: try c.decodeIfPresent([String].self, forKey: .confirmEntries),
                idempotencyKey: try c.decodeIfPresent(String.self, forKey: .idempotencyKey)
            )
        case "reconcile_legacy_idempotency":
            self = .reconcileLegacyIdempotency(
                key: try c.decode(String.self, forKey: .key),
                expectedStateHash: try c.decodeIfPresent(String.self, forKey: .expectedStateHash)
            )
        case "undo_audit_entry":
            self = .undoAuditEntry(
                txId: try c.decode(String.self, forKey: .txId),
                expectedSha256: try c.decodeIfPresent(String.self, forKey: .expectedSha256),
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
            )
        case "list_dev_ports":
            self = .listDevPorts(
                refresh: try c.decodeIfPresent(Bool.self, forKey: .refresh) ?? false,
                includeAll: try c.decodeIfPresent(Bool.self, forKey: .includeAll) ?? false
            )
        case "prepare_kill_port":
            self = .prepareKillPort(
                snapshotId: try c.decodeIfPresent(String.self, forKey: .snapshotId),
                port: try c.decode(UInt16.self, forKey: .port),
                targetOwners: try c.decodeIfPresent([PortOwnerRef].self, forKey: .targetOwners) ?? [],
                immediateKill: try c.decodeIfPresent(Bool.self, forKey: .immediateKill) ?? false,
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false,
                replayProbeOnly: try c.decodeIfPresent(Bool.self, forKey: .replayProbeOnly) ?? false,
                expectRiskDigest: try c.decodeIfPresent(String.self, forKey: .expectRiskDigest)
            )
        case "kill_port":
            self = .killPort(
                planId: try c.decode(String.self, forKey: .planId),
                confirmNonce: try c.decodeIfPresent(String.self, forKey: .confirmNonce)
            )
        case "list_server_tools":
            self = .listServerTools(
                serverId: try c.decode(String.self, forKey: .serverId)
            )
        case "set_server_tool_policy":
            self = .setServerToolPolicy(
                serverId: try c.decode(String.self, forKey: .serverId),
                mode: try c.decodeIfPresent(String.self, forKey: .mode),
                setTools: try c.decodeIfPresent([ToolPolicyEntryDto].self, forKey: .setTools) ?? [],
                reset: try c.decodeIfPresent(Bool.self, forKey: .reset) ?? false
            )
        case "set_tool_pin_strict_block":
            self = .setToolPinStrictBlock(
                serverId: try c.decode(String.self, forKey: .serverId),
                strictBlock: try c.decodeIfPresent(Bool.self, forKey: .strictBlock) ?? false,
                reloadOnly: try c.decodeIfPresent(Bool.self, forKey: .reloadOnly) ?? false
            )
        case "proxy_sleep_all":
            self = .proxySleepAll
        case "get_tool_call_stats":
            self = .getToolCallStats(
                serverId: try c.decodeIfPresent(String.self, forKey: .serverId),
                limit: try c.decodeIfPresent(UInt32.self, forKey: .limit)
            )
        case "probe_remote_mcp":
            self = .probeRemoteMcp(
                client: try c.decode(String.self, forKey: .client),
                serverName: try c.decode(String.self, forKey: .serverName)
            )
        case "bind_keychain_env":
            self = .bindKeychainEnv(
                client: try c.decode(String.self, forKey: .client),
                serverName: try c.decode(String.self, forKey: .serverName),
                envKey: try c.decode(String.self, forKey: .envKey),
                keychainRef: try c.decode(String.self, forKey: .keychainRef),
                dryRun: try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
            )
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
        case .clean(let orphans, let idle, let dryRun, let apply, let planHash):
            try c.encode("clean", forKey: .type)
            try c.encode(orphans, forKey: .orphans)
            try c.encode(idle, forKey: .idle)
            try c.encode(dryRun, forKey: .dryRun)
            if apply {
                try c.encode(apply, forKey: .apply)
            }
            try c.encodeIfPresent(planHash, forKey: .planHash)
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
        case .handshake(let clientMajor, let clientMinor, let clientVersion):
            try c.encode("handshake", forKey: .type)
            try c.encode(clientMajor, forKey: .clientMajor)
            try c.encode(clientMinor, forKey: .clientMinor)
            try c.encode(clientVersion, forKey: .clientVersion)
        case .updateAutoWrapPolicy(
            let client,
            let enabled,
            let resetCircuitBreaker,
            let clearOptOutInstanceKey,
            let idempotencyKey
        ):
            try c.encode("update_auto_wrap_policy", forKey: .type)
            try c.encode(client, forKey: .client)
            try c.encode(enabled, forKey: .enabled)
            if resetCircuitBreaker {
                try c.encode(resetCircuitBreaker, forKey: .resetCircuitBreaker)
            }
            try c.encodeIfPresent(clearOptOutInstanceKey, forKey: .clearOptOutInstanceKey)
            try c.encodeIfPresent(idempotencyKey, forKey: .idempotencyKey)
        case .pauseAutoWrap24h(let client, let resume, let idempotencyKey):
            try c.encode("pause_auto_wrap24h", forKey: .type)
            try c.encodeIfPresent(client, forKey: .client)
            try c.encode(resume, forKey: .resume)
            try c.encodeIfPresent(idempotencyKey, forKey: .idempotencyKey)
        case .resolveReviewItem(
            let instanceKey,
            let approve,
            let expectedConfigHmac,
            let idempotencyKey
        ):
            try c.encode("resolve_review_item", forKey: .type)
            try c.encode(instanceKey, forKey: .instanceKey)
            try c.encode(approve, forKey: .approve)
            try c.encode(expectedConfigHmac, forKey: .expectedConfigHmac)
            try c.encodeIfPresent(idempotencyKey, forKey: .idempotencyKey)
        case .reResolveWrappedBinary(let client, let serverName, let idempotencyKey):
            try c.encode("re_resolve_wrapped_binary", forKey: .type)
            try c.encode(client, forKey: .client)
            try c.encode(serverName, forKey: .serverName)
            try c.encodeIfPresent(idempotencyKey, forKey: .idempotencyKey)
        case .setServerAutoSleepEligible(
            let client,
            let serverName,
            let eligible,
            let idempotencyKey
        ):
            try c.encode("set_server_auto_sleep_eligible", forKey: .type)
            try c.encode(client, forKey: .client)
            try c.encode(serverName, forKey: .serverName)
            try c.encode(eligible, forKey: .eligible)
            try c.encodeIfPresent(idempotencyKey, forKey: .idempotencyKey)
        case .refreshPathSnapshot(let probeShell, let confirmEntries, let idempotencyKey):
            try c.encode("refresh_path_snapshot", forKey: .type)
            try c.encode(probeShell, forKey: .probeShell)
            try c.encodeIfPresent(confirmEntries, forKey: .confirmEntries)
            try c.encodeIfPresent(idempotencyKey, forKey: .idempotencyKey)
        case .reconcileLegacyIdempotency(let key, let expectedStateHash):
            try c.encode("reconcile_legacy_idempotency", forKey: .type)
            try c.encode(key, forKey: .key)
            try c.encodeIfPresent(expectedStateHash, forKey: .expectedStateHash)
        case .undoAuditEntry(let txId, let expectedSha256, let dryRun):
            try c.encode("undo_audit_entry", forKey: .type)
            try c.encode(txId, forKey: .txId)
            try c.encodeIfPresent(expectedSha256, forKey: .expectedSha256)
            try c.encode(dryRun, forKey: .dryRun)
        case .listDevPorts(let refresh, let includeAll):
            try c.encode("list_dev_ports", forKey: .type)
            try c.encode(refresh, forKey: .refresh)
            try c.encode(includeAll, forKey: .includeAll)
        case .prepareKillPort(
            let snapshotId,
            let port,
            let targetOwners,
            let immediateKill,
            let dryRun,
            let replayProbeOnly,
            let expectRiskDigest
        ):
            try c.encode("prepare_kill_port", forKey: .type)
            try c.encodeIfPresent(snapshotId, forKey: .snapshotId)
            try c.encode(port, forKey: .port)
            try c.encode(targetOwners, forKey: .targetOwners)
            try c.encode(immediateKill, forKey: .immediateKill)
            try c.encode(dryRun, forKey: .dryRun)
            try c.encode(replayProbeOnly, forKey: .replayProbeOnly)
            try c.encodeIfPresent(expectRiskDigest, forKey: .expectRiskDigest)
        case .killPort(let planId, let confirmNonce):
            try c.encode("kill_port", forKey: .type)
            try c.encode(planId, forKey: .planId)
            try c.encodeIfPresent(confirmNonce, forKey: .confirmNonce)
        case .listServerTools(let serverId):
            try c.encode("list_server_tools", forKey: .type)
            try c.encode(serverId, forKey: .serverId)
        case .setServerToolPolicy(let serverId, let mode, let setTools, let reset):
            try c.encode("set_server_tool_policy", forKey: .type)
            try c.encode(serverId, forKey: .serverId)
            try c.encodeIfPresent(mode, forKey: .mode)
            if !setTools.isEmpty {
                try c.encode(setTools, forKey: .setTools)
            }
            try c.encode(reset, forKey: .reset)
        case .setToolPinStrictBlock(let serverId, let strictBlock, let reloadOnly):
            try c.encode("set_tool_pin_strict_block", forKey: .type)
            try c.encode(serverId, forKey: .serverId)
            try c.encode(strictBlock, forKey: .strictBlock)
            if reloadOnly {
                try c.encode(true, forKey: .reloadOnly)
            }
        case .proxySleepAll:
            try c.encode("proxy_sleep_all", forKey: .type)
        case .getToolCallStats(let serverId, let limit):
            try c.encode("get_tool_call_stats", forKey: .type)
            try c.encodeIfPresent(serverId, forKey: .serverId)
            try c.encodeIfPresent(limit, forKey: .limit)
        case .probeRemoteMcp(let client, let serverName):
            try c.encode("probe_remote_mcp", forKey: .type)
            try c.encode(client, forKey: .client)
            try c.encode(serverName, forKey: .serverName)
        case .bindKeychainEnv(let client, let serverName, let envKey, let keychainRef, let dryRun):
            try c.encode("bind_keychain_env", forKey: .type)
            try c.encode(client, forKey: .client)
            try c.encode(serverName, forKey: .serverName)
            try c.encode(envKey, forKey: .envKey)
            try c.encode(keychainRef, forKey: .keychainRef)
            try c.encode(dryRun, forKey: .dryRun)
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
    public let sleeping: Int
    public let savedMb: UInt64
    public let brokerAlive: Bool
    public let tokTotal: UInt32
    public let tokGrade: String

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
        case sleeping
        case savedMb = "saved_mb"
        case brokerAlive = "broker_alive"
        case tokTotal = "tok_total"
        case tokGrade = "tok_grade"
    }

    public init(
        ram: String,
        pressure: String,
        mcpOn: Int,
        dup: Int = 0,
        dupMb: UInt64 = 0,
        orphan: Int = 0,
        canFreeMb: UInt64 = 0,
        seq: UInt64 = 0,
        summary: String = "",
        sleeping: Int = 0,
        savedMb: UInt64 = 0,
        brokerAlive: Bool = false,
        tokTotal: UInt32 = 0,
        tokGrade: String = ""
    ) {
        self.ram = ram
        self.pressure = pressure
        self.mcpOn = mcpOn
        self.dup = dup
        self.dupMb = dupMb
        self.orphan = orphan
        self.canFreeMb = canFreeMb
        self.seq = seq
        self.summary = summary
        self.sleeping = sleeping
        self.savedMb = savedMb
        self.brokerAlive = brokerAlive
        self.tokTotal = tokTotal
        self.tokGrade = tokGrade
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ram = try c.decode(String.self, forKey: .ram)
        pressure = try c.decode(String.self, forKey: .pressure)
        mcpOn = try c.decode(Int.self, forKey: .mcpOn)
        dup = try c.decode(Int.self, forKey: .dup)
        dupMb = try c.decode(UInt64.self, forKey: .dupMb)
        orphan = try c.decode(Int.self, forKey: .orphan)
        canFreeMb = try c.decode(UInt64.self, forKey: .canFreeMb)
        seq = try c.decode(UInt64.self, forKey: .seq)
        summary = try c.decode(String.self, forKey: .summary)
        sleeping = try c.decodeIfPresent(Int.self, forKey: .sleeping) ?? 0
        savedMb = try c.decodeIfPresent(UInt64.self, forKey: .savedMb) ?? 0
        brokerAlive = try c.decodeIfPresent(Bool.self, forKey: .brokerAlive) ?? false
        tokTotal = try c.decodeIfPresent(UInt32.self, forKey: .tokTotal) ?? 0
        tokGrade = try c.decodeIfPresent(String.self, forKey: .tokGrade) ?? ""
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
    public let en: String?
    public let remote: Bool?
    public let host: String?
    public let dupGroup: Int?
    public let staleCwd: Bool?
    public let proxy: String?
    public let tok: UInt32?
    public let grade: String?
    public let calls: UInt32?
    public let remoteType: String?
    public let project: Bool

    public enum CodingKeys: String, CodingKey {
        case n
        case client
        case pid
        case start
        case mb
        case treeMb = "tree_mb"
        case st
        case vi
        case en
        case remote
        case host
        case dupGroup = "dup_group"
        case staleCwd = "stale_cwd"
        case proxy
        case tok
        case grade
        case calls
        case remoteType = "remote_type"
        case project
    }

    public init(
        n: String,
        client: String? = nil,
        pid: UInt32? = nil,
        start: UInt64? = nil,
        mb: UInt64? = nil,
        treeMb: UInt64? = nil,
        st: String? = nil,
        vi: String? = nil,
        en: String? = nil,
        remote: Bool? = nil,
        host: String? = nil,
        dupGroup: Int? = nil,
        staleCwd: Bool? = nil,
        proxy: String? = nil,
        tok: UInt32? = nil,
        grade: String? = nil,
        calls: UInt32? = nil,
        remoteType: String? = nil,
        project: Bool = false
    ) {
        self.n = n
        self.client = client
        self.pid = pid
        self.start = start
        self.mb = mb
        self.treeMb = treeMb
        self.st = st
        self.vi = vi
        self.en = en
        self.remote = remote
        self.host = host
        self.dupGroup = dupGroup
        self.staleCwd = staleCwd
        self.proxy = proxy
        self.tok = tok
        self.grade = grade
        self.calls = calls
        self.remoteType = remoteType
        self.project = project
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        n = try c.decode(String.self, forKey: .n)
        client = try c.decodeIfPresent(String.self, forKey: .client)
        pid = try c.decodeIfPresent(UInt32.self, forKey: .pid)
        start = try c.decodeIfPresent(UInt64.self, forKey: .start)
        mb = try c.decodeIfPresent(UInt64.self, forKey: .mb)
        treeMb = try c.decodeIfPresent(UInt64.self, forKey: .treeMb)
        st = try c.decodeIfPresent(String.self, forKey: .st)
        vi = try c.decodeIfPresent(String.self, forKey: .vi)
        en = try c.decodeIfPresent(String.self, forKey: .en)
        remote = try c.decodeIfPresent(Bool.self, forKey: .remote)
        host = try c.decodeIfPresent(String.self, forKey: .host)
        dupGroup = try c.decodeIfPresent(Int.self, forKey: .dupGroup)
        staleCwd = try c.decodeIfPresent(Bool.self, forKey: .staleCwd)
        proxy = try c.decodeIfPresent(String.self, forKey: .proxy)
        tok = try c.decodeIfPresent(UInt32.self, forKey: .tok)
        grade = try c.decodeIfPresent(String.self, forKey: .grade)
        calls = try c.decodeIfPresent(UInt32.self, forKey: .calls)
        remoteType = try c.decodeIfPresent(String.self, forKey: .remoteType)
        project = try c.decodeIfPresent(Bool.self, forKey: .project) ?? false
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

public enum KillJobState: RawRepresentable, Sendable, Codable, Equatable, Hashable {
    case pending
    case running
    case completed
    case failed
    case dryRun
    case unknown(String)

    public init(wireValue: String) {
        switch wireValue {
        case "PENDING": self = .pending
        case "RUNNING": self = .running
        case "COMPLETED": self = .completed
        case "FAILED": self = .failed
        case "DRY_RUN": self = .dryRun
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .pending: return "PENDING"
        case .running: return "RUNNING"
        case .completed: return "COMPLETED"
        case .failed: return "FAILED"
        case .dryRun: return "DRY_RUN"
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
    case unknown(String)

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
            self = .unknown(kind)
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
        case .unknown(let kind):
            try c.encode(kind, forKey: .event)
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

    /// All 13 wrappable/syncable config targets matching `crates/core/src/config/mod.rs`.
    public static let wrappableTargets: [TargetInfo] = [
        TargetInfo(slug: "antigravity", displayName: "Antigravity", proxyClientFlag: "antigravity"),
        TargetInfo(slug: "opencode_jsonc", displayName: "OpenCode (JSONC)", proxyClientFlag: "opencode"),
        TargetInfo(slug: "opencode_json", displayName: "OpenCode (JSON)", proxyClientFlag: "opencode"),
        TargetInfo(slug: "cursor", displayName: "Cursor", proxyClientFlag: "cursor"),
        TargetInfo(slug: "windsurf", displayName: "Windsurf", proxyClientFlag: "windsurf"),
        TargetInfo(slug: "claude_desktop", displayName: "Claude Desktop", proxyClientFlag: "claude_desktop"),
        TargetInfo(slug: "claude_code", displayName: "Claude Code", proxyClientFlag: "claude_code"),
        TargetInfo(slug: "vscode", displayName: "VS Code", proxyClientFlag: "vscode"),
        TargetInfo(slug: "vscode_insiders", displayName: "VS Code Insiders", proxyClientFlag: "vscode_insiders"),
        TargetInfo(slug: "codex", displayName: "Codex", proxyClientFlag: "codex"),
        TargetInfo(slug: "gemini_cli", displayName: "Gemini CLI", proxyClientFlag: "gemini_cli"),
        TargetInfo(slug: "cline", displayName: "Cline", proxyClientFlag: "cline"),
        TargetInfo(slug: "roo_code", displayName: "Roo Code", proxyClientFlag: "roo_code"),
    ]

    public static func canonicalSlug(_ raw: String) -> String {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "claude-desktop", "claude desktop": return "claude_desktop"
        case "claude-code", "claude code": return "claude_code"
        case "opencode-jsonc": return "opencode_jsonc"
        case "opencode-json": return "opencode_json"
        case "vs-code", "vs code": return "vscode"
        case "vscode-insiders", "vs-code-insiders", "vs code insiders", "vscode insiders":
            return "vscode_insiders"
        case "gemini-cli", "gemini cli", "gemini": return "gemini_cli"
        case "roo-code", "roo code", "roocode": return "roo_code"
        default: return raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        }
    }

    public static func availableTargets(excluding sourceClient: String) -> [TargetInfo] {
        let normalized = canonicalSlug(sourceClient)
        let isOpenCode = normalized == "opencode"
            || normalized == "opencode_jsonc"
            || normalized == "opencode_json"
        return wrappableTargets.filter { target in
            if isOpenCode {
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

public enum ProxyInstanceStateDto: RawRepresentable, Sendable, Codable, Equatable, Hashable {
    case sleeping
    case warming
    case active
    case dirtyDraining
    case unhealthy
    case direct
    case unknown(String)

    public init(wireValue: String) {
        switch wireValue {
        case "SLEEPING": self = .sleeping
        case "WARMING": self = .warming
        case "ACTIVE": self = .active
        case "DIRTY_DRAINING": self = .dirtyDraining
        case "UNHEALTHY": self = .unhealthy
        case "DIRECT": self = .direct
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .sleeping: return "SLEEPING"
        case .warming: return "WARMING"
        case .active: return "ACTIVE"
        case .dirtyDraining: return "DIRTY_DRAINING"
        case .unhealthy: return "UNHEALTHY"
        case .direct: return "DIRECT"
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
    public let toolsCount: UInt32?
    public let unhealthyReason: String?
    public let safetyClass: String
    public let lockOwner: LockOwnerDto?

    public var id: String {
        "\(serverId):\(cwd ?? ""):\(state.rawValue):\(pid.map(String.init) ?? "")"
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
        case toolsCount = "tools_count"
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
        toolsCount: UInt32? = nil,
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
        self.toolsCount = toolsCount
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
        toolsCount = try c.decodeIfPresent(UInt32.self, forKey: .toolsCount)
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
        try c.encodeIfPresent(toolsCount, forKey: .toolsCount)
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

// MARK: - v2.3 Handshake, Auto-Wrap, Review Queue, PATH & Clean DTOs

public struct HandshakeReply: Sendable, Codable, Equatable {
    public let daemonMajor: UInt16
    public let daemonMinor: UInt16
    public let daemonVersion: String
    public let capabilities: [String]

    public enum CodingKeys: String, CodingKey {
        case daemonMajor = "daemon_major"
        case daemonMinor = "daemon_minor"
        case daemonVersion = "daemon_version"
        case capabilities
    }

    public init(
        daemonMajor: UInt16 = 0,
        daemonMinor: UInt16 = 0,
        daemonVersion: String = "",
        capabilities: [String] = []
    ) {
        self.daemonMajor = daemonMajor
        self.daemonMinor = daemonMinor
        self.daemonVersion = daemonVersion
        self.capabilities = capabilities
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        daemonMajor = try c.decodeIfPresent(UInt16.self, forKey: .daemonMajor) ?? 0
        daemonMinor = try c.decodeIfPresent(UInt16.self, forKey: .daemonMinor) ?? 0
        daemonVersion = try c.decodeIfPresent(String.self, forKey: .daemonVersion) ?? ""
        capabilities = try c.decodeIfPresent([String].self, forKey: .capabilities) ?? []
    }
}

public enum UiExperienceMode: String, CaseIterable, Identifiable, Sendable {
    case simple = "simple"
    case pro = "pro"

    public static let userDefaultsKey = "MCPPulse.uiExperienceMode"

    public var id: String { rawValue }

    public static func resolveInitial(defaults: UserDefaults = .standard) -> UiExperienceMode {
        if let raw = defaults.string(forKey: userDefaultsKey),
           let parsed = UiExperienceMode(rawValue: raw)
        {
            return parsed
        }
        return .simple
    }
}

public struct ReviewQueueItemDto: Sendable, Codable, Equatable, Identifiable {
    public let instanceKey: String
    public let client: String
    public let serverName: String
    public let configPath: String
    public let configHmac: String
    public let reasonCodes: [String]
    public let redactedEnvKeys: [String]
    public let redactedArgsPreview: [String]
    public let redactedCommandPreview: String
    public let createdAt: Int64
    public let updatedAt: Int64
    public let kind: String
    public let driftDetail: ToolDriftDetailDto?

    public var id: String { instanceKey }
    public var isToolDrift: Bool { kind == "tool_drift" }
    public var hasSecurityRiskFlags: Bool {
        guard isToolDrift else { return false }
        let hasRiskFlags = !(driftDetail?.riskFlags ?? []).isEmpty
        let hasExtraReason = reasonCodes.contains(where: { $0 != "tool_drift" })
        return hasRiskFlags || hasExtraReason
    }

    public enum CodingKeys: String, CodingKey {
        case instanceKey = "instance_key"
        case client
        case serverName = "server_name"
        case configPath = "config_path"
        case configHmac = "config_hmac"
        case reasonCodes = "reason_codes"
        case redactedEnvKeys = "redacted_env_keys"
        case redactedArgsPreview = "redacted_args_preview"
        case redactedCommandPreview = "redacted_command_preview"
        case createdAt = "created_at"
        case updatedAt = "updated_at"
        case kind
        case driftDetail = "drift_detail"
    }

    public init(
        instanceKey: String = "",
        client: String = "",
        serverName: String = "",
        configPath: String = "",
        configHmac: String = "",
        reasonCodes: [String] = [],
        redactedEnvKeys: [String] = [],
        redactedArgsPreview: [String] = [],
        redactedCommandPreview: String = "",
        createdAt: Int64 = 0,
        updatedAt: Int64 = 0,
        kind: String = "auto_wrap",
        driftDetail: ToolDriftDetailDto? = nil
    ) {
        self.instanceKey = instanceKey
        self.client = client
        self.serverName = serverName
        self.configPath = configPath
        self.configHmac = configHmac
        self.reasonCodes = reasonCodes
        self.redactedEnvKeys = redactedEnvKeys
        self.redactedArgsPreview = redactedArgsPreview
        self.redactedCommandPreview = redactedCommandPreview
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.kind = kind
        self.driftDetail = driftDetail
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        instanceKey = try c.decodeIfPresent(String.self, forKey: .instanceKey) ?? ""
        client = try c.decodeIfPresent(String.self, forKey: .client) ?? ""
        serverName = try c.decodeIfPresent(String.self, forKey: .serverName) ?? ""
        configPath = try c.decodeIfPresent(String.self, forKey: .configPath) ?? ""
        configHmac = try c.decodeIfPresent(String.self, forKey: .configHmac) ?? ""
        reasonCodes = try c.decodeIfPresent([String].self, forKey: .reasonCodes) ?? []
        redactedEnvKeys = try c.decodeIfPresent([String].self, forKey: .redactedEnvKeys) ?? []
        redactedArgsPreview = try c.decodeIfPresent([String].self, forKey: .redactedArgsPreview) ?? []
        redactedCommandPreview = try c.decodeIfPresent(String.self, forKey: .redactedCommandPreview) ?? ""
        createdAt = try c.decodeIfPresent(Int64.self, forKey: .createdAt) ?? 0
        updatedAt = try c.decodeIfPresent(Int64.self, forKey: .updatedAt) ?? 0
        kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? "auto_wrap"
        driftDetail = try c.decodeIfPresent(ToolDriftDetailDto.self, forKey: .driftDetail)
    }
}

public struct AutoWrapClientPolicyDto: Sendable, Codable, Equatable, Identifiable {
    public let client: String
    public let enabled: Bool
    public let pausedUntilWallUnix: Int64?
    public let circuitBrokenReason: String?
    public let consecutiveFailures: UInt32

    public var id: String { client }
    public var isCircuitBreakerTripped: Bool {
        guard let circuitBrokenReason else { return false }
        return !circuitBrokenReason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    public enum CodingKeys: String, CodingKey {
        case client
        case enabled
        case pausedUntilWallUnix = "paused_until_wall_unix"
        case circuitBrokenReason = "circuit_broken_reason"
        case consecutiveFailures = "consecutive_failures"
    }

    public init(
        client: String = "",
        enabled: Bool = false,
        pausedUntilWallUnix: Int64? = nil,
        circuitBrokenReason: String? = nil,
        consecutiveFailures: UInt32 = 0
    ) {
        self.client = client
        self.enabled = enabled
        self.pausedUntilWallUnix = pausedUntilWallUnix
        self.circuitBrokenReason = circuitBrokenReason
        self.consecutiveFailures = consecutiveFailures
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        client = try c.decodeIfPresent(String.self, forKey: .client) ?? ""
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        pausedUntilWallUnix = try c.decodeIfPresent(Int64.self, forKey: .pausedUntilWallUnix)
        circuitBrokenReason = try c.decodeIfPresent(String.self, forKey: .circuitBrokenReason)
        consecutiveFailures = try c.decodeIfPresent(UInt32.self, forKey: .consecutiveFailures) ?? 0
    }
}

public struct AutoWrapDecisionDto: Sendable, Codable, Equatable, Identifiable {
    public let instanceKey: String
    public let client: String
    public let serverName: String
    public let decision: String
    public let updatedAt: Int64

    public var id: String { instanceKey }

    public enum CodingKeys: String, CodingKey {
        case instanceKey = "instance_key"
        case client
        case serverName = "server_name"
        case decision
        case updatedAt = "updated_at"
    }

    public init(
        instanceKey: String = "",
        client: String = "",
        serverName: String = "",
        decision: String = "",
        updatedAt: Int64 = 0
    ) {
        self.instanceKey = instanceKey
        self.client = client
        self.serverName = serverName
        self.decision = decision
        self.updatedAt = updatedAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        instanceKey = try c.decodeIfPresent(String.self, forKey: .instanceKey) ?? ""
        client = try c.decodeIfPresent(String.self, forKey: .client) ?? ""
        serverName = try c.decodeIfPresent(String.self, forKey: .serverName) ?? ""
        decision = try c.decodeIfPresent(String.self, forKey: .decision) ?? ""
        updatedAt = try c.decodeIfPresent(Int64.self, forKey: .updatedAt) ?? 0
    }
}

public struct AutoWrapSummaryDto: Sendable, Codable, Equatable {
    public let globalPausedUntilWallUnix: Int64?
    public let clients: [AutoWrapClientPolicyDto]
    public let rejectedDecisions: [AutoWrapDecisionDto]

    public var isPaused: Bool {
        guard let pausedUntil = globalPausedUntilWallUnix else { return false }
        return pausedUntil > Int64(Date().timeIntervalSince1970)
    }

    public enum CodingKeys: String, CodingKey {
        case globalPausedUntilWallUnix = "global_paused_until_wall_unix"
        case clients
        case rejectedDecisions = "rejected_decisions"
    }

    public init(
        globalPausedUntilWallUnix: Int64? = nil,
        clients: [AutoWrapClientPolicyDto] = [],
        rejectedDecisions: [AutoWrapDecisionDto] = []
    ) {
        self.globalPausedUntilWallUnix = globalPausedUntilWallUnix
        self.clients = clients
        self.rejectedDecisions = rejectedDecisions
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        globalPausedUntilWallUnix = try c.decodeIfPresent(Int64.self, forKey: .globalPausedUntilWallUnix)
        clients = try c.decodeIfPresent([AutoWrapClientPolicyDto].self, forKey: .clients) ?? []
        rejectedDecisions = try c.decodeIfPresent([AutoWrapDecisionDto].self, forKey: .rejectedDecisions) ?? []
    }
}

public struct PathSnapshotDto: Sendable, Codable, Equatable {
    public let entries: [String]
    public let source: String
    public let capturedAt: Int64
    public let pathSha256: String

    public enum CodingKeys: String, CodingKey {
        case entries
        case source
        case capturedAt = "captured_at"
        case pathSha256 = "path_sha256"
    }

    public init(
        entries: [String] = [],
        source: String = "",
        capturedAt: Int64 = 0,
        pathSha256: String = ""
    ) {
        self.entries = entries
        self.source = source
        self.capturedAt = capturedAt
        self.pathSha256 = pathSha256
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        entries = try c.decodeIfPresent([String].self, forKey: .entries) ?? []
        source = try c.decodeIfPresent(String.self, forKey: .source) ?? ""
        capturedAt = try c.decodeIfPresent(Int64.self, forKey: .capturedAt) ?? 0
        pathSha256 = try c.decodeIfPresent(String.self, forKey: .pathSha256) ?? ""
    }
}

public struct CleanPlanDto: Sendable, Codable, Equatable {
    public let dryRun: Bool
    public let pids: [UInt32]
    public let freedMb: UInt64
    public let count: Int
    public let acceptedJobs: [String]
    public let planHash: String?

    public enum CodingKeys: String, CodingKey {
        case dryRun = "dry_run"
        case pids
        case freedMb = "freed_mb"
        case count
        case acceptedJobs = "accepted_jobs"
        case planHash = "plan_hash"
    }

    public init(
        dryRun: Bool = false,
        pids: [UInt32] = [],
        freedMb: UInt64 = 0,
        count: Int = 0,
        acceptedJobs: [String] = [],
        planHash: String? = nil
    ) {
        self.dryRun = dryRun
        self.pids = pids
        self.freedMb = freedMb
        self.count = count
        self.acceptedJobs = acceptedJobs
        self.planHash = planHash
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        dryRun = try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
        pids = try c.decodeIfPresent([UInt32].self, forKey: .pids) ?? []
        freedMb = try c.decodeIfPresent(UInt64.self, forKey: .freedMb) ?? 0
        count = try c.decodeIfPresent(Int.self, forKey: .count) ?? 0
        acceptedJobs = try c.decodeIfPresent([String].self, forKey: .acceptedJobs) ?? []
        planHash = try c.decodeIfPresent(String.self, forKey: .planHash)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(dryRun, forKey: .dryRun)
        try c.encode(pids, forKey: .pids)
        try c.encode(freedMb, forKey: .freedMb)
        try c.encode(count, forKey: .count)
        if !acceptedJobs.isEmpty {
            try c.encode(acceptedJobs, forKey: .acceptedJobs)
        }
        try c.encodeIfPresent(planHash, forKey: .planHash)
    }
}

public struct PendingUnwrapRestartDto: Sendable, Codable, Equatable, Identifiable {
    public let client: String
    public let serverName: String
    public let unwrappedWallUnix: Int64
    public let dismissed: Bool

    public var id: String { "\(client)::\(serverName)" }

    public enum CodingKeys: String, CodingKey {
        case client
        case serverName = "server_name"
        case unwrappedWallUnix = "unwrapped_wall_unix"
        case dismissed
    }

    public init(
        client: String = "",
        serverName: String = "",
        unwrappedWallUnix: Int64 = 0,
        dismissed: Bool = false
    ) {
        self.client = client
        self.serverName = serverName
        self.unwrappedWallUnix = unwrappedWallUnix
        self.dismissed = dismissed
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        client = try c.decodeIfPresent(String.self, forKey: .client) ?? ""
        serverName = try c.decodeIfPresent(String.self, forKey: .serverName) ?? ""
        unwrappedWallUnix = try c.decodeIfPresent(Int64.self, forKey: .unwrappedWallUnix) ?? 0
        dismissed = try c.decodeIfPresent(Bool.self, forKey: .dismissed) ?? false
    }
}

public struct DaemonStartupError: Sendable, Codable, Equatable {
    public let schema: Int
    public let code: String
    public let message: String
    public let quarantinePath: String?
    public let timestampUnix: Int64?
    public let timestampUtc: String?
    public let retryHint: String?

    public enum CodingKeys: String, CodingKey {
        case schema
        case code
        case message
        case quarantinePath = "quarantine_path"
        case quarantineFile = "quarantine_file"
        case timestampUnix = "timestamp_unix"
        case timestampUtc = "timestamp_utc"
        case retryHint = "retry_hint"
    }

    public init(
        schema: Int = 1,
        code: String,
        message: String,
        quarantinePath: String? = nil,
        timestampUnix: Int64? = nil,
        timestampUtc: String? = nil,
        retryHint: String? = nil
    ) {
        self.schema = schema
        self.code = code
        self.message = message
        self.quarantinePath = quarantinePath
        self.timestampUnix = timestampUnix
        self.timestampUtc = timestampUtc
        self.retryHint = retryHint
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schema = try c.decodeIfPresent(Int.self, forKey: .schema) ?? 1
        code = try c.decodeIfPresent(String.self, forKey: .code) ?? "STARTUP_QUARANTINE"
        message = try c.decodeIfPresent(String.self, forKey: .message) ?? ""
        let qp = try c.decodeIfPresent(String.self, forKey: .quarantinePath)
        let qf = try c.decodeIfPresent(String.self, forKey: .quarantineFile)
        quarantinePath = qp ?? qf
        timestampUnix = try c.decodeIfPresent(Int64.self, forKey: .timestampUnix)
        timestampUtc = try c.decodeIfPresent(String.self, forKey: .timestampUtc)
        retryHint = try c.decodeIfPresent(String.self, forKey: .retryHint)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schema, forKey: .schema)
        try c.encode(code, forKey: .code)
        try c.encode(message, forKey: .message)
        try c.encodeIfPresent(quarantinePath, forKey: .quarantinePath)
        try c.encodeIfPresent(timestampUnix, forKey: .timestampUnix)
        try c.encodeIfPresent(timestampUtc, forKey: .timestampUtc)
        try c.encodeIfPresent(retryHint, forKey: .retryHint)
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
    public let reviewQueue: [ReviewQueueItemDto]
    public let autoWrap: AutoWrapSummaryDto?
    public let pathSnapshot: PathSnapshotDto?
    public let postWakeGraceUntilUnixMs: Int64?
    public let pendingUnwrapRestarts: [PendingUnwrapRestartDto]
    public let clientTokenTax: [ClientTokenTaxDto]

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
        case reviewQueue = "review_queue"
        case autoWrap = "auto_wrap"
        case pathSnapshot = "path_snapshot"
        case postWakeGraceUntilUnixMs = "post_wake_grace_until_unix_ms"
        case pendingUnwrapRestarts = "pending_unwrap_restarts"
        case clientTokenTax = "client_token_tax"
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
        daemonVersion: String = "",
        reviewQueue: [ReviewQueueItemDto] = [],
        autoWrap: AutoWrapSummaryDto? = nil,
        pathSnapshot: PathSnapshotDto? = nil,
        postWakeGraceUntilUnixMs: Int64? = nil,
        pendingUnwrapRestarts: [PendingUnwrapRestartDto] = [],
        clientTokenTax: [ClientTokenTaxDto] = []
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
        self.reviewQueue = reviewQueue
        self.autoWrap = autoWrap
        self.pathSnapshot = pathSnapshot
        self.postWakeGraceUntilUnixMs = postWakeGraceUntilUnixMs
        self.pendingUnwrapRestarts = pendingUnwrapRestarts
        self.clientTokenTax = clientTokenTax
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
        reviewQueue = try c.decodeIfPresent([ReviewQueueItemDto].self, forKey: .reviewQueue) ?? []
        autoWrap = try c.decodeIfPresent(AutoWrapSummaryDto.self, forKey: .autoWrap)
        pathSnapshot = try c.decodeIfPresent(PathSnapshotDto.self, forKey: .pathSnapshot)
        postWakeGraceUntilUnixMs = try c.decodeIfPresent(Int64.self, forKey: .postWakeGraceUntilUnixMs)
        pendingUnwrapRestarts =
            try c.decodeIfPresent([PendingUnwrapRestartDto].self, forKey: .pendingUnwrapRestarts) ?? []
        clientTokenTax =
            try c.decodeIfPresent([ClientTokenTaxDto].self, forKey: .clientTokenTax) ?? []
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
        try c.encode(reviewQueue, forKey: .reviewQueue)
        try c.encodeIfPresent(autoWrap, forKey: .autoWrap)
        try c.encodeIfPresent(pathSnapshot, forKey: .pathSnapshot)
        try c.encodeIfPresent(postWakeGraceUntilUnixMs, forKey: .postWakeGraceUntilUnixMs)
        try c.encode(pendingUnwrapRestarts, forKey: .pendingUnwrapRestarts)
        if !clientTokenTax.isEmpty {
            try c.encode(clientTokenTax, forKey: .clientTokenTax)
        }
    }
}

public enum MemoryPressureDto: RawRepresentable, Sendable, Codable, Equatable, Hashable {
    case normal
    case warn
    case critical
    case unknown(String)

    public init(wireValue: String) {
        switch wireValue {
        case "normal": self = .normal
        case "warn": self = .warn
        case "critical": self = .critical
        default: self = .unknown(wireValue)
        }
    }

    /// Parses compact status pressure strings (`green`/`yellow`/`red`) as well as standard wire values.
    public static func fromCompactWire(_ raw: String) -> MemoryPressureDto {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "green", "normal": return .normal
        case "yellow", "warn": return .warn
        case "red", "critical": return .critical
        default: return .unknown(raw)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .normal: return "normal"
        case .warn: return "warn"
        case .critical: return "critical"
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

public enum McpStatusDto: RawRepresentable, Sendable, Codable, Equatable, Hashable {
    case active
    case idle
    case duplicate
    case orphan
    case suspectedOrphan
    case indexing
    case protected
    case hostManaged
    case stopped
    case unknown(String)

    public init(wireValue: String) {
        switch wireValue {
        case "ACTIVE": self = .active
        case "IDLE": self = .idle
        case "DUPLICATE": self = .duplicate
        case "ORPHAN": self = .orphan
        case "SUSPECTED_ORPHAN": self = .suspectedOrphan
        case "INDEXING": self = .indexing
        case "PROTECTED": self = .protected
        case "HOST_MANAGED": self = .hostManaged
        case "STOPPED": self = .stopped
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .active: return "ACTIVE"
        case .idle: return "IDLE"
        case .duplicate: return "DUPLICATE"
        case .orphan: return "ORPHAN"
        case .suspectedOrphan: return "SUSPECTED_ORPHAN"
        case .indexing: return "INDEXING"
        case .protected: return "PROTECTED"
        case .hostManaged: return "HOST_MANAGED"
        case .stopped: return "STOPPED"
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
    public let logicalId: String
    public let instanceId: String?
    public let crossClientGroup: String?
    public let correlationStatus: String
    public let canLock: Bool
    public let canQuit: Bool
    public let restartActionKind: String
    public let restartTargetBundleId: String?
    public let blockedReasonCode: String?
    public let binaryHealth: String
    public let restartState: String
    public let activeStubCount: UInt32
    public let idleSleepDeadlineUnixMs: Int64?
    public let legacyDirectPid: UInt32?
    public let autoSleepEligible: Bool?
    public let estimatedTokens: UInt32?
    public let tokenGrade: String?
    public let disabledToolsCount: UInt32
    public let savedTokens: UInt32
    public let lastToolCallUnixMs: UInt64?
    public let toolCalls24h: UInt32
    public let driftStatus: String?
    public let configPath: String?
    public let keychainEnvKeys: [String]
    public let remoteTransport: String?
    public let remoteUrlDisplay: String?
    public let remoteHasHeaders: Bool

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
        case logicalId = "logical_id"
        case instanceId = "instance_id"
        case crossClientGroup = "cross_client_group"
        case correlationStatus = "correlation_status"
        case canLock = "can_lock"
        case canQuit = "can_quit"
        case restartActionKind = "restart_action_kind"
        case restartTargetBundleId = "restart_target_bundle_id"
        case blockedReasonCode = "blocked_reason_code"
        case binaryHealth = "binary_health"
        case restartState = "restart_state"
        case activeStubCount = "active_stub_count"
        case idleSleepDeadlineUnixMs = "idle_sleep_deadline_unix_ms"
        case legacyDirectPid = "legacy_direct_pid"
        case autoSleepEligible = "auto_sleep_eligible"
        case estimatedTokens = "estimated_tokens"
        case tokenGrade = "token_grade"
        case disabledToolsCount = "disabled_tools_count"
        case savedTokens = "saved_tokens"
        case lastToolCallUnixMs = "last_tool_call_unix_ms"
        case toolCalls24h = "tool_calls_24h"
        case driftStatus = "drift_status"
        case configPath = "config_path"
        case keychainEnvKeys = "keychain_env_keys"
        case remoteTransport = "remote_transport"
        case remoteUrlDisplay = "remote_url_display"
        case remoteHasHeaders = "remote_has_headers"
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
        pendingFirstLaunch: Bool = false,
        logicalId: String = "",
        instanceId: String? = nil,
        crossClientGroup: String? = nil,
        correlationStatus: String = "",
        canLock: Bool = false,
        canQuit: Bool = false,
        restartActionKind: String = "",
        restartTargetBundleId: String? = nil,
        blockedReasonCode: String? = nil,
        binaryHealth: String = "",
        restartState: String = "",
        activeStubCount: UInt32 = 0,
        idleSleepDeadlineUnixMs: Int64? = nil,
        legacyDirectPid: UInt32? = nil,
        autoSleepEligible: Bool? = nil,
        estimatedTokens: UInt32? = nil,
        tokenGrade: String? = nil,
        disabledToolsCount: UInt32 = 0,
        savedTokens: UInt32 = 0,
        lastToolCallUnixMs: UInt64? = nil,
        toolCalls24h: UInt32 = 0,
        driftStatus: String? = nil,
        configPath: String? = nil,
        keychainEnvKeys: [String] = [],
        remoteTransport: String? = nil,
        remoteUrlDisplay: String? = nil,
        remoteHasHeaders: Bool = false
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
        self.logicalId = logicalId
        self.instanceId = instanceId
        self.crossClientGroup = crossClientGroup
        self.correlationStatus = correlationStatus
        self.canLock = canLock
        self.canQuit = canQuit
        self.restartActionKind = restartActionKind
        self.restartTargetBundleId = restartTargetBundleId
        self.blockedReasonCode = blockedReasonCode
        self.binaryHealth = binaryHealth
        self.restartState = restartState
        self.activeStubCount = activeStubCount
        self.idleSleepDeadlineUnixMs = idleSleepDeadlineUnixMs
        self.legacyDirectPid = legacyDirectPid
        self.autoSleepEligible = autoSleepEligible
        self.estimatedTokens = estimatedTokens
        self.tokenGrade = tokenGrade
        self.disabledToolsCount = disabledToolsCount
        self.savedTokens = savedTokens
        self.lastToolCallUnixMs = lastToolCallUnixMs
        self.toolCalls24h = toolCalls24h
        self.driftStatus = driftStatus
        self.configPath = configPath
        self.keychainEnvKeys = keychainEnvKeys
        self.remoteTransport = remoteTransport
        self.remoteUrlDisplay = remoteUrlDisplay
        self.remoteHasHeaders = remoteHasHeaders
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
        logicalId = try c.decodeIfPresent(String.self, forKey: .logicalId) ?? ""
        instanceId = try c.decodeIfPresent(String.self, forKey: .instanceId)
        crossClientGroup = try c.decodeIfPresent(String.self, forKey: .crossClientGroup)
        correlationStatus = try c.decodeIfPresent(String.self, forKey: .correlationStatus) ?? ""
        canLock = try c.decodeIfPresent(Bool.self, forKey: .canLock) ?? false
        canQuit = try c.decodeIfPresent(Bool.self, forKey: .canQuit) ?? false
        restartActionKind = try c.decodeIfPresent(String.self, forKey: .restartActionKind) ?? ""
        restartTargetBundleId = try c.decodeIfPresent(String.self, forKey: .restartTargetBundleId)
        blockedReasonCode = try c.decodeIfPresent(String.self, forKey: .blockedReasonCode)
        binaryHealth = try c.decodeIfPresent(String.self, forKey: .binaryHealth) ?? ""
        restartState = try c.decodeIfPresent(String.self, forKey: .restartState) ?? ""
        activeStubCount = try c.decodeIfPresent(UInt32.self, forKey: .activeStubCount) ?? 0
        idleSleepDeadlineUnixMs = try c.decodeIfPresent(Int64.self, forKey: .idleSleepDeadlineUnixMs)
        legacyDirectPid = try c.decodeIfPresent(UInt32.self, forKey: .legacyDirectPid)
        autoSleepEligible = try c.decodeIfPresent(Bool.self, forKey: .autoSleepEligible)
        estimatedTokens = try c.decodeIfPresent(UInt32.self, forKey: .estimatedTokens)
        tokenGrade = try c.decodeIfPresent(String.self, forKey: .tokenGrade)
        disabledToolsCount = try c.decodeIfPresent(UInt32.self, forKey: .disabledToolsCount) ?? 0
        savedTokens = try c.decodeIfPresent(UInt32.self, forKey: .savedTokens) ?? 0
        lastToolCallUnixMs = try c.decodeIfPresent(UInt64.self, forKey: .lastToolCallUnixMs)
        toolCalls24h = try c.decodeIfPresent(UInt32.self, forKey: .toolCalls24h) ?? 0
        driftStatus = try c.decodeIfPresent(String.self, forKey: .driftStatus)
        configPath = try c.decodeIfPresent(String.self, forKey: .configPath)
        keychainEnvKeys = try c.decodeIfPresent([String].self, forKey: .keychainEnvKeys) ?? []
        remoteTransport = try c.decodeIfPresent(String.self, forKey: .remoteTransport)
        remoteUrlDisplay = try c.decodeIfPresent(String.self, forKey: .remoteUrlDisplay)
        remoteHasHeaders = try c.decodeIfPresent(Bool.self, forKey: .remoteHasHeaders) ?? false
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
        try c.encode(logicalId, forKey: .logicalId)
        try c.encodeIfPresent(instanceId, forKey: .instanceId)
        try c.encodeIfPresent(crossClientGroup, forKey: .crossClientGroup)
        try c.encode(correlationStatus, forKey: .correlationStatus)
        try c.encode(canLock, forKey: .canLock)
        try c.encode(canQuit, forKey: .canQuit)
        try c.encode(restartActionKind, forKey: .restartActionKind)
        try c.encodeIfPresent(restartTargetBundleId, forKey: .restartTargetBundleId)
        try c.encodeIfPresent(blockedReasonCode, forKey: .blockedReasonCode)
        try c.encode(binaryHealth, forKey: .binaryHealth)
        try c.encode(restartState, forKey: .restartState)
        try c.encode(activeStubCount, forKey: .activeStubCount)
        try c.encodeIfPresent(idleSleepDeadlineUnixMs, forKey: .idleSleepDeadlineUnixMs)
        try c.encodeIfPresent(legacyDirectPid, forKey: .legacyDirectPid)
        try c.encodeIfPresent(autoSleepEligible, forKey: .autoSleepEligible)
        try c.encodeIfPresent(estimatedTokens, forKey: .estimatedTokens)
        try c.encodeIfPresent(tokenGrade, forKey: .tokenGrade)
        if disabledToolsCount != 0 {
            try c.encode(disabledToolsCount, forKey: .disabledToolsCount)
        }
        if savedTokens != 0 {
            try c.encode(savedTokens, forKey: .savedTokens)
        }
        try c.encodeIfPresent(lastToolCallUnixMs, forKey: .lastToolCallUnixMs)
        if toolCalls24h != 0 {
            try c.encode(toolCalls24h, forKey: .toolCalls24h)
        }
        try c.encodeIfPresent(driftStatus, forKey: .driftStatus)
        try c.encodeIfPresent(configPath, forKey: .configPath)
        if !keychainEnvKeys.isEmpty {
            try c.encode(keychainEnvKeys, forKey: .keychainEnvKeys)
        }
        try c.encodeIfPresent(remoteTransport, forKey: .remoteTransport)
        try c.encodeIfPresent(remoteUrlDisplay, forKey: .remoteUrlDisplay)
        if remoteHasHeaders {
            try c.encode(remoteHasHeaders, forKey: .remoteHasHeaders)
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

    public init(
        pid: UInt32,
        startAbstime: UInt64,
        name: String,
        selfPhysFootprintMb: UInt64
    ) {
        self.pid = pid
        self.startAbstime = startAbstime
        self.name = name
        self.selfPhysFootprintMb = selfPhysFootprintMb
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
    public let canLock: Bool
    public let canQuit: Bool
    public let systemGroupKind: String?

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
        case canLock = "can_lock"
        case canQuit = "can_quit"
        case systemGroupKind = "system_group_kind"
    }

    public init(
        name: String,
        bundleId: String? = nil,
        bundlePath: String? = nil,
        rootPid: UInt32,
        rootStartAbstime: UInt64,
        processCount: Int = 1,
        selfPhysFootprintMb: UInt64 = 0,
        treeUpperBoundMb: UInt64 = 0,
        isSystem: Bool = false,
        isAiHost: Bool = false,
        protected: Bool = false,
        children: [AppChildProcDto] = [],
        canLock: Bool = false,
        canQuit: Bool = false,
        systemGroupKind: String? = nil
    ) {
        self.name = name
        self.bundleId = bundleId
        self.bundlePath = bundlePath
        self.rootPid = rootPid
        self.rootStartAbstime = rootStartAbstime
        self.processCount = processCount
        self.selfPhysFootprintMb = selfPhysFootprintMb
        self.treeUpperBoundMb = treeUpperBoundMb
        self.isSystem = isSystem
        self.isAiHost = isAiHost
        self.protected = protected
        self.children = children
        self.canLock = canLock
        self.canQuit = canQuit
        self.systemGroupKind = systemGroupKind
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
        canLock = try c.decodeIfPresent(Bool.self, forKey: .canLock) ?? false
        canQuit = try c.decodeIfPresent(Bool.self, forKey: .canQuit) ?? false
        systemGroupKind = try c.decodeIfPresent(String.self, forKey: .systemGroupKind)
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
        try c.encode(canLock, forKey: .canLock)
        try c.encode(canQuit, forKey: .canQuit)
        try c.encodeIfPresent(systemGroupKind, forKey: .systemGroupKind)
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
    public let matchState: String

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
        case matchState = "match_state"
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
        isUserSnapshot: Bool = false,
        matchState: String = ""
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
        self.matchState = matchState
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
        matchState = try c.decodeIfPresent(String.self, forKey: .matchState) ?? ""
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
        try c.encode(matchState, forKey: .matchState)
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
    public let callerKind: String
    public let canUndo: Bool
    public let undoTargetSha256: String?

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
        case callerKind = "caller_kind"
        case canUndo = "can_undo"
        case undoTargetSha256 = "undo_target_sha256"
    }

    public init(
        txId: String,
        timestampUnixMs: UInt64,
        caller: String = "",
        callerExe: String? = nil,
        action: String,
        target: String,
        client: String? = nil,
        server: String? = nil,
        freedMb: UInt64 = 0,
        dryRun: Bool = false,
        undoable: Bool = false,
        summary: String = "",
        callerKind: String = "",
        canUndo: Bool = false,
        undoTargetSha256: String? = nil
    ) {
        self.txId = txId
        self.timestampUnixMs = timestampUnixMs
        self.caller = caller
        self.callerExe = callerExe
        self.action = action
        self.target = target
        self.client = client
        self.server = server
        self.freedMb = freedMb
        self.dryRun = dryRun
        self.undoable = undoable
        self.summary = summary
        self.callerKind = callerKind
        self.canUndo = canUndo
        self.undoTargetSha256 = undoTargetSha256
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        txId = try c.decode(String.self, forKey: .txId)
        timestampUnixMs = try c.decode(UInt64.self, forKey: .timestampUnixMs)
        caller = try c.decodeIfPresent(String.self, forKey: .caller) ?? ""
        callerExe = try c.decodeIfPresent(String.self, forKey: .callerExe)
        action = try c.decode(String.self, forKey: .action)
        target = try c.decode(String.self, forKey: .target)
        client = try c.decodeIfPresent(String.self, forKey: .client)
        server = try c.decodeIfPresent(String.self, forKey: .server)
        freedMb = try c.decodeIfPresent(UInt64.self, forKey: .freedMb) ?? 0
        dryRun = try c.decodeIfPresent(Bool.self, forKey: .dryRun) ?? false
        undoable = try c.decodeIfPresent(Bool.self, forKey: .undoable) ?? false
        summary = try c.decodeIfPresent(String.self, forKey: .summary) ?? ""
        callerKind = try c.decodeIfPresent(String.self, forKey: .callerKind) ?? ""
        canUndo = try c.decodeIfPresent(Bool.self, forKey: .canUndo) ?? false
        undoTargetSha256 = try c.decodeIfPresent(String.self, forKey: .undoTargetSha256)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(txId, forKey: .txId)
        try c.encode(timestampUnixMs, forKey: .timestampUnixMs)
        try c.encode(caller, forKey: .caller)
        try c.encodeIfPresent(callerExe, forKey: .callerExe)
        try c.encode(action, forKey: .action)
        try c.encode(target, forKey: .target)
        try c.encodeIfPresent(client, forKey: .client)
        try c.encodeIfPresent(server, forKey: .server)
        try c.encode(freedMb, forKey: .freedMb)
        try c.encode(dryRun, forKey: .dryRun)
        try c.encode(undoable, forKey: .undoable)
        try c.encode(summary, forKey: .summary)
        try c.encode(callerKind, forKey: .callerKind)
        try c.encode(canUndo, forKey: .canUndo)
        try c.encodeIfPresent(undoTargetSha256, forKey: .undoTargetSha256)
    }
}

// MARK: - IPC v2.4 — Dev Ports Manager (crates/ipc/src/protocol.rs)

public enum PortIdempotencyKeyValidator {
    public static func isValid(_ key: String) -> Bool {
        let bytes = Array(key.utf8)
        guard !bytes.isEmpty && bytes.count <= 128 else { return false }
        return bytes.allSatisfy { b in
            (b >= 0x30 && b <= 0x39) // 0-9
                || (b >= 0x41 && b <= 0x5A) // A-Z
                || (b >= 0x61 && b <= 0x7A) // a-z
                || b == 0x2E // '.'
                || b == 0x5F // '_'
                || b == 0x3A // ':'
                || b == 0x2D // '-'
        }
    }
}

public struct PortOwnerRef: Sendable, Codable, Equatable, Hashable, Identifiable {
    public let pid: UInt32
    public let startAbstime: UInt64

    public var id: String { "\(pid):\(startAbstime)" }

    public enum CodingKeys: String, CodingKey {
        case pid
        case startAbstime = "start_abstime"
    }

    public init(pid: UInt32, startAbstime: UInt64) {
        self.pid = pid
        self.startAbstime = startAbstime
    }
}

public enum IpFamilyDto: RawRepresentable, Sendable, Codable, Equatable, Hashable {
    case ipv4
    case ipv6
    case unknown(String)

    public init(wireValue: String) {
        switch wireValue {
        case "ipv4": self = .ipv4
        case "ipv6": self = .ipv6
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .ipv4: return "ipv4"
        case .ipv6: return "ipv6"
        case .unknown(let raw): return raw
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.init(wireValue: try container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public enum BindExposureDto: RawRepresentable, Sendable, Codable, Equatable, Hashable {
    case loopback
    case allInterfaces
    case specificInterface
    case unknown(String)

    public init(wireValue: String) {
        switch wireValue {
        case "loopback": self = .loopback
        case "all_interfaces": self = .allInterfaces
        case "specific_interface": self = .specificInterface
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .loopback: return "loopback"
        case .allInterfaces: return "all_interfaces"
        case .specificInterface: return "specific_interface"
        case .unknown(let raw): return raw
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.init(wireValue: try container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public enum VerificationCompletenessDto: RawRepresentable, Sendable, Codable, Equatable, Hashable {
    case sameUidComplete
    case sameUidPartial
    case unknown(String)

    public init(wireValue: String) {
        switch wireValue {
        case "same_uid_complete": self = .sameUidComplete
        case "same_uid_partial": self = .sameUidPartial
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .sameUidComplete: return "same_uid_complete"
        case .sameUidPartial: return "same_uid_partial"
        case .unknown(let raw): return raw
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.init(wireValue: try container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public enum PartialScanReasonDto: RawRepresentable, Sendable, Codable, Equatable, Hashable {
    case sameUidEperm
    case fdCapExceeded
    case listenerCapExceeded
    case scanTimeout
    case processExitedDuringScan
    case unknown(String)

    public init(wireValue: String) {
        switch wireValue {
        case "same_uid_eperm": self = .sameUidEperm
        case "fd_cap_exceeded": self = .fdCapExceeded
        case "listener_cap_exceeded": self = .listenerCapExceeded
        case "scan_timeout": self = .scanTimeout
        case "process_exited_during_scan": self = .processExitedDuringScan
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .sameUidEperm: return "same_uid_eperm"
        case .fdCapExceeded: return "fd_cap_exceeded"
        case .listenerCapExceeded: return "listener_cap_exceeded"
        case .scanTimeout: return "scan_timeout"
        case .processExitedDuringScan: return "process_exited_during_scan"
        case .unknown(let raw): return raw
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.init(wireValue: try container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public enum ProtectionTierDto: RawRepresentable, Sendable, Codable, Equatable, Hashable, Comparable {
    case absoluteHardDeny
    case protectedOverrideableByUi
    case unprotected
    case unknown(String)

    public var severity: UInt8 {
        switch self {
        case .unprotected: return 0
        case .protectedOverrideableByUi: return 1
        case .absoluteHardDeny: return 2
        case .unknown: return 3
        }
    }

    public var isUnknown: Bool {
        if case .unknown = self { return true }
        return false
    }

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.severity < rhs.severity
    }

    public init(wireValue: String) {
        switch wireValue {
        case "absolute_hard_deny": self = .absoluteHardDeny
        case "protected_overrideable_by_ui": self = .protectedOverrideableByUi
        case "unprotected": self = .unprotected
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .absoluteHardDeny: return "absolute_hard_deny"
        case .protectedOverrideableByUi: return "protected_overrideable_by_ui"
        case .unprotected: return "unprotected"
        case .unknown(let raw): return raw
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.init(wireValue: try container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public enum ProtectionCompletenessDto: RawRepresentable, Sendable, Codable, Equatable, Hashable, Comparable {
    case complete
    case collateralUnknown
    case identityOrRegistryUnknown
    case unknown(String)

    public var severity: UInt8 {
        switch self {
        case .complete: return 0
        case .collateralUnknown: return 1
        case .identityOrRegistryUnknown: return 2
        case .unknown: return 3
        }
    }

    public var isUnknown: Bool {
        if case .unknown = self { return true }
        return false
    }

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.severity < rhs.severity
    }

    public init(wireValue: String) {
        switch wireValue {
        case "complete": self = .complete
        case "collateral_unknown": self = .collateralUnknown
        case "identity_or_registry_unknown": self = .identityOrRegistryUnknown
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .complete: return "complete"
        case .collateralUnknown: return "collateral_unknown"
        case .identityOrRegistryUnknown: return "identity_or_registry_unknown"
        case .unknown(let raw): return raw
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.init(wireValue: try container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public enum SupervisorTierDto: RawRepresentable, Sendable, Codable, Equatable, Hashable, Comparable {
    case confirmedSupervisor
    case suspectedSupervisor
    case orphanDevCandidate
    case normal
    case unknown(String)

    public var severity: UInt8 {
        switch self {
        case .normal: return 0
        case .orphanDevCandidate: return 1
        case .suspectedSupervisor: return 2
        case .confirmedSupervisor: return 3
        case .unknown: return 4
        }
    }

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.severity < rhs.severity
    }

    public init(wireValue: String) {
        switch wireValue {
        case "confirmed_supervisor": self = .confirmedSupervisor
        case "suspected_supervisor": self = .suspectedSupervisor
        case "orphan_dev_candidate": self = .orphanDevCandidate
        case "normal": self = .normal
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .confirmedSupervisor: return "confirmed_supervisor"
        case .suspectedSupervisor: return "suspected_supervisor"
        case .orphanDevCandidate: return "orphan_dev_candidate"
        case .normal: return "normal"
        case .unknown(let raw): return raw
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.init(wireValue: try container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public enum RuntimeHintDto: RawRepresentable, Sendable, Codable, Equatable, Hashable {
    case node
    case bun
    case deno
    case python
    case ruby
    case java
    case go
    case php
    case vite
    case next
    case nuxt
    case webpack
    case esbuild
    case tsx
    case uvicorn
    case gunicorn
    case django
    case flask
    case fastapi
    case rails
    case cargo
    case spring
    case postgres
    case mysql
    case redis
    case mongo
    case docker
    case chrome
    case unknown
    case other(String)

    public init(wireValue: String) {
        switch wireValue {
        case "node": self = .node
        case "bun": self = .bun
        case "deno": self = .deno
        case "python": self = .python
        case "ruby": self = .ruby
        case "java": self = .java
        case "go": self = .go
        case "php": self = .php
        case "vite": self = .vite
        case "next": self = .next
        case "nuxt": self = .nuxt
        case "webpack": self = .webpack
        case "esbuild": self = .esbuild
        case "tsx": self = .tsx
        case "uvicorn": self = .uvicorn
        case "gunicorn": self = .gunicorn
        case "django": self = .django
        case "flask": self = .flask
        case "fastapi": self = .fastapi
        case "rails": self = .rails
        case "cargo": self = .cargo
        case "spring": self = .spring
        case "postgres": self = .postgres
        case "mysql": self = .mysql
        case "redis": self = .redis
        case "mongo": self = .mongo
        case "docker": self = .docker
        case "chrome": self = .chrome
        case "unknown": self = .unknown
        default: self = .other(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .node: return "node"
        case .bun: return "bun"
        case .deno: return "deno"
        case .python: return "python"
        case .ruby: return "ruby"
        case .java: return "java"
        case .go: return "go"
        case .php: return "php"
        case .vite: return "vite"
        case .next: return "next"
        case .nuxt: return "nuxt"
        case .webpack: return "webpack"
        case .esbuild: return "esbuild"
        case .tsx: return "tsx"
        case .uvicorn: return "uvicorn"
        case .gunicorn: return "gunicorn"
        case .django: return "django"
        case .flask: return "flask"
        case .fastapi: return "fastapi"
        case .rails: return "rails"
        case .cargo: return "cargo"
        case .spring: return "spring"
        case .postgres: return "postgres"
        case .mysql: return "mysql"
        case .redis: return "redis"
        case .mongo: return "mongo"
        case .docker: return "docker"
        case .chrome: return "chrome"
        case .unknown: return "unknown"
        case .other(let raw): return raw
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.init(wireValue: try container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public struct PortEndpointDto: Sendable, Codable, Equatable, Hashable, Identifiable {
    public let bindAddr: String
    public let family: IpFamilyDto
    public let exposure: BindExposureDto

    public var id: String { "\(bindAddr):\(family.rawValue)" }

    public enum CodingKeys: String, CodingKey {
        case bindAddr = "bind_addr"
        case family
        case exposure
    }

    public init(bindAddr: String, family: IpFamilyDto, exposure: BindExposureDto) {
        self.bindAddr = bindAddr
        self.family = family
        self.exposure = exposure
    }
}

public struct DevPortOwnerDto: Sendable, Codable, Equatable, Identifiable {
    public let pid: UInt32
    public let startAbstime: UInt64
    public let ppid: UInt32
    public let parentInSamePortGroup: UInt32?
    public let exeBasename: String
    public let bundleId: String?
    public let hostAppName: String?
    public let rssMb: UInt64
    public let uptimeSecs: UInt64
    public let runtimeHint: RuntimeHintDto
    public let protection: ProtectionTierDto
    public let protectionReasonCode: String?
    public let protectionCompleteness: ProtectionCompletenessDto
    public let supervisorTier: SupervisorTierDto
    public let supervisorHintCode: String?
    public let collateralPortsCount: Int
    public let otherListeningPorts: [UInt16]
    public let otherListeningPortsTruncated: Bool
    public let cwdSnippet: String?

    public var id: String { "\(pid):\(startAbstime)" }

    public enum CodingKeys: String, CodingKey {
        case pid
        case startAbstime = "start_abstime"
        case ppid
        case parentInSamePortGroup = "parent_in_same_port_group"
        case exeBasename = "exe_basename"
        case bundleId = "bundle_id"
        case hostAppName = "host_app_name"
        case rssMb = "rss_mb"
        case uptimeSecs = "uptime_secs"
        case runtimeHint = "runtime_hint"
        case protection
        case protectionReasonCode = "protection_reason_code"
        case protectionCompleteness = "protection_completeness"
        case supervisorTier = "supervisor_tier"
        case supervisorHintCode = "supervisor_hint_code"
        case collateralPortsCount = "collateral_ports_count"
        case otherListeningPorts = "other_listening_ports"
        case otherListeningPortsTruncated = "other_listening_ports_truncated"
        case cwdSnippet = "cwd_snippet"
    }

    public init(
        pid: UInt32,
        startAbstime: UInt64,
        ppid: UInt32,
        parentInSamePortGroup: UInt32? = nil,
        exeBasename: String,
        bundleId: String? = nil,
        hostAppName: String? = nil,
        rssMb: UInt64,
        uptimeSecs: UInt64,
        runtimeHint: RuntimeHintDto,
        protection: ProtectionTierDto,
        protectionReasonCode: String? = nil,
        protectionCompleteness: ProtectionCompletenessDto,
        supervisorTier: SupervisorTierDto,
        supervisorHintCode: String? = nil,
        collateralPortsCount: Int = 0,
        otherListeningPorts: [UInt16] = [],
        otherListeningPortsTruncated: Bool = false,
        cwdSnippet: String? = nil
    ) {
        self.pid = pid
        self.startAbstime = startAbstime
        self.ppid = ppid
        self.parentInSamePortGroup = parentInSamePortGroup
        self.exeBasename = exeBasename
        self.bundleId = bundleId
        self.hostAppName = hostAppName
        self.rssMb = rssMb
        self.uptimeSecs = uptimeSecs
        self.runtimeHint = runtimeHint
        self.protection = protection
        self.protectionReasonCode = protectionReasonCode
        self.protectionCompleteness = protectionCompleteness
        self.supervisorTier = supervisorTier
        self.supervisorHintCode = supervisorHintCode
        self.collateralPortsCount = collateralPortsCount
        self.otherListeningPorts = otherListeningPorts
        self.otherListeningPortsTruncated = otherListeningPortsTruncated
        self.cwdSnippet = cwdSnippet
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        pid = try c.decode(UInt32.self, forKey: .pid)
        startAbstime = try c.decode(UInt64.self, forKey: .startAbstime)
        ppid = try c.decode(UInt32.self, forKey: .ppid)
        parentInSamePortGroup = try c.decodeIfPresent(UInt32.self, forKey: .parentInSamePortGroup)
        exeBasename = try c.decode(String.self, forKey: .exeBasename)
        bundleId = try c.decodeIfPresent(String.self, forKey: .bundleId)
        hostAppName = try c.decodeIfPresent(String.self, forKey: .hostAppName)
        rssMb = try c.decode(UInt64.self, forKey: .rssMb)
        uptimeSecs = try c.decode(UInt64.self, forKey: .uptimeSecs)
        runtimeHint = try c.decode(RuntimeHintDto.self, forKey: .runtimeHint)
        protection = try c.decode(ProtectionTierDto.self, forKey: .protection)
        protectionReasonCode = try c.decodeIfPresent(String.self, forKey: .protectionReasonCode)
        protectionCompleteness = try c.decode(ProtectionCompletenessDto.self, forKey: .protectionCompleteness)
        supervisorTier = try c.decode(SupervisorTierDto.self, forKey: .supervisorTier)
        supervisorHintCode = try c.decodeIfPresent(String.self, forKey: .supervisorHintCode)
        collateralPortsCount = try c.decode(Int.self, forKey: .collateralPortsCount)
        otherListeningPorts = try c.decodeIfPresent([UInt16].self, forKey: .otherListeningPorts) ?? []
        otherListeningPortsTruncated = try c.decodeIfPresent(Bool.self, forKey: .otherListeningPortsTruncated) ?? false
        cwdSnippet = try c.decodeIfPresent(String.self, forKey: .cwdSnippet)
    }
}

public struct DevPortSocketDto: Sendable, Codable, Equatable, Identifiable {
    public let bindAddr: String
    public let family: IpFamilyDto
    public let exposure: BindExposureDto
    public let owners: [DevPortOwnerDto]

    public var id: String { "\(bindAddr):\(family.rawValue)" }

    public enum CodingKeys: String, CodingKey {
        case bindAddr = "bind_addr"
        case family
        case exposure
        case owners
    }

    public init(
        bindAddr: String,
        family: IpFamilyDto,
        exposure: BindExposureDto,
        owners: [DevPortOwnerDto] = []
    ) {
        self.bindAddr = bindAddr
        self.family = family
        self.exposure = exposure
        self.owners = owners
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        bindAddr = try c.decode(String.self, forKey: .bindAddr)
        family = try c.decode(IpFamilyDto.self, forKey: .family)
        exposure = try c.decode(BindExposureDto.self, forKey: .exposure)
        owners = try c.decodeIfPresent([DevPortOwnerDto].self, forKey: .owners) ?? []
    }
}

public struct DevPortGroupDto: Sendable, Codable, Equatable, Identifiable {
    public let port: UInt16
    public let sockets: [DevPortSocketDto]
    public let totalRssMb: UInt64
    public let anyLanExposed: Bool
    public let isKnownDevPortHint: Bool

    public var id: UInt16 { port }

    public enum CodingKeys: String, CodingKey {
        case port
        case sockets
        case totalRssMb = "total_rss_mb"
        case anyLanExposed = "any_lan_exposed"
        case isKnownDevPortHint = "is_known_dev_port_hint"
    }

    public init(
        port: UInt16,
        sockets: [DevPortSocketDto] = [],
        totalRssMb: UInt64,
        anyLanExposed: Bool,
        isKnownDevPortHint: Bool
    ) {
        self.port = port
        self.sockets = sockets
        self.totalRssMb = totalRssMb
        self.anyLanExposed = anyLanExposed
        self.isKnownDevPortHint = isKnownDevPortHint
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        port = try c.decode(UInt16.self, forKey: .port)
        sockets = try c.decodeIfPresent([DevPortSocketDto].self, forKey: .sockets) ?? []
        totalRssMb = try c.decode(UInt64.self, forKey: .totalRssMb)
        anyLanExposed = try c.decode(Bool.self, forKey: .anyLanExposed)
        isKnownDevPortHint = try c.decode(Bool.self, forKey: .isKnownDevPortHint)
    }
}

public struct ListDevPortsResponse: Sendable, Codable, Equatable {
    public let snapshotId: String
    public let scannedAtUnixMs: UInt64
    public let expiresAtUnixMs: UInt64
    public let verificationScope: String
    public let verificationCompleteness: VerificationCompletenessDto
    public let partialReasons: [PartialScanReasonDto]
    public let otherUidPidsSkipped: Int
    public let groups: [DevPortGroupDto]

    public enum CodingKeys: String, CodingKey {
        case snapshotId = "snapshot_id"
        case scannedAtUnixMs = "scanned_at_unix_ms"
        case expiresAtUnixMs = "expires_at_unix_ms"
        case verificationScope = "verification_scope"
        case verificationCompleteness = "verification_completeness"
        case partialReasons = "partial_reasons"
        case otherUidPidsSkipped = "other_uid_pids_skipped"
        case groups
    }

    public init(
        snapshotId: String,
        scannedAtUnixMs: UInt64,
        expiresAtUnixMs: UInt64,
        verificationScope: String = "same_uid_processes",
        verificationCompleteness: VerificationCompletenessDto,
        partialReasons: [PartialScanReasonDto] = [],
        otherUidPidsSkipped: Int = 0,
        groups: [DevPortGroupDto] = []
    ) {
        self.snapshotId = snapshotId
        self.scannedAtUnixMs = scannedAtUnixMs
        self.expiresAtUnixMs = expiresAtUnixMs
        self.verificationScope = verificationScope
        self.verificationCompleteness = verificationCompleteness
        self.partialReasons = partialReasons
        self.otherUidPidsSkipped = otherUidPidsSkipped
        self.groups = groups
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        snapshotId = try c.decode(String.self, forKey: .snapshotId)
        scannedAtUnixMs = try c.decode(UInt64.self, forKey: .scannedAtUnixMs)
        expiresAtUnixMs = try c.decode(UInt64.self, forKey: .expiresAtUnixMs)
        verificationScope = try c.decode(String.self, forKey: .verificationScope)
        verificationCompleteness = try c.decode(VerificationCompletenessDto.self, forKey: .verificationCompleteness)
        partialReasons = try c.decodeIfPresent([PartialScanReasonDto].self, forKey: .partialReasons) ?? []
        otherUidPidsSkipped = try c.decode(Int.self, forKey: .otherUidPidsSkipped)
        groups = try c.decodeIfPresent([DevPortGroupDto].self, forKey: .groups) ?? []
    }
}

public struct VerifiedPortOwnerDto: Sendable, Codable, Equatable, Identifiable {
    public let pid: UInt32
    public let startAbstime: UInt64
    public let exeBasename: String
    public let bundleId: String?
    public let hostAppName: String?
    public let runtimeHint: RuntimeHintDto
    public let rssMb: UInt64
    public let targetEndpoints: [PortEndpointDto]
    public let protection: ProtectionTierDto
    public let protectionReasonCode: String?
    public let protectionCompleteness: ProtectionCompletenessDto
    public let supervisorTier: SupervisorTierDto
    public let supervisorHintCode: String?
    public let collateralPortsCount: Int
    public let otherListeningPorts: [UInt16]
    public let otherListeningPortsTruncated: Bool
    public let protectedCollateralPorts: [UInt16]

    public var id: String { "\(pid):\(startAbstime)" }

    public enum CodingKeys: String, CodingKey {
        case pid
        case startAbstime = "start_abstime"
        case exeBasename = "exe_basename"
        case bundleId = "bundle_id"
        case hostAppName = "host_app_name"
        case runtimeHint = "runtime_hint"
        case rssMb = "rss_mb"
        case targetEndpoints = "target_endpoints"
        case protection
        case protectionReasonCode = "protection_reason_code"
        case protectionCompleteness = "protection_completeness"
        case supervisorTier = "supervisor_tier"
        case supervisorHintCode = "supervisor_hint_code"
        case collateralPortsCount = "collateral_ports_count"
        case otherListeningPorts = "other_listening_ports"
        case otherListeningPortsTruncated = "other_listening_ports_truncated"
        case protectedCollateralPorts = "protected_collateral_ports"
    }

    public init(
        pid: UInt32,
        startAbstime: UInt64,
        exeBasename: String,
        bundleId: String? = nil,
        hostAppName: String? = nil,
        runtimeHint: RuntimeHintDto,
        rssMb: UInt64,
        targetEndpoints: [PortEndpointDto] = [],
        protection: ProtectionTierDto,
        protectionReasonCode: String? = nil,
        protectionCompleteness: ProtectionCompletenessDto,
        supervisorTier: SupervisorTierDto,
        supervisorHintCode: String? = nil,
        collateralPortsCount: Int = 0,
        otherListeningPorts: [UInt16] = [],
        otherListeningPortsTruncated: Bool = false,
        protectedCollateralPorts: [UInt16] = []
    ) {
        self.pid = pid
        self.startAbstime = startAbstime
        self.exeBasename = exeBasename
        self.bundleId = bundleId
        self.hostAppName = hostAppName
        self.runtimeHint = runtimeHint
        self.rssMb = rssMb
        self.targetEndpoints = targetEndpoints
        self.protection = protection
        self.protectionReasonCode = protectionReasonCode
        self.protectionCompleteness = protectionCompleteness
        self.supervisorTier = supervisorTier
        self.supervisorHintCode = supervisorHintCode
        self.collateralPortsCount = collateralPortsCount
        self.otherListeningPorts = otherListeningPorts
        self.otherListeningPortsTruncated = otherListeningPortsTruncated
        self.protectedCollateralPorts = protectedCollateralPorts
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        pid = try c.decode(UInt32.self, forKey: .pid)
        startAbstime = try c.decode(UInt64.self, forKey: .startAbstime)
        exeBasename = try c.decode(String.self, forKey: .exeBasename)
        bundleId = try c.decodeIfPresent(String.self, forKey: .bundleId)
        hostAppName = try c.decodeIfPresent(String.self, forKey: .hostAppName)
        runtimeHint = try c.decode(RuntimeHintDto.self, forKey: .runtimeHint)
        rssMb = try c.decode(UInt64.self, forKey: .rssMb)
        targetEndpoints = try c.decodeIfPresent([PortEndpointDto].self, forKey: .targetEndpoints) ?? []
        protection = try c.decode(ProtectionTierDto.self, forKey: .protection)
        protectionReasonCode = try c.decodeIfPresent(String.self, forKey: .protectionReasonCode)
        protectionCompleteness = try c.decode(ProtectionCompletenessDto.self, forKey: .protectionCompleteness)
        supervisorTier = try c.decode(SupervisorTierDto.self, forKey: .supervisorTier)
        supervisorHintCode = try c.decodeIfPresent(String.self, forKey: .supervisorHintCode)
        collateralPortsCount = try c.decode(Int.self, forKey: .collateralPortsCount)
        otherListeningPorts = try c.decodeIfPresent([UInt16].self, forKey: .otherListeningPorts) ?? []
        otherListeningPortsTruncated = try c.decodeIfPresent(Bool.self, forKey: .otherListeningPortsTruncated) ?? false
        protectedCollateralPorts = try c.decodeIfPresent([UInt16].self, forKey: .protectedCollateralPorts) ?? []
    }
}

public struct KillPortPlanDto: Sendable, Codable, Equatable {
    public let planId: String?
    public let confirmNonce: String?
    public let port: UInt16
    public let immediateKill: Bool
    public let verifiedOwners: [VerifiedPortOwnerDto]
    public let aggregateProtection: ProtectionTierDto
    public let protectionCompleteness: ProtectionCompletenessDto
    public let subsetLeavesRemainingOwners: Bool
    public let riskDigest: String
    public let warningCode: String?
    public let supervisorHintCode: String?
    public let targetRssMb: UInt64
    public let expiresAtUnixMs: UInt64?

    public enum CodingKeys: String, CodingKey {
        case planId = "plan_id"
        case confirmNonce = "confirm_nonce"
        case port
        case immediateKill = "immediate_kill"
        case verifiedOwners = "verified_owners"
        case aggregateProtection = "aggregate_protection"
        case protectionCompleteness = "protection_completeness"
        case subsetLeavesRemainingOwners = "subset_leaves_remaining_owners"
        case riskDigest = "risk_digest"
        case warningCode = "warning_code"
        case supervisorHintCode = "supervisor_hint_code"
        case targetRssMb = "target_rss_mb"
        case expiresAtUnixMs = "expires_at_unix_ms"
    }

    public init(
        planId: String? = nil,
        confirmNonce: String? = nil,
        port: UInt16,
        immediateKill: Bool = false,
        verifiedOwners: [VerifiedPortOwnerDto] = [],
        aggregateProtection: ProtectionTierDto,
        protectionCompleteness: ProtectionCompletenessDto,
        subsetLeavesRemainingOwners: Bool = false,
        riskDigest: String,
        warningCode: String? = nil,
        supervisorHintCode: String? = nil,
        targetRssMb: UInt64,
        expiresAtUnixMs: UInt64? = nil
    ) {
        self.planId = planId
        self.confirmNonce = confirmNonce
        self.port = port
        self.immediateKill = immediateKill
        self.verifiedOwners = verifiedOwners
        self.aggregateProtection = aggregateProtection
        self.protectionCompleteness = protectionCompleteness
        self.subsetLeavesRemainingOwners = subsetLeavesRemainingOwners
        self.riskDigest = riskDigest
        self.warningCode = warningCode
        self.supervisorHintCode = supervisorHintCode
        self.targetRssMb = targetRssMb
        self.expiresAtUnixMs = expiresAtUnixMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        planId = try c.decodeIfPresent(String.self, forKey: .planId)
        confirmNonce = try c.decodeIfPresent(String.self, forKey: .confirmNonce)
        port = try c.decode(UInt16.self, forKey: .port)
        immediateKill = try c.decode(Bool.self, forKey: .immediateKill)
        verifiedOwners = try c.decodeIfPresent([VerifiedPortOwnerDto].self, forKey: .verifiedOwners) ?? []
        aggregateProtection = try c.decode(ProtectionTierDto.self, forKey: .aggregateProtection)
        protectionCompleteness = try c.decode(ProtectionCompletenessDto.self, forKey: .protectionCompleteness)
        subsetLeavesRemainingOwners = try c.decode(Bool.self, forKey: .subsetLeavesRemainingOwners)
        riskDigest = try c.decode(String.self, forKey: .riskDigest)
        warningCode = try c.decodeIfPresent(String.self, forKey: .warningCode)
        supervisorHintCode = try c.decodeIfPresent(String.self, forKey: .supervisorHintCode)
        targetRssMb = try c.decode(UInt64.self, forKey: .targetRssMb)
        expiresAtUnixMs = try c.decodeIfPresent(UInt64.self, forKey: .expiresAtUnixMs)
    }
}

public enum OwnerSignalResultDto: RawRepresentable, Sendable, Codable, Equatable, Hashable {
    case signaledTerm
    case signaledKill
    case alreadyExited
    case permissionDenied
    case skippedAfterAbort
    case socketClosedBeforeKill
    case unknownBeforeKill
    case identityChangedBeforeKill
    case unknown(String)

    public init(wireValue: String) {
        switch wireValue {
        case "signaled_term": self = .signaledTerm
        case "signaled_kill": self = .signaledKill
        case "already_exited": self = .alreadyExited
        case "permission_denied": self = .permissionDenied
        case "skipped_after_abort": self = .skippedAfterAbort
        case "socket_closed_before_kill": self = .socketClosedBeforeKill
        case "unknown_before_kill": self = .unknownBeforeKill
        case "identity_changed_before_kill": self = .identityChangedBeforeKill
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .signaledTerm: return "signaled_term"
        case .signaledKill: return "signaled_kill"
        case .alreadyExited: return "already_exited"
        case .permissionDenied: return "permission_denied"
        case .skippedAfterAbort: return "skipped_after_abort"
        case .socketClosedBeforeKill: return "socket_closed_before_kill"
        case .unknownBeforeKill: return "unknown_before_kill"
        case .identityChangedBeforeKill: return "identity_changed_before_kill"
        case .unknown(let raw): return raw
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.init(wireValue: try container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public struct OwnerKillOutcomeDto: Sendable, Codable, Equatable, Identifiable {
    public let pid: UInt32
    public let startAbstime: UInt64
    public let exeBasename: String
    public let result: OwnerSignalResultDto

    public var id: String { "\(pid):\(startAbstime)" }

    public enum CodingKeys: String, CodingKey {
        case pid
        case startAbstime = "start_abstime"
        case exeBasename = "exe_basename"
        case result
    }

    public init(
        pid: UInt32,
        startAbstime: UInt64,
        exeBasename: String,
        result: OwnerSignalResultDto
    ) {
        self.pid = pid
        self.startAbstime = startAbstime
        self.exeBasename = exeBasename
        self.result = result
    }
}

public enum KillPortOutcomeDto: RawRepresentable, Sendable, Codable, Equatable, Hashable {
    case freedObserved
    case stillListeningSameOwner
    case inheritedSocketOwner
    case partiallyFreed
    case newOwnerListening
    case unverifiedPartial
    case unknown(String)

    public init(wireValue: String) {
        switch wireValue {
        case "freed_observed": self = .freedObserved
        case "still_listening_same_owner": self = .stillListeningSameOwner
        case "inherited_socket_owner": self = .inheritedSocketOwner
        case "partially_freed": self = .partiallyFreed
        case "new_owner_listening": self = .newOwnerListening
        case "unverified_partial": self = .unverifiedPartial
        default: self = .unknown(wireValue)
        }
    }

    public init?(rawValue: String) {
        self.init(wireValue: rawValue)
    }

    public var rawValue: String {
        switch self {
        case .freedObserved: return "freed_observed"
        case .stillListeningSameOwner: return "still_listening_same_owner"
        case .inheritedSocketOwner: return "inherited_socket_owner"
        case .partiallyFreed: return "partially_freed"
        case .newOwnerListening: return "new_owner_listening"
        case .unverifiedPartial: return "unverified_partial"
        case .unknown(let raw): return raw
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.init(wireValue: try container.decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

public struct KillPortResponse: Sendable, Codable, Equatable {
    public let port: UInt16
    public let outcome: KillPortOutcomeDto
    public let verificationScope: String
    public let verificationCompleteness: VerificationCompletenessDto
    public let partialReasons: [PartialScanReasonDto]
    public let otherUidPidsSkipped: Int
    public let respawnSuspected: Bool
    public let perOwnerResults: [OwnerKillOutcomeDto]
    public let targetRssMb: UInt64
    public let remainingSockets: [DevPortSocketDto]
    public let persistenceWarning: String?
    public let auditWarning: String?

    public enum CodingKeys: String, CodingKey {
        case port
        case outcome
        case verificationScope = "verification_scope"
        case verificationCompleteness = "verification_completeness"
        case partialReasons = "partial_reasons"
        case otherUidPidsSkipped = "other_uid_pids_skipped"
        case respawnSuspected = "respawn_suspected"
        case perOwnerResults = "per_owner_results"
        case targetRssMb = "target_rss_mb"
        case remainingSockets = "remaining_sockets"
        case persistenceWarning = "persistence_warning"
        case auditWarning = "audit_warning"
    }

    public init(
        port: UInt16,
        outcome: KillPortOutcomeDto,
        verificationScope: String = "same_uid_processes",
        verificationCompleteness: VerificationCompletenessDto,
        partialReasons: [PartialScanReasonDto] = [],
        otherUidPidsSkipped: Int = 0,
        respawnSuspected: Bool = false,
        perOwnerResults: [OwnerKillOutcomeDto] = [],
        targetRssMb: UInt64,
        remainingSockets: [DevPortSocketDto] = [],
        persistenceWarning: String? = nil,
        auditWarning: String? = nil
    ) {
        self.port = port
        self.outcome = outcome
        self.verificationScope = verificationScope
        self.verificationCompleteness = verificationCompleteness
        self.partialReasons = partialReasons
        self.otherUidPidsSkipped = otherUidPidsSkipped
        self.respawnSuspected = respawnSuspected
        self.perOwnerResults = perOwnerResults
        self.targetRssMb = targetRssMb
        self.remainingSockets = remainingSockets
        self.persistenceWarning = persistenceWarning
        self.auditWarning = auditWarning
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        port = try c.decode(UInt16.self, forKey: .port)
        outcome = try c.decode(KillPortOutcomeDto.self, forKey: .outcome)
        verificationScope = try c.decode(String.self, forKey: .verificationScope)
        verificationCompleteness = try c.decode(VerificationCompletenessDto.self, forKey: .verificationCompleteness)
        partialReasons = try c.decodeIfPresent([PartialScanReasonDto].self, forKey: .partialReasons) ?? []
        otherUidPidsSkipped = try c.decode(Int.self, forKey: .otherUidPidsSkipped)
        respawnSuspected = try c.decode(Bool.self, forKey: .respawnSuspected)
        perOwnerResults = try c.decodeIfPresent([OwnerKillOutcomeDto].self, forKey: .perOwnerResults) ?? []
        targetRssMb = try c.decode(UInt64.self, forKey: .targetRssMb)
        remainingSockets = try c.decodeIfPresent([DevPortSocketDto].self, forKey: .remainingSockets) ?? []
        persistenceWarning = try c.decodeIfPresent(String.self, forKey: .persistenceWarning)
        auditWarning = try c.decodeIfPresent(String.self, forKey: .auditWarning)
    }
}

public enum PrepareKillPortResponse: Sendable, Codable, Equatable {
    case replayed(response: KillPortResponse)
    case replayedError(error: ApiError)
    case notFoundProceed
    case preview(plan: KillPortPlanDto)
    case prepared(plan: KillPortPlanDto)
    case unknown(String)

    private enum CodingKeys: String, CodingKey {
        case kind
        case response
        case error
        case plan
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .kind)
        switch kind {
        case "replayed":
            self = .replayed(response: try c.decode(KillPortResponse.self, forKey: .response))
        case "replayed_error":
            self = .replayedError(error: try c.decode(ApiError.self, forKey: .error))
        case "not_found_proceed":
            self = .notFoundProceed
        case "preview":
            self = .preview(plan: try c.decode(KillPortPlanDto.self, forKey: .plan))
        case "prepared":
            self = .prepared(plan: try c.decode(KillPortPlanDto.self, forKey: .plan))
        default:
            self = .unknown(kind)
        }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .replayed(let response):
            try c.encode("replayed", forKey: .kind)
            try c.encode(response, forKey: .response)
        case .replayedError(let error):
            try c.encode("replayed_error", forKey: .kind)
            try c.encode(error, forKey: .error)
        case .notFoundProceed:
            try c.encode("not_found_proceed", forKey: .kind)
        case .preview(let plan):
            try c.encode("preview", forKey: .kind)
            try c.encode(plan, forKey: .plan)
        case .prepared(let plan):
            try c.encode("prepared", forKey: .kind)
            try c.encode(plan, forKey: .plan)
        case .unknown(let raw):
            try c.encode(raw, forKey: .kind)
        }
    }
}

// MARK: - IPC v2.5 — Tool Governance, Token Tax, Drift Guard, Activity & Remote Probes

public struct ToolPolicyEntryDto: Sendable, Codable, Equatable {
    public let toolName: String
    public let enabled: Bool

    public enum CodingKeys: String, CodingKey {
        case toolName = "tool_name"
        case enabled
    }

    public init(toolName: String, enabled: Bool) {
        self.toolName = toolName
        self.enabled = enabled
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        toolName = try c.decode(String.self, forKey: .toolName)
        enabled = try c.decode(Bool.self, forKey: .enabled)
    }
}

public struct ServerToolInfoDto: Sendable, Codable, Equatable, Identifiable {
    public let name: String
    public let description: String
    public let estimatedTokens: UInt32
    public let enabled: Bool
    public let pinStatus: String
    public let riskFlags: [String]
    public let calls24h: UInt32
    public let lastCalledUnixMs: UInt64?

    public var id: String { name }

    public enum CodingKeys: String, CodingKey {
        case name
        case description
        case estimatedTokens = "estimated_tokens"
        case enabled
        case pinStatus = "pin_status"
        case riskFlags = "risk_flags"
        case calls24h = "calls_24h"
        case lastCalledUnixMs = "last_called_unix_ms"
    }

    public init(
        name: String = "",
        description: String = "",
        estimatedTokens: UInt32 = 0,
        enabled: Bool = true,
        pinStatus: String = "clean",
        riskFlags: [String] = [],
        calls24h: UInt32 = 0,
        lastCalledUnixMs: UInt64? = nil
    ) {
        self.name = name
        self.description = description
        self.estimatedTokens = estimatedTokens
        self.enabled = enabled
        self.pinStatus = pinStatus
        self.riskFlags = riskFlags
        self.calls24h = calls24h
        self.lastCalledUnixMs = lastCalledUnixMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        description = try c.decodeIfPresent(String.self, forKey: .description) ?? ""
        estimatedTokens = try c.decodeIfPresent(UInt32.self, forKey: .estimatedTokens) ?? 0
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        pinStatus = try c.decodeIfPresent(String.self, forKey: .pinStatus) ?? ""
        riskFlags = try c.decodeIfPresent([String].self, forKey: .riskFlags) ?? []
        calls24h = try c.decodeIfPresent(UInt32.self, forKey: .calls24h) ?? 0
        lastCalledUnixMs = try c.decodeIfPresent(UInt64.self, forKey: .lastCalledUnixMs)
    }
}

public struct ServerToolsResponseDto: Sendable, Codable, Equatable {
    public let serverId: String
    public let mode: String
    public let strictBlock: Bool
    public let driftState: String
    public let rawTokens: UInt32
    public let enabledTokens: UInt32
    public let savedTokens: UInt32
    public let tokenGrade: String
    public let tools: [ServerToolInfoDto]
    public let brokerApplied: Bool?

    public enum CodingKeys: String, CodingKey {
        case serverId = "server_id"
        case mode
        case strictBlock = "strict_block"
        case driftState = "drift_state"
        case rawTokens = "raw_tokens"
        case enabledTokens = "enabled_tokens"
        case savedTokens = "saved_tokens"
        case tokenGrade = "token_grade"
        case tools
        case brokerApplied = "broker_applied"
    }

    public init(
        serverId: String = "",
        mode: String = "denylist",
        strictBlock: Bool = false,
        driftState: String = "clean",
        rawTokens: UInt32 = 0,
        enabledTokens: UInt32 = 0,
        savedTokens: UInt32 = 0,
        tokenGrade: String = "A",
        tools: [ServerToolInfoDto] = [],
        brokerApplied: Bool? = nil
    ) {
        self.serverId = serverId
        self.mode = mode
        self.strictBlock = strictBlock
        self.driftState = driftState
        self.rawTokens = rawTokens
        self.enabledTokens = enabledTokens
        self.savedTokens = savedTokens
        self.tokenGrade = tokenGrade
        self.tools = tools
        self.brokerApplied = brokerApplied
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        serverId = try c.decodeIfPresent(String.self, forKey: .serverId) ?? ""
        mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? "denylist"
        strictBlock = try c.decodeIfPresent(Bool.self, forKey: .strictBlock) ?? false
        driftState = try c.decodeIfPresent(String.self, forKey: .driftState) ?? "clean"
        rawTokens = try c.decodeIfPresent(UInt32.self, forKey: .rawTokens) ?? 0
        enabledTokens = try c.decodeIfPresent(UInt32.self, forKey: .enabledTokens) ?? 0
        savedTokens = try c.decodeIfPresent(UInt32.self, forKey: .savedTokens) ?? 0
        tokenGrade = try c.decodeIfPresent(String.self, forKey: .tokenGrade) ?? ""
        tools = try c.decodeIfPresent([ServerToolInfoDto].self, forKey: .tools) ?? []
        brokerApplied = try c.decodeIfPresent(Bool.self, forKey: .brokerApplied)
    }
}

public struct ClientTokenTaxDto: Sendable, Codable, Equatable, Identifiable {
    public let client: String
    public let enabledServers: UInt32
    public let totalTools: UInt32
    public let disabledTools: UInt32
    public let estimatedTokens: UInt32
    public let savedTokens: UInt32
    public let grade: String

    public var id: String { client }

    public enum CodingKeys: String, CodingKey {
        case client
        case enabledServers = "enabled_servers"
        case totalTools = "total_tools"
        case disabledTools = "disabled_tools"
        case estimatedTokens = "estimated_tokens"
        case savedTokens = "saved_tokens"
        case grade
    }

    public init(
        client: String = "",
        enabledServers: UInt32 = 0,
        totalTools: UInt32 = 0,
        disabledTools: UInt32 = 0,
        estimatedTokens: UInt32 = 0,
        savedTokens: UInt32 = 0,
        grade: String = "A"
    ) {
        self.client = client
        self.enabledServers = enabledServers
        self.totalTools = totalTools
        self.disabledTools = disabledTools
        self.estimatedTokens = estimatedTokens
        self.savedTokens = savedTokens
        self.grade = grade
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        client = try c.decodeIfPresent(String.self, forKey: .client) ?? ""
        enabledServers = try c.decodeIfPresent(UInt32.self, forKey: .enabledServers) ?? 0
        totalTools = try c.decodeIfPresent(UInt32.self, forKey: .totalTools) ?? 0
        disabledTools = try c.decodeIfPresent(UInt32.self, forKey: .disabledTools) ?? 0
        estimatedTokens = try c.decodeIfPresent(UInt32.self, forKey: .estimatedTokens) ?? 0
        savedTokens = try c.decodeIfPresent(UInt32.self, forKey: .savedTokens) ?? 0
        grade = try c.decodeIfPresent(String.self, forKey: .grade) ?? ""
    }
}

public struct ToolDriftDetailDto: Sendable, Codable, Equatable {
    public let serverId: String
    public let prevSha256: String
    public let observedSha256: String
    public let addedTools: [String]
    public let modifiedTools: [String]
    public let removedTools: [String]
    public let riskFlags: [String]
    public let strictBlock: Bool

    public enum CodingKeys: String, CodingKey {
        case serverId = "server_id"
        case prevSha256 = "prev_sha256"
        case observedSha256 = "observed_sha256"
        case addedTools = "added_tools"
        case modifiedTools = "modified_tools"
        case removedTools = "removed_tools"
        case riskFlags = "risk_flags"
        case strictBlock = "strict_block"
    }

    public init(
        serverId: String = "",
        prevSha256: String = "",
        observedSha256: String = "",
        addedTools: [String] = [],
        modifiedTools: [String] = [],
        removedTools: [String] = [],
        riskFlags: [String] = [],
        strictBlock: Bool = false
    ) {
        self.serverId = serverId
        self.prevSha256 = prevSha256
        self.observedSha256 = observedSha256
        self.addedTools = addedTools
        self.modifiedTools = modifiedTools
        self.removedTools = removedTools
        self.riskFlags = riskFlags
        self.strictBlock = strictBlock
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        serverId = try c.decodeIfPresent(String.self, forKey: .serverId) ?? ""
        prevSha256 = try c.decodeIfPresent(String.self, forKey: .prevSha256) ?? ""
        observedSha256 = try c.decodeIfPresent(String.self, forKey: .observedSha256) ?? ""
        addedTools = try c.decodeIfPresent([String].self, forKey: .addedTools) ?? []
        modifiedTools = try c.decodeIfPresent([String].self, forKey: .modifiedTools) ?? []
        removedTools = try c.decodeIfPresent([String].self, forKey: .removedTools) ?? []
        riskFlags = try c.decodeIfPresent([String].self, forKey: .riskFlags) ?? []
        strictBlock = try c.decodeIfPresent(Bool.self, forKey: .strictBlock) ?? false
    }
}

public struct ToolCallMetaDto: Sendable, Codable, Equatable, Identifiable {
    public let tsUnixMs: UInt64
    public let client: String
    public let serverId: String
    public let toolName: String
    public let durationMs: UInt32
    public let outcome: String

    public var id: String { "\(tsUnixMs):\(client):\(serverId):\(toolName):\(outcome)" }

    public enum CodingKeys: String, CodingKey {
        case tsUnixMs = "ts_unix_ms"
        case client
        case serverId = "server_id"
        case toolName = "tool_name"
        case durationMs = "duration_ms"
        case outcome
    }

    public init(
        tsUnixMs: UInt64 = 0,
        client: String = "",
        serverId: String = "",
        toolName: String = "",
        durationMs: UInt32 = 0,
        outcome: String = "ok"
    ) {
        self.tsUnixMs = tsUnixMs
        self.client = client
        self.serverId = serverId
        self.toolName = toolName
        self.durationMs = durationMs
        self.outcome = outcome
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        tsUnixMs = try c.decodeIfPresent(UInt64.self, forKey: .tsUnixMs) ?? 0
        client = try c.decodeIfPresent(String.self, forKey: .client) ?? ""
        serverId = try c.decodeIfPresent(String.self, forKey: .serverId) ?? ""
        toolName = try c.decodeIfPresent(String.self, forKey: .toolName) ?? ""
        durationMs = try c.decodeIfPresent(UInt32.self, forKey: .durationMs) ?? 0
        outcome = try c.decodeIfPresent(String.self, forKey: .outcome) ?? ""
    }
}

public struct ServerCallSummaryDto: Sendable, Codable, Equatable, Identifiable {
    public let serverId: String
    public let calls24h: UInt32
    public let errorCalls24h: UInt32
    public let blockedCalls24h: UInt32
    public let lastCallUnixMs: UInt64?
    public let avgDurationMs: UInt32

    public var id: String { serverId }

    public enum CodingKeys: String, CodingKey {
        case serverId = "server_id"
        case calls24h = "calls_24h"
        case errorCalls24h = "error_calls_24h"
        case blockedCalls24h = "blocked_calls_24h"
        case lastCallUnixMs = "last_call_unix_ms"
        case avgDurationMs = "avg_duration_ms"
    }

    public init(
        serverId: String = "",
        calls24h: UInt32 = 0,
        errorCalls24h: UInt32 = 0,
        blockedCalls24h: UInt32 = 0,
        lastCallUnixMs: UInt64? = nil,
        avgDurationMs: UInt32 = 0
    ) {
        self.serverId = serverId
        self.calls24h = calls24h
        self.errorCalls24h = errorCalls24h
        self.blockedCalls24h = blockedCalls24h
        self.lastCallUnixMs = lastCallUnixMs
        self.avgDurationMs = avgDurationMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        serverId = try c.decodeIfPresent(String.self, forKey: .serverId) ?? ""
        calls24h = try c.decodeIfPresent(UInt32.self, forKey: .calls24h) ?? 0
        errorCalls24h = try c.decodeIfPresent(UInt32.self, forKey: .errorCalls24h) ?? 0
        blockedCalls24h = try c.decodeIfPresent(UInt32.self, forKey: .blockedCalls24h) ?? 0
        lastCallUnixMs = try c.decodeIfPresent(UInt64.self, forKey: .lastCallUnixMs)
        avgDurationMs = try c.decodeIfPresent(UInt32.self, forKey: .avgDurationMs) ?? 0
    }
}

public struct ToolCallStatsResponseDto: Sendable, Codable, Equatable {
    public let totalCalls24h: UInt32
    public let byServer: [ServerCallSummaryDto]
    public let recent: [ToolCallMetaDto]

    public enum CodingKeys: String, CodingKey {
        case totalCalls24h = "total_calls_24h"
        case byServer = "by_server"
        case recent
    }

    public init(
        totalCalls24h: UInt32 = 0,
        byServer: [ServerCallSummaryDto] = [],
        recent: [ToolCallMetaDto] = []
    ) {
        self.totalCalls24h = totalCalls24h
        self.byServer = byServer
        self.recent = recent
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        totalCalls24h = try c.decodeIfPresent(UInt32.self, forKey: .totalCalls24h) ?? 0
        byServer = try c.decodeIfPresent([ServerCallSummaryDto].self, forKey: .byServer) ?? []
        recent = try c.decodeIfPresent([ToolCallMetaDto].self, forKey: .recent) ?? []
    }
}

public struct RemoteProbeResultDto: Sendable, Codable, Equatable {
    public let client: String
    public let serverName: String
    public let urlDisplay: String
    public let reachable: Bool
    public let statusCode: UInt16?
    public let latencyMs: UInt32
    public let detectedTransport: String
    public let deprecatedSse: Bool
    public let oauthRequired: Bool
    public let authorizationServers: [String]
    public let scopesSupported: [String]
    public let error: String?

    public enum CodingKeys: String, CodingKey {
        case client
        case serverName = "server_name"
        case urlDisplay = "url_display"
        case reachable
        case statusCode = "status_code"
        case latencyMs = "latency_ms"
        case detectedTransport = "detected_transport"
        case deprecatedSse = "deprecated_sse"
        case oauthRequired = "oauth_required"
        case authorizationServers = "authorization_servers"
        case scopesSupported = "scopes_supported"
        case error
    }

    public init(
        client: String = "",
        serverName: String = "",
        urlDisplay: String = "",
        reachable: Bool = false,
        statusCode: UInt16? = nil,
        latencyMs: UInt32 = 0,
        detectedTransport: String = "",
        deprecatedSse: Bool = false,
        oauthRequired: Bool = false,
        authorizationServers: [String] = [],
        scopesSupported: [String] = [],
        error: String? = nil
    ) {
        self.client = client
        self.serverName = serverName
        self.urlDisplay = urlDisplay
        self.reachable = reachable
        self.statusCode = statusCode
        self.latencyMs = latencyMs
        self.detectedTransport = detectedTransport
        self.deprecatedSse = deprecatedSse
        self.oauthRequired = oauthRequired
        self.authorizationServers = authorizationServers
        self.scopesSupported = scopesSupported
        self.error = error
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        client = try c.decodeIfPresent(String.self, forKey: .client) ?? ""
        serverName = try c.decodeIfPresent(String.self, forKey: .serverName) ?? ""
        urlDisplay = try c.decodeIfPresent(String.self, forKey: .urlDisplay) ?? ""
        reachable = try c.decodeIfPresent(Bool.self, forKey: .reachable) ?? false
        statusCode = try c.decodeIfPresent(UInt16.self, forKey: .statusCode)
        latencyMs = try c.decodeIfPresent(UInt32.self, forKey: .latencyMs) ?? 0
        detectedTransport = try c.decodeIfPresent(String.self, forKey: .detectedTransport) ?? ""
        deprecatedSse = try c.decodeIfPresent(Bool.self, forKey: .deprecatedSse) ?? false
        oauthRequired = try c.decodeIfPresent(Bool.self, forKey: .oauthRequired) ?? false
        authorizationServers = try c.decodeIfPresent([String].self, forKey: .authorizationServers) ?? []
        scopesSupported = try c.decodeIfPresent([String].self, forKey: .scopesSupported) ?? []
        error = try c.decodeIfPresent(String.self, forKey: .error)
    }
}
