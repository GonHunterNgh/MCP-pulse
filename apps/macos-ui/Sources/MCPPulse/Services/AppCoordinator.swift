import AppKit
import Foundation
import Observation

// MARK: - Bounded RingBuffer (zero unbounded memory growth)

public struct RingBuffer<Element: Sendable>: Sendable {
    public let capacity: Int
    private var storage: [Element] = []

    public init(capacity: Int = 120) {
        precondition(capacity > 0, "RingBuffer capacity must be > 0")
        self.capacity = capacity
        self.storage.reserveCapacity(capacity)
    }

    public var count: Int { storage.count }
    public var isEmpty: Bool { storage.isEmpty }
    public var elements: [Element] { storage }

    public mutating func append(_ element: Element) {
        if storage.count == capacity {
            storage.removeFirst()
        }
        storage.append(element)
    }

    public mutating func removeAll() {
        storage.removeAll(keepingCapacity: true)
    }
}

public struct RamSample: Sendable, Identifiable, Equatable {
    public let id: UInt64
    public let timestamp: Date
    public let usedGb: Double
    public let usedPercent: Double
    public let pressure: MemoryPressureDto

    public init(
        seq: UInt64,
        timestamp: Date,
        usedGb: Double,
        usedPercent: Double,
        pressure: MemoryPressureDto
    ) {
        self.id = seq
        self.timestamp = timestamp
        self.usedGb = usedGb
        self.usedPercent = usedPercent
        self.pressure = pressure
    }
}

// MARK: - Deterministic Intent Idempotency Tracker

public struct IntentIdempotencyTracker: Sendable {
    private var activeKeys: [String: String] = [:]

    public init() {}

    /// Returns the existing UUID string for an unsettled user action, or creates one.
    public mutating func key(forAction actionId: String) -> String {
        if let existing = activeKeys[actionId] {
            return existing
        }
        let created = UUID().uuidString.lowercased()
        activeKeys[actionId] = created
        return created
    }

    /// Returns an existing unsettled key without creating a new one (for diagnostics/tests).
    public func existingKey(forAction actionId: String) -> String? {
        activeKeys[actionId]
    }

    /// Clears the intent key once the action has settled (completed or cancelled).
    public mutating func settle(actionId: String) {
        activeKeys.removeValue(forKey: actionId)
    }

    /// Evicts cached intent keys when a daemon returns a terminal non-retryable error (`F-14`).
    @discardableResult
    public mutating func settleIfTerminal(actionId: String, error: Error) -> Bool {
        guard Self.isTerminalError(error) else {
            return false
        }
        activeKeys.removeValue(forKey: actionId)
        return true
    }

    public static func isTerminalError(_ error: Error) -> Bool {
        guard let apiError = error as? ApiError else {
            return false
        }
        switch apiError.code {
        case .errCasMismatch,
             .errConfigConflict,
             .errConfigParse,
             .errPlanMismatch,
             .errKillSwitchActive,
             .errForbiddenProtectedTarget,
             .errUnsupportedCommand,
             .errUnsupportedVersion,
             .errUnsupportedWrap,
             .errAlreadyWrapped,
             .errNotWrapped,
             .errBinaryChanged,
             .errConfigDrift,
             .errStubClientMismatch,
             .errPidReused,
             .errNotFound,
             .errNonceExpired,
             .errMissingIdempotencyKey,
             .errNeedsManualReview,
             .errFrameTooLarge,
             .errInvalidJson,
             .errInvalidArgument,
             .errIdempotencyConflict,
             .errPortSnapshotStale,
             .errPortOwnerChanged,
             .errPortMultiOwner,
             .errPortProtected,
             .errPortNotFound,
             .errPortPartialScan,
             .errToolDisabled,
             .errToolDriftBlocked,
             .errKeychainUnavailable,
             .errKeychainLocked,
             .errRemoteProbeFailed:
            return true
        case .errInternal,
             .errBusy,
             .errTxInProgress,
             .errKillInProgress,
             .errDaemonDown,
             .errNotInstalled,
             .errProtocolOrder,
             .errChallengeExpired,
             .errBrokerUnavailable,
             .errBrokerBudgetExceeded,
             .errStreamTimeout,
             .errTxTimeout,
             .errIdempotencyReconcileRequired,
             .errTxReconcileRequired,
             .errPortRateLimited,
             .errPortBusyRetryable,
             .unknown:
            return false
        }
    }
}

// MARK: - Lazy Dashboard ViewModel (allocated only while Dashboard window is open)

public enum McpGroupingMode: String, CaseIterable, Identifiable, Sendable {
    case byRealHost = "Theo Host thật"
    case byDuplicateGroup = "Theo nhóm trùng (2 tầng)"
    case all = "Tất cả"

    public var id: String { rawValue }
}

public enum DashboardTab: String, CaseIterable, Identifiable, Sendable {
    case mcp = "MCP & AI"
    case apps = "Ứng dụng"
    case profiles = "Profiles & Tự động"
    case audit = "Nhật ký"
    case ports = "Cổng Dev"

    public var id: String { rawValue }

    public var supportsSearchFocus: Bool {
        switch self {
        case .mcp, .apps, .ports:
            return true
        case .profiles, .audit:
            return false
        }
    }
}

public enum MenuBarDisplayStyle: String, CaseIterable, Identifiable, Sendable {
    case full
    case compact
    case iconOnly

    public static let userDefaultsKey = "mcp_pulse.menu_bar_display_style"

    public var id: String { rawValue }

    public static func resolveInitial(defaults: UserDefaults = .standard) -> MenuBarDisplayStyle {
        if let raw = defaults.string(forKey: userDefaultsKey),
           let parsed = MenuBarDisplayStyle(rawValue: raw)
        {
            return parsed
        }
        return .full
    }
}

public enum HelperInstallUIState: Sendable, Equatable {
    case idle
    case installing
    case uninstalling
    case translocated(bundlePath: String)
    case alreadyInProgress
    case confirmDowngrade(installed: String, bundled: String)
    case blockedByGatekeeper(command: String)
    case error(String)
}

public struct KillModalState: Sendable, Identifiable {
    public let id = UUID()
    public let title: String
    public let pid: UInt32
    public let startAbstime: UInt64
    public let isProtected: Bool
    public let targetPids: [UInt32]
    public let estimatedFreeMb: UInt64?
    public let expectedConfirmationPhrase: String
    public var force: Bool
    public var confirmNonce: UiConfirmNonceDto?
    public var nonceExpired: Bool
    public var typedConfirmation: String = ""
    public var isSubmitting: Bool = false
    public var errorMessage: String?

    public init(
        title: String,
        pid: UInt32,
        startAbstime: UInt64,
        isProtected: Bool,
        targetPids: [UInt32],
        estimatedFreeMb: UInt64?,
        expectedConfirmationPhrase: String = "CONFIRM",
        force: Bool,
        confirmNonce: UiConfirmNonceDto?,
        nonceExpired: Bool,
        typedConfirmation: String = "",
        isSubmitting: Bool = false,
        errorMessage: String? = nil
    ) {
        self.title = title
        self.pid = pid
        self.startAbstime = startAbstime
        self.isProtected = isProtected
        self.targetPids = targetPids
        self.estimatedFreeMb = estimatedFreeMb
        self.expectedConfirmationPhrase = expectedConfirmationPhrase
        self.force = force
        self.confirmNonce = confirmNonce
        self.nonceExpired = nonceExpired
        self.typedConfirmation = typedConfirmation
        self.isSubmitting = isSubmitting
        self.errorMessage = errorMessage
    }
}

public struct UncertainPortKillSubmission: Sendable, Equatable {
    public let idempotencyKey: String
    public let port: UInt16
    public let targetOwners: [PortOwnerRef]
    public let immediateKill: Bool

    public init(
        idempotencyKey: String,
        port: UInt16,
        targetOwners: [PortOwnerRef],
        immediateKill: Bool
    ) {
        self.idempotencyKey = idempotencyKey
        self.port = port
        self.targetOwners = targetOwners
        self.immediateKill = immediateKill
    }
}

public struct PortKillModalState: Sendable, Identifiable, Equatable {
    public let id = UUID()
    public var snapshotId: String
    public let port: UInt16
    public let targetOwners: [PortOwnerRef]
    public var immediateKill: Bool
    public var plan: KillPortPlanDto
    public var idempotencyKey: String
    public var typedConfirmation: String = ""
    public var isPreparing: Bool = false
    public var isSubmitting: Bool = false
    public var requiresReReview: Bool = false
    public var errorMessage: String? = nil
    public var retryableErrorCode: ErrorCode? = nil
    public var uncertainSubmission: UncertainPortKillSubmission? = nil

    public init(
        snapshotId: String,
        port: UInt16,
        targetOwners: [PortOwnerRef],
        immediateKill: Bool,
        plan: KillPortPlanDto,
        idempotencyKey: String,
        typedConfirmation: String = "",
        isPreparing: Bool = false,
        isSubmitting: Bool = false,
        requiresReReview: Bool = false,
        errorMessage: String? = nil,
        retryableErrorCode: ErrorCode? = nil,
        uncertainSubmission: UncertainPortKillSubmission? = nil
    ) {
        self.snapshotId = snapshotId
        self.port = port
        self.targetOwners = targetOwners
        self.immediateKill = immediateKill
        self.plan = plan
        self.idempotencyKey = idempotencyKey
        self.typedConfirmation = typedConfirmation
        self.isPreparing = isPreparing
        self.isSubmitting = isSubmitting
        self.requiresReReview = requiresReReview
        self.errorMessage = errorMessage
        self.retryableErrorCode = retryableErrorCode
        self.uncertainSubmission = uncertainSubmission
    }

    public var isHardBlocked: Bool {
        plan.aggregateProtection == .absoluteHardDeny
            || plan.aggregateProtection.isUnknown
            || plan.protectionCompleteness == .identityOrRegistryUnknown
            || plan.protectionCompleteness.isUnknown
            || plan.verifiedOwners.contains {
                $0.protection == .absoluteHardDeny
                    || $0.protection.isUnknown
                    || $0.protectionCompleteness == .identityOrRegistryUnknown
                    || $0.protectionCompleteness.isUnknown
            }
    }

    public var requiresTypedConfirmation: Bool {
        plan.aggregateProtection == .protectedOverrideableByUi
            || plan.protectionCompleteness == .collateralUnknown
    }

    public var needsRePrepareForImmediateKillChange: Bool {
        immediateKill != plan.immediateKill
    }

    public func isExpired(at now: Date = Date()) -> Bool {
        guard let expiresAtUnixMs = plan.expiresAtUnixMs else { return false }
        let nowMs = UInt64(max(0, now.timeIntervalSince1970 * 1000.0))
        return nowMs >= expiresAtUnixMs
    }

    public func remainingSeconds(at now: Date = Date()) -> Int? {
        guard let expiresAtUnixMs = plan.expiresAtUnixMs else { return nil }
        let nowMs = Int64(max(0, now.timeIntervalSince1970 * 1000.0))
        let deltaMs = Int64(expiresAtUnixMs) - nowMs
        if deltaMs <= 0 { return 0 }
        return Int((deltaMs + 999) / 1000)
    }

    public func canConfirm(at now: Date = Date(), expectedPhrase: String) -> Bool {
        guard !isPreparing, !isSubmitting, !requiresReReview else { return false }
        guard !isHardBlocked else { return false }
        guard !needsRePrepareForImmediateKillChange else { return false }
        guard !isExpired(at: now) else { return false }
        guard let planId = plan.planId, !planId.isEmpty else { return false }

        if requiresTypedConfirmation {
            guard let nonce = plan.confirmNonce, !nonce.isEmpty else { return false }
            let trimmed = typedConfirmation.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed == expectedPhrase
        }
        return true
    }

    public static func isTransientRetryable(_ error: Error) -> Bool {
        if let apiErr = error as? ApiError {
            return apiErr.code == .errPortBusyRetryable || apiErr.code == .errTxInProgress
        }
        if let sockErr = error as? SocketClientError {
            switch sockErr {
            case .notConnected, .connectionFailed:
                return true
            default:
                return false
            }
        }
        if let frameErr = error as? FrameError {
            if case .unexpectedEOF = frameErr {
                return true
            }
        }
        return false
    }

    public static func isUncertainSubmissionError(_ error: Error) -> Bool {
        if let sockErr = error as? SocketClientError, case .missingIdempotencyKey = sockErr {
            return false
        }
        return !IntentIdempotencyTracker.isTerminalError(error)
    }

    public mutating func applyKillError(
        _ error: Error,
        friendlyMessage: String,
        submitted: UncertainPortKillSubmission? = nil
    ) {
        isSubmitting = false
        errorMessage = friendlyMessage
        if Self.isUncertainSubmissionError(error) {
            if let submitted {
                uncertainSubmission = submitted
            }
        } else {
            uncertainSubmission = nil
        }
        if Self.isTransientRetryable(error) {
            retryableErrorCode = (error as? ApiError)?.code
            // Retain exact same idempotencyKey and frozen plan for safe retry.
        } else {
            retryableErrorCode = nil
            requiresReReview = true
        }
    }

    public mutating func applyReReviewedPlan(
        _ newPlan: KillPortPlanDto,
        snapshotId: String,
        newIdempotencyKey: String
    ) {
        self.snapshotId = snapshotId
        self.plan = newPlan
        self.immediateKill = newPlan.immediateKill
        self.idempotencyKey = newIdempotencyKey
        self.typedConfirmation = ""
        self.isPreparing = false
        self.isSubmitting = false
        self.requiresReReview = false
        self.errorMessage = nil
        self.retryableErrorCode = nil
        self.uncertainSubmission = nil
    }
}

@Observable
@MainActor
public final class DashboardViewModel {
    public static let groupingModeDefaultsKey = "mcp_pulse.tab1.grouping_mode"
    public static let statusFilterDefaultsKey = "mcp_pulse.tab1.status_filter"
    public static let clientFilterDefaultsKey = "mcp_pulse.tab1.client_filter"

    private let userDefaults: UserDefaults?

    public var selectedTab: DashboardTab = .mcp
    public var mcpGroupingMode: McpGroupingMode {
        didSet {
            userDefaults?.set(mcpGroupingMode.rawValue, forKey: Self.groupingModeDefaultsKey)
        }
    }
    public var mcpStatusFilter: McpStatusFilter? {
        didSet {
            if let value = mcpStatusFilter {
                userDefaults?.set(value.rawValue, forKey: Self.statusFilterDefaultsKey)
            } else {
                userDefaults?.removeObject(forKey: Self.statusFilterDefaultsKey)
            }
        }
    }
    public var mcpClientFilter: String? {
        didSet {
            if let client = mcpClientFilter, !client.isEmpty {
                userDefaults?.set(client, forKey: Self.clientFilterDefaultsKey)
            } else {
                userDefaults?.removeObject(forKey: Self.clientFilterDefaultsKey)
            }
        }
    }
    public var mcpSearchText: String = ""
    public var appSearchText: String = ""
    public var showSystemProcesses: Bool = false
    public var portsSearchText: String = ""
    public var portsShowAll: Bool = false
    public var devPortsSnapshot: ListDevPortsResponse?
    public var isLoadingDevPorts: Bool = false
    public var devPortsError: String?
    public var auditRecords: [AuditRecordDto] = []
    public var isLoadingAudit: Bool = false
    public var killModal: KillModalState?
    public var portKillModal: PortKillModalState?
    public var lastPortKillOutcome: KillPortResponse?
    public var activeJobs: [UUID: KillJobResult] = [:]
    public var searchFocusNonce: UInt64 = 0
    public var saveSettingsNonce: UInt64 = 0
    public var reviewQueueScrollNonce: UInt64 = 0
    public private(set) var lastConsumedReviewQueueScrollNonce: UInt64 = 0
    public var remoteProbeResults: [String: RemoteProbeResultDto] = [:]
    public var activeProbeTokens: [String: UUID] = [:]

    public var probingRemoteKeys: Set<String> {
        Set(activeProbeTokens.keys)
    }

    public func probeResult(for entry: McpEntryDto) -> RemoteProbeResultDto? {
        guard entry.isRemote, !entry.projectScoped else { return nil }
        return remoteProbeResults[AppCoordinator.remoteProbeKey(for: entry)]
    }

    public func isProbingRemote(for entry: McpEntryDto) -> Bool {
        guard entry.isRemote, !entry.projectScoped else { return false }
        return activeProbeTokens[AppCoordinator.remoteProbeKey(for: entry)] != nil
    }

    public var hasPendingReviewQueueHighlight: Bool {
        reviewQueueScrollNonce > lastConsumedReviewQueueScrollNonce
    }

    @discardableResult
    public func consumePendingReviewQueueHighlight() -> Bool {
        guard reviewQueueScrollNonce > lastConsumedReviewQueueScrollNonce else {
            return false
        }
        lastConsumedReviewQueueScrollNonce = reviewQueueScrollNonce
        return true
    }

    private var tasks: [UUID: Task<Void, Never>] = [:]

    public var trackedTaskCount: Int { tasks.count }

    public init(userDefaults: UserDefaults? = nil) {
        self.userDefaults = userDefaults
        if let rawGroup = userDefaults?.string(forKey: Self.groupingModeDefaultsKey),
           let parsedGroup = McpGroupingMode(rawValue: rawGroup)
        {
            self.mcpGroupingMode = parsedGroup
        } else {
            self.mcpGroupingMode = .byRealHost
        }
        if let rawStatus = userDefaults?.string(forKey: Self.statusFilterDefaultsKey),
           let parsedStatus = McpStatusFilter(rawValue: rawStatus)
        {
            self.mcpStatusFilter = parsedStatus
        } else {
            self.mcpStatusFilter = nil
        }
        self.mcpClientFilter = userDefaults?.string(forKey: Self.clientFilterDefaultsKey)
    }

    @discardableResult
    public func trackTask(_ operation: @escaping @MainActor () async -> Void) -> Task<Void, Never> {
        let id = UUID()
        let task = Task { @MainActor [weak self] in
            defer { self?.tasks.removeValue(forKey: id) }
            await operation()
        }
        tasks[id] = task
        return task
    }

    public func trackTask(_ task: Task<Void, Never>) {
        let id = UUID()
        tasks[id] = task
        Task { @MainActor [weak self] in
            _ = await task.value
            self?.tasks.removeValue(forKey: id)
        }
    }

    public func tearDown() {
        for task in tasks.values {
            task.cancel()
        }
        tasks.removeAll()
        auditRecords.removeAll()
        devPortsSnapshot = nil
        devPortsError = nil
        isLoadingDevPorts = false
        killModal = nil
        portKillModal = nil
        lastPortKillOutcome = nil
        activeJobs.removeAll()
        reviewQueueScrollNonce = 0
        lastConsumedReviewQueueScrollNonce = 0
        remoteProbeResults.removeAll()
        activeProbeTokens.removeAll()
    }
}

// MARK: - AppCoordinator (@Observable @MainActor)

public struct CascadeUnwrapPrompt: Sendable, Equatable, Identifiable {
    public let client: String
    public let server: String
    public let linkedClients: [String]
    public let serverMessage: String?

    public var id: String { "\(client)::\(server)" }

    public init(
        client: String,
        server: String,
        linkedClients: [String],
        serverMessage: String? = nil
    ) {
        self.client = client
        self.server = server
        self.linkedClients = linkedClients
        self.serverMessage = serverMessage
    }
}

public struct ReconcileLegacyPrompt: Sendable, Equatable, Identifiable {
    public let actionId: String
    public let legacyKey: String
    public let expectedStateHash: String?
    public let opHint: String?
    public let targetHint: String?
    public let message: String

    public var id: String { legacyKey }

    public init(
        actionId: String,
        legacyKey: String,
        expectedStateHash: String?,
        opHint: String?,
        targetHint: String?,
        message: String
    ) {
        self.actionId = actionId
        self.legacyKey = legacyKey
        self.expectedStateHash = expectedStateHash
        self.opHint = opHint
        self.targetHint = targetHint
        self.message = message
    }
}

@Observable
@MainActor
public final class AppCoordinator {
    public static let onboardingCompletedKey = "mcp_pulse.onboarding_completed"

    public private(set) var snapshot: FullSnapshotDto?
    public private(set) var ramHistory = RingBuffer<RamSample>(capacity: 120)
    public private(set) var connectionState: SocketConnectionState = .disconnected
    public var language: AppLanguage {
        didSet {
            userDefaults.set(language.rawValue, forKey: AppLanguage.userDefaultsKey)
        }
    }
    public var uiExperienceMode: UiExperienceMode {
        didSet {
            userDefaults.set(uiExperienceMode.rawValue, forKey: UiExperienceMode.userDefaultsKey)
            if uiExperienceMode == .simple && dashboardViewModel?.selectedTab == .audit {
                selectDashboardTab(.mcp)
            }
        }
    }
    public var isSimpleMode: Bool {
        uiExperienceMode == .simple
    }
    public var menuBarDisplayStyle: MenuBarDisplayStyle {
        didSet {
            guard menuBarDisplayStyle != oldValue else { return }
            userDefaults.set(menuBarDisplayStyle.rawValue, forKey: MenuBarDisplayStyle.userDefaultsKey)
            recomputeMenuBarTitleForCurrentState()
        }
    }
    public var showOnboardingSheet: Bool
    public var helperInstallState: HelperInstallUIState = .idle
    public var daemonStartupError: DaemonStartupError?
    public var handshakeReply: HandshakeReply?
    public var handshakeError: String?
    public var handshakeCompatibilityNotice: String?
    public var lastErrorMessage: String?
    public var warningNotice: String?
    public var bannerNotice: String?
    public var isBusyAction: Bool = false
    public private(set) var isUpdatingProtectedApps: Bool = false
    public private(set) var dashboardViewModel: DashboardViewModel?
    public var settingsEditor = SettingsEditorState()
    public var lastApplyProfileResult: ApplyProfileResult?
    public var lastSyncConflict: ConflictDetail?
    public var pendingCascadeUnwrap: CascadeUnwrapPrompt?
    public var pendingReconcilePrompt: ReconcileLegacyPrompt?
    public var showWrapAllSafeSheet: Bool = false
    public private(set) var cachedDevPortsCount: Int?
    public var isPopoverVisible: Bool = false {
        didSet {
            guard isPopoverVisible != oldValue else { return }
            handleUIVisibilityChanged()
        }
    }
    public private(set) var isDashboardVisible: Bool = false
    public private(set) var isPortsAutoRefreshActive: Bool = false
    public private(set) var menuBarTitle: String = "MCP Pulse"
    public private(set) var menuBarIconName: String = "bolt.slash"
    public private(set) var menuBarPressure: MemoryPressureDto = .unknown("unknown")
    public private(set) var cachedProxyBinaryInstalled: Bool = false
    public var pendingServerToolsBrokerSync: [String: [ServerToolsBrokerSyncChannel: PendingBrokerSync]] = [:]

    public func pendingBrokerSyncByChannel(
        for serverId: String
    ) -> [ServerToolsBrokerSyncChannel: PendingBrokerSync] {
        pendingServerToolsBrokerSync[serverId] ?? [:]
    }

    public func pendingBrokerSyncs(for serverId: String) -> [PendingBrokerSync] {
        let map = pendingServerToolsBrokerSync[serverId] ?? [:]
        return ServerToolsBrokerSyncChannel.allCases.compactMap { map[$0] }
    }

    /// Updates or clears a single channel's pending broker-sync warning for `serverId`
    /// without overwriting sibling channels (prevents stale sheet instances from erasing
    /// warnings recorded concurrently on another channel).
    public func setPendingBrokerSync(
        _ pending: PendingBrokerSync?,
        for serverId: String,
        channel: ServerToolsBrokerSyncChannel
    ) {
        var map = pendingServerToolsBrokerSync[serverId] ?? [:]
        if let pending {
            map[channel] = pending
        } else {
            map.removeValue(forKey: channel)
        }
        if map.isEmpty {
            pendingServerToolsBrokerSync.removeValue(forKey: serverId)
        } else {
            pendingServerToolsBrokerSync[serverId] = map
        }
    }

    public var hasVisibleUI: Bool {
        isPopoverVisible || isDashboardVisible
    }

    public var uiSessionId: UUID { client.uiSessionId }

    public var negotiatedDaemonMinor: Int {
        Int(handshakeReply?.daemonMinor ?? 0)
    }

    public var supportsDevPorts: Bool {
        guard let reply = handshakeReply else { return false }
        return reply.daemonMajor == SocketClient.supportedClientMajor && reply.daemonMinor >= 4
    }

    public var supportsV25: Bool {
        guard let reply = handshakeReply else { return false }
        return reply.daemonMajor == SocketClient.supportedClientMajor && reply.daemonMinor >= 5
    }

    public var reviewQueueCount: Int {
        snapshot?.reviewQueue.count ?? 0
    }

    public var hasToolDriftInReviewQueue: Bool {
        snapshot?.reviewQueue.contains(where: \.isToolDrift) ?? false
    }

    public var hasSecurityRiskDriftInReviewQueue: Bool {
        (snapshot?.reviewQueue ?? []).contains(where: \.hasSecurityRiskFlags)
    }

    public var isAutopilotEnabled: Bool {
        (snapshot.map(SettingsDraft.init(snapshot:)) ?? settingsEditor.committed).isAutopilotActive
    }

    public var wrapEligibleUnwrappedCount: Int {
        WrapAllSafeHelper.dedupedEligibleCount(in: snapshot?.mcps ?? [])
    }

    public var portsSearchText: String {
        get { dashboardViewModel?.portsSearchText ?? "" }
        set { dashboardViewModel?.portsSearchText = newValue }
    }

    public var portsShowAll: Bool {
        get { dashboardViewModel?.portsShowAll ?? false }
        set { dashboardViewModel?.portsShowAll = newValue }
    }

    public var devPortsSnapshot: ListDevPortsResponse? {
        dashboardViewModel?.devPortsSnapshot
    }

    public var isLoadingDevPorts: Bool {
        dashboardViewModel?.isLoadingDevPorts ?? false
    }

    public var devPortsError: String? {
        dashboardViewModel?.devPortsError
    }

    public var portKillModal: PortKillModalState? {
        get { dashboardViewModel?.portKillModal }
        set { dashboardViewModel?.portKillModal = newValue }
    }

    public var lastPortKillOutcome: KillPortResponse? {
        get { dashboardViewModel?.lastPortKillOutcome }
        set { dashboardViewModel?.lastPortKillOutcome = newValue }
    }

    public var l10n: L10n {
        L10n(language)
    }

    private let client: SocketClient
    private let userDefaults: UserDefaults
    private let helperInstaller: HelperInstaller
    private let homeDirectory: String?
    private let portsAutoRefreshIntervalNanoseconds: UInt64
    private let compactPollIntervalNanoseconds: UInt64
    private let heartbeatIntervalNanoseconds: UInt64
    private let isAppActiveForPortsPolling: @MainActor () -> Bool
    private var intentTracker = IntentIdempotencyTracker()
    private var heartbeatTask: Task<Void, Never>?
    private var compactPollTask: Task<Void, Never>?
    private var liveStreamSyncTask: Task<Void, Never>?
    private var portsAutoRefreshTask: Task<Void, Never>?
    private var workspaceObserver: NSObjectProtocol?
    private var appActivityObservers: [NSObjectProtocol] = []
    private var pendingInitialDashboardTab: DashboardTab?
    @ObservationIgnored private var pendingScrollToReviewQueue: Bool = false
    @ObservationIgnored private var lastMenuBarUsedPercent: Int?
    @ObservationIgnored private var lastMenuBarActiveMcpCount: Int?
    @ObservationIgnored private var lastMenuBarFallbackRam: String?
    private var lastHandledSelectedTab: DashboardTab?
    private var lastSampleSeq: UInt64 = 0
    private var inFlightActions: Set<UUID> = []
    private var started = false
    private var isOpeningPortKillModal = false
    private var portKillOpenSeq: UInt64 = 0
    private var portKillRePrepareSeq: UInt64 = 0
    private var portsFetchGeneration: UInt64 = 0
    private var dashboardGeneration: UInt64 = 0

    public init(
        socketPath: String = SocketPathResolver.resolveSocketPath(),
        userDefaults: UserDefaults = .standard,
        initialLanguage: AppLanguage? = nil,
        helperInstaller: HelperInstaller = HelperInstaller(),
        homeDirectory: String? = nil,
        portsAutoRefreshIntervalNanoseconds: UInt64 = 12_000_000_000,
        compactPollIntervalNanoseconds: UInt64 = 12_000_000_000,
        heartbeatIntervalNanoseconds: UInt64 = 12_000_000_000,
        isAppActiveForPortsPolling: (@MainActor () -> Bool)? = nil,
        peerVerifier: @escaping DaemonPeerVerifier.PeerVerifier = DaemonPeerVerifier.liveVerifyDaemonPeer
    ) {
        self.client = SocketClient(
            socketPath: socketPath,
            autoSubscribeEvents: false,
            peerVerifier: peerVerifier
        )
        self.userDefaults = userDefaults
        self.helperInstaller = helperInstaller
        self.homeDirectory = homeDirectory
        self.portsAutoRefreshIntervalNanoseconds = max(10_000_000_000, portsAutoRefreshIntervalNanoseconds)
        self.compactPollIntervalNanoseconds = compactPollIntervalNanoseconds
        self.heartbeatIntervalNanoseconds = heartbeatIntervalNanoseconds
        self.isAppActiveForPortsPolling = isAppActiveForPortsPolling ?? { NSApp?.isActive ?? false }
        self.language = initialLanguage ?? AppLanguage.resolveInitial(defaults: userDefaults)
        self.uiExperienceMode = UiExperienceMode.resolveInitial(defaults: userDefaults)
        let resolvedMenuStyle = MenuBarDisplayStyle.resolveInitial(defaults: userDefaults)
        self.menuBarDisplayStyle = resolvedMenuStyle
        self.menuBarTitle = Self.formatDisconnectedMenuBarTitle(style: resolvedMenuStyle)
        self.showOnboardingSheet = !userDefaults.bool(forKey: Self.onboardingCompletedKey)
    }

    public func start() {
        guard !started else { return }
        started = true
        refreshStartupError()
        refreshProxyBinaryInstalled()

        Task { [weak self] in
            guard let self else { return }
            await self.client.setHandlers(
                onStateChange: { [weak self] state in
                    Task { @MainActor [weak self] in
                        self?.handleConnectionStateChange(state)
                    }
                },
                onSnapshotResync: { [weak self] snap in
                    Task { @MainActor [weak self] in
                        self?.applySnapshot(snap)
                    }
                },
                onEvent: { [weak self] event in
                    Task { @MainActor [weak self] in
                        self?.handleDaemonEvent(event)
                    }
                },
                onHandshake: { [weak self] reply in
                    Task { @MainActor [weak self] in
                        self?.handleHandshakeReply(reply)
                    }
                }
            )
            await self.client.setEventStreamEnabled(self.hasVisibleUI)
            await self.client.start()
        }

        startHeartbeatLoop()
        startWorkspaceObserver()
        startAppActivityObservers()
    }

    public func stop() {
        started = false
        heartbeatTask?.cancel()
        heartbeatTask = nil
        stopCompactPollLoop()
        liveStreamSyncTask?.cancel()
        liveStreamSyncTask = nil
        stopPortsAutoRefreshLoop()
        if let observer = workspaceObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(observer)
            workspaceObserver = nil
        }
        for observer in appActivityObservers {
            NotificationCenter.default.removeObserver(observer)
        }
        appActivityObservers.removeAll()
        closeDashboard()
        Task {
            await client.stop()
        }
    }

    // MARK: - Visibility-Aware Dual-Mode Telemetry & Dashboard Lifecycle

    public func setPopoverVisible(_ visible: Bool) {
        guard isPopoverVisible != visible else { return }
        isPopoverVisible = visible
    }

    public func setDashboardVisibility(_ visible: Bool) {
        if visible {
            if dashboardViewModel == nil {
                openDashboard()
            } else if !isDashboardVisible {
                isDashboardVisible = true
                handleUIVisibilityChanged()
                updatePortsAutoRefreshLoop()
            }
        } else {
            guard isDashboardVisible else { return }
            isDashboardVisible = false
            stopPortsAutoRefreshLoop()
            handleUIVisibilityChanged()
        }
    }

    private func handleUIVisibilityChanged() {
        syncTelemetryMode(triggerImmediateRefresh: hasVisibleUI)
    }

    private func syncTelemetryMode(triggerImmediateRefresh: Bool) {
        guard started else { return }
        if hasVisibleUI {
            stopCompactPollLoop()
            if triggerImmediateRefresh && isConnected {
                refreshSnapshot()
            }
        } else {
            updateCompactPollLoop()
        }

        let previous = liveStreamSyncTask
        liveStreamSyncTask = Task { @MainActor [weak self] in
            await previous?.value
            guard let self else { return }
            let desired = self.started && self.hasVisibleUI
            await self.client.setEventStreamEnabled(desired)
        }
    }

    private func updateCompactPollLoop() {
        guard started && isConnected && !hasVisibleUI else {
            stopCompactPollLoop()
            return
        }
        guard compactPollTask == nil else { return }
        let intervalNs = compactPollIntervalNanoseconds
        compactPollTask = Task { @MainActor [weak self] in
            while let self, !Task.isCancelled {
                try? await Task.sleep(nanoseconds: intervalNs)
                if Task.isCancelled || !self.started || !self.isConnected || self.hasVisibleUI {
                    break
                }
                await self.pollCompactStatusOnce()
            }
            self?.compactPollTask = nil
        }
    }

    private func stopCompactPollLoop() {
        compactPollTask?.cancel()
        compactPollTask = nil
    }

    private func pollCompactStatusOnce() async {
        guard started && isConnected && !hasVisibleUI else { return }
        do {
            let compact = try await client.status(compact: true)
            guard !Task.isCancelled, !hasVisibleUI else { return }
            applyCompactStatus(compact)
        } catch {
            // Idle compact polling errors are transient or handled by SocketClient reconnect;
            // never clobber user-visible `lastErrorMessage`.
        }
    }

    public func applyCompactStatus(_ status: CompactStatus) {
        let parsedPressure = MemoryPressureDto.fromCompactWire(status.pressure)
        lastMenuBarUsedPercent = Self.parsePercent(fromCompactRam: status.ram)
        lastMenuBarActiveMcpCount = status.mcpOn
        lastMenuBarFallbackRam = status.ram
        let title = Self.formatMenuBarTitle(from: status, style: menuBarDisplayStyle)
        let icon = Self.menuBarIconName(for: parsedPressure, isConnected: isConnected)
        updateMenuBarSummary(title: title, iconName: icon, pressure: parsedPressure)
    }

    public func openPortsTab() {
        selectOrOpenTab(.ports)
    }

    public func openSettingsTab() {
        selectOrOpenTab(.profiles)
    }

    public func openMcpTab(scrollToReviewQueue: Bool = false) {
        selectOrOpenTab(.mcp)
        if scrollToReviewQueue {
            if let vm = dashboardViewModel {
                vm.reviewQueueScrollNonce &+= 1
            } else {
                pendingScrollToReviewQueue = true
            }
        }
    }

    public func selectOrOpenTab(_ tab: DashboardTab) {
        if tab == .audit && isSimpleMode {
            uiExperienceMode = .pro
        }
        if dashboardViewModel != nil {
            selectDashboardTab(tab)
        } else {
            pendingInitialDashboardTab = tab
        }
    }

    public var canFocusSearch: Bool {
        guard isConnected, let vm = dashboardViewModel else { return false }
        if vm.selectedTab == .ports {
            return supportsDevPorts
        }
        return vm.selectedTab.supportsSearchFocus
    }

    public func requestFocusSearch() {
        guard canFocusSearch else { return }
        dashboardViewModel?.searchFocusNonce &+= 1
    }

    public func refreshCurrentTab() {
        guard isConnected else { return }
        refreshSnapshot()
        refreshAudit()
        if dashboardViewModel?.selectedTab == .ports {
            refreshDevPorts(refresh: true)
        }
    }

    public func requestSaveSettingsDraft() {
        guard isConnected, !isBusyAction, settingsEditor.isDirty else { return }
        if dashboardViewModel?.selectedTab == .profiles {
            dashboardViewModel?.saveSettingsNonce &+= 1
        }
    }

    public func openWrapAllSafePreview() {
        if dashboardViewModel != nil {
            selectDashboardTab(.mcp)
        } else {
            pendingInitialDashboardTab = .mcp
        }
        showWrapAllSafeSheet = true
    }

    public func openDashboard() {
        if dashboardViewModel == nil {
            dashboardGeneration &+= 1
            let vm = DashboardViewModel(userDefaults: userDefaults)
            if let initialTab = pendingInitialDashboardTab {
                vm.selectedTab = initialTab
                pendingInitialDashboardTab = nil
            }
            dashboardViewModel = vm
        } else if let initialTab = pendingInitialDashboardTab {
            dashboardViewModel?.selectedTab = initialTab
            pendingInitialDashboardTab = nil
        }
        if pendingScrollToReviewQueue {
            pendingScrollToReviewQueue = false
            dashboardViewModel?.reviewQueueScrollNonce &+= 1
        }
        let wasVisible = isDashboardVisible
        isDashboardVisible = true
        lastHandledSelectedTab = dashboardViewModel?.selectedTab
        refreshStartupError()
        refreshProxyBinaryInstalled()
        if !wasVisible {
            syncTelemetryMode(triggerImmediateRefresh: true)
        } else if isConnected {
            refreshSnapshot()
        }
        refreshAudit()
        if dashboardViewModel?.selectedTab == .ports {
            refreshDevPorts(refresh: false)
        }
        updatePortsAutoRefreshLoop()
    }

    public func closeDashboard() {
        let wasVisible = isDashboardVisible
        isDashboardVisible = false
        showWrapAllSafeSheet = false
        lastHandledSelectedTab = nil
        stopPortsAutoRefreshLoop()
        dashboardGeneration &+= 1
        portsFetchGeneration &+= 1
        portKillOpenSeq &+= 1
        isOpeningPortKillModal = false
        portKillRePrepareSeq &+= 1
        dashboardViewModel?.tearDown()
        dashboardViewModel = nil
        if wasVisible {
            handleUIVisibilityChanged()
        }
    }

    public func selectDashboardTab(_ tab: DashboardTab) {
        dashboardViewModel?.selectedTab = tab
        handleSelectedTabChange(tab)
    }

    public func handleSelectedTabChange(_ tab: DashboardTab) {
        guard lastHandledSelectedTab != tab else {
            updatePortsAutoRefreshLoop()
            return
        }
        lastHandledSelectedTab = tab
        if tab == .ports {
            refreshDevPorts(refresh: false)
        }
        updatePortsAutoRefreshLoop()
    }

    // MARK: - Computed Menu Bar Summary

    public var isConnected: Bool {
        if case .connected = connectionState { return true }
        return false
    }

    public var usedGb: Double {
        guard let mem = snapshot?.systemMemory else { return 0 }
        return Double(mem.usedBytes) / 1_073_741_824.0
    }

    public var totalGb: Double {
        guard let mem = snapshot?.systemMemory else { return 0 }
        return Double(mem.totalBytes) / 1_073_741_824.0
    }

    public var swapUsedGb: Double {
        guard let mem = snapshot?.systemMemory else { return 0 }
        return Double(mem.swapUsedBytes) / 1_073_741_824.0
    }

    public var usedPercent: Int {
        guard let mem = snapshot?.systemMemory, mem.totalBytes > 0 else { return 0 }
        return Int((Double(mem.usedBytes) / Double(mem.totalBytes) * 100.0).rounded())
    }

    public var pressure: MemoryPressureDto {
        snapshot?.systemMemory.pressure ?? .unknown("unknown")
    }

    public var pressureLabel: String {
        l10n.pressureLabel(pressure)
    }

    public var wrappedServerCount: Int {
        (snapshot?.mcps ?? []).filter { $0.proxyState != .direct }.count
    }

    public var activeMcps: [McpEntryDto] {
        snapshot?.mcps.filter { $0.status != .stopped && $0.proxyState != .sleeping } ?? []
    }

    public var activeMcpCount: Int {
        activeMcps.count
    }

    public var activeMcpTotalMb: UInt64 {
        activeMcps.reduce(0) { $0 + $1.selfPhysFootprintMb }
    }

    public var brokerAlive: Bool {
        snapshot?.brokerAlive ?? false
    }

    public var v2KillSwitchActive: Bool {
        snapshot?.v2KillSwitchActive ?? false
    }

    public var sharedPool: [SharedPoolEntryDto] {
        snapshot?.sharedPool ?? []
    }

    public var sleepingMcpCount: Int {
        let pool = snapshot?.sharedPool ?? []
        let poolServerIds = Set(pool.map(\.serverId))
        let sleepingInPool = pool.filter { $0.state == .sleeping }.count
        let extraSleepingMcps = (snapshot?.mcps ?? []).filter { entry in
            entry.proxyState == .sleeping && !(entry.serverId.map { poolServerIds.contains($0) } ?? false)
        }.count
        return sleepingInPool + extraSleepingMcps
    }

    public var estimatedSavedMb: UInt64 {
        (snapshot?.sharedPool ?? []).reduce(0) { $0 + $1.savedMb }
    }

    public var duplicateOrOrphanMcps: [McpEntryDto] {
        activeMcps.filter {
            $0.status == .duplicate || $0.status == .orphan || $0.status == .suspectedOrphan
        }
    }

    public var estimatedCleanableMb: UInt64 {
        duplicateOrOrphanMcps.reduce(0) { $0 + $1.selfPhysFootprintMb }
    }

    public var pendingRestartCount: Int {
        guard let snap = snapshot else { return 0 }
        let dismissedRestartClients = Set(
            snap.pendingRestarts
                .filter(\.bannerDismissed)
                .map { SyncClientTarget.canonicalSlug($0.client) }
        )
        var clientsNeedingRestart = Set<String>()
        for item in snap.pendingRestarts where !item.bannerDismissed {
            clientsNeedingRestart.insert(SyncClientTarget.canonicalSlug(item.client))
        }
        for item in snap.pendingUnwrapRestarts where !item.dismissed {
            clientsNeedingRestart.insert(SyncClientTarget.canonicalSlug(item.client))
        }
        for entry in snap.mcps where entry.restartState == "restart_required" {
            let slug = SyncClientTarget.canonicalSlug(entry.client)
            if !dismissedRestartClients.contains(slug) {
                clientsNeedingRestart.insert(slug)
            }
        }
        return clientsNeedingRestart.count
    }

    public static func menuBarIconName(for pressure: MemoryPressureDto, isConnected: Bool) -> String {
        guard isConnected else { return "bolt.slash" }
        switch pressure {
        case .normal: return "memorychip"
        case .warn: return "exclamationmark.triangle"
        case .critical: return "flame.fill"
        case .unknown: return "memorychip"
        }
    }

    public static func formatDisconnectedMenuBarTitle(
        style: MenuBarDisplayStyle = .full
    ) -> String {
        switch style {
        case .full: return "MCP Pulse"
        case .compact: return "MCP"
        case .iconOnly: return ""
        }
    }

    public static func formatMenuBarTitle(
        usedPercent: Int,
        activeMcpCount: Int,
        style: MenuBarDisplayStyle = .full
    ) -> String {
        switch style {
        case .full:
            return "\(usedPercent)% · \(activeMcpCount) MCP"
        case .compact:
            return "\(usedPercent)%"
        case .iconOnly:
            return ""
        }
    }

    public static func formatMenuBarTitle(
        from compact: CompactStatus,
        style: MenuBarDisplayStyle = .full
    ) -> String {
        if style == .iconOnly {
            return ""
        }
        if let pct = parsePercent(fromCompactRam: compact.ram) {
            return formatMenuBarTitle(usedPercent: pct, activeMcpCount: compact.mcpOn, style: style)
        }
        switch style {
        case .full:
            return "\(compact.ram) · \(compact.mcpOn) MCP"
        case .compact:
            return compact.ram
        case .iconOnly:
            return ""
        }
    }

    private func recomputeMenuBarTitleForCurrentState() {
        let nextTitle: String
        if let pct = lastMenuBarUsedPercent, let count = lastMenuBarActiveMcpCount {
            nextTitle = Self.formatMenuBarTitle(
                usedPercent: pct,
                activeMcpCount: count,
                style: menuBarDisplayStyle
            )
        } else if let fallbackRam = lastMenuBarFallbackRam, let count = lastMenuBarActiveMcpCount {
            switch menuBarDisplayStyle {
            case .full:
                nextTitle = "\(fallbackRam) · \(count) MCP"
            case .compact:
                nextTitle = fallbackRam
            case .iconOnly:
                nextTitle = ""
            }
        } else {
            nextTitle = Self.formatDisconnectedMenuBarTitle(style: menuBarDisplayStyle)
        }
        if menuBarTitle != nextTitle {
            menuBarTitle = nextTitle
        }
    }

    public static func parsePercent(fromCompactRam raw: String) -> Int? {
        let cleaned = raw
            .replacingOccurrences(of: "GB", with: "", options: .caseInsensitive)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = cleaned.split(separator: "/", maxSplits: 1)
        guard parts.count == 2,
              let used = Double(parts[0].trimmingCharacters(in: .whitespaces)),
              let total = Double(parts[1].trimmingCharacters(in: .whitespaces)),
              total > 0
        else {
            return nil
        }
        return Int((used / total * 100.0).rounded())
    }

    private func updateMenuBarSummary(
        title: String,
        iconName: String,
        pressure: MemoryPressureDto
    ) {
        if menuBarTitle != title {
            menuBarTitle = title
        }
        if menuBarIconName != iconName {
            menuBarIconName = iconName
        }
        if menuBarPressure != pressure {
            menuBarPressure = pressure
        }
    }

    public var topUserApps: [AppGroupDto] {
        Array(
            (snapshot?.apps ?? [])
                .filter { !$0.isSystem }
                .sorted { $0.selfPhysFootprintMb > $1.selfPhysFootprintMb }
                .prefix(5)
        )
    }

    // MARK: - Snapshot & Events

    public func refreshSnapshot() {
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let snap = try await client.getSnapshot()
                self.applySnapshot(snap)
            } catch {
                if !Task.isCancelled && !Self.isPassiveTransportDisconnect(error) {
                    self.recordError(error)
                }
            }
        }
    }

    public func refreshAudit() {
        guard let vm = dashboardViewModel else { return }
        vm.isLoadingAudit = true
        vm.trackTask { @MainActor [weak self] in
            guard let self else { return }
            defer { self.dashboardViewModel?.isLoadingAudit = false }
            do {
                let records = try await self.client.getAudit(limit: 100)
                if !Task.isCancelled {
                    self.dashboardViewModel?.auditRecords = records
                }
            } catch {
                if !Task.isCancelled && !Self.isPassiveTransportDisconnect(error) {
                    self.recordError(error)
                }
            }
        }
    }

    public func refreshStartupError() {
        daemonStartupError = DaemonStartupErrorReader.read(homeDirectory: homeDirectory)
    }

    private func handleConnectionStateChange(_ state: SocketConnectionState) {
        connectionState = state
        switch state {
        case .connected:
            daemonStartupError = nil
            handshakeError = nil
            refreshProxyBinaryInstalled()
            let nextIcon = Self.menuBarIconName(for: menuBarPressure, isConnected: true)
            if menuBarIconName != nextIcon {
                menuBarIconName = nextIcon
            }
            syncTelemetryMode(triggerImmediateRefresh: false)
            if isDashboardVisible && dashboardViewModel?.selectedTab == .ports {
                refreshDevPorts(refresh: false)
            }
            updatePortsAutoRefreshLoop()
        case .disconnected:
            stopCompactPollLoop()
            stopPortsAutoRefreshLoop()
            refreshStartupError()
            if menuBarIconName != "bolt.slash" {
                menuBarIconName = "bolt.slash"
            }
        case .reconnecting(_, let message):
            stopCompactPollLoop()
            stopPortsAutoRefreshLoop()
            refreshStartupError()
            if menuBarIconName != "bolt.slash" {
                menuBarIconName = "bolt.slash"
            }
            if message.localizedCaseInsensitiveContains("protocol") || message.localizedCaseInsensitiveContains("handshake") {
                handshakeError = message
            }
        case .connecting:
            break
        }
    }

    private func handleHandshakeReply(_ reply: HandshakeReply) {
        handshakeReply = reply
        if reply.daemonMajor != SocketClient.supportedClientMajor {
            handshakeCompatibilityNotice = nil
            handshakeError = l10n.handshakeMajorMismatch(
                daemonMajor: Int(reply.daemonMajor),
                daemonMinor: Int(reply.daemonMinor)
            )
            lastErrorMessage = handshakeError
        } else {
            if let oldHandshakeErr = handshakeError, lastErrorMessage == oldHandshakeErr {
                lastErrorMessage = nil
            }
            handshakeError = nil
            if reply.daemonMinor < SocketClient.supportedClientMinor {
                handshakeCompatibilityNotice = l10n.handshakeMinorCompatibilityNotice(
                    daemonVersion: reply.daemonVersion
                )
            } else {
                handshakeCompatibilityNotice = nil
            }
        }
        updatePortsAutoRefreshLoop()
    }

    internal func applySnapshot(_ snap: FullSnapshotDto) {
        self.snapshot = snap
        self.daemonStartupError = nil

        let nextEditor = self.settingsEditor.synced(from: snap)
        if nextEditor != self.settingsEditor {
            self.settingsEditor = nextEditor
        }

        if let vm = dashboardViewModel,
           (!vm.remoteProbeResults.isEmpty || !vm.activeProbeTokens.isEmpty)
        {
            let validKeys = Set(
                snap.mcps
                    .filter { $0.isRemote && !$0.projectScoped }
                    .map { Self.remoteProbeKey(for: $0) }
            )
            let staleResultKeys = vm.remoteProbeResults.keys.filter { !validKeys.contains($0) }
            for staleKey in staleResultKeys {
                vm.remoteProbeResults.removeValue(forKey: staleKey)
            }
            let staleTokenKeys = vm.activeProbeTokens.keys.filter { !validKeys.contains($0) }
            for staleKey in staleTokenKeys {
                vm.activeProbeTokens.removeValue(forKey: staleKey)
            }
        }

        let total = snap.systemMemory.totalBytes
        let usedPct = total > 0
            ? Int((Double(snap.systemMemory.usedBytes) / Double(total) * 100.0).rounded())
            : 0
        let activeCount = snap.mcps.filter { $0.status != .stopped && $0.proxyState != .sleeping }.count
        let snapPressure = snap.systemMemory.pressure
        lastMenuBarUsedPercent = usedPct
        lastMenuBarActiveMcpCount = activeCount
        lastMenuBarFallbackRam = nil
        updateMenuBarSummary(
            title: Self.formatMenuBarTitle(
                usedPercent: usedPct,
                activeMcpCount: activeCount,
                style: menuBarDisplayStyle
            ),
            iconName: Self.menuBarIconName(for: snapPressure, isConnected: true),
            pressure: snapPressure
        )

        if snap.seq != lastSampleSeq || ramHistory.isEmpty {
            lastSampleSeq = snap.seq
            let pct = total > 0
                ? Double(snap.systemMemory.usedBytes) / Double(total) * 100.0
                : 0
            let sample = RamSample(
                seq: snap.seq,
                timestamp: Date(timeIntervalSince1970: Double(snap.timestampUnixMs) / 1000.0),
                usedGb: Double(snap.systemMemory.usedBytes) / 1_073_741_824.0,
                usedPercent: pct,
                pressure: snap.systemMemory.pressure
            )
            ramHistory.append(sample)
        }
    }

    private func handleDaemonEvent(_ event: DaemonEvent) {
        switch event {
        case .snapshotUpdated:
            refreshSnapshot()
        case .killCompleted(let result):
            dashboardViewModel?.activeJobs[result.jobId] = result
            if result.state == .completed {
                bannerNotice = l10n.noticeKillCompleted(pid: result.pid, freedMb: result.freedMb)
            } else if let err = result.error {
                lastErrorMessage = friendlyErrorMessage(err)
            }
            refreshSnapshot()
            refreshAudit()
        case .configChanged(let clientName, let server, let enabled):
            bannerNotice = l10n.noticeConfigChanged(client: clientName, server: server, enabled: enabled)
            refreshSnapshot()
            refreshAudit()
        case .autoReapTriggered(let reason, let pids, let freedMb):
            bannerNotice = l10n.noticeAutoCleanup(reason: reason, count: pids.count, freedMb: freedMb)
            refreshSnapshot()
            refreshAudit()
        case .flagIgnored(let clientName, let server, let reason):
            bannerNotice = l10n.noticeFlagIgnored(client: clientName, server: server, reason: reason)
            refreshSnapshot()
        case .foregroundStateChanged:
            refreshSnapshot()
        case .unknown:
            break
        }
    }

    // MARK: - Foreground Heartbeat (12s + NSWorkspace active app change)

    private func startHeartbeatLoop() {
        heartbeatTask?.cancel()
        let intervalNs = heartbeatIntervalNanoseconds
        heartbeatTask = Task { @MainActor [weak self] in
            while let self, !Task.isCancelled {
                await self.sendCurrentForegroundHeartbeat()
                try? await Task.sleep(nanoseconds: intervalNs)
            }
        }
    }

    private func startWorkspaceObserver() {
        workspaceObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didActivateApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] note in
            let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
            Task { @MainActor [weak self] in
                await self?.sendForegroundHeartbeat(for: app ?? NSWorkspace.shared.frontmostApplication)
            }
        }
    }

    private func sendCurrentForegroundHeartbeat() async {
        await sendForegroundHeartbeat(for: NSWorkspace.shared.frontmostApplication)
    }

    private func sendForegroundHeartbeat(for app: NSRunningApplication?) async {
        guard isConnected else { return }
        guard let app else { return }
        let bundleId = app.bundleIdentifier ?? app.localizedName ?? "unknown"
        let pid = UInt32(max(0, app.processIdentifier))
        let tsMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        try? await client.sendForegroundHeartbeat(bundleId: bundleId, pid: pid, tsUnixMs: tsMs)
    }

    // MARK: - User Actions with Deterministic Intent UUIDs

    public func cleanTrashNow() {
        cleanWithPlan(orphans: true, idle: false)
    }

    public func cleanWithPlan(orphans: Bool, idle: Bool) {
        let actionId = "clean:orphans=\(orphans):idle=\(idle)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            let preview = try await sock.clean(
                orphans: orphans,
                idle: idle,
                dryRun: true,
                apply: false,
                planHash: nil,
                idempotencyKey: nil
            )
            if preview.pids.isEmpty && preview.count == 0 {
                return self.l10n.noticeCleanedTrash(freedMb: 0)
            }
            let applied = try await sock.clean(
                orphans: orphans,
                idle: idle,
                dryRun: false,
                apply: true,
                planHash: preview.planHash,
                idempotencyKey: key
            )
            return self.l10n.noticeCleanedTrash(freedMb: applied.freedMb)
        }
    }

    public func toggleMcp(client clientName: String, server: String, enabled: Bool) {
        let actionId = "set_mcp:\(clientName):\(server):\(enabled)"
        runTrackedAction(actionId: actionId) { sock, key in
            _ = try await sock.setMcp(
                client: clientName,
                server: server,
                enabled: enabled,
                dryRun: false,
                idempotencyKey: key
            )
            return self.l10n.noticeConfigChanged(
                client: clientName,
                server: server,
                enabled: enabled
            )
        }
    }

    public func applyProfile(name: String) {
        let actionId = "apply_profile:\(name)"
        lastErrorMessage = nil
        warningNotice = nil
        runTrackedAction(actionId: actionId) { sock, key in
            let result = try await sock.applyProfile(
                name: name,
                dryRun: false,
                idempotencyKey: key
            )
            self.lastApplyProfileResult = result
            if !result.skippedMissing.isEmpty {
                self.warningNotice = self.l10n.profileRestoreMissingWarning(
                    profile: name,
                    applied: result.appliedCount,
                    missingCount: result.skippedMissing.count
                )
                return nil
            } else if name == "memory_saver" && result.appliedCount == 0 {
                return self.l10n.profileMemorySaverNoChanges
            } else if !result.warnings.isEmpty {
                self.warningNotice = result.warnings.joined(separator: " · ")
                return self.l10n.profileRestoreAppliedSummary(
                    profile: name,
                    count: result.appliedCount
                )
            } else {
                return self.l10n.noticeProfileApplied(name)
            }
        }
    }

    public func updateAutoReap(
        autoCleanOrphans: Bool,
        autoIdleEnabled: Bool,
        idleMinutes: UInt32,
        protectedApps: [String]
    ) {
        let actionId = "update_auto_reap"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.updateAutoReap(
                autoCleanOrphans: autoCleanOrphans,
                autoIdleEnabled: autoIdleEnabled,
                idleMinutes: idleMinutes,
                protectedApps: protectedApps,
                idempotencyKey: key
            )
            return self.l10n.noticeSettingsSaved
        }
    }

    public func toggleProtectApp(_ identifier: String) {
        guard isConnected, !isBusyAction, !isUpdatingProtectedApps else { return }
        guard let current = snapshot?.autoReapSettings else { return }
        var list = current.protectedApps
        let added: Bool
        if let idx = list.firstIndex(of: identifier) {
            list.remove(at: idx)
            added = false
        } else {
            list.append(identifier)
            added = true
        }

        isUpdatingProtectedApps = true
        let actionId = "update_auto_reap"
        let key = intentTracker.key(forAction: actionId)
        let token = beginTrackedAction()
        let sock = self.client

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.isUpdatingProtectedApps = false
                self.endTrackedAction(token)
            }
            do {
                _ = try await sock.updateAutoReap(
                    autoCleanOrphans: current.autoCleanOrphans,
                    autoIdleEnabled: current.autoIdleEnabled,
                    idleMinutes: current.idleMinutes,
                    protectedApps: list,
                    idempotencyKey: key
                )
                self.intentTracker.settle(actionId: actionId)
                self.settingsEditor.rebaseProtectedAppToggle(
                    identifier: identifier,
                    added: added,
                    committedList: list
                )
                self.lastErrorMessage = nil
                self.bannerNotice = self.l10n.noticeSettingsSaved
                if let fresh = try? await sock.getSnapshot() {
                    self.applySnapshot(fresh)
                }
                self.refreshAudit()
            } catch {
                self.handleTrackedActionError(actionId: actionId, keyUsed: key, error: error)
            }
        }
    }

    public func quitUserApp(_ app: AppGroupDto) {
        guard app.canQuit,
              let bundleId = app.bundleId?.trimmingCharacters(in: .whitespacesAndNewlines),
              !bundleId.isEmpty,
              app.rootPid > 0,
              app.rootStartAbstime > 0
        else {
            lastErrorMessage = l10n.errorGracefulQuitFailed(app.name)
            return
        }
        let pid = pid_t(app.rootPid)
        let ok = AppTerminator.gracefulQuit(
            bundleId: bundleId,
            pid: pid,
            expectedStartAbstime: app.rootStartAbstime
        )
        if ok {
            lastErrorMessage = nil
            bannerNotice = l10n.noticeGracefulQuitSent(app.name)
            refreshSnapshot()
        } else {
            lastErrorMessage = l10n.errorGracefulQuitFailed(app.name)
        }
    }

    public func restartHostApp(for entry: McpEntryDto) {
        let clientSlug = entry.client
        let actionKind = entry.restartActionKind
        let targetBundleId = entry.restartTargetBundleId
        Task { @MainActor [weak self] in
            guard let self else { return }
            let outcome = await AppTerminator.restartGuiHostApp(
                clientSlug: clientSlug,
                restartActionKind: actionKind,
                targetBundleId: targetBundleId,
                homeDirectory: self.homeDirectory
            )
            switch outcome {
            case .restarted, .launched:
                self.lastErrorMessage = nil
                self.bannerNotice = self.l10n.noticeHostRestarted(entry.client)
                self.refreshSnapshot()
            case .cliReloadHintNeeded(let client):
                self.bannerNotice = self.l10n.noticeCliReloadHint(client)
            case .failed(let err):
                self.lastErrorMessage = self.l10n.appTerminatorError(err)
            }
        }
    }

    public func undoAuditConfig(_ record: AuditRecordDto) {
        guard (record.canUndo || record.undoable), !record.txId.isEmpty else {
            return
        }
        let actionId = "undo_audit:\(record.txId)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.undoAuditEntry(
                txId: record.txId,
                expectedSha256: record.undoTargetSha256,
                dryRun: false,
                idempotencyKey: key
            )
            return self.l10n.noticeUndoAuditCompleted(record.txId)
        }
    }

    // MARK: - v2.1 Onboarding, Helper Installer & Settings Draft

    public func completeOnboarding() {
        userDefaults.set(true, forKey: Self.onboardingCompletedKey)
        showOnboardingSheet = false
    }

    public func reopenOnboarding() {
        showOnboardingSheet = true
    }

    public func dismissHelperInstallState() {
        helperInstallState = .idle
    }

    public var proxyBinaryPath: String {
        helperInstaller.proxyBinaryPath
    }

    public var isProxyBinaryInstalled: Bool {
        FileManager.default.isExecutableFile(atPath: proxyBinaryPath)
    }

    /// Asynchronously checks `proxyBinaryPath` off the Main Thread and caches the result
    /// so SwiftUI view rendering never performs synchronous filesystem syscalls.
    public func refreshProxyBinaryInstalled() {
        let path = proxyBinaryPath
        Task.detached(priority: .utility) { [weak self] in
            let installed = FileManager.default.isExecutableFile(atPath: path)
            await MainActor.run { [weak self] in
                guard let self else { return }
                if self.cachedProxyBinaryInstalled != installed {
                    self.cachedProxyBinaryInstalled = installed
                }
            }
        }
    }

    public func proxyCommandString(serverId: String, clientFlag: String) -> String {
        "\(proxyBinaryPath) proxy --server-id \(serverId) --client \(clientFlag)"
    }

    public func copyProxyCommand(serverId: String, client: String) {
        let flag = SyncClientTarget.proxyClientFlag(for: client)
        let cmd = proxyCommandString(serverId: serverId, clientFlag: flag)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(cmd, forType: .string)
        bannerNotice = l10n.mcpCopiedProxyCommand
    }

    public func copyToClipboard(_ text: String, notice: String? = nil) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        bannerNotice = notice ?? l10n.copiedNotice
    }

    public func revealConfigInFinder(path: String) {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let expanded = (trimmed as NSString).expandingTildeInPath
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: expanded)])
    }

    public func kickstartDaemon() {
        guard helperInstallState != .installing, helperInstallState != .uninstalling else { return }
        helperInstallState = .installing
        lastErrorMessage = nil

        let installer = self.helperInstaller
        Task { @MainActor [weak self] in
            guard let self else { return }
            let result = await installer.kickstartDaemon()
            self.refreshStartupError()
            switch result {
            case .installed(let version), .alreadyUpToDate(let version):
                self.helperInstallState = .idle
                self.refreshProxyBinaryInstalled()
                self.bannerNotice = self.l10n.helperInstalledNotice(version: version)
                await self.client.reconnectNow()
                self.refreshSnapshot()
            case .blockedByGatekeeper(let command):
                self.helperInstallState = .blockedByGatekeeper(command: command)
            case .missingBundledHelpers(let msg), .failed(let msg):
                self.helperInstallState = .error(msg)
                self.lastErrorMessage = msg
            case .translocated(let path):
                self.helperInstallState = .translocated(bundlePath: path)
            case .alreadyInProgress:
                self.helperInstallState = .alreadyInProgress
            case .confirmDowngrade(let installed, let bundled):
                self.helperInstallState = .confirmDowngrade(installed: installed, bundled: bundled)
            }
        }
    }

    public func installOrStartHelpers(allowDowngrade: Bool = false) {
        guard helperInstallState != .installing, helperInstallState != .uninstalling else { return }
        helperInstallState = .installing
        lastErrorMessage = nil

        let installer = self.helperInstaller
        Task { @MainActor [weak self] in
            guard let self else { return }
            let result = await installer.installHelpers(allowDowngrade: allowDowngrade)
            switch result {
            case .installed(let version), .alreadyUpToDate(let version):
                self.helperInstallState = .idle
                self.refreshProxyBinaryInstalled()
                self.bannerNotice = self.l10n.helperInstalledNotice(version: version)
                await self.client.reconnectNow()
                self.refreshSnapshot()
            case .translocated(let path):
                self.helperInstallState = .translocated(bundlePath: path)
            case .alreadyInProgress:
                self.helperInstallState = .alreadyInProgress
            case .confirmDowngrade(let installed, let bundled):
                self.helperInstallState = .confirmDowngrade(installed: installed, bundled: bundled)
            case .blockedByGatekeeper(let command):
                self.helperInstallState = .blockedByGatekeeper(command: command)
            case .missingBundledHelpers(let msg), .failed(let msg):
                self.helperInstallState = .error(msg)
                self.lastErrorMessage = msg
            }
        }
    }

    public func uninstallHelpers() {
        guard helperInstallState != .installing, helperInstallState != .uninstalling else { return }
        helperInstallState = .uninstalling
        lastErrorMessage = nil

        let installer = self.helperInstaller
        Task { @MainActor [weak self] in
            guard let self else { return }
            let result = await installer.uninstallHelpers { @Sendable in
                try await self.unwrapAllAndVerifyZero()
            }
            switch result {
            case .uninstalled:
                self.helperInstallState = .idle
                self.snapshot = nil
                self.lastMenuBarUsedPercent = nil
                self.lastMenuBarActiveMcpCount = nil
                self.lastMenuBarFallbackRam = nil
                self.updateMenuBarSummary(
                    title: Self.formatDisconnectedMenuBarTitle(style: self.menuBarDisplayStyle),
                    iconName: "bolt.slash",
                    pressure: .unknown("unknown")
                )
                self.refreshProxyBinaryInstalled()
                self.bannerNotice = self.l10n.helperUninstalledNotice
                await self.client.reconnectNow()
            case .aborted(let reason):
                self.helperInstallState = .error(reason)
                self.lastErrorMessage = reason
            }
        }
    }

    public func unwrapAllAndVerifyZero() async throws {
        let actionId = "uninstall:unwrap_all"
        let key = intentTracker.key(forAction: actionId)
        let result = try await client.unwrapAll(dryRun: false, idempotencyKey: key)
        intentTracker.settle(actionId: actionId)

        try HelperInstaller.validateUnwrapAllResponse(result)

        let fresh = try await client.getSnapshot()
        applySnapshot(fresh)
        let stillWrapped = fresh.mcps.filter { $0.proxyState != .direct }.count
        if stillWrapped > 0 {
            throw HelperInstallerError.remainingWrappedServers(stillWrapped)
        }
        let stillLinked = fresh.mcps.reduce(0) { $0 + $1.syncedLinks.count }
        if stillLinked > 0 {
            throw HelperInstallerError.remainingSyncedLinks(stillLinked)
        }
    }

    public func saveSettingsDraft(
        _ draft: SettingsDraft,
        from committed: SettingsDraft,
        recommendedSaved: Bool = false,
        onSuccess: @escaping @MainActor () -> Void = {}
    ) {
        guard !isUpdatingProtectedApps else { return }
        lastErrorMessage = nil

        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                try await self.executeSaveSettingsDraft(draft, from: committed)
                self.settingsEditor.draft = draft
                self.settingsEditor.didCommitSave(recommendedSaved: recommendedSaved)
                onSuccess()
                self.bannerNotice = self.l10n.noticeSettingsSaved
                self.refreshSnapshot()
                self.refreshAudit()
            } catch {
                self.settingsEditor.showRecommendedSavedNotice = false
                self.settingsEditor.showRecommendedBanner = false
                if let fresh = try? await self.client.getSnapshot() {
                    self.applySnapshot(fresh)
                    self.settingsEditor.forceResetFromSnapshot(fresh)
                }
                self.recordError(error)
            }
        }
    }

    public func saveRecommendedSettingsNow() {
        let base = settingsEditor.committed
        let recommended = SettingsDraft.recommended(preserving: base)
        if !recommended.isDirty(comparedTo: base) {
            settingsEditor.showAlreadyRecommendedNotice = true
            settingsEditor.showRecommendedSavedNotice = false
            return
        }
        settingsEditor.showAlreadyRecommendedNotice = false
        settingsEditor.draft = recommended
        saveSettingsDraft(recommended, from: base, recommendedSaved: true)
    }

    public func setAutopilotEnabled(_ enabled: Bool, lazyIdleMinutes: Int? = nil) {
        guard isConnected, !isBusyAction, !isUpdatingProtectedApps else { return }
        let committedBase = snapshot.map(SettingsDraft.init(snapshot:)) ?? settingsEditor.committed
        let targetIdle = SettingsDraft.resolvedAutopilotIdleMinutes(
            requested: lazyIdleMinutes,
            current: committedBase.lazyIdleMinutes
        )
        let targetCommitted = SettingsDraft.autopilot(
            preserving: committedBase,
            enabled: enabled,
            lazyIdleMinutes: targetIdle
        )

        lastErrorMessage = nil
        warningNotice = nil
        let token = beginTrackedAction()

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.endTrackedAction(token) }
            do {
                try await self.executeSaveSettingsDraft(targetCommitted, from: committedBase)
                self.settingsEditor.didCommitInstantAutopilot(
                    targetCommitted,
                    previousCommitted: committedBase
                )

                if enabled {
                    do {
                        let wrapResult = try await self.performTrackedAction(actionId: "autopilot:wrap_all_safe") { sock, key in
                            try await sock.wrapAllSafe(dryRun: false, targets: nil, idempotencyKey: key)
                        }
                        if !wrapResult.failed.isEmpty {
                            self.warningNotice = self.l10n.wrapAllSafePartialFailureSummary(
                                wrapped: wrapResult.wrapped.count,
                                failed: wrapResult.failed.count
                            )
                        }
                    } catch let apiErr as ApiError where apiErr.code == .errNotFound || apiErr.code == .errUnsupportedWrap {
                        // Benign when no eligible direct servers exist for wrapping.
                    }
                }

                if let fresh = try? await self.client.getSnapshot() {
                    self.applySnapshot(fresh)
                }
                self.refreshAudit()
                self.bannerNotice = enabled ? self.l10n.autopilotEnabledNotice : self.l10n.autopilotDisabledNotice
            } catch {
                if let fresh = try? await self.client.getSnapshot() {
                    self.applySnapshot(fresh)
                }
                self.recordError(error)
            }
        }
    }

    public func setAutopilotIdlePreset(minutes: Int) {
        guard isConnected, !isBusyAction, !isUpdatingProtectedApps else { return }
        let committedBase = snapshot.map(SettingsDraft.init(snapshot:)) ?? settingsEditor.committed
        let targetCommitted = SettingsDraft.autopilotIdlePresetTarget(from: committedBase, minutes: minutes)

        lastErrorMessage = nil
        warningNotice = nil
        let token = beginTrackedAction()

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.endTrackedAction(token) }
            do {
                try await self.executeSaveSettingsDraft(targetCommitted, from: committedBase)
                self.settingsEditor.didCommitInstantAutopilot(
                    targetCommitted,
                    previousCommitted: committedBase
                )
                if let fresh = try? await self.client.getSnapshot() {
                    self.applySnapshot(fresh)
                }
                self.refreshAudit()
                self.bannerNotice = self.l10n.noticeSettingsSaved
            } catch {
                if let fresh = try? await self.client.getSnapshot() {
                    self.applySnapshot(fresh)
                }
                self.recordError(error)
            }
        }
    }

    public func optimizeEverythingNow() {
        guard isConnected, !isBusyAction, !isUpdatingProtectedApps else { return }

        lastErrorMessage = nil
        warningNotice = nil
        let token = beginTrackedAction()

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.endTrackedAction(token) }
            var freedMb: UInt64 = 0
            var wrappedCount = 0
            var sleptCount = 0

            do {
                let preview = try await self.client.clean(
                    orphans: true,
                    idle: false,
                    dryRun: true,
                    apply: false,
                    planHash: nil,
                    idempotencyKey: nil
                )
                if !preview.pids.isEmpty || preview.count > 0 {
                    let applied = try await self.performTrackedAction(actionId: "autopilot:clean") { sock, key in
                        guard let key else { throw SocketClientError.missingIdempotencyKey }
                        return try await sock.clean(
                            orphans: true,
                            idle: false,
                            dryRun: false,
                            apply: true,
                            planHash: preview.planHash,
                            idempotencyKey: key
                        )
                    }
                    freedMb = applied.freedMb
                }

                if !self.v2KillSwitchActive {
                    do {
                        let wrapRes = try await self.performTrackedAction(actionId: "autopilot:wrap_all_safe") { sock, key in
                            try await sock.wrapAllSafe(dryRun: false, targets: nil, idempotencyKey: key)
                        }
                        wrappedCount = wrapRes.wrapped.count
                        if !wrapRes.failed.isEmpty {
                            self.warningNotice = self.l10n.wrapAllSafePartialFailureSummary(
                                wrapped: wrapRes.wrapped.count,
                                failed: wrapRes.failed.count
                            )
                        }
                    } catch let apiErr as ApiError where apiErr.code == .errNotFound || apiErr.code == .errUnsupportedWrap {
                        // Benign when no eligible direct servers exist for wrapping.
                    }
                }

                if self.brokerAlive && !self.v2KillSwitchActive && self.supportsV25 {
                    let sleepRes = try await self.performTrackedAction(actionId: "autopilot:sleep_all") { sock, key in
                        guard let key else { throw SocketClientError.missingIdempotencyKey }
                        return try await sock.proxySleepAll(idempotencyKey: key)
                    }
                    sleptCount = Int(
                        sleepRes["slept_count"]?.uint64Value
                            ?? sleepRes["slept"]?.uint64Value
                            ?? sleepRes["count"]?.uint64Value
                            ?? 0
                    )
                }

                if let fresh = try? await self.client.getSnapshot() {
                    self.applySnapshot(fresh)
                }
                self.refreshAudit()
                self.lastErrorMessage = nil
                self.bannerNotice = self.l10n.autopilotOptimizeSummary(
                    freedMb: freedMb,
                    wrappedCount: wrappedCount,
                    sleptCount: sleptCount,
                    totalSavedMb: self.estimatedSavedMb
                )
            } catch {
                if let fresh = try? await self.client.getSnapshot() {
                    self.applySnapshot(fresh)
                }
                self.recordError(error)
            }
        }
    }

    @discardableResult
    public func applyRecommendedSettingsFromOnboarding() async -> Bool {
        let committed = snapshot.map { SettingsDraft(snapshot: $0) } ?? settingsEditor.committed
        let recommended = SettingsDraft.recommended(preserving: committed)
        lastErrorMessage = nil
        do {
            try await executeSaveSettingsDraft(recommended, from: committed)
            settingsEditor.draft = recommended
            settingsEditor.didCommitSave(recommendedSaved: true)
            bannerNotice = l10n.noticeSettingsSaved
            refreshSnapshot()
            refreshAudit()
            return true
        } catch {
            if let fresh = try? await client.getSnapshot() {
                applySnapshot(fresh)
                settingsEditor.forceResetFromSnapshot(fresh)
            }
            recordError(error)
            return false
        }
    }

    private func executeSaveSettingsDraft(_ draft: SettingsDraft, from committed: SettingsDraft) async throws {
        if draft.lazyConfigChangedFrom(committed) {
            let idle = UInt32(max(2, min(60, draft.lazyIdleMinutes)))
            let actionId = "save_lazy_proxy:\(idle):\(draft.v2KillSwitchActive)"
            _ = try await performTrackedAction(actionId: actionId) { sock, key in
                guard let key else { throw SocketClientError.missingIdempotencyKey }
                return try await sock.updateLazyProxyConfig(
                    idleMinutes: idle,
                    killSwitch: draft.v2KillSwitchActive,
                    idempotencyKey: key
                )
            }
        }

        if draft.autoReapChangedFrom(committed) {
            let idle = UInt32(max(5, min(120, draft.autoIdleMinutes)))
            let actionId = "save_auto_reap"
            _ = try await performTrackedAction(actionId: actionId) { sock, key in
                guard let key else { throw SocketClientError.missingIdempotencyKey }
                return try await sock.updateAutoReap(
                    autoCleanOrphans: draft.autoCleanOrphans,
                    autoIdleEnabled: draft.autoIdleEnabled,
                    idleMinutes: idle,
                    protectedApps: draft.protectedApps,
                    idempotencyKey: key
                )
            }
        }

        if draft.openCodeChangedFrom(committed) {
            let idle = UInt32(max(5, min(120, draft.openCodeIdleMinutes)))
            let actionId = "save_opencode_sleep:\(draft.openCodeAutoSleepEnabled):\(draft.openCodeAutoSleepDryRun):\(idle)"
            _ = try await performTrackedAction(actionId: actionId) { sock, key in
                guard let key else { throw SocketClientError.missingIdempotencyKey }
                return try await sock.updateOpenCodeAutoSleep(
                    enabled: draft.openCodeAutoSleepEnabled,
                    dryRun: draft.openCodeAutoSleepDryRun,
                    idleMinutes: idle,
                    idempotencyKey: key
                )
            }
        }

        for change in draft.changedAutoWrapClients(from: committed) {
            let actionId = "save_auto_wrap:\(change.client):\(change.enabled)"
            _ = try await performTrackedAction(actionId: actionId) { sock, key in
                guard let key else { throw SocketClientError.missingIdempotencyKey }
                return try await sock.updateAutoWrapPolicy(
                    client: change.client,
                    enabled: change.enabled,
                    resetCircuitBreaker: false,
                    clearOptOutInstanceKey: nil,
                    idempotencyKey: key
                )
            }
        }
    }

    public func dismissRestartBanner(client clientName: String) {
        let actionId = "dismiss_restart_banner:\(clientName)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.dismissRestartBanner(client: clientName, idempotencyKey: key)
            return self.l10n.noticeDismissedRestartBanner(clientName)
        }
    }

    // MARK: - v2.3 Auto-Wrap, Review Queue, Binary Health, PATH & Reconcile Actions

    public func updateAutoWrapPolicy(
        client clientName: String,
        enabled: Bool,
        resetCircuitBreaker: Bool = false,
        clearOptOutInstanceKey: String? = nil
    ) {
        let actionId = "update_auto_wrap:\(clientName):\(enabled):\(resetCircuitBreaker):\(clearOptOutInstanceKey ?? "")"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.updateAutoWrapPolicy(
                client: clientName,
                enabled: enabled,
                resetCircuitBreaker: resetCircuitBreaker,
                clearOptOutInstanceKey: clearOptOutInstanceKey,
                idempotencyKey: key
            )
            return self.l10n.noticeAutoWrapUpdated(clientName)
        }
    }

    public func resetAutoWrapCircuitBreaker(client clientName: String) {
        let currentlyEnabled = snapshot?.autoWrap?.clients
            .first(where: { $0.client == clientName })?.enabled ?? false
        updateAutoWrapPolicy(
            client: clientName,
            enabled: currentlyEnabled,
            resetCircuitBreaker: true,
            clearOptOutInstanceKey: nil
        )
    }

    public func clearAutoWrapOptOut(client clientName: String, instanceKey: String) {
        let currentlyEnabled = snapshot?.autoWrap?.clients
            .first(where: { $0.client == clientName })?.enabled ?? true
        updateAutoWrapPolicy(
            client: clientName,
            enabled: currentlyEnabled,
            resetCircuitBreaker: false,
            clearOptOutInstanceKey: instanceKey
        )
    }

    public func pauseAutoWrap24h(client clientName: String? = nil, resume: Bool) {
        let actionId = "pause_auto_wrap_24h:\(clientName ?? "all"):\(resume)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.pauseAutoWrap24h(
                client: clientName,
                resume: resume,
                idempotencyKey: key
            )
            return resume ? self.l10n.noticeAutoWrapResumed : self.l10n.noticeAutoWrapPaused24h
        }
    }

    public func resolveReviewItem(
        instanceKey: String,
        approve: Bool,
        expectedConfigHmac: String
    ) {
        let actionId = "resolve_review:\(instanceKey):\(approve):\(expectedConfigHmac)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            let result = try await sock.resolveReviewItem(
                instanceKey: instanceKey,
                approve: approve,
                expectedConfigHmac: expectedConfigHmac,
                idempotencyKey: key
            )
            return self.applyReviewResolutionResult(
                result,
                instanceKey: instanceKey,
                approve: approve
            )
        }
    }

    @discardableResult
    public func applyReviewResolutionResult(
        _ result: JSONValue,
        instanceKey: String,
        approve: Bool
    ) -> String? {
        let superseded = result["superseded_by_newer_drift"]?.boolValue == true
        let resolved = result["resolved"]?.boolValue ?? true
        if superseded {
            let target = result["server"]?.stringValue ?? instanceKey
            self.bannerNotice = nil
            self.warningNotice = l10n.noticeReviewSupersededByNewerDrift(target)
            return nil
        }
        if !resolved {
            let target = result["server"]?.stringValue ?? instanceKey
            self.bannerNotice = nil
            self.warningNotice = l10n.noticeReviewNotResolved(target)
            return nil
        }
        self.warningNotice = nil
        return approve ? l10n.noticeReviewApproved(instanceKey) : l10n.noticeReviewRejected(instanceKey)
    }

    public func reResolveWrappedBinary(client clientName: String, serverName: String) {
        let actionId = "re_resolve_binary:\(clientName):\(serverName)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.reResolveWrappedBinary(
                client: clientName,
                serverName: serverName,
                idempotencyKey: key
            )
            return self.l10n.noticeBinaryReResolved(serverName)
        }
    }

    public func setServerAutoSleepEligible(client clientName: String, serverName: String, eligible: Bool) {
        let actionId = "set_auto_sleep_eligible:\(clientName):\(serverName):\(eligible)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.setServerAutoSleepEligible(
                client: clientName,
                serverName: serverName,
                eligible: eligible,
                idempotencyKey: key
            )
            return self.l10n.noticeAutoSleepEligibilityUpdated(serverName, eligible: eligible)
        }
    }

    public func refreshPathSnapshot(probeShell: Bool, confirmEntries: [String]? = nil) {
        let actionId = "refresh_path_snapshot:\(probeShell)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.refreshPathSnapshot(
                probeShell: probeShell,
                confirmEntries: confirmEntries,
                idempotencyKey: key
            )
            return self.l10n.noticePathSnapshotRefreshed
        }
    }

    public func confirmReconcileLegacyIdempotency() {
        guard let prompt = pendingReconcilePrompt else { return }
        let actionId = "reconcile_legacy:\(prompt.legacyKey)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.reconcileLegacyIdempotency(
                key: prompt.legacyKey,
                expectedStateHash: prompt.expectedStateHash,
                idempotencyKey: key
            )
            self.intentTracker.settle(actionId: prompt.actionId)
            self.pendingReconcilePrompt = nil
            return self.l10n.noticeReconcileCompleted(prompt.legacyKey)
        }
    }

    public func dismissReconcilePrompt() {
        if let prompt = pendingReconcilePrompt {
            intentTracker.settle(actionId: prompt.actionId)
            pendingReconcilePrompt = nil
        }
    }

    public func killLegacyDirectProcess(for entry: McpEntryDto) {
        guard let legacyPid = entry.legacyDirectPid, legacyPid > 0 else { return }
        guard let startAbstime = AppTerminator.readProcessStartAbstime(pid: pid_t(legacyPid)) else {
            lastErrorMessage = l10n.errorLegacyProcessGone(pid: legacyPid)
            return
        }
        prepareKillModal(
            title: "\(entry.name) (\(entry.client))",
            pid: legacyPid,
            startAbstime: startAbstime,
            isProtected: false,
            force: false
        )
    }

    // MARK: - v2 Lazy Proxy & OpenCode Sidecar Actions

    public func wrapMcp(
        client clientName: String,
        server: String,
        shareMode: String? = nil,
        dryRun: Bool = false
    ) {
        let modePart = shareMode ?? "default"
        let actionId = "wrap_mcp:\(clientName):\(server):\(modePart)"
        runTrackedAction(actionId: actionId, dryRun: dryRun) { sock, key in
            _ = try await sock.wrapMcp(
                client: clientName,
                server: server,
                shareMode: shareMode,
                dryRun: dryRun,
                idempotencyKey: key
            )
            return self.l10n.noticeWrap(client: clientName, server: server, dryRun: dryRun)
        }
    }

    public func unwrapMcp(
        client clientName: String,
        server: String,
        dryRun: Bool = false,
        cascadeLinks: Bool = false
    ) {
        let actionId = "unwrap_mcp:\(clientName):\(server):cascade=\(cascadeLinks)"
        let token = beginTrackedAction()
        let key = dryRun ? nil : intentTracker.key(forAction: actionId)
        let sock = self.client

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.endTrackedAction(token) }
            do {
                _ = try await sock.unwrapMcp(
                    client: clientName,
                    server: server,
                    dryRun: dryRun,
                    cascadeLinks: cascadeLinks,
                    idempotencyKey: key
                )
                if !dryRun {
                    self.intentTracker.settle(actionId: actionId)
                }
                if self.pendingCascadeUnwrap?.client == clientName && self.pendingCascadeUnwrap?.server == server {
                    self.pendingCascadeUnwrap = nil
                }
                self.lastErrorMessage = nil
                self.bannerNotice = self.l10n.noticeUnwrap(client: clientName, server: server, dryRun: dryRun)
                self.refreshSnapshot()
                self.refreshAudit()
            } catch let apiErr as ApiError where apiErr.code == .errConfigConflict && !cascadeLinks {
                if !dryRun {
                    self.intentTracker.settle(actionId: actionId)
                }
                let entryLinks = self.snapshot?.mcps.first(where: {
                    $0.client == clientName && $0.name == server
                })?.syncedLinks.map(\.targetClient) ?? []
                let linkedClients: [String]
                if !entryLinks.isEmpty {
                    linkedClients = entryLinks
                } else if let conflict = apiErr.conflict {
                    linkedClients = [conflict.targetClient]
                } else {
                    linkedClients = []
                }
                self.pendingCascadeUnwrap = CascadeUnwrapPrompt(
                    client: clientName,
                    server: server,
                    linkedClients: linkedClients,
                    serverMessage: apiErr.message
                )
            } catch {
                self.handleTrackedActionError(actionId: actionId, keyUsed: key, error: error)
            }
        }
    }

    // MARK: - v2.2 Batch Wrap, Cross-App Sync, Lock Break & User Profiles

    @discardableResult
    public func previewWrapAllSafe() async throws -> WrapAllSafeResult {
        try await performTrackedAction(actionId: "wrap_all_safe:preview", dryRun: true) { sock, _ in
            try await sock.wrapAllSafe(dryRun: true, targets: nil, idempotencyKey: nil)
        }
    }

    @discardableResult
    public func executeWrapAllSafe(targets: [[String]]? = nil) async throws -> WrapAllSafeResult {
        let targetDesc = targets?
            .map { $0.joined(separator: ":") }
            .sorted()
            .joined(separator: ",") ?? "all"
        let actionId = "wrap_all_safe:\(targetDesc)"
        let result = try await performTrackedAction(actionId: actionId) { sock, key in
            try await sock.wrapAllSafe(
                dryRun: false,
                targets: targets,
                idempotencyKey: key
            )
        }

        if !result.failed.isEmpty {
            // Partial failure MUST NEVER display global success.
            bannerNotice = nil
            lastErrorMessage = l10n.wrapAllSafePartialFailureSummary(
                wrapped: result.wrapped.count,
                failed: result.failed.count
            )
        } else {
            lastErrorMessage = nil
            bannerNotice = l10n.wrapAllSafeSuccessSummary(
                wrapped: result.wrapped.count,
                skipped: result.skipped.count
            )
        }

        refreshSnapshot()
        refreshAudit()
        return result
    }

    @discardableResult
    public func syncServerToClients(
        sourceClient: String,
        sourceServer: String,
        targetClients: [String],
        conflictPolicy: String = "skip",
        allowStatefulSync: Bool = false,
        dryRun: Bool = false
    ) async throws -> SyncServerResult {
        let targetsPart = targetClients.sorted().joined(separator: ",")
        let actionId = "sync_server:\(sourceClient):\(sourceServer):\(targetsPart):\(conflictPolicy):\(allowStatefulSync)"
        lastSyncConflict = nil

        do {
            let result = try await performTrackedAction(actionId: actionId, dryRun: dryRun) { sock, key in
                try await sock.syncServerToClients(
                    sourceClient: sourceClient,
                    sourceServer: sourceServer,
                    targetClients: targetClients,
                    conflictPolicy: conflictPolicy,
                    allowStatefulSync: allowStatefulSync,
                    dryRun: dryRun,
                    idempotencyKey: key
                )
            }
            if let conflict = result.skippedConflicts.first {
                lastSyncConflict = conflict
            }
            if !result.warnings.isEmpty {
                warningNotice = result.warnings.joined(separator: " · ")
            }
            if !result.synced.isEmpty {
                if result.skippedConflicts.isEmpty {
                    lastErrorMessage = nil
                }
                bannerNotice = l10n.noticeSyncCompleted(
                    count: result.synced.count,
                    server: sourceServer,
                    dryRun: dryRun
                )
            }
            if !dryRun {
                refreshSnapshot()
                refreshAudit()
            }
            return result
        } catch let apiErr as ApiError where apiErr.code == .errConfigConflict {
            lastSyncConflict = apiErr.conflict
            throw apiErr
        }
    }

    public func unsyncServer(
        sourceServerId: String,
        targetClient: String,
        targetServerName: String,
        dryRun: Bool = false
    ) {
        let actionId = "unsync:\(sourceServerId):\(targetClient):\(targetServerName)"
        runTrackedAction(actionId: actionId, dryRun: dryRun) { sock, key in
            _ = try await sock.unsyncServer(
                sourceServerId: sourceServerId,
                targetClient: targetClient,
                targetServerName: targetServerName,
                dryRun: dryRun,
                idempotencyKey: key
            )
            return self.l10n.noticeUnsyncCompleted(client: targetClient, server: targetServerName)
        }
    }

    public func breakServerLock(serverId: String) {
        let actionId = "break_server_lock:\(serverId)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.breakServerLock(serverId: serverId, idempotencyKey: key)
            return self.l10n.noticeBreakServerLock(serverId)
        }
    }

    public func saveCurrentProfile(
        name: String,
        description: String = "",
        overwrite: Bool = false
    ) async throws {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let actionId = "save_profile:\(trimmed):overwrite=\(overwrite)"
        _ = try await performTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            return try await sock.saveCurrentProfile(
                name: trimmed,
                description: description,
                overwrite: overwrite,
                idempotencyKey: key
            )
        }
        lastErrorMessage = nil
        bannerNotice = l10n.noticeProfileSaved(name: trimmed)
        refreshSnapshot()
        refreshAudit()
    }

    public func deleteProfile(name: String) {
        let actionId = "delete_profile:\(name)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.deleteProfile(name: name, idempotencyKey: key)
            return self.l10n.noticeProfileDeleted(name: name)
        }
    }

    public func unwrapAll(dryRun: Bool = false) {
        let actionId = "unwrap_all"
        runTrackedAction(actionId: actionId, dryRun: dryRun) { sock, key in
            let result = try await sock.unwrapAll(dryRun: dryRun, idempotencyKey: key)
            let count = result["unwrapped"]?.uint64Value
            return self.l10n.noticeUnwrapAll(count: count, dryRun: dryRun)
        }
    }

    public func proxyWake(serverId: String) {
        let actionId = "proxy_wake:\(serverId)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.proxyWake(serverId: serverId, idempotencyKey: key)
            return self.l10n.noticeProxyWake(serverId)
        }
    }

    public func proxySleep(serverId: String) {
        let actionId = "proxy_sleep:\(serverId)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.proxySleep(serverId: serverId, idempotencyKey: key)
            return self.l10n.noticeProxySleep(serverId)
        }
    }

    public func proxyRefresh(serverId: String) {
        let actionId = "proxy_refresh:\(serverId)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.proxyRefresh(serverId: serverId, idempotencyKey: key)
            return self.l10n.noticeProxyRefresh(serverId)
        }
    }

    // MARK: - v2.5 Tool Governance, Sleep All, Tool-Call Stats & Remote Probe

    public func listServerTools(serverId: String) async throws -> ServerToolsResponseDto {
        try await client.listServerTools(serverId: serverId)
    }

    @discardableResult
    public func setServerToolPolicy(
        serverId: String,
        serverName: String,
        mode: String? = nil,
        setTools: [ToolPolicyEntryDto] = [],
        reset: Bool = false
    ) async throws -> Bool {
        let toolsDesc = setTools.map { "\($0.toolName)=\($0.enabled)" }.joined(separator: ",")
        let actionId = "set_tool_policy:\(serverId):\(mode ?? "-"):\(reset):\(toolsDesc)"
        let reply = try await performTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            return try await sock.setServerToolPolicyWithReplay(
                serverId: serverId,
                mode: mode,
                setTools: setTools,
                reset: reset,
                idempotencyKey: key
            )
        }
        let brokerConfirmed = (reply.value["broker_applied"]?.boolValue == true) && !reply.replayed
        let isPureBrokerReload = (mode == nil && setTools.isEmpty && !reset)
        lastErrorMessage = nil
        if brokerConfirmed || !isPureBrokerReload {
            bannerNotice = reset
                ? l10n.noticeToolPolicyReset(serverName: serverName)
                : l10n.noticeToolPolicyUpdated(serverName: serverName)
        }
        refreshSnapshot()
        refreshAudit()
        return brokerConfirmed
    }

    @discardableResult
    public func setToolPinStrictBlock(
        serverId: String,
        serverName: String,
        strictBlock: Bool,
        reloadOnly: Bool = false
    ) async throws -> Bool {
        let actionId = "set_tool_pin_strict_block:\(serverId):\(strictBlock):\(reloadOnly)"
        let reply = try await performTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            return try await sock.setToolPinStrictBlockWithReplay(
                serverId: serverId,
                strictBlock: strictBlock,
                reloadOnly: reloadOnly,
                idempotencyKey: key
            )
        }
        let brokerConfirmed = (reply.value["broker_applied"]?.boolValue == true) && !reply.replayed
        lastErrorMessage = nil
        if brokerConfirmed && !reloadOnly {
            bannerNotice = l10n.noticeStrictBlockUpdated(serverName: serverName, enabled: strictBlock)
        }
        refreshSnapshot()
        refreshAudit()
        return brokerConfirmed
    }

    /// Triggers a fresh, non-destructive broker policy reload using a brand-new idempotency key
    /// so a cached replayed ACK can never falsely clear a pending broker-sync warning.
    @discardableResult
    public func retryServerToolPolicyBrokerSync(
        serverId: String,
        serverName: String
    ) async throws -> Bool {
        let freshKey = UUID().uuidString.lowercased()
        let token = beginTrackedAction()
        defer { endTrackedAction(token) }
        let reply = try await client.setServerToolPolicyWithReplay(
            serverId: serverId,
            mode: nil,
            setTools: [],
            reset: false,
            idempotencyKey: freshKey
        )
        let brokerConfirmed = (reply.value["broker_applied"]?.boolValue == true) && !reply.replayed
        lastErrorMessage = nil
        if brokerConfirmed {
            bannerNotice = l10n.noticeToolPolicySynced(serverName: serverName)
        }
        refreshSnapshot()
        refreshAudit()
        return brokerConfirmed
    }

    /// Triggers a fresh, reload-only broker pin sync (`reload_only: true`, brand-new idempotency key)
    /// that NEVER writes `strict_block` or advances the pin revision, preventing concurrent edit clobbering
    /// and ensuring a replayed ACK can never falsely clear a pending broker-sync warning.
    @discardableResult
    public func retryToolPinBrokerSync(
        serverId: String,
        serverName: String
    ) async throws -> Bool {
        let freshKey = UUID().uuidString.lowercased()
        let token = beginTrackedAction()
        defer { endTrackedAction(token) }
        let reply = try await client.setToolPinStrictBlockWithReplay(
            serverId: serverId,
            strictBlock: false,
            reloadOnly: true,
            idempotencyKey: freshKey
        )
        let brokerConfirmed = (reply.value["broker_applied"]?.boolValue == true) && !reply.replayed
        lastErrorMessage = nil
        if brokerConfirmed {
            bannerNotice = l10n.noticeToolPinSynced(serverName: serverName)
        }
        refreshSnapshot()
        refreshAudit()
        return brokerConfirmed
    }

    public func proxySleepAll() {
        guard isConnected, supportsV25 else { return }
        let actionId = "proxy_sleep_all"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            let result = try await sock.proxySleepAll(idempotencyKey: key)
            let count = result["slept_count"]?.uint64Value
                ?? result["slept"]?.uint64Value
                ?? result["count"]?.uint64Value
            return self.l10n.noticeProxySleepAll(count: count)
        }
    }

    public func getToolCallStats(
        serverId: String? = nil,
        limit: UInt32? = nil
    ) async throws -> ToolCallStatsResponseDto {
        try await client.getToolCallStats(serverId: serverId, limit: limit)
    }

    /// Canonicalizes a remote display URL for endpoint-identity comparison by lowercasing
    /// scheme and host and normalizing numeric ports (`:08443` -> `:8443`, stripping default
    /// `:80`/`:443`) while preserving path case and `<redacted>` tokens.
    public static func canonicalRemoteUrlForComparison(_ raw: String?) -> String {
        let trimmed = (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        guard let schemeRange = trimmed.range(of: "://") else {
            return trimmed
        }
        let scheme = trimmed[..<schemeRange.lowerBound].lowercased()
        let afterScheme = trimmed[schemeRange.upperBound...]
        let authorityEnd = afterScheme.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" })
            ?? afterScheme.endIndex
        let authority = afterScheme[..<authorityEnd]
        let remainder = afterScheme[authorityEnd...]
        let canonicalAuthority: String
        if let atIdx = authority.lastIndex(of: "@") {
            let userInfo = authority[...atIdx]
            let hostPort = normalizeHostPort(authority[authority.index(after: atIdx)...], scheme: scheme)
            canonicalAuthority = "\(userInfo)\(hostPort)"
        } else {
            canonicalAuthority = normalizeHostPort(authority, scheme: scheme)
        }
        return "\(scheme)://\(canonicalAuthority)\(remainder)"
    }

    private static func normalizeHostPort(_ hostPort: Substring, scheme: String) -> String {
        let lower = hostPort.lowercased()
        let hostPart: Substring
        let portStr: Substring?
        if lower.hasPrefix("[") {
            if let closeBracket = lower.firstIndex(of: "]") {
                let afterBracket = lower.index(after: closeBracket)
                if afterBracket < lower.endIndex, lower[afterBracket] == ":" {
                    hostPart = lower[...closeBracket]
                    portStr = lower[lower.index(after: afterBracket)...]
                } else {
                    hostPart = lower[...]
                    portStr = nil
                }
            } else {
                return lower
            }
        } else if let colon = lower.lastIndex(of: ":"),
                  lower.firstIndex(of: ":") == colon
        {
            hostPart = lower[..<colon]
            portStr = lower[lower.index(after: colon)...]
        } else {
            hostPart = lower[...]
            portStr = nil
        }

        guard let portStr else { return String(hostPart) }
        if portStr.isEmpty {
            // Preserve explicit empty port (`example.org:`) distinct from omitted port (`example.org`).
            return "\(hostPart):"
        }
        guard portStr.allSatisfy({ $0.isASCII && $0.isNumber }),
              let portNum = UInt16(portStr)
        else {
            return "\(hostPart):\(portStr)"
        }
        if (scheme == "http" && portNum == 80) || (scheme == "https" && portNum == 443) {
            return String(hostPart)
        }
        return "\(hostPart):\(portNum)"
    }

    public static func remoteProbeKey(
        client: String,
        serverName: String,
        urlDisplay: String? = nil,
        remoteTransport: String? = nil,
        remoteHasHeaders: Bool = false
    ) -> String {
        let url = canonicalRemoteUrlForComparison(urlDisplay)
        let transport = (remoteTransport ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return "\(client)::\(serverName)::\(url)::\(transport)::\(remoteHasHeaders ? "hdr" : "nohdr")"
    }

    public static func remoteProbeKey(for entry: McpEntryDto) -> String {
        remoteProbeKey(
            client: entry.client,
            serverName: entry.name,
            urlDisplay: entry.remoteUrlDisplay,
            remoteTransport: entry.remoteTransport,
            remoteHasHeaders: entry.remoteHasHeaders
        )
    }

    private func currentGlobalRemoteEntry(matchingKey key: String) -> McpEntryDto? {
        snapshot?.mcps.first {
            $0.isRemote && !$0.projectScoped && Self.remoteProbeKey(for: $0) == key
        }
    }

    public func probeRemoteMcp(for entry: McpEntryDto) {
        guard entry.isRemote, !entry.projectScoped else { return }
        startRemoteProbe(
            client: entry.client,
            serverName: entry.name,
            urlDisplay: entry.remoteUrlDisplay,
            remoteTransport: entry.remoteTransport,
            remoteHasHeaders: entry.remoteHasHeaders
        )
    }

    public func probeRemoteMcp(
        client clientName: String,
        serverName: String,
        urlDisplay: String? = nil,
        remoteTransport: String? = nil,
        remoteHasHeaders: Bool? = nil
    ) {
        let matchedEntry = snapshot?.mcps.first {
            $0.isRemote && !$0.projectScoped && $0.client == clientName && $0.name == serverName
        }
        startRemoteProbe(
            client: clientName,
            serverName: serverName,
            urlDisplay: urlDisplay ?? matchedEntry?.remoteUrlDisplay,
            remoteTransport: remoteTransport ?? matchedEntry?.remoteTransport,
            remoteHasHeaders: remoteHasHeaders ?? matchedEntry?.remoteHasHeaders ?? false
        )
    }

    private func startRemoteProbe(
        client clientName: String,
        serverName: String,
        urlDisplay: String?,
        remoteTransport: String?,
        remoteHasHeaders: Bool
    ) {
        guard let vm = dashboardViewModel, isConnected, supportsV25 else { return }
        let key = Self.remoteProbeKey(
            client: clientName,
            serverName: serverName,
            urlDisplay: urlDisplay,
            remoteTransport: remoteTransport,
            remoteHasHeaders: remoteHasHeaders
        )
        guard vm.activeProbeTokens[key] == nil else { return }
        let expectedDashboardId = ObjectIdentifier(vm)
        let expectedDashboardGen = dashboardGeneration
        let expectedUrl = Self.canonicalRemoteUrlForComparison(urlDisplay)
        let probeToken = UUID()
        vm.activeProbeTokens[key] = probeToken

        vm.trackTask { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.isCurrentDashboard(expectedDashboardId, generation: expectedDashboardGen),
                   self.dashboardViewModel?.activeProbeTokens[key] == probeToken
                {
                    self.dashboardViewModel?.activeProbeTokens.removeValue(forKey: key)
                }
            }
            do {
                let result = try await self.client.probeRemoteMcp(
                    client: clientName,
                    serverName: serverName
                )
                guard !Task.isCancelled,
                      self.isCurrentDashboard(expectedDashboardId, generation: expectedDashboardGen),
                      let currentVm = self.dashboardViewModel,
                      currentVm.activeProbeTokens[key] == probeToken
                else { return }
                if self.snapshot != nil && self.currentGlobalRemoteEntry(matchingKey: key) == nil {
                    return
                }
                let probedUrl = Self.canonicalRemoteUrlForComparison(result.urlDisplay)
                if !expectedUrl.isEmpty && !probedUrl.isEmpty && probedUrl != expectedUrl {
                    // Disk config changed before the snapshot caught up; drop mismatched result and resync.
                    self.refreshSnapshot()
                    return
                }
                currentVm.remoteProbeResults[key] = result
            } catch {
                guard !Task.isCancelled,
                      self.isCurrentDashboard(expectedDashboardId, generation: expectedDashboardGen),
                      let currentVm = self.dashboardViewModel,
                      currentVm.activeProbeTokens[key] == probeToken
                else { return }
                if self.snapshot != nil && self.currentGlobalRemoteEntry(matchingKey: key) == nil {
                    return
                }
                currentVm.remoteProbeResults[key] = RemoteProbeResultDto(
                    client: clientName,
                    serverName: serverName,
                    urlDisplay: expectedUrl,
                    reachable: false,
                    statusCode: nil,
                    latencyMs: 0,
                    detectedTransport: "",
                    deprecatedSse: false,
                    oauthRequired: false,
                    authorizationServers: [],
                    scopesSupported: [],
                    error: self.friendlyErrorMessage(error)
                )
            }
        }
    }

    public func dismissRemoteProbeResult(for entry: McpEntryDto) {
        let key = Self.remoteProbeKey(for: entry)
        dashboardViewModel?.remoteProbeResults.removeValue(forKey: key)
    }

    public func dismissRemoteProbeResult(client clientName: String, serverName: String) {
        guard let vm = dashboardViewModel else { return }
        let prefix = "\(clientName)::\(serverName)::"
        let matchingKeys = vm.remoteProbeResults.keys.filter { $0.hasPrefix(prefix) }
        for key in matchingKeys {
            vm.remoteProbeResults.removeValue(forKey: key)
        }
    }

    public func updateOpenCodeAutoSleep(
        enabled: Bool,
        dryRun: Bool,
        idleMinutes: UInt32
    ) {
        let actionId = "update_open_code_auto_sleep:\(enabled):\(dryRun):\(idleMinutes)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.updateOpenCodeAutoSleep(
                enabled: enabled,
                dryRun: dryRun,
                idleMinutes: idleMinutes,
                idempotencyKey: key
            )
            return self.l10n.noticeOpenCodeAutoSleep(
                enabled: enabled,
                dryRun: dryRun,
                idleMinutes: idleMinutes
            )
        }
    }

    public func updateLazyProxyConfig(idleMinutes: UInt32, killSwitch: Bool) {
        let actionId = "update_lazy_proxy_config:\(idleMinutes):\(killSwitch)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.updateLazyProxyConfig(
                idleMinutes: idleMinutes,
                killSwitch: killSwitch,
                idempotencyKey: key
            )
            return self.l10n.noticeLazyProxyConfig(idleMinutes: idleMinutes, killSwitch: killSwitch)
        }
    }

    private func beginTrackedAction() -> UUID {
        let token = UUID()
        inFlightActions.insert(token)
        isBusyAction = !inFlightActions.isEmpty
        return token
    }

    private func endTrackedAction(_ token: UUID) {
        inFlightActions.remove(token)
        isBusyAction = !inFlightActions.isEmpty
    }

    private func performTrackedAction<R>(
        actionId: String,
        dryRun: Bool = false,
        operation: @MainActor (SocketClient, String?) async throws -> R
    ) async throws -> R {
        let key = dryRun ? nil : intentTracker.key(forAction: actionId)
        let token = beginTrackedAction()
        defer { endTrackedAction(token) }

        do {
            let result = try await operation(client, key)
            if !dryRun {
                intentTracker.settle(actionId: actionId)
            }
            return result
        } catch {
            handleTrackedActionError(actionId: actionId, keyUsed: key, error: error, recordMessage: false)
            throw error
        }
    }

    private func runTrackedAction(
        actionId: String,
        dryRun: Bool = false,
        operation: @escaping @MainActor (SocketClient, String?) async throws -> String?
    ) {
        let key = dryRun ? nil : intentTracker.key(forAction: actionId)
        let token = beginTrackedAction()
        let sock = self.client

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.endTrackedAction(token) }
            do {
                let notice = try await operation(sock, key)
                if !dryRun {
                    self.intentTracker.settle(actionId: actionId)
                }
                self.lastErrorMessage = nil
                if let notice {
                    self.bannerNotice = notice
                }
                self.refreshSnapshot()
                self.refreshAudit()
            } catch {
                self.handleTrackedActionError(actionId: actionId, keyUsed: key, error: error)
            }
        }
    }

    private func handleTrackedActionError(
        actionId: String,
        keyUsed: String?,
        error: Error,
        recordMessage: Bool = true
    ) {
        if let apiErr = error as? ApiError,
           apiErr.code == .errIdempotencyReconcileRequired || apiErr.code == .errTxReconcileRequired
        {
            let summary = apiErr.reconcileSummary
            let legacyKey = summary?["key"]?.stringValue ?? keyUsed ?? actionId
            let stateHash = summary?["expected_state_hash"]?.stringValue
                ?? summary?["state_hash"]?.stringValue
            let opHint = summary?["op_hint"]?.stringValue
            let targetHint = summary?["target_hint"]?.stringValue
            pendingReconcilePrompt = ReconcileLegacyPrompt(
                actionId: actionId,
                legacyKey: legacyKey,
                expectedStateHash: stateHash,
                opHint: opHint,
                targetHint: targetHint,
                message: friendlyErrorMessage(apiErr)
            )
            if recordMessage {
                lastErrorMessage = friendlyErrorMessage(apiErr)
            }
            return
        }
        intentTracker.settleIfTerminal(actionId: actionId, error: error)
        if recordMessage {
            recordError(error)
        }
    }

    // MARK: - Dry-Run Subtree Preview & 2-Step Protected Kill Modal

    public func prepareKillModal(
        title: String,
        pid: UInt32,
        startAbstime: UInt64,
        isProtected: Bool,
        force: Bool = false
    ) {
        guard let vm = dashboardViewModel else { return }
        vm.trackTask { @MainActor [weak self] in
            guard let self else { return }
            do {
                let preview = try await self.client.killProcess(
                    pid: pid,
                    startAbstime: startAbstime,
                    force: force,
                    dryRun: true,
                    confirmNonce: nil,
                    idempotencyKey: nil
                )
                var nonceDto: UiConfirmNonceDto? = nil
                if isProtected {
                    nonceDto = try await self.client.requestUiConfirmNonce(
                        pid: pid,
                        startAbstime: startAbstime,
                        action: "kill_protected"
                    )
                }
                if !Task.isCancelled {
                    self.dashboardViewModel?.killModal = KillModalState(
                        title: title,
                        pid: pid,
                        startAbstime: startAbstime,
                        isProtected: isProtected,
                        targetPids: preview.targetPids.isEmpty ? [pid] : preview.targetPids,
                        estimatedFreeMb: preview.estimatedFreeMb,
                        expectedConfirmationPhrase: self.l10n.killConfirmPhrase,
                        force: force,
                        confirmNonce: nonceDto,
                        nonceExpired: false
                    )
                }
            } catch {
                if !Task.isCancelled {
                    self.recordError(error)
                }
            }
        }
    }

    private func killActionId(for modal: KillModalState) -> String {
        "kill:\(modal.pid):\(modal.startAbstime):\(modal.force)"
    }

    public func refreshKillConfirmationNonce() {
        guard var modal = dashboardViewModel?.killModal else { return }
        let actionId = killActionId(for: modal)
        intentTracker.settle(actionId: actionId)
        modal.isSubmitting = true
        modal.errorMessage = nil
        dashboardViewModel?.killModal = modal

        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let freshNonce = try await self.client.requestUiConfirmNonce(
                    pid: modal.pid,
                    startAbstime: modal.startAbstime,
                    action: "kill_protected"
                )
                self.intentTracker.settle(actionId: actionId)
                self.dashboardViewModel?.killModal?.confirmNonce = freshNonce
                self.dashboardViewModel?.killModal?.nonceExpired = false
                self.dashboardViewModel?.killModal?.isSubmitting = false
            } catch {
                self.dashboardViewModel?.killModal?.isSubmitting = false
                self.dashboardViewModel?.killModal?.errorMessage = self.friendlyErrorMessage(error)
            }
        }
    }

    public func executeConfirmedKill() {
        guard var modal = dashboardViewModel?.killModal else { return }
        if modal.isProtected && modal.typedConfirmation.trimmingCharacters(in: .whitespacesAndNewlines) != modal.expectedConfirmationPhrase {
            modal.errorMessage = l10n.killMustTypeExact(modal.expectedConfirmationPhrase)
            dashboardViewModel?.killModal = modal
            return
        }

        let actionId = killActionId(for: modal)
        let key = intentTracker.key(forAction: actionId)
        modal.isSubmitting = true
        modal.errorMessage = nil
        dashboardViewModel?.killModal = modal

        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let accepted = try await self.client.killProcess(
                    pid: modal.pid,
                    startAbstime: modal.startAbstime,
                    force: modal.force,
                    dryRun: false,
                    confirmNonce: modal.confirmNonce?.nonce,
                    idempotencyKey: key
                )
                self.intentTracker.settle(actionId: actionId)
                self.dashboardViewModel?.killModal = nil
                self.lastErrorMessage = nil
                self.bannerNotice = self.l10n.noticeKillingPid(
                    pid: accepted.pid,
                    jobPrefix: String(accepted.jobId.uuidString.prefix(8))
                )
                self.pollKillJob(jobId: accepted.jobId)
            } catch let apiErr as ApiError where apiErr.code == .errNonceExpired {
                // Gracefully prompt user to re-confirm & allow re-issuing a fresh nonce with a fresh idempotency key.
                self.intentTracker.settle(actionId: actionId)
                self.dashboardViewModel?.killModal?.isSubmitting = false
                self.dashboardViewModel?.killModal?.nonceExpired = true
                self.dashboardViewModel?.killModal?.confirmNonce = nil
                self.dashboardViewModel?.killModal?.typedConfirmation = ""
                self.dashboardViewModel?.killModal?.errorMessage = self.l10n.killNonceExpiredRetry
            } catch {
                self.dashboardViewModel?.killModal?.isSubmitting = false
                self.dashboardViewModel?.killModal?.errorMessage = self.friendlyErrorMessage(error)
            }
        }
    }

    public func dismissKillModal() {
        if let modal = dashboardViewModel?.killModal {
            intentTracker.settle(actionId: killActionId(for: modal))
        }
        dashboardViewModel?.killModal = nil
    }

    private func pollKillJob(jobId: UUID) {
        guard let vm = dashboardViewModel else { return }
        vm.trackTask { @MainActor [weak self] in
            guard let self else { return }
            for _ in 0..<20 {
                try? await Task.sleep(nanoseconds: 500_000_000)
                if Task.isCancelled { return }
                do {
                    let status = try await self.client.jobStatus(jobId: jobId)
                    self.dashboardViewModel?.activeJobs[jobId] = status
                    if status.state == .completed || status.state == .failed {
                        if status.state == .completed {
                            self.lastErrorMessage = nil
                            self.bannerNotice = self.l10n.noticeKillCompleted(
                                pid: status.pid,
                                freedMb: status.freedMb
                            )
                        } else if let err = status.error {
                            self.lastErrorMessage = self.friendlyErrorMessage(err)
                        }
                        self.refreshSnapshot()
                        self.refreshAudit()
                        return
                    }
                } catch {
                    return
                }
            }
        }
    }

    // MARK: - v2.4 Dev Ports Discovery, Zero-Background-Polling & Frozen Kill Modal

    private func startAppActivityObservers() {
        guard appActivityObservers.isEmpty else { return }
        let names: [Notification.Name] = [
            NSApplication.didBecomeActiveNotification,
            NSApplication.didResignActiveNotification,
            NSWindow.didBecomeKeyNotification,
            NSWindow.didResignKeyNotification,
        ]
        for name in names {
            let obs = NotificationCenter.default.addObserver(
                forName: name,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.updatePortsAutoRefreshLoop()
                }
            }
            appActivityObservers.append(obs)
        }
    }

    public var shouldRunPortsAutoRefresh: Bool {
        started
            && isConnected
            && supportsDevPorts
            && isDashboardVisible
            && dashboardViewModel?.selectedTab == .ports
            && isAppActiveForPortsPolling()
    }

    public func updatePortsAutoRefreshLoop() {
        guard shouldRunPortsAutoRefresh else {
            stopPortsAutoRefreshLoop()
            return
        }
        guard portsAutoRefreshTask == nil else { return }
        isPortsAutoRefreshActive = true
        let intervalNs = portsAutoRefreshIntervalNanoseconds
        portsAutoRefreshTask = Task { @MainActor [weak self] in
            while let self, !Task.isCancelled {
                try? await Task.sleep(nanoseconds: intervalNs)
                if Task.isCancelled || !self.shouldRunPortsAutoRefresh {
                    break
                }
                if self.dashboardViewModel?.portKillModal == nil {
                    await self.performDevPortsFetch(refresh: true)
                }
            }
            self?.isPortsAutoRefreshActive = false
            self?.portsAutoRefreshTask = nil
        }
    }

    private func stopPortsAutoRefreshLoop() {
        portsAutoRefreshTask?.cancel()
        portsAutoRefreshTask = nil
        isPortsAutoRefreshActive = false
    }

    public func refreshDevPorts(refresh: Bool = false) {
        guard let vm = dashboardViewModel else { return }
        guard isConnected else { return }
        guard supportsDevPorts else {
            vm.devPortsSnapshot = nil
            vm.devPortsError = nil
            vm.isLoadingDevPorts = false
            cachedDevPortsCount = nil
            return
        }
        let expectedDashboardId = ObjectIdentifier(vm)
        let expectedDashboardGen = dashboardGeneration
        portsFetchGeneration &+= 1
        let fetchGen = portsFetchGeneration
        let includeAll = vm.portsShowAll
        vm.isLoadingDevPorts = true
        vm.devPortsError = nil

        vm.trackTask { @MainActor [weak self] in
            guard let self else { return }
            await self.performDevPortsFetch(
                refresh: refresh,
                includeAll: includeAll,
                fetchGen: fetchGen,
                expectedDashboardId: expectedDashboardId,
                expectedDashboardGen: expectedDashboardGen
            )
        }
    }

    private func performDevPortsFetch(refresh: Bool) async {
        guard let vm = dashboardViewModel else { return }
        guard isConnected && supportsDevPorts else { return }
        let expectedDashboardId = ObjectIdentifier(vm)
        let expectedDashboardGen = dashboardGeneration
        portsFetchGeneration &+= 1
        let fetchGen = portsFetchGeneration
        let includeAll = vm.portsShowAll
        vm.isLoadingDevPorts = true
        vm.devPortsError = nil
        await performDevPortsFetch(
            refresh: refresh,
            includeAll: includeAll,
            fetchGen: fetchGen,
            expectedDashboardId: expectedDashboardId,
            expectedDashboardGen: expectedDashboardGen
        )
    }

    private func performDevPortsFetch(
        refresh: Bool,
        includeAll: Bool,
        fetchGen: UInt64,
        expectedDashboardId: ObjectIdentifier,
        expectedDashboardGen: UInt64
    ) async {
        guard isConnected && supportsDevPorts else { return }
        defer {
            if self.portsFetchGeneration == fetchGen,
               self.isCurrentDashboard(expectedDashboardId, generation: expectedDashboardGen)
            {
                self.dashboardViewModel?.isLoadingDevPorts = false
            }
        }

        do {
            let response = try await client.listDevPorts(refresh: refresh, includeAll: includeAll)
            guard !Task.isCancelled,
                  self.portsFetchGeneration == fetchGen,
                  self.isCurrentDashboard(expectedDashboardId, generation: expectedDashboardGen),
                  let currentVm = dashboardViewModel
            else {
                return
            }
            currentVm.devPortsSnapshot = response
            currentVm.devPortsError = nil
            cachedDevPortsCount = response.groups.count
        } catch {
            guard !Task.isCancelled,
                  self.portsFetchGeneration == fetchGen,
                  self.isCurrentDashboard(expectedDashboardId, generation: expectedDashboardGen),
                  let currentVm = dashboardViewModel
            else {
                return
            }
            if let apiErr = error as? ApiError,
               apiErr.code == .errUnsupportedCommand || apiErr.code == .errInvalidJson
            {
                currentVm.devPortsError = l10n.portsRequiresDaemonV24Title
            } else {
                currentVm.devPortsError = friendlyErrorMessage(error)
            }
        }
    }

    private func isCurrentDashboard(
        _ dashboardId: ObjectIdentifier,
        generation: UInt64
    ) -> Bool {
        dashboardGeneration == generation
            && dashboardViewModel.map(ObjectIdentifier.init) == dashboardId
    }

    private func isActivePortKillModal(
        dashboardId: ObjectIdentifier,
        dashboardGeneration: UInt64,
        modalId: UUID
    ) -> Bool {
        isCurrentDashboard(dashboardId, generation: dashboardGeneration)
            && dashboardViewModel?.portKillModal?.id == modalId
    }

    private func isCurrentPortKillRePrepare(
        dashboardId: ObjectIdentifier,
        dashboardGeneration: UInt64,
        modalId: UUID,
        seq: UInt64
    ) -> Bool {
        isActivePortKillModal(
            dashboardId: dashboardId,
            dashboardGeneration: dashboardGeneration,
            modalId: modalId
        ) && portKillRePrepareSeq == seq
    }

    public func preparePortKillModal(
        snapshotId: String,
        port: UInt16,
        targetOwners: [PortOwnerRef],
        immediateKill: Bool = false
    ) {
        guard let vm = dashboardViewModel else { return }
        guard supportsDevPorts else {
            lastErrorMessage = l10n.portsRequiresDaemonV24Title
            return
        }
        guard !isOpeningPortKillModal, vm.portKillModal == nil else { return }

        let expectedDashboardId = ObjectIdentifier(vm)
        let expectedDashboardGen = dashboardGeneration
        isOpeningPortKillModal = true
        portKillOpenSeq &+= 1
        let openSeq = portKillOpenSeq
        let idempotencyKey = UUID().uuidString.lowercased()

        vm.trackTask { @MainActor [weak self] in
            guard let self else { return }
            defer {
                if self.portKillOpenSeq == openSeq {
                    self.isOpeningPortKillModal = false
                }
            }
            do {
                let response = try await self.client.prepareKillPort(
                    snapshotId: snapshotId,
                    port: port,
                    targetOwners: targetOwners,
                    immediateKill: immediateKill,
                    dryRun: false,
                    replayProbeOnly: false,
                    expectRiskDigest: nil,
                    idempotencyKey: idempotencyKey
                )
                guard !Task.isCancelled else { return }
                guard self.isCurrentDashboard(expectedDashboardId, generation: expectedDashboardGen),
                      self.portKillOpenSeq == openSeq
                else { return }
                self.handlePreparePortKillResponse(
                    response,
                    snapshotId: snapshotId,
                    port: port,
                    targetOwners: targetOwners,
                    immediateKill: immediateKill,
                    idempotencyKey: idempotencyKey
                )
            } catch {
                guard !Task.isCancelled else { return }
                guard self.isCurrentDashboard(expectedDashboardId, generation: expectedDashboardGen),
                      self.portKillOpenSeq == openSeq
                else { return }
                self.recordError(error)
                if let apiErr = error as? ApiError,
                   apiErr.code == .errPortSnapshotStale || apiErr.code == .errPortOwnerChanged
                {
                    self.refreshDevPorts(refresh: true)
                }
            }
        }
    }

    private func handlePreparePortKillResponse(
        _ response: PrepareKillPortResponse,
        snapshotId: String,
        port: UInt16,
        targetOwners: [PortOwnerRef],
        immediateKill: Bool,
        idempotencyKey: String
    ) {
        switch response {
        case .prepared(let plan), .preview(let plan):
            guard dashboardViewModel?.portKillModal == nil else { return }
            dashboardViewModel?.portKillModal = PortKillModalState(
                snapshotId: snapshotId,
                port: port,
                targetOwners: targetOwners,
                immediateKill: plan.immediateKill,
                plan: plan,
                idempotencyKey: idempotencyKey
            )
        case .replayed(let killResp):
            handlePortKillOutcome(killResp)
            refreshDevPorts(refresh: true)
            refreshAudit()
        case .replayedError(let apiErr):
            lastErrorMessage = friendlyErrorMessage(apiErr)
        case .notFoundProceed:
            lastErrorMessage = friendlyErrorMessage(
                ApiError(code: .errPortNotFound, message: "No prepared plan returned")
            )
        case .unknown(let raw):
            lastErrorMessage = raw
        }
    }

    public func reReviewPortKillModal() {
        rePrepareOpenPortKillModal(rotateKey: true)
    }

    public func rePreparePortKillModalForImmediateKillChange() {
        rePrepareOpenPortKillModal(rotateKey: true)
    }

    private func rePrepareOpenPortKillModal(rotateKey: Bool) {
        guard let vm = dashboardViewModel, var modal = vm.portKillModal, !modal.isSubmitting else { return }
        let expectedDashboardId = ObjectIdentifier(vm)
        let expectedDashboardGen = dashboardGeneration
        let expectedModalId = modal.id
        portKillRePrepareSeq &+= 1
        let seq = portKillRePrepareSeq

        let desiredImmediateKill = modal.immediateKill
        let uncertainSubmission = modal.uncertainSubmission
        let newKey = (rotateKey || uncertainSubmission != nil) ? UUID().uuidString.lowercased() : modal.idempotencyKey
        modal.isPreparing = true
        modal.errorMessage = nil
        modal.retryableErrorCode = nil
        vm.portKillModal = modal

        let initialSnapshotId = modal.snapshotId
        let port = modal.port
        let targetOwners = modal.targetOwners
        let includeAll = vm.portsShowAll

        vm.trackTask { @MainActor [weak self] in
            guard let self else { return }
            do {
                if let submitted = uncertainSubmission {
                    let probeResponse: PrepareKillPortResponse
                    do {
                        probeResponse = try await self.client.prepareKillPort(
                            snapshotId: nil,
                            port: submitted.port,
                            targetOwners: submitted.targetOwners,
                            immediateKill: submitted.immediateKill,
                            dryRun: false,
                            replayProbeOnly: true,
                            expectRiskDigest: nil,
                            idempotencyKey: submitted.idempotencyKey
                        )
                    } catch {
                        guard !Task.isCancelled else { return }
                        guard self.isCurrentPortKillRePrepare(
                            dashboardId: expectedDashboardId,
                            dashboardGeneration: expectedDashboardGen,
                            modalId: expectedModalId,
                            seq: seq
                        ) else { return }
                        if !PortKillModalState.isUncertainSubmissionError(error) {
                            self.dashboardViewModel?.portKillModal?.uncertainSubmission = nil
                        }
                        self.dashboardViewModel?.portKillModal?.isPreparing = false
                        self.dashboardViewModel?.portKillModal?.requiresReReview = true
                        self.dashboardViewModel?.portKillModal?.errorMessage = self.friendlyErrorMessage(error)
                        return
                    }

                    guard !Task.isCancelled else { return }
                    let isSameDashboard = self.isCurrentDashboard(expectedDashboardId, generation: expectedDashboardGen)
                    let isCurrentModal = self.isCurrentPortKillRePrepare(
                        dashboardId: expectedDashboardId,
                        dashboardGeneration: expectedDashboardGen,
                        modalId: expectedModalId,
                        seq: seq
                    )

                    switch probeResponse {
                    case .replayed(let killResp):
                        if isCurrentModal {
                            self.dashboardViewModel?.portKillModal = nil
                        }
                        self.handlePortKillOutcome(killResp)
                        if isSameDashboard {
                            self.refreshDevPorts(refresh: true)
                            self.refreshAudit()
                        }
                        return
                    case .replayedError(let apiErr):
                        guard isCurrentModal else { return }
                        self.dashboardViewModel?.portKillModal?.uncertainSubmission = nil
                        self.dashboardViewModel?.portKillModal?.isPreparing = false
                        self.dashboardViewModel?.portKillModal?.requiresReReview = true
                        self.dashboardViewModel?.portKillModal?.errorMessage = self.friendlyErrorMessage(apiErr)
                        return
                    case .notFoundProceed:
                        guard isCurrentModal else { return }
                        self.dashboardViewModel?.portKillModal?.uncertainSubmission = nil
                    case .prepared, .preview, .unknown:
                        guard isCurrentModal else { return }
                        self.dashboardViewModel?.portKillModal?.isPreparing = false
                        self.dashboardViewModel?.portKillModal?.requiresReReview = true
                        return
                    }
                }

                var activeSnapshotId = initialSnapshotId
                let nowMs = UInt64(max(0, Date().timeIntervalSince1970 * 1000.0))
                let cachedSnap = self.dashboardViewModel?.devPortsSnapshot
                if cachedSnap == nil || cachedSnap?.snapshotId != activeSnapshotId || nowMs >= (cachedSnap?.expiresAtUnixMs ?? 0) {
                    let freshSnap = try await self.client.listDevPorts(refresh: true, includeAll: includeAll)
                    guard !Task.isCancelled,
                          self.isCurrentPortKillRePrepare(
                              dashboardId: expectedDashboardId,
                              dashboardGeneration: expectedDashboardGen,
                              modalId: expectedModalId,
                              seq: seq
                          )
                    else { return }
                    self.dashboardViewModel?.devPortsSnapshot = freshSnap
                    self.cachedDevPortsCount = freshSnap.groups.count
                    activeSnapshotId = freshSnap.snapshotId
                }

                let response: PrepareKillPortResponse
                do {
                    response = try await self.client.prepareKillPort(
                        snapshotId: activeSnapshotId,
                        port: port,
                        targetOwners: targetOwners,
                        immediateKill: desiredImmediateKill,
                        dryRun: false,
                        replayProbeOnly: false,
                        expectRiskDigest: nil,
                        idempotencyKey: newKey
                    )
                } catch let apiErr as ApiError where apiErr.code == .errPortSnapshotStale {
                    guard !Task.isCancelled,
                          self.isCurrentPortKillRePrepare(
                              dashboardId: expectedDashboardId,
                              dashboardGeneration: expectedDashboardGen,
                              modalId: expectedModalId,
                              seq: seq
                          )
                    else { return }
                    let freshSnap = try await self.client.listDevPorts(refresh: true, includeAll: includeAll)
                    guard !Task.isCancelled,
                          self.isCurrentPortKillRePrepare(
                              dashboardId: expectedDashboardId,
                              dashboardGeneration: expectedDashboardGen,
                              modalId: expectedModalId,
                              seq: seq
                          )
                    else { return }
                    self.dashboardViewModel?.devPortsSnapshot = freshSnap
                    self.cachedDevPortsCount = freshSnap.groups.count
                    activeSnapshotId = freshSnap.snapshotId
                    response = try await self.client.prepareKillPort(
                        snapshotId: activeSnapshotId,
                        port: port,
                        targetOwners: targetOwners,
                        immediateKill: desiredImmediateKill,
                        dryRun: false,
                        replayProbeOnly: false,
                        expectRiskDigest: nil,
                        idempotencyKey: newKey
                    )
                }

                guard !Task.isCancelled else { return }
                let isSameDashboard = self.isCurrentDashboard(expectedDashboardId, generation: expectedDashboardGen)
                let isCurrentModal = self.isCurrentPortKillRePrepare(
                    dashboardId: expectedDashboardId,
                    dashboardGeneration: expectedDashboardGen,
                    modalId: expectedModalId,
                    seq: seq
                )

                switch response {
                case .prepared(let newPlan), .preview(let newPlan):
                    guard isCurrentModal else { return }
                    self.dashboardViewModel?.portKillModal?.applyReReviewedPlan(
                        newPlan,
                        snapshotId: activeSnapshotId,
                        newIdempotencyKey: newKey
                    )
                case .replayed(let killResp):
                    if isCurrentModal {
                        self.dashboardViewModel?.portKillModal = nil
                    }
                    self.handlePortKillOutcome(killResp)
                    if isSameDashboard {
                        self.refreshDevPorts(refresh: true)
                        self.refreshAudit()
                    }
                case .replayedError(let apiErr):
                    guard isCurrentModal else { return }
                    self.dashboardViewModel?.portKillModal?.isPreparing = false
                    self.dashboardViewModel?.portKillModal?.requiresReReview = true
                    self.dashboardViewModel?.portKillModal?.errorMessage = self.friendlyErrorMessage(apiErr)
                case .notFoundProceed, .unknown:
                    guard isCurrentModal else { return }
                    self.dashboardViewModel?.portKillModal?.isPreparing = false
                    self.dashboardViewModel?.portKillModal?.requiresReReview = true
                }
            } catch {
                guard !Task.isCancelled else { return }
                guard self.isCurrentPortKillRePrepare(
                    dashboardId: expectedDashboardId,
                    dashboardGeneration: expectedDashboardGen,
                    modalId: expectedModalId,
                    seq: seq
                ) else { return }
                self.dashboardViewModel?.portKillModal?.isPreparing = false
                self.dashboardViewModel?.portKillModal?.requiresReReview = true
                self.dashboardViewModel?.portKillModal?.errorMessage = self.friendlyErrorMessage(error)
            }
        }
    }

    public func executePortKill() {
        guard let vm = dashboardViewModel, var modal = vm.portKillModal else { return }
        guard !modal.isSubmitting, !modal.isPreparing else { return }

        let now = Date()
        let phrase = l10n.killConfirmPhrase
        guard modal.canConfirm(at: now, expectedPhrase: phrase) else {
            if modal.isExpired(at: now) {
                modal.errorMessage = l10n.portKillPlanExpiredBanner
            } else if modal.needsRePrepareForImmediateKillChange {
                modal.errorMessage = l10n.portKillImmediateChangedNotice
            } else if modal.requiresTypedConfirmation {
                modal.errorMessage = l10n.killMustTypeExact(phrase)
            }
            vm.portKillModal = modal
            return
        }
        guard let planId = modal.plan.planId, !planId.isEmpty else { return }

        let expectedDashboardId = ObjectIdentifier(vm)
        let expectedDashboardGen = dashboardGeneration
        let expectedModalId = modal.id
        let key = modal.idempotencyKey
        let confirmNonce = modal.plan.confirmNonce
        let submitted = UncertainPortKillSubmission(
            idempotencyKey: key,
            port: modal.port,
            targetOwners: modal.targetOwners,
            immediateKill: modal.plan.immediateKill
        )
        modal.isSubmitting = true
        modal.errorMessage = nil
        modal.retryableErrorCode = nil
        vm.portKillModal = modal

        vm.trackTask { @MainActor [weak self] in
            guard let self else { return }
            do {
                let response = try await self.client.killPort(
                    planId: planId,
                    confirmNonce: confirmNonce,
                    idempotencyKey: key
                )
                guard !Task.isCancelled else { return }
                let isSameDashboard = self.isCurrentDashboard(expectedDashboardId, generation: expectedDashboardGen)
                let isSameModal = self.isActivePortKillModal(
                    dashboardId: expectedDashboardId,
                    dashboardGeneration: expectedDashboardGen,
                    modalId: expectedModalId
                )
                if isSameModal {
                    self.dashboardViewModel?.portKillModal = nil
                }
                self.handlePortKillOutcome(response)
                if isSameDashboard {
                    self.refreshDevPorts(refresh: true)
                    self.refreshAudit()
                }
            } catch {
                guard !Task.isCancelled else { return }
                let msg = self.friendlyErrorMessage(error)
                if self.isActivePortKillModal(
                    dashboardId: expectedDashboardId,
                    dashboardGeneration: expectedDashboardGen,
                    modalId: expectedModalId
                ) {
                    self.dashboardViewModel?.portKillModal?.applyKillError(
                        error,
                        friendlyMessage: msg,
                        submitted: submitted
                    )
                } else {
                    self.lastErrorMessage = msg
                }
            }
        }
    }

    public func dismissPortKillModal() {
        portKillRePrepareSeq &+= 1
        dashboardViewModel?.portKillModal = nil
    }

    private func handlePortKillOutcome(_ response: KillPortResponse) {
        dashboardViewModel?.lastPortKillOutcome = response
        let message = l10n.portKillOutcomeBannerText(response)
        let hasWarnings = (response.persistenceWarning?.isEmpty == false)
            || (response.auditWarning?.isEmpty == false)
            || response.respawnSuspected
        if response.outcome == .freedObserved && !hasWarnings {
            warningNotice = nil
            lastErrorMessage = nil
            bannerNotice = message
        } else if response.outcome == .stillListeningSameOwner {
            bannerNotice = nil
            warningNotice = nil
            lastErrorMessage = message
        } else {
            bannerNotice = nil
            lastErrorMessage = nil
            warningNotice = message
        }
    }

    // MARK: - Error Helpers

    private static func isPassiveTransportDisconnect(_ error: Error) -> Bool {
        if error is CancellationError {
            return true
        }
        if let sockErr = error as? SocketClientError {
            switch sockErr {
            case .notConnected, .connectionFailed:
                return true
            default:
                return false
            }
        }
        if let frameErr = error as? FrameError, case .unexpectedEOF = frameErr {
            return true
        }
        return false
    }

    private func recordError(_ error: Error) {
        lastErrorMessage = friendlyErrorMessage(error)
    }

    private func friendlyErrorMessage(_ error: Error) -> String {
        l10n.friendlyError(error)
    }
}
