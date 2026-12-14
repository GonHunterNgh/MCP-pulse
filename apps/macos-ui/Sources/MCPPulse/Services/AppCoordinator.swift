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

    /// Clears the intent key once the action has settled (completed or cancelled).
    public mutating func settle(actionId: String) {
        activeKeys.removeValue(forKey: actionId)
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

    public var id: String { rawValue }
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

@Observable
@MainActor
public final class DashboardViewModel {
    public var selectedTab: DashboardTab = .mcp
    public var mcpGroupingMode: McpGroupingMode = .byRealHost
    public var searchText: String = ""
    public var showSystemProcesses: Bool = false
    public var auditRecords: [AuditRecordDto] = []
    public var isLoadingAudit: Bool = false
    public var killModal: KillModalState?
    public var activeJobs: [UUID: KillJobResult] = [:]

    private var tasks: [Task<Void, Never>] = []

    public init() {}

    public func trackTask(_ task: Task<Void, Never>) {
        tasks.append(task)
    }

    public func tearDown() {
        for task in tasks {
            task.cancel()
        }
        tasks.removeAll()
        auditRecords.removeAll()
        killModal = nil
        activeJobs.removeAll()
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
    public var showOnboardingSheet: Bool
    public var helperInstallState: HelperInstallUIState = .idle
    public var lastErrorMessage: String?
    public var warningNotice: String?
    public var bannerNotice: String?
    public var isBusyAction: Bool = false
    public private(set) var dashboardViewModel: DashboardViewModel?
    public var wrapAllSafePreview: WrapAllSafeResult?
    public var wrapAllSafeResult: WrapAllSafeResult?
    public var lastApplyProfileResult: ApplyProfileResult?
    public var lastSyncServerResult: SyncServerResult?
    public var lastSyncConflict: ConflictDetail?
    public var pendingCascadeUnwrap: CascadeUnwrapPrompt?

    public var l10n: L10n {
        L10n(language)
    }

    private let client: SocketClient
    private let userDefaults: UserDefaults
    private let helperInstaller: HelperInstaller
    private var intentTracker = IntentIdempotencyTracker()
    private var heartbeatTask: Task<Void, Never>?
    private var workspaceObserver: NSObjectProtocol?
    private var lastSampleSeq: UInt64 = 0
    private var inFlightActionCount: Int = 0
    private var started = false

    public init(
        socketPath: String = SocketPathResolver.resolveSocketPath(),
        userDefaults: UserDefaults = .standard,
        initialLanguage: AppLanguage? = nil,
        helperInstaller: HelperInstaller = HelperInstaller()
    ) {
        self.client = SocketClient(socketPath: socketPath)
        self.userDefaults = userDefaults
        self.helperInstaller = helperInstaller
        self.language = initialLanguage ?? AppLanguage.resolveInitial(defaults: userDefaults)
        self.showOnboardingSheet = !userDefaults.bool(forKey: Self.onboardingCompletedKey)
    }

    public func start() {
        guard !started else { return }
        started = true

        Task { [weak self] in
            guard let self else { return }
            await self.client.setHandlers(
                onStateChange: { [weak self] state in
                    Task { @MainActor [weak self] in
                        self?.connectionState = state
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
                }
            )
            await self.client.start()
        }

        startHeartbeatLoop()
        startWorkspaceObserver()
    }

    public func stop() {
        started = false
        heartbeatTask?.cancel()
        heartbeatTask = nil
        if let observer = workspaceObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(observer)
            workspaceObserver = nil
        }
        closeDashboard()
        Task {
            await client.stop()
        }
    }

    // MARK: - Dashboard Lifecycle (<= 20 MB Menu Bar idle budget)

    public func openDashboard() {
        if dashboardViewModel == nil {
            dashboardViewModel = DashboardViewModel()
        }
        refreshSnapshot()
        refreshAudit()
    }

    public func closeDashboard() {
        dashboardViewModel?.tearDown()
        dashboardViewModel = nil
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
        snapshot?.systemMemory.pressure ?? .unknown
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

    public var menuBarTitle: String {
        guard snapshot != nil else { return "MCP Pulse" }
        return "\(usedPercent)% · \(activeMcpCount) MCP"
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
                self.recordError(error)
            }
        }
    }

    public func refreshAudit() {
        guard let vm = dashboardViewModel else { return }
        vm.isLoadingAudit = true
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.dashboardViewModel?.isLoadingAudit = false }
            do {
                let records = try await self.client.getAudit(limit: 100)
                if !Task.isCancelled {
                    self.dashboardViewModel?.auditRecords = records
                }
            } catch {
                if !Task.isCancelled {
                    self.recordError(error)
                }
            }
        }
        vm.trackTask(task)
    }

    private func applySnapshot(_ snap: FullSnapshotDto) {
        self.snapshot = snap
        self.lastErrorMessage = nil

        if snap.seq != lastSampleSeq || ramHistory.isEmpty {
            lastSampleSeq = snap.seq
            let total = snap.systemMemory.totalBytes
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
        }
    }

    // MARK: - Foreground Heartbeat (5s + NSWorkspace active app change)

    private func startHeartbeatLoop() {
        heartbeatTask?.cancel()
        heartbeatTask = Task { @MainActor [weak self] in
            while let self, !Task.isCancelled {
                await self.sendCurrentForegroundHeartbeat()
                try? await Task.sleep(nanoseconds: 5_000_000_000)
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
        let actionId = "clean:orphans=true:idle=false"
        let key = intentTracker.key(forAction: actionId)
        isBusyAction = true

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.isBusyAction = false }
            do {
                let result = try await self.client.clean(
                    orphans: true,
                    idle: false,
                    dryRun: false,
                    idempotencyKey: key
                )
                self.intentTracker.settle(actionId: actionId)
                let freed = result["freed_mb"]?.uint64Value
                self.bannerNotice = self.l10n.noticeCleanedTrash(freedMb: freed)
                self.refreshSnapshot()
                self.refreshAudit()
            } catch {
                self.recordError(error)
            }
        }
    }

    public func toggleMcp(client clientName: String, server: String, enabled: Bool) {
        let actionId = "set_mcp:\(clientName):\(server):\(enabled)"
        let key = intentTracker.key(forAction: actionId)
        isBusyAction = true

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.isBusyAction = false }
            do {
                _ = try await self.client.setMcp(
                    client: clientName,
                    server: server,
                    enabled: enabled,
                    dryRun: false,
                    idempotencyKey: key
                )
                self.intentTracker.settle(actionId: actionId)
                self.bannerNotice = self.l10n.noticeConfigChanged(
                    client: clientName,
                    server: server,
                    enabled: enabled
                )
                self.refreshSnapshot()
                self.refreshAudit()
            } catch {
                self.recordError(error)
            }
        }
    }

    public func applyProfile(name: String) {
        let actionId = "apply_profile:\(name)"
        let key = intentTracker.key(forAction: actionId)
        isBusyAction = true
        lastErrorMessage = nil
        warningNotice = nil

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.isBusyAction = false }
            do {
                let result = try await self.client.applyProfile(
                    name: name,
                    dryRun: false,
                    idempotencyKey: key
                )
                self.intentTracker.settle(actionId: actionId)
                self.lastApplyProfileResult = result
                if !result.skippedMissing.isEmpty {
                    self.warningNotice = self.l10n.profileRestoreMissingWarning(
                        profile: name,
                        applied: result.appliedCount,
                        missingCount: result.skippedMissing.count
                    )
                    self.bannerNotice = nil
                } else if name == "memory_saver" && result.appliedCount == 0 {
                    self.bannerNotice = self.l10n.profileMemorySaverNoChanges
                } else if !result.warnings.isEmpty {
                    self.warningNotice = result.warnings.joined(separator: " · ")
                    self.bannerNotice = self.l10n.profileRestoreAppliedSummary(
                        profile: name,
                        count: result.appliedCount
                    )
                } else {
                    self.bannerNotice = self.l10n.noticeProfileApplied(name)
                }
                self.refreshSnapshot()
                self.refreshAudit()
            } catch {
                self.recordError(error)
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
        let key = intentTracker.key(forAction: actionId)
        isBusyAction = true

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.isBusyAction = false }
            do {
                _ = try await self.client.updateAutoReap(
                    autoCleanOrphans: autoCleanOrphans,
                    autoIdleEnabled: autoIdleEnabled,
                    idleMinutes: idleMinutes,
                    protectedApps: protectedApps,
                    idempotencyKey: key
                )
                self.intentTracker.settle(actionId: actionId)
                self.bannerNotice = self.l10n.noticeSettingsSaved
                self.refreshSnapshot()
                self.refreshAudit()
            } catch {
                self.recordError(error)
            }
        }
    }

    public func toggleProtectApp(_ identifier: String) {
        guard let current = snapshot?.autoReapSettings else { return }
        var list = current.protectedApps
        if let idx = list.firstIndex(of: identifier) {
            list.remove(at: idx)
        } else {
            list.append(identifier)
        }
        updateAutoReap(
            autoCleanOrphans: current.autoCleanOrphans,
            autoIdleEnabled: current.autoIdleEnabled,
            idleMinutes: current.idleMinutes,
            protectedApps: list
        )
    }

    public func quitUserApp(_ app: AppGroupDto) {
        let pid = pid_t(app.rootPid)
        let ok = AppTerminator.gracefulQuit(bundleId: app.bundleId ?? "", pid: pid)
        if ok {
            bannerNotice = l10n.noticeGracefulQuitSent(app.name)
            refreshSnapshot()
        } else {
            lastErrorMessage = l10n.errorGracefulQuitFailed(app.name)
        }
    }

    public func undoAuditConfig(_ record: AuditRecordDto) {
        guard record.undoable,
              let clientName = record.client,
              let server = record.server else {
            return
        }
        let targetEnabled = record.action.contains("disable")
        toggleMcp(client: clientName, server: server, enabled: targetEnabled)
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

    public func copyToClipboard(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        bannerNotice = l10n.copiedNotice
    }

    public func reconnectNow() {
        Task {
            await client.reconnectNow()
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
        onSuccess: @escaping @MainActor () -> Void = {}
    ) {
        inFlightActionCount += 1
        isBusyAction = true
        lastErrorMessage = nil

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.inFlightActionCount = max(0, self.inFlightActionCount - 1)
                self.isBusyAction = self.inFlightActionCount > 0
            }

            do {
                if draft.lazyConfigChangedFrom(committed) {
                    let idle = UInt32(max(2, min(60, draft.lazyIdleMinutes)))
                    let actionId = "save_lazy_proxy:\(idle):\(draft.v2KillSwitchActive)"
                    let key = self.intentTracker.key(forAction: actionId)
                    _ = try await self.client.updateLazyProxyConfig(
                        idleMinutes: idle,
                        killSwitch: draft.v2KillSwitchActive,
                        idempotencyKey: key
                    )
                    self.intentTracker.settle(actionId: actionId)
                }

                if draft.autoReapChangedFrom(committed) {
                    let idle = UInt32(max(1, draft.autoIdleMinutes))
                    let actionId = "save_auto_reap"
                    let key = self.intentTracker.key(forAction: actionId)
                    _ = try await self.client.updateAutoReap(
                        autoCleanOrphans: draft.autoCleanOrphans,
                        autoIdleEnabled: draft.autoIdleEnabled,
                        idleMinutes: idle,
                        protectedApps: draft.protectedApps,
                        idempotencyKey: key
                    )
                    self.intentTracker.settle(actionId: actionId)
                }

                if draft.openCodeChangedFrom(committed) {
                    let idle = UInt32(max(1, draft.openCodeIdleMinutes))
                    let actionId = "save_opencode_sleep:\(draft.openCodeAutoSleepEnabled):\(draft.openCodeAutoSleepDryRun):\(idle)"
                    let key = self.intentTracker.key(forAction: actionId)
                    _ = try await self.client.updateOpenCodeAutoSleep(
                        enabled: draft.openCodeAutoSleepEnabled,
                        dryRun: draft.openCodeAutoSleepDryRun,
                        idleMinutes: idle,
                        idempotencyKey: key
                    )
                    self.intentTracker.settle(actionId: actionId)
                }

                onSuccess()
                self.bannerNotice = self.l10n.noticeSettingsSaved
                self.refreshSnapshot()
                self.refreshAudit()
            } catch {
                self.recordError(error)
            }
        }
    }

    public func applyRecommendedSettingsFromOnboarding() {
        let committed = snapshot.map { SettingsDraft(snapshot: $0) } ?? SettingsDraft()
        let recommended = SettingsDraft.recommended(preserving: committed)
        saveSettingsDraft(recommended, from: committed)
    }

    public func dismissRestartBanner(client clientName: String) {
        let actionId = "dismiss_restart_banner:\(clientName)"
        runTrackedAction(actionId: actionId) { sock, key in
            guard let key else { throw SocketClientError.missingIdempotencyKey }
            _ = try await sock.dismissRestartBanner(client: clientName, idempotencyKey: key)
            return self.l10n.noticeDismissedRestartBanner(clientName)
        }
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
        let key = dryRun ? nil : intentTracker.key(forAction: actionId)
        inFlightActionCount += 1
        isBusyAction = true
        let sock = self.client

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.inFlightActionCount = max(0, self.inFlightActionCount - 1)
                self.isBusyAction = self.inFlightActionCount > 0
            }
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
                self.recordError(error)
            }
        }
    }

    // MARK: - v2.2 Batch Wrap, Cross-App Sync, Lock Break & User Profiles

    @discardableResult
    public func previewWrapAllSafe() async throws -> WrapAllSafeResult {
        inFlightActionCount += 1
        isBusyAction = true
        defer {
            inFlightActionCount = max(0, inFlightActionCount - 1)
            isBusyAction = inFlightActionCount > 0
        }

        let result = try await client.wrapAllSafe(dryRun: true, targets: nil, idempotencyKey: nil)
        wrapAllSafePreview = result
        wrapAllSafeResult = nil
        return result
    }

    @discardableResult
    public func executeWrapAllSafe(targets: [[String]]? = nil) async throws -> WrapAllSafeResult {
        let targetDesc = targets?
            .map { $0.joined(separator: ":") }
            .sorted()
            .joined(separator: ",") ?? "all"
        let actionId = "wrap_all_safe:\(targetDesc)"
        let key = intentTracker.key(forAction: actionId)
        inFlightActionCount += 1
        isBusyAction = true
        defer {
            inFlightActionCount = max(0, inFlightActionCount - 1)
            isBusyAction = inFlightActionCount > 0
        }

        let result = try await client.wrapAllSafe(
            dryRun: false,
            targets: targets,
            idempotencyKey: key
        )
        intentTracker.settle(actionId: actionId)
        wrapAllSafeResult = result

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
        let key = dryRun ? nil : intentTracker.key(forAction: actionId)
        inFlightActionCount += 1
        isBusyAction = true
        lastSyncConflict = nil
        defer {
            inFlightActionCount = max(0, inFlightActionCount - 1)
            isBusyAction = inFlightActionCount > 0
        }

        do {
            let result = try await client.syncServerToClients(
                sourceClient: sourceClient,
                sourceServer: sourceServer,
                targetClients: targetClients,
                conflictPolicy: conflictPolicy,
                allowStatefulSync: allowStatefulSync,
                dryRun: dryRun,
                idempotencyKey: key
            )
            if !dryRun {
                intentTracker.settle(actionId: actionId)
            }
            lastSyncServerResult = result
            if let conflict = result.skippedConflicts.first {
                lastSyncConflict = conflict
            }
            if !result.warnings.isEmpty {
                warningNotice = result.warnings.joined(separator: " · ")
            }
            if !result.synced.isEmpty {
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
            if !dryRun {
                intentTracker.settle(actionId: actionId)
            }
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
        let key = intentTracker.key(forAction: actionId)
        inFlightActionCount += 1
        isBusyAction = true
        defer {
            inFlightActionCount = max(0, inFlightActionCount - 1)
            isBusyAction = inFlightActionCount > 0
        }

        do {
            _ = try await client.saveCurrentProfile(
                name: trimmed,
                description: description,
                overwrite: overwrite,
                idempotencyKey: key
            )
            intentTracker.settle(actionId: actionId)
            bannerNotice = l10n.noticeProfileSaved(name: trimmed)
            refreshSnapshot()
            refreshAudit()
        } catch let apiErr as ApiError where apiErr.code == .errConfigConflict {
            intentTracker.settle(actionId: actionId)
            throw apiErr
        }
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

    private func runTrackedAction(
        actionId: String,
        dryRun: Bool = false,
        operation: @escaping @MainActor (SocketClient, String?) async throws -> String
    ) {
        let key = dryRun ? nil : intentTracker.key(forAction: actionId)
        inFlightActionCount += 1
        isBusyAction = true
        let sock = self.client

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.inFlightActionCount = max(0, self.inFlightActionCount - 1)
                self.isBusyAction = self.inFlightActionCount > 0
            }
            do {
                let notice = try await operation(sock, key)
                if !dryRun {
                    self.intentTracker.settle(actionId: actionId)
                }
                self.bannerNotice = notice
                self.refreshSnapshot()
                self.refreshAudit()
            } catch {
                self.recordError(error)
            }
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
        let task = Task { @MainActor [weak self] in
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
        vm.trackTask(task)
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
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            for _ in 0..<20 {
                try? await Task.sleep(nanoseconds: 500_000_000)
                if Task.isCancelled { return }
                do {
                    let status = try await self.client.jobStatus(jobId: jobId)
                    self.dashboardViewModel?.activeJobs[jobId] = status
                    if status.state == .completed || status.state == .failed {
                        if status.state == .completed {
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
        vm.trackTask(task)
    }

    // MARK: - Error Helpers

    private func recordError(_ error: Error) {
        lastErrorMessage = friendlyErrorMessage(error)
    }

    private func friendlyErrorMessage(_ error: Error) -> String {
        l10n.friendlyError(error)
    }
}
