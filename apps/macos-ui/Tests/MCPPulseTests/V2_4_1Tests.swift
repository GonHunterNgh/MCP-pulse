import Darwin
import Foundation
import Observation
import XCTest
@testable import MCPPulse

final class V2_4_1Tests: XCTestCase {

    // MARK: - 1. lastErrorMessage Survives applySnapshot

    @MainActor
    func testLastErrorMessageSurvivesApplySnapshotAndClearsOnlyOnDismissOrRetrySuccess() async throws {
        let sockPath = "/tmp/mcppulse-v241-err-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let mock = try V241MockServer(socketPath: sockPath)
        defer { mock.stop() }

        let coord = try makeCoordinator(socketPath: sockPath)
        coord.start()
        defer { coord.stop() }

        try await waitUntil { coord.isConnected && coord.snapshot != nil }

        // 1. Trigger partial wrapAllSafe failure -> sets lastErrorMessage AND immediately calls refreshSnapshot().
        await mock.setNextWrapAllSafePartialFailure(true)
        let res1 = try await coord.executeWrapAllSafe(targets: nil)
        XCTAssertEqual(res1.failed.count, 1)
        XCTAssertNotNil(coord.lastErrorMessage)
        let capturedError = coord.lastErrorMessage

        // Wait for the immediate refreshSnapshot() triggered by executeWrapAllSafe to finish.
        try await Task.sleep(nanoseconds: 120_000_000)
        XCTAssertEqual(coord.lastErrorMessage, capturedError, "refreshSnapshot() after partial failure must not wipe lastErrorMessage")

        // 2. Apply subsequent snapshots directly -> lastErrorMessage must remain intact!
        let nextSnap = makeSnapshot(seq: 55, lazyIdleMinutes: 10)
        coord.applySnapshot(nextSnap)
        XCTAssertEqual(coord.lastErrorMessage, capturedError, "applySnapshot must never clear lastErrorMessage")

        // 3. Explicit user dismiss clears it.
        coord.lastErrorMessage = nil
        XCTAssertNil(coord.lastErrorMessage)

        // 4. Another partial failure followed by a successful retry clears lastErrorMessage on retry success.
        await mock.setNextWrapAllSafePartialFailure(true)
        _ = try await coord.executeWrapAllSafe(targets: nil)
        XCTAssertNotNil(coord.lastErrorMessage)

        await mock.setNextWrapAllSafePartialFailure(false)
        let res2 = try await coord.executeWrapAllSafe(targets: [["codex", "git"]])
        XCTAssertTrue(res2.failed.isEmpty)
        XCTAssertNil(coord.lastErrorMessage)
    }

    // MARK: - 2. SettingsDraft / SettingsEditorState No-Op Observation Guard

    @MainActor
    func testApplySnapshotDoesNotMutateObservableSettingsEditorWhenSettingsUnchanged() throws {
        let coord = try makeCoordinator(socketPath: "/tmp/mcppulse-v241-unused-\(UUID().uuidString).sock")
        let snap1 = makeSnapshot(seq: 1, lazyIdleMinutes: 15, autoCleanOrphans: true)
        coord.applySnapshot(snap1)
        XCTAssertEqual(coord.settingsEditor.committed.lazyIdleMinutes, 15)
        XCTAssertTrue(coord.settingsEditor.committed.autoCleanOrphans)

        // Same settings, newer seq -> MUST NOT fire @Observable mutation on settingsEditor!
        let mutationCounter = AtomicCounterBox()
        withObservationTracking {
            _ = coord.settingsEditor
        } onChange: {
            mutationCounter.increment()
        }

        let snap2 = makeSnapshot(seq: 2, lazyIdleMinutes: 15, autoCleanOrphans: true)
        coord.applySnapshot(snap2)
        XCTAssertEqual(mutationCounter.count, 0, "Identical snapshot settings must not trigger @Observable mutation on settingsEditor")

        // Changed setting -> MUST fire @Observable mutation and update committed/draft.
        let snap3 = makeSnapshot(seq: 3, lazyIdleMinutes: 25, autoCleanOrphans: true)
        coord.applySnapshot(snap3)
        XCTAssertEqual(mutationCounter.count, 1, "Changed snapshot settings must notify settingsEditor observers")
        XCTAssertEqual(coord.settingsEditor.committed.lazyIdleMinutes, 25)
        XCTAssertEqual(coord.settingsEditor.draft.lazyIdleMinutes, 25)
    }

    // MARK: - 3. SyncClientTarget Mutual OpenCode Exclusion & Client / L10n EN/VI Parity

    @MainActor
    func testSyncClientTargetMutuallyExcludesOpenCodeVariantsAndL10nParity() {
        for openCodeSource in ["opencode", "opencode_jsonc", "opencode_json", "opencode-jsonc", "opencode-json"] {
            let targets = SyncClientTarget.availableTargets(excluding: openCodeSource)
            XCTAssertEqual(targets.count, 11, "Source \(openCodeSource) should exclude both opencode_jsonc and opencode_json")
            XCTAssertFalse(targets.contains { $0.slug == "opencode_jsonc" }, "opencode_jsonc leaked for source \(openCodeSource)")
            XCTAssertFalse(targets.contains { $0.slug == "opencode_json" }, "opencode_json leaked for source \(openCodeSource)")
        }

        let en = L10n(.en)
        let vi = L10n(.vi)

        // Orca & unified Claude Desktop display names
        XCTAssertEqual(en.clientDisplayName("orca"), "Orca")
        XCTAssertEqual(vi.clientDisplayName("orca"), "Orca")
        XCTAssertEqual(en.clientDisplayName("claude-desktop"), "Claude Desktop")
        XCTAssertEqual(en.clientDisplayName("claude_desktop"), "Claude Desktop")

        // No duplicate hardcoded "⌘D" beside .keyboardShortcut("d", modifiers: .command)
        XCTAssertEqual(en.menuOpenDashboard, "Open Dashboard")
        XCTAssertEqual(vi.menuOpenDashboard, "Mở Dashboard")
        XCTAssertFalse(en.menuOpenDashboard.contains("⌘"))
        XCTAssertFalse(vi.menuOpenDashboard.contains("⌘"))

        // Localized Risk / Config / Restart banner parity
        XCTAssertEqual(en.portKillRiskDigestLabel("deadbeef"), "Risk: deadbeef")
        XCTAssertEqual(vi.portKillRiskDigestLabel("deadbeef"), "Rủi ro: deadbeef")
        XCTAssertEqual(en.mcpConfigSourceBadge("Cursor"), "Config: Cursor")
        XCTAssertEqual(vi.mcpConfigSourceBadge("Cursor"), "Cấu hình: Cursor")
        XCTAssertFalse(vi.mcpAggregateRestartBanner(count: 2).contains("Start on Demand"))

        // Date labels use app locale via formatUnixDate rather than system DateFormatter.localizedString
        let ts: Int64 = 1_730_000_000
        XCTAssertEqual(en.autoWrapPausedUntilLabel(ts), "Paused until \(en.formatUnixDate(ts))")
        XCTAssertEqual(vi.autoWrapPausedUntilLabel(ts), "Đang tạm dừng tới \(vi.formatUnixDate(ts))")
        XCTAssertEqual(
            en.pathSnapshotMetaLabel(source: "shell_probe", updatedUnix: ts),
            "Source: shell_probe · Updated \(en.formatUnixDate(ts))"
        )
        XCTAssertEqual(
            vi.pathSnapshotMetaLabel(source: "shell_probe", updatedUnix: ts),
            "Nguồn: shell_probe · Cập nhật \(vi.formatUnixDate(ts))"
        )
    }

    // MARK: - 4. L10n Cached MainActor Formatters

    @MainActor
    func testL10nCachesFormattersPerLanguageAndFractionDigits() {
        let intEn1 = L10n.cachedIntFormatter(for: .en)
        let intEn2 = L10n.cachedIntFormatter(for: .en)
        let intVi = L10n.cachedIntFormatter(for: .vi)
        XCTAssertTrue(intEn1 === intEn2, "Int NumberFormatter should be cached per language")
        XCTAssertFalse(intEn1 === intVi, "EN and VI Int NumberFormatters must be distinct")

        let decEn1a = L10n.cachedDecimalFormatter(for: .en, fractionDigits: 1)
        let decEn1b = L10n.cachedDecimalFormatter(for: .en, fractionDigits: 1)
        let decEn2 = L10n.cachedDecimalFormatter(for: .en, fractionDigits: 2)
        let decVi1 = L10n.cachedDecimalFormatter(for: .vi, fractionDigits: 1)
        XCTAssertTrue(decEn1a === decEn1b, "Decimal NumberFormatter should be cached per (language, fractionDigits)")
        XCTAssertFalse(decEn1a === decEn2)
        XCTAssertFalse(decEn1a === decVi1)

        let byte1 = L10n.cachedByteCountFormatter()
        let byte2 = L10n.cachedByteCountFormatter()
        XCTAssertTrue(byte1 === byte2)

        let timeEn1 = L10n.cachedTimeFormatter(for: .en)
        let timeEn2 = L10n.cachedTimeFormatter(for: .en)
        let timeVi = L10n.cachedTimeFormatter(for: .vi)
        XCTAssertTrue(timeEn1 === timeEn2)
        XCTAssertFalse(timeEn1 === timeVi)

        let dateEn1 = L10n.cachedShortDateTimeFormatter(for: .en)
        let dateEn2 = L10n.cachedShortDateTimeFormatter(for: .en)
        let dateVi = L10n.cachedShortDateTimeFormatter(for: .vi)
        XCTAssertTrue(dateEn1 === dateEn2)
        XCTAssertFalse(dateEn1 === dateVi)

        XCTAssertEqual(L10n(.en).formatDecimal(12.5, fractionDigits: 1), "12.5")
        XCTAssertEqual(L10n(.vi).formatDecimal(12.5, fractionDigits: 1), "12,5")
    }

    // MARK: - 5. Dev Ports Fetch Generation Ordering & No Duplicate openPortsTab Fetch

    @MainActor
    func testPortsFetchGenerationDropsStaleResponseAndOpenPortsTabAvoidsDoubleFetch() async throws {
        let sockPath = "/tmp/mcppulse-v241-ports-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let mock = try V241MockServer(socketPath: sockPath)
        defer { mock.stop() }

        let coord = try makeCoordinator(socketPath: sockPath)
        coord.start()
        defer { coord.stop() }

        try await waitUntil { coord.isConnected && coord.supportsDevPorts }

        // Part A: openPortsTab() + SwiftUI .onChange(of: selectedTab) calling handleSelectedTabChange(.ports)
        // must only send ONE list_dev_ports request.
        coord.openDashboard()
        coord.openPortsTab()
        coord.handleSelectedTabChange(.ports) // simulates DashboardView .onChange firing right after openPortsTab()
        try await waitUntil { coord.devPortsSnapshot != nil }
        try await Task.sleep(nanoseconds: 80_000_000)
        let listCountAfterOpen = await mock.listDevPortsRequests.count
        XCTAssertEqual(listCountAfterOpen, 1, "openPortsTab + onChange must not double-fetch list_dev_ports")

        // Part B: Race guard via monotonic portsFetchGeneration with separate gates:
        // Hold fetch #1 (includeAll=false) at gate `.first` and fetch #2 (includeAll=true) at gate `.second`.
        // Releasing `.first` while `.second` is still held proves the stale first response neither replaces
        // the snapshot/cached count nor clears `isLoadingDevPorts` before `.second` completes.
        await mock.enqueueListDevPortsGate(.first, snapshotId: "snap-stale-false", groupCount: 2)
        await mock.enqueueListDevPortsGate(.second, snapshotId: "snap-fresh-true", groupCount: 3)

        coord.portsShowAll = false
        coord.refreshDevPorts(refresh: true)
        try await mock.waitUntilListDevPortsPaused(.first)

        // User toggles includeAll=true while older fetch is paused in-flight.
        coord.portsShowAll = true
        coord.refreshDevPorts(refresh: true)
        XCTAssertTrue(coord.isLoadingDevPorts)

        // Release older request and wait until the newer replacement request hits its own gate.
        await mock.resumeListDevPorts(.first)
        try await mock.waitUntilListDevPortsPaused(.second)
        try await Task.sleep(nanoseconds: 60_000_000)

        XCTAssertEqual(
            coord.devPortsSnapshot?.snapshotId,
            "snap-1",
            "Stale first response must not replace snapshot while newer generation is in flight"
        )
        XCTAssertEqual(coord.cachedDevPortsCount, 1)
        XCTAssertTrue(
            coord.isLoadingDevPorts,
            "Stale first response must not clear isLoadingDevPorts while newer generation is still loading"
        )

        // Release the newer replacement response -> snapshot & loading state update cleanly.
        await mock.resumeListDevPorts(.second)
        try await waitUntil { coord.devPortsSnapshot?.snapshotId == "snap-fresh-true" && !coord.isLoadingDevPorts }

        XCTAssertEqual(coord.devPortsSnapshot?.snapshotId, "snap-fresh-true")
        XCTAssertEqual(coord.devPortsSnapshot?.groups.count, 3)
        XCTAssertEqual(coord.cachedDevPortsCount, 3)
        let recordedIncludeAll = await mock.listDevPortsRequests.suffix(2).map(\.includeAll)
        XCTAssertEqual(recordedIncludeAll, [false, true])
    }

    // MARK: - 6. Visibility-Aware Dual-Mode Telemetry, MenuBar No-Op Guard, Task Pruning & Popover Helpers

    @MainActor
    func testDualModeTelemetryDisconnectsEventStreamWhenIdleAndPollsCompactStatus() async throws {
        let sockPath = "/tmp/mcppulse-v241-vis-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let mock = try V241MockServer(socketPath: sockPath)
        defer { mock.stop() }

        let coord = try makeCoordinator(
            socketPath: sockPath,
            compactPollIntervalNanoseconds: 60_000_000
        )
        coord.start()
        defer { coord.stop() }

        try await waitUntil { coord.isConnected && coord.snapshot != nil }

        // Idle at startup (both Popover and Dashboard hidden):
        // 1. eventStream MUST NOT be opened!
        // 2. Compact status poll runs and updates menuBarTitle/icon ONLY on change.
        await mock.setCompactStatus(ram: "16.0/32GB", pressure: "yellow", mcpOn: 4)
        try await waitUntil { coord.menuBarTitle == "50% · 4 MCP" && coord.menuBarIconName == "exclamationmark.triangle" }
        let activeStreamsIdle = await mock.activeEventStreamCount
        let totalSubscribesIdle = await mock.subscribeEventsCount
        XCTAssertEqual(activeStreamsIdle, 0, "Idle app must not open live eventStream")
        XCTAssertEqual(totalSubscribesIdle, 0, "Idle app must not subscribe to live events")

        // Verify stored menuBarTitle/menuBarIconName do NOT fire @Observable mutation when unchanged!
        let labelMutationCounter = AtomicCounterBox()
        withObservationTracking {
            _ = coord.menuBarTitle
            _ = coord.menuBarIconName
        } onChange: {
            labelMutationCounter.increment()
        }
        coord.applyCompactStatus(CompactStatus(ram: "16.0/32GB", pressure: "yellow", mcpOn: 4))
        XCTAssertEqual(labelMutationCounter.count, 0, "Identical compact status must not invalidate MenuBarLabelView")

        // Open Popover -> immediately opens live eventStream & refreshes snapshot!
        let snapshotCallsBeforeOpen = await mock.getSnapshotCount
        coord.setPopoverVisible(true)
        try await waitUntil {
            let active = await mock.activeEventStreamCount
            let snaps = await mock.getSnapshotCount
            return active == 1 && snaps > snapshotCallsBeforeOpen
        }

        // Hide Popover (Dashboard still closed) -> closes live eventStream (active drops to 0)!
        coord.setPopoverVisible(false)
        try await waitUntil {
            await mock.activeEventStreamCount == 0
        }

        // Open Dashboard -> re-opens live eventStream; closing Dashboard closes it again!
        coord.openDashboard()
        try await waitUntil {
            await mock.activeEventStreamCount == 1
        }
        coord.closeDashboard()
        XCTAssertNil(coord.dashboardViewModel)
        try await waitUntil {
            await mock.activeEventStreamCount == 0
        }
    }

    @MainActor
    func testDashboardViewModelPrunesCompletedTasksAndPendingRestartCountDeduplicates() async throws {
        // 1. DashboardViewModel.tasks prunes completed handles automatically
        let vm = DashboardViewModel()
        XCTAssertEqual(vm.trackedTaskCount, 0)
        let exp = expectation(description: "tracked tasks finish")
        exp.expectedFulfillmentCount = 3
        for _ in 0..<3 {
            vm.trackTask {
                try? await Task.sleep(nanoseconds: 10_000_000)
                exp.fulfill()
            }
        }
        XCTAssertEqual(vm.trackedTaskCount, 3)
        await fulfillment(of: [exp], timeout: 2.0)
        try await waitUntil { vm.trackedTaskCount == 0 }
        XCTAssertEqual(vm.trackedTaskCount, 0, "Completed tasks must be pruned from DashboardViewModel.tasks")

        // 2. pendingRestartCount deduplicates clients and respects dismissed / bannerDismissed
        let coord = try makeCoordinator(socketPath: "/tmp/mcppulse-v241-restarts-\(UUID().uuidString).sock")
        let snap = FullSnapshotDto(
            seq: 10,
            timestampUnixMs: 1_730_000_000_000,
            systemMemory: SystemMemoryDto(
                totalBytes: 17_179_869_184,
                usedBytes: 8_589_934_592,
                wiredBytes: 0,
                compressedBytes: 0,
                activeBytes: 0,
                inactiveBytes: 0,
                freeBytes: 8_589_934_592,
                swapTotalBytes: 0,
                swapUsedBytes: 0,
                pressure: .normal,
                pressureRaw: nil
            ),
            mcps: [
                McpEntryDto(
                    name: "s1",
                    client: "cursor",
                    descriptionVi: "",
                    status: .active,
                    configuredEnabled: true,
                    projectScoped: false,
                    selfPhysFootprintMb: 10,
                    treeUpperBoundMb: 10,
                    protected: false,
                    canToggle: true,
                    canKill: false,
                    restartState: "restart_required"
                ),
                McpEntryDto(
                    name: "s2",
                    client: "windsurf",
                    descriptionVi: "",
                    status: .active,
                    configuredEnabled: true,
                    projectScoped: false,
                    selfPhysFootprintMb: 10,
                    treeUpperBoundMb: 10,
                    protected: false,
                    canToggle: true,
                    canKill: false,
                    restartState: "restart_required"
                ),
            ],
            apps: [],
            profiles: [],
            autoReapSettings: AutoReapConfigDto(
                autoCleanOrphans: false,
                autoIdleEnabled: false,
                idleMinutes: 15,
                protectedApps: []
            ),
            daemonPid: 42,
            daemonSelfMb: 10,
            foregroundStateUnknown: false,
            pendingRestarts: [
                PendingClientRestartDto(client: "cursor", clientDisplayName: "Cursor", serverCount: 1, hostWasRunning: true, hostStillRunning: true, bannerDismissed: false),
                PendingClientRestartDto(client: "windsurf", clientDisplayName: "Windsurf", serverCount: 1, hostWasRunning: true, hostStillRunning: false, bannerDismissed: true),
            ],
            pendingUnwrapRestarts: [
                PendingUnwrapRestartDto(client: "cursor", serverName: "s1", unwrappedWallUnix: 100, dismissed: false),
                PendingUnwrapRestartDto(client: "claude_desktop", serverName: "s3", unwrappedWallUnix: 100, dismissed: true),
                PendingUnwrapRestartDto(client: "vscode", serverName: "s4", unwrappedWallUnix: 100, dismissed: false),
            ]
        )
        coord.applySnapshot(snap)
        // cursor (deduped across pendingRestarts + unwrap + mcp) + vscode (undismissed unwrap) = 2.
        // windsurf is bannerDismissed; claude_desktop unwrap is dismissed.
        XCTAssertEqual(coord.pendingRestartCount, 2)

        // 3. openWrapAllSafePreview() opens MCP tab and sets preview sheet flag without direct mutation
        coord.openWrapAllSafePreview()
        XCTAssertTrue(coord.showWrapAllSafeSheet)
        coord.openDashboard()
        XCTAssertEqual(coord.dashboardViewModel?.selectedTab, .mcp)
        coord.closeDashboard()
        XCTAssertFalse(coord.showWrapAllSafeSheet)
    }

    // MARK: - Helpers

    @MainActor
    private func makeCoordinator(
        socketPath: String,
        compactPollIntervalNanoseconds: UInt64 = 12_000_000_000
    ) throws -> AppCoordinator {
        let suite = "dev.mcppulse.tests.v241.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        addTeardownBlock {
            defaults.removePersistentDomain(forName: suite)
        }
        return AppCoordinator(
            socketPath: socketPath,
            userDefaults: defaults,
            initialLanguage: .en,
            compactPollIntervalNanoseconds: compactPollIntervalNanoseconds,
            isAppActiveForPortsPolling: { true },
            peerVerifier: { _ in }
        )
    }

    private func makeSnapshot(
        seq: UInt64,
        lazyIdleMinutes: UInt32 = 10,
        autoCleanOrphans: Bool = false
    ) -> FullSnapshotDto {
        FullSnapshotDto(
            seq: seq,
            timestampUnixMs: 1_730_000_000_000 + seq * 1000,
            systemMemory: SystemMemoryDto(
                totalBytes: 17_179_869_184,
                usedBytes: 8_589_934_592,
                wiredBytes: 0,
                compressedBytes: 0,
                activeBytes: 0,
                inactiveBytes: 0,
                freeBytes: 8_589_934_592,
                swapTotalBytes: 0,
                swapUsedBytes: 0,
                pressure: .normal,
                pressureRaw: nil
            ),
            mcps: [],
            apps: [],
            profiles: [],
            autoReapSettings: AutoReapConfigDto(
                autoCleanOrphans: autoCleanOrphans,
                autoIdleEnabled: false,
                idleMinutes: 15,
                protectedApps: []
            ),
            daemonPid: 42,
            daemonSelfMb: 10,
            foregroundStateUnknown: false,
            lazyIdleMinutes: lazyIdleMinutes
        )
    }

    @MainActor
    private func waitUntil(
        timeoutSeconds: Double = 3.0,
        condition: @MainActor () async -> Bool
    ) async throws {
        guard timeoutSeconds > 0 else {
            throw V241MockWaitTimeoutError(label: "waitUntil", timeoutSeconds: timeoutSeconds)
        }
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline {
            if await condition() {
                return
            }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        throw V241MockWaitTimeoutError(label: "waitUntil", timeoutSeconds: timeoutSeconds)
    }
}

// MARK: - Minimal Self-Contained Mock Socket Server for V2_4_1Tests

private enum V241ListPortsGateKind: String, Sendable, Hashable {
    case first
    case second
}

private struct V241MockWaitTimeoutError: Error, LocalizedError, Sendable {
    let label: String
    let timeoutSeconds: Double

    var errorDescription: String? {
        "Timed out after \(timeoutSeconds)s waiting for \(label)"
    }
}

private final class AtomicCounterBox: @unchecked Sendable {
    private let lock = NSLock()
    private var _count = 0

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return _count
    }

    func increment() {
        lock.lock()
        _count += 1
        lock.unlock()
    }
}

private struct RecordedListPortsReq: Sendable {
    let refresh: Bool
    let includeAll: Bool
}

private actor V241MockState {
    var nextWrapPartialFail = false
    var compactRam = "8.0/16GB"
    var compactPressure = "green"
    var compactMcpOn = 0
    var getSnapshotCount = 0
    var subscribeEventsCount = 0
    var activeEventStreamCount = 0
    var listDevPortsRequests: [RecordedListPortsReq] = []

    private struct GateWaiter {
        let token: UUID
        let continuation: CheckedContinuation<Void, Error>
    }

    private struct GateState {
        var isPaused = false
        var waiter: GateWaiter?
        var resumeContinuation: CheckedContinuation<Void, Never>?
    }

    private struct QueuedGateRequest {
        let kind: V241ListPortsGateKind
        let snapshotId: String
        let groupCount: Int
    }

    private var gateQueue: [QueuedGateRequest] = []
    private var gates: [V241ListPortsGateKind: GateState] = [:]

    func setNextWrapPartialFail(_ value: Bool) { nextWrapPartialFail = value }
    func setCompactStatus(ram: String, pressure: String, mcpOn: Int) {
        compactRam = ram
        compactPressure = pressure
        compactMcpOn = mcpOn
    }
    func recordSnapshot() { getSnapshotCount += 1 }
    func enterEventStream() {
        subscribeEventsCount += 1
        activeEventStreamCount += 1
    }
    func leaveEventStream() {
        activeEventStreamCount = max(0, activeEventStreamCount - 1)
    }

    func enqueueListDevPortsGate(
        _ kind: V241ListPortsGateKind,
        snapshotId: String,
        groupCount: Int
    ) {
        gateQueue.append(QueuedGateRequest(kind: kind, snapshotId: snapshotId, groupCount: groupCount))
        gates[kind] = GateState()
    }

    func waitUntilListDevPortsPaused(
        _ kind: V241ListPortsGateKind,
        timeoutSeconds: Double = 5.0
    ) async throws {
        if gates[kind]?.isPaused == true { return }
        guard timeoutSeconds > 0 else {
            throw V241MockWaitTimeoutError(label: "listDevPorts gate.\(kind.rawValue)", timeoutSeconds: timeoutSeconds)
        }
        let token = UUID()
        let clampedSeconds = min(timeoutSeconds, 3600.0)
        let timeoutNs = UInt64(clampedSeconds * 1_000_000_000)
        let timeoutTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: timeoutNs)
            guard !Task.isCancelled else { return }
            await self?.expireWaiter(kind: kind, token: token, timeoutSeconds: timeoutSeconds)
        }
        defer { timeoutTask.cancel() }
        try await withCheckedThrowingContinuation { continuation in
            if gates[kind]?.isPaused == true {
                continuation.resume()
                return
            }
            var gate = gates[kind] ?? GateState()
            if let previous = gate.waiter {
                previous.continuation.resume(throwing: CancellationError())
            }
            gate.waiter = GateWaiter(token: token, continuation: continuation)
            gates[kind] = gate
        }
    }

    private func expireWaiter(kind: V241ListPortsGateKind, token: UUID, timeoutSeconds: Double) {
        guard var gate = gates[kind], let waiter = gate.waiter, waiter.token == token else {
            return
        }
        gate.waiter = nil
        gates[kind] = gate
        waiter.continuation.resume(
            throwing: V241MockWaitTimeoutError(label: "listDevPorts gate.\(kind.rawValue)", timeoutSeconds: timeoutSeconds)
        )
    }

    func resumeListDevPorts(_ kind: V241ListPortsGateKind) {
        guard var gate = gates[kind] else { return }
        gate.isPaused = false
        let cont = gate.resumeContinuation
        gate.resumeContinuation = nil
        gates[kind] = gate
        cont?.resume()
    }

    func resumeAllGates() {
        for (kind, var gate) in gates {
            gate.isPaused = false
            let waiter = gate.waiter
            gate.waiter = nil
            let resumeCont = gate.resumeContinuation
            gate.resumeContinuation = nil
            gates[kind] = gate
            waiter?.continuation.resume(throwing: CancellationError())
            resumeCont?.resume()
        }
        gateQueue.removeAll()
    }

    func handleListDevPorts(refresh: Bool, includeAll: Bool) async -> (snapshotId: String, groupCount: Int) {
        listDevPortsRequests.append(RecordedListPortsReq(refresh: refresh, includeAll: includeAll))
        if !gateQueue.isEmpty {
            let next = gateQueue.removeFirst()
            var gate = gates[next.kind] ?? GateState()
            gate.isPaused = true
            let waiter = gate.waiter
            gate.waiter = nil
            gates[next.kind] = gate
            waiter?.continuation.resume()
            await withCheckedContinuation { cont in
                var current = gates[next.kind] ?? GateState()
                current.resumeContinuation = cont
                gates[next.kind] = current
            }
            return (next.snapshotId, next.groupCount)
        }
        return ("snap-\(listDevPortsRequests.count)", 1)
    }
}

private final class V241MockServer: @unchecked Sendable {
    private var listenFd: Int32
    private var acceptTask: Task<Void, Never>?
    private let state = V241MockState()

    var activeEventStreamCount: Int { get async { await state.activeEventStreamCount } }
    var subscribeEventsCount: Int { get async { await state.subscribeEventsCount } }
    var getSnapshotCount: Int { get async { await state.getSnapshotCount } }
    var listDevPortsRequests: [RecordedListPortsReq] { get async { await state.listDevPortsRequests } }

    func setNextWrapAllSafePartialFailure(_ value: Bool) async {
        await state.setNextWrapPartialFail(value)
    }
    func setCompactStatus(ram: String, pressure: String, mcpOn: Int) async {
        await state.setCompactStatus(ram: ram, pressure: pressure, mcpOn: mcpOn)
    }
    func enqueueListDevPortsGate(
        _ kind: V241ListPortsGateKind,
        snapshotId: String,
        groupCount: Int
    ) async {
        await state.enqueueListDevPortsGate(kind, snapshotId: snapshotId, groupCount: groupCount)
    }
    func waitUntilListDevPortsPaused(
        _ kind: V241ListPortsGateKind,
        timeoutSeconds: Double = 5.0
    ) async throws {
        try await state.waitUntilListDevPortsPaused(kind, timeoutSeconds: timeoutSeconds)
    }
    func resumeListDevPorts(_ kind: V241ListPortsGateKind) async {
        await state.resumeListDevPorts(kind)
    }

    init(socketPath: String) throws {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw SocketClientError.connectionFailed(errno, "socket failed")
        }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, b) in pathBytes.enumerated() { raw[idx] = b }
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0, Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw SocketClientError.connectionFailed(err, "bind/listen failed")
        }
        self.listenFd = fd

        let box = self.state
        self.acceptTask = Task.detached {
            for _ in 0..<64 {
                let connFd = Darwin.accept(fd, nil, nil)
                if connFd < 0 { break }
                Task.detached {
                    var noSigPipe: Int32 = 1
                    _ = Darwin.setsockopt(connFd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
                    defer { Darwin.close(connFd) }

                    while true {
                        var header = [UInt8](repeating: 0, count: 5)
                        var got = 0
                        while got < 5 {
                            let n = header.withUnsafeMutableBytes { buf in
                                Darwin.recv(connFd, buf.baseAddress!.advanced(by: got), 5 - got, 0)
                            }
                            if n <= 0 { return }
                            got += n
                        }
                        let len = Int(header[1..<5].reduce(0 as UInt32) { ($0 << 8) | UInt32($1) })
                        var payload = [UInt8](repeating: 0, count: len)
                        var pGot = 0
                        while pGot < len {
                            let n = payload.withUnsafeMutableBytes { buf in
                                Darwin.recv(connFd, buf.baseAddress!.advanced(by: pGot), len - pGot, 0)
                            }
                            if n <= 0 { return }
                            pGot += n
                        }
                        guard let req = try? JSONDecoder().decode(RequestEnvelope.self, from: Data(payload)) else {
                            return
                        }
                        let reqId = req.requestId.uuidString.lowercased()
                        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
                        let respJson: String

                        switch req.command {
                        case .handshake:
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"daemon_major":2,"daemon_minor":4,"daemon_version":"2.4.1","capabilities":[]}}}"#
                        case .getSnapshot:
                            await box.recordSnapshot()
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"seq":1,"timestamp_unix_ms":\(nowMs),"system_memory":{"total_bytes":17179869184,"used_bytes":8589934592,"wired_bytes":0,"compressed_bytes":0,"active_bytes":0,"inactive_bytes":0,"free_bytes":8589934592,"swap_total_bytes":0,"swap_used_bytes":0,"pressure":"normal"},"mcps":[],"apps":[],"profiles":[],"auto_reap_settings":{"auto_clean_orphans":false,"auto_idle_enabled":false,"idle_minutes":15,"protected_apps":[]},"daemon_pid":42,"daemon_self_mb":10,"foreground_state_unknown":false,"daemon_version":"2.4.1"}}}
                            """
                        case .status:
                            let ram = await box.compactRam
                            let pressure = await box.compactPressure
                            let mcpOn = await box.compactMcpOn
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"ram":"\(ram)","pressure":"\(pressure)","mcp_on":\(mcpOn),"dup":0,"dup_mb":0,"orphan":0,"can_free_mb":0,"seq":2,"summary":"ok","sleeping":0,"saved_mb":0,"broker_alive":true}}}
                            """
                        case .getAudit:
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":[]}}"#
                        case .wrapAllSafe:
                            if await box.nextWrapPartialFail {
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"dry_run":false,"wrapped":[["cursor","ctx"]],"skipped":[],"failed":[{"client":"codex","server_name":"git","error":"ERR_CAS_MISMATCH"}]}}}"#
                            } else {
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"dry_run":false,"wrapped":[["codex","git"]],"skipped":[],"failed":[]}}}"#
                            }
                        case .listDevPorts(let refresh, let includeAll):
                            let (snapId, groupCount) = await box.handleListDevPorts(refresh: refresh, includeAll: includeAll)
                            let groupsJson = (0..<groupCount).map { idx in
                                """
                                {"port":\(3000 + idx),"sockets":[{"bind_addr":"127.0.0.1","family":"ipv4","exposure":"loopback","owners":[{"pid":\(4242 + idx),"start_abstime":\(777 + idx),"ppid":1,"exe_basename":"node","rss_mb":64,"uptime_secs":30,"runtime_hint":"node","protection":"unprotected","protection_completeness":"complete","supervisor_tier":"normal","collateral_ports_count":0,"other_listening_ports":[],"other_listening_ports_truncated":false}]}],"total_rss_mb":64,"any_lan_exposed":false,"is_known_dev_port_hint":true}
                                """
                            }.joined(separator: ",")
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"snapshot_id":"\(snapId)","scanned_at_unix_ms":\(nowMs),"expires_at_unix_ms":\(nowMs + 60_000),"verification_scope":"same_uid_processes","verification_completeness":"same_uid_complete","partial_reasons":[],"other_uid_pids_skipped":0,"groups":[\(groupsJson)]}}}
                            """
                        case .subscribeEvents:
                            await box.enterEventStream()
                            defer {
                                Task { await box.leaveEventStream() }
                            }
                            // Block reading until peer closes the eventStream FD.
                            var probe: UInt8 = 0
                            while true {
                                let n = Darwin.recv(connFd, &probe, 1, 0)
                                if n <= 0 {
                                    return
                                }
                            }
                        default:
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}"#
                        }

                        if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                            _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                        }
                    }
                }
            }
        }
    }

    func stop() {
        acceptTask?.cancel()
        let box = state
        Task { await box.resumeAllGates() }
        if listenFd >= 0 {
            Darwin.close(listenFd)
            listenFd = -1
        }
    }
}
