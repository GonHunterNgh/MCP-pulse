import SwiftUI

// MARK: - Testable Filter, Banner & Batch-Wrap Helpers

public enum McpStatusFilter: String, CaseIterable, Identifiable, Sendable {
    case running
    case startOnDemand
    case direct
    case all

    public var id: String { rawValue }
}

public struct McpFilterState: Equatable, Sendable {
    public var statusFilter: McpStatusFilter
    public var clientFilter: String?
    public var searchText: String

    public init(
        statusFilter: McpStatusFilter = .running,
        clientFilter: String? = nil,
        searchText: String = ""
    ) {
        self.statusFilter = statusFilter
        self.clientFilter = clientFilter
        self.searchText = searchText
    }

    public static func isRunning(_ entry: McpEntryDto) -> Bool {
        (entry.status != .stopped && entry.proxyState != .sleeping)
            || entry.proxyState == .active
            || entry.proxyState == .warming
            || entry.proxyState == .dirtyDraining
    }

    public static func defaultStatusFilter(for mcps: [McpEntryDto]) -> McpStatusFilter {
        mcps.contains(where: isRunning) ? .running : .all
    }

    public static func matchesStatus(_ entry: McpEntryDto, filter: McpStatusFilter) -> Bool {
        switch filter {
        case .running:
            return isRunning(entry)
        case .startOnDemand:
            return entry.proxyState != .direct
        case .direct:
            return entry.proxyState == .direct
        case .all:
            return true
        }
    }

    public static func count(for filter: McpStatusFilter, in mcps: [McpEntryDto]) -> Int {
        mcps.filter { matchesStatus($0, filter: filter) }.count
    }

    public static func availableClients(in mcps: [McpEntryDto]) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for entry in mcps {
            let client = entry.client.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !client.isEmpty else { continue }
            if seen.insert(client).inserted {
                result.append(client)
            }
        }
        return result.sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    public func effectiveClientFilter(in mcps: [McpEntryDto]) -> String? {
        guard let clientFilter else { return nil }
        let clients = Self.availableClients(in: mcps)
        return clients.contains(clientFilter) ? clientFilter : nil
    }

    public func filterMcps(
        _ mcps: [McpEntryDto],
        clientDisplayName: (String) -> String = { $0 }
    ) -> [McpEntryDto] {
        let activeClient = effectiveClientFilter(in: mcps)
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        return mcps.filter { entry in
            guard Self.matchesStatus(entry, filter: statusFilter) else { return false }
            if let activeClient, entry.client != activeClient {
                return false
            }
            guard !query.isEmpty else { return true }
            return entry.name.lowercased().contains(query)
                || entry.client.lowercased().contains(query)
                || clientDisplayName(entry.client).lowercased().contains(query)
                || entry.realHost.lowercased().contains(query)
                || entry.descriptionVi.lowercased().contains(query)
                || entry.descriptionEn.lowercased().contains(query)
                || entry.logicalFingerprint.lowercased().contains(query)
                || (entry.serverId?.lowercased().contains(query) ?? false)
                || (entry.projectConfigPath?.lowercased().contains(query) ?? false)
        }
    }

    public func filterSharedPool(_ pool: [SharedPoolEntryDto]) -> [SharedPoolEntryDto] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return pool }
        return pool.filter { entry in
            entry.serverName.lowercased().contains(query)
                || entry.serverId.lowercased().contains(query)
                || entry.shareMode.lowercased().contains(query)
                || (entry.cwd?.lowercased().contains(query) ?? false)
                || entry.attachedClients.contains { $0.lowercased().contains(query) }
        }
    }
}

public struct RestartBannerSummary: Equatable, Sendable {
    public enum Mode: Equatable, Sendable {
        case hidden
        case single(PendingClientRestartDto)
        case aggregate(count: Int, items: [PendingClientRestartDto])
    }

    public let visibleItems: [PendingClientRestartDto]
    public let mode: Mode

    public init(pendingRestarts: [PendingClientRestartDto]) {
        let visible = pendingRestarts.filter { !$0.bannerDismissed }
        self.visibleItems = visible
        if visible.isEmpty {
            self.mode = .hidden
        } else if visible.count == 1, let first = visible.first {
            self.mode = .single(first)
        } else {
            self.mode = .aggregate(count: visible.count, items: visible)
        }
    }
}

public enum IdleCountdownHelper: Sendable {
    public static func remainingSeconds(deadlineUnixMs: Int64?, now: Date = Date()) -> Int? {
        guard let deadlineUnixMs, deadlineUnixMs > 0 else { return nil }
        let nowMs = Int64(now.timeIntervalSince1970 * 1000.0)
        return max(0, Int((deadlineUnixMs - nowMs) / 1000))
    }
}

public enum WrapAllSafeHelper: Sendable {
    public static func isEligible(_ entry: McpEntryDto) -> Bool {
        entry.configuredEnabled
            && entry.canWrap
            && !entry.isRemote
            && !entry.projectScoped
            && entry.proxyState == .direct
            && SyncClientTarget.canonicalSlug(entry.client) != "hermes"
    }

    public static func eligibleCount(in mcps: [McpEntryDto]) -> Int {
        mcps.filter(isEligible).count
    }

    public static func dedupedEligibleCount(in mcps: [McpEntryDto]) -> Int {
        var seen = Set<String>()
        for entry in mcps where isEligible(entry) {
            let key: String
            if !entry.logicalId.isEmpty {
                key = "logical:\(entry.logicalId)"
            } else if let instance = entry.instanceId, !instance.isEmpty {
                key = "instance:\(instance)"
            } else if !entry.logicalFingerprint.isEmpty {
                key = "fp:\(entry.logicalFingerprint)"
            } else {
                key = "\(entry.client)::\(entry.name)"
            }
            seen.insert(key)
        }
        return seen.count
    }

    public static func retryTargets(from result: WrapAllSafeResult) -> [[String]] {
        result.failed.map { [$0.client, $0.serverName] }
    }

    public static func isPartialFailure(_ result: WrapAllSafeResult) -> Bool {
        !result.failed.isEmpty
    }
}

public enum McpCardHelper: Sendable {
    public static func canShareToApps(_ entry: McpEntryDto, supportsV25: Bool = true) -> Bool {
        guard !entry.projectScoped else { return false }
        guard SyncClientTarget.canonicalSlug(entry.client) != "hermes" else { return false }
        if entry.isRemote {
            return supportsV25
        }
        return entry.proxyState != .direct || entry.canWrap
    }

    public static func canProbeRemote(_ entry: McpEntryDto, supportsV25: Bool) -> Bool {
        supportsV25 && entry.isRemote && !entry.projectScoped
    }

    public static func canInspectTools(_ entry: McpEntryDto, supportsV25: Bool) -> Bool {
        guard supportsV25 else { return false }
        guard let sid = entry.serverId, !sid.isEmpty else { return false }
        return true
    }

    public static func hasUnhealthyBinary(for entry: McpEntryDto) -> Bool {
        entry.proxyState != .direct
            && !entry.isRemote
            && !entry.binaryHealth.isEmpty
            && entry.binaryHealth != "ok"
            && entry.binaryHealth != "healthy"
    }

    public static func canSleepAll(supportsV25: Bool) -> Bool {
        supportsV25
    }

    @MainActor
    public static func simpleStatusBadge(
        for entry: McpEntryDto,
        poolEntry: SharedPoolEntryDto?,
        l10n: L10n
    ) -> (label: String, icon: String, colorName: String) {
        let isWrapped = entry.proxyState != .direct
        let processCount = (entry.pid != nil ? 1 : 0) + entry.childPids.count
        if entry.isRemote {
            return (l10n.simpleStatusRemote, "cloud.fill", "cyan")
        }
        if !entry.configuredEnabled && processCount == 0 {
            return (l10n.simpleStatusOff, "circle", "secondary")
        }
        if entry.status == .orphan || entry.status == .suspectedOrphan {
            return (
                l10n.simpleStatusOrphan(mb: entry.selfPhysFootprintMb),
                "exclamationmark.triangle.fill",
                "orange"
            )
        }
        if entry.status == .duplicate || (!isWrapped && entry.logicalDuplicateCount > 1) {
            let count = max(entry.logicalDuplicateCount, processCount, 1)
            return (
                l10n.simpleStatusDuplicate(count: count, mb: entry.selfPhysFootprintMb),
                "exclamationmark.triangle.fill",
                "orange"
            )
        }
        if entry.proxyState == .sleeping
            || (isWrapped
                && processCount == 0
                && poolEntry?.state != .active
                && entry.proxyState != .active
                && entry.proxyState != .warming)
        {
            return (l10n.simpleStatusSleeping, "moon.zzz.fill", "teal")
        }
        if processCount > 0 || entry.proxyState == .active || poolEntry?.state == .active {
            return (l10n.simpleStatusRunning(mb: entry.selfPhysFootprintMb), "circle.fill", "green")
        }
        return (l10n.simpleStatusStandby, "pause.circle", "secondary")
    }

    /// Counts distinct active wrapped servers eligible for best-effort `proxy_sleep_all`.
    /// Excludes `warming` servers and, when `sharedPool` telemetry is present for a server,
    /// requires at least one `.active` pool instance with zero in-flight calls.
    public static func activeWrappedServerCount(
        in mcps: [McpEntryDto],
        sharedPool: [SharedPoolEntryDto] = []
    ) -> Int {
        let poolByServerId = Dictionary(grouping: sharedPool, by: \.serverId)
        var seen = Set<String>()
        for entry in mcps where entry.proxyState == .active {
            if let sid = entry.serverId, !sid.isEmpty {
                if let instances = poolByServerId[sid], !instances.isEmpty {
                    guard instances.contains(where: { $0.state == .active && $0.inFlightCalls == 0 }) else {
                        continue
                    }
                }
                seen.insert("sid:\(sid)")
            } else {
                seen.insert("\(entry.client)::\(entry.name)")
            }
        }
        return seen.count
    }

    public static func clientTokenGrade(for tokens: UInt32) -> String {
        switch tokens {
        case 0...5_000: return "A"
        case 5_001...15_000: return "B"
        case 15_001...30_000: return "C"
        case 30_001...50_000: return "D"
        default: return "F"
        }
    }

    public static func clientTokenTaxForGroup(
        host: String,
        items: [McpEntryDto],
        clientTokenTax: [ClientTokenTaxDto],
        clientDisplayName: (String) -> String
    ) -> ClientTokenTaxDto? {
        guard !clientTokenTax.isEmpty else { return nil }
        let groupSlugs = Set(items.map { SyncClientTarget.canonicalSlug($0.client) })
        let matched = clientTokenTax.filter { tax in
            let slug = SyncClientTarget.canonicalSlug(tax.client)
            return groupSlugs.contains(slug)
                || clientDisplayName(tax.client).caseInsensitiveCompare(host) == .orderedSame
        }
        guard !matched.isEmpty else { return nil }
        if matched.count == 1 {
            return matched[0]
        }
        let enabledServers = matched.reduce(UInt32(0)) { $0 &+ $1.enabledServers }
        let totalTools = matched.reduce(UInt32(0)) { $0 &+ $1.totalTools }
        let disabledTools = matched.reduce(UInt32(0)) { $0 &+ $1.disabledTools }
        let estimatedTokens = matched.reduce(UInt32(0)) { $0 &+ $1.estimatedTokens }
        let savedTokens = matched.reduce(UInt32(0)) { $0 &+ $1.savedTokens }
        return ClientTokenTaxDto(
            client: host,
            enabledServers: enabledServers,
            totalTools: totalTools,
            disabledTools: disabledTools,
            estimatedTokens: estimatedTokens,
            savedTokens: savedTokens,
            grade: clientTokenGrade(for: estimatedTokens)
        )
    }

    private static func poolStateRank(_ state: ProxyInstanceStateDto) -> Int {
        switch state {
        case .unhealthy: return 5
        case .active: return 4
        case .warming: return 3
        case .dirtyDraining: return 2
        case .sleeping: return 1
        case .direct, .unknown: return 0
        }
    }

    public static func sharedPoolByServerId(
        _ sharedPool: [SharedPoolEntryDto]
    ) -> [String: SharedPoolEntryDto] {
        sharedPool.reduce(into: [String: SharedPoolEntryDto]()) { acc, entry in
            guard let existing = acc[entry.serverId] else {
                acc[entry.serverId] = entry
                return
            }
            let preferIncoming = poolStateRank(entry.state) >= poolStateRank(existing.state)
            let primary = preferIncoming ? entry : existing
            let secondary = preferIncoming ? existing : entry

            var mergedClients = existing.attachedClients
            for client in entry.attachedClients where !mergedClients.contains(client) {
                mergedClients.append(client)
            }
            let mergedLastCall: UInt64? = switch (existing.lastCallUnixMs, entry.lastCallUnixMs) {
            case let (lhs?, rhs?): max(lhs, rhs)
            case let (lhs?, nil): lhs
            case let (nil, rhs?): rhs
            case (nil, nil): nil
            }
            let mergedIdleRemaining: UInt64? = switch (existing.idleSecondsRemaining, entry.idleSecondsRemaining) {
            case let (lhs?, rhs?): min(lhs, rhs)
            case let (lhs?, nil): lhs
            case let (nil, rhs?): rhs
            case (nil, nil): nil
            }

            acc[entry.serverId] = SharedPoolEntryDto(
                serverId: existing.serverId,
                serverName: primary.serverName,
                shareMode: primary.shareMode,
                state: primary.state,
                attachedClients: mergedClients,
                cwd: primary.cwd ?? secondary.cwd,
                pid: primary.pid ?? secondary.pid,
                physFootprintMb: existing.physFootprintMb &+ entry.physFootprintMb,
                savedMb: existing.savedMb &+ entry.savedMb,
                inFlightCalls: existing.inFlightCalls + entry.inFlightCalls,
                lastCallUnixMs: mergedLastCall,
                idleSecondsRemaining: mergedIdleRemaining,
                manifestCached: existing.manifestCached || entry.manifestCached,
                toolsCount: primary.toolsCount ?? secondary.toolsCount,
                unhealthyReason: primary.unhealthyReason ?? secondary.unhealthyReason,
                safetyClass: primary.safetyClass.isEmpty ? secondary.safetyClass : primary.safetyClass,
                lockOwner: primary.lockOwner ?? secondary.lockOwner
            )
        }
    }
}

// MARK: - McpTabView

struct McpTabView: View {
    private enum SimpleMcpFilter: String, CaseIterable, Identifiable {
        case all
        case running
        case duplicates

        var id: String { rawValue }
    }

    @Bindable var coordinator: AppCoordinator
    @Bindable var vm: DashboardViewModel

    @State private var simpleQuickFilter: SimpleMcpFilter = .all
    @State private var restartBannerExpanded = false
    @State private var sharingEntry: McpEntryDto? = nil
    @State private var toolsEntry: McpEntryDto? = nil
    @State private var reviewQueueHighlighted = false
    @State private var reviewQueueHighlightTask: Task<Void, Never>? = nil
    @FocusState private var isSearchFocused: Bool

    private var l10n: L10n { coordinator.l10n }

    private var allMcps: [McpEntryDto] {
        coordinator.snapshot?.mcps ?? []
    }

    private var statusFilter: McpStatusFilter {
        vm.mcpStatusFilter ?? McpFilterState.defaultStatusFilter(for: allMcps)
    }

    private var filterState: McpFilterState {
        McpFilterState(
            statusFilter: statusFilter,
            clientFilter: vm.mcpClientFilter,
            searchText: vm.mcpSearchText
        )
    }

    private var availableClients: [String] {
        McpFilterState.availableClients(in: allMcps)
    }

    private var eligibleWrapAllSafeCount: Int {
        WrapAllSafeHelper.dedupedEligibleCount(in: allMcps)
    }

    private var sleepEligibleActiveCount: Int {
        McpCardHelper.activeWrappedServerCount(in: allMcps, sharedPool: coordinator.sharedPool)
    }

    private var snapshotReferenceUnixMs: UInt64 {
        coordinator.snapshot?.timestampUnixMs
            ?? UInt64(max(0, Date().timeIntervalSince1970 * 1000.0))
    }

    private var restartBannerSummary: RestartBannerSummary {
        RestartBannerSummary(pendingRestarts: coordinator.snapshot?.pendingRestarts ?? [])
    }

    private var sharedPoolByServerId: [String: SharedPoolEntryDto] {
        McpCardHelper.sharedPoolByServerId(coordinator.sharedPool)
    }

    private func matchesSimpleFilter(_ entry: McpEntryDto, filter: SimpleMcpFilter) -> Bool {
        switch filter {
        case .all:
            return true
        case .running:
            return McpFilterState.isRunning(entry)
        case .duplicates:
            return entry.status == .duplicate
                || entry.status == .orphan
                || entry.status == .suspectedOrphan
                || (entry.proxyState == .direct && entry.logicalDuplicateCount > 1)
        }
    }

    private var filteredMcps: [McpEntryDto] {
        guard coordinator.isSimpleMode else {
            return filterState.filterMcps(allMcps) { l10n.clientDisplayName($0) }
        }
        let query = vm.mcpSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return allMcps.filter { entry in
            guard matchesSimpleFilter(entry, filter: simpleQuickFilter) else { return false }
            guard !query.isEmpty else { return true }
            return entry.name.lowercased().contains(query)
                || entry.client.lowercased().contains(query)
                || l10n.clientDisplayName(entry.client).lowercased().contains(query)
                || entry.realHost.lowercased().contains(query)
                || entry.descriptionVi.lowercased().contains(query)
                || entry.descriptionEn.lowercased().contains(query)
        }
    }

    private var groupedByRealHost: [(host: String, items: [McpEntryDto])] {
        let grouped = Dictionary(grouping: filteredMcps) { entry in
            let host = entry.realHost.trimmingCharacters(in: .whitespacesAndNewlines)
            return host.isEmpty ? l10n.clientDisplayName(entry.client) : host
        }
        return grouped.keys.sorted().map { key in
            (host: key, items: grouped[key] ?? [])
        }
    }

    private struct DuplicateFamily: Identifiable {
        let id: String
        let title: String
        let totalCount: Int
        let totalMb: UInt64
        let items: [McpEntryDto]
    }

    private var groupedByDuplicateFamily: [DuplicateFamily] {
        let grouped = Dictionary(grouping: filteredMcps) { entry in
            let fp = entry.logicalFingerprint.trimmingCharacters(in: .whitespacesAndNewlines)
            return fp.isEmpty ? "name:\(entry.name.lowercased())" : fp
        }
        return grouped.map { key, items in
            let name = items.first?.name ?? key
            let reportedMax = items.map(\.logicalDuplicateCount).max() ?? 0
            let totalCount = max(items.count, reportedMax)
            let totalMb = items.reduce(0) { $0 + $1.selfPhysFootprintMb }
            return DuplicateFamily(
                id: key,
                title: name,
                totalCount: totalCount,
                totalMb: totalMb,
                items: items
            )
        }
        .sorted {
            if $0.totalMb != $1.totalMb {
                return $0.totalMb > $1.totalMb
            }
            return $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending
        }
    }

    var body: some View {
        ScrollViewReader { scrollProxy in
            VStack(spacing: 0) {
                if coordinator.isSimpleMode {
                    simpleToolbar
                } else {
                    toolbar
                    filterPillsBar
                }
                Divider()

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        if restartBannerSummary.mode != .hidden {
                            pendingRestartsSection
                            Divider()
                        }

                        let pendingUnwrap = (coordinator.snapshot?.pendingUnwrapRestarts ?? []).filter { !$0.dismissed }
                        if !pendingUnwrap.isEmpty {
                            pendingUnwrapRestartsSection(pendingUnwrap)
                            Divider()
                        }

                        let reviewItems = coordinator.snapshot?.reviewQueue ?? []
                        if !reviewItems.isEmpty {
                            reviewQueueSection(reviewItems)
                                .id("review-queue-section")
                            Divider()
                        }

                        autopilotHeroCard
                        Divider()

                        if filteredMcps.isEmpty {
                            ContentUnavailableView(
                                l10n.mcpEmptyTitle,
                                systemImage: "server.rack",
                                description: Text(
                                    coordinator.isConnected
                                        ? l10n.mcpEmptyFiltered
                                        : l10n.mcpEmptyWaiting
                                )
                            )
                            .frame(maxWidth: .infinity, minHeight: 260)
                            .padding(.vertical, 24)
                        } else {
                            LazyVStack(alignment: .leading, spacing: 14) {
                                mcpListSection
                            }
                            .padding(.horizontal, 16)
                            .padding(.top, 14)
                            .padding(.bottom, 28)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .onChange(of: vm.reviewQueueScrollNonce, initial: true) { _, _ in
                guard vm.consumePendingReviewQueueHighlight() else { return }
                reviewQueueHighlightTask?.cancel()
                reviewQueueHighlighted = true
                withAnimation(.easeInOut(duration: 0.2)) {
                    scrollProxy.scrollTo("review-queue-section", anchor: .top)
                }
                reviewQueueHighlightTask = Task { @MainActor in
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    guard !Task.isCancelled else { return }
                    reviewQueueHighlighted = false
                }
            }
        }
        .onAppear {
            initializeDefaultFilterIfNeeded()
        }
        .onChange(of: coordinator.snapshot?.seq) { _, _ in
            guard let newSnapshot = coordinator.snapshot else { return }
            if vm.mcpStatusFilter == nil {
                vm.mcpStatusFilter = McpFilterState.defaultStatusFilter(for: newSnapshot.mcps)
            }
            if let currentClient = vm.mcpClientFilter,
               !McpFilterState.availableClients(in: newSnapshot.mcps).contains(currentClient)
            {
                vm.mcpClientFilter = nil
            }
        }
        .onChange(of: vm.searchFocusNonce) { _, _ in
            isSearchFocused = true
        }
        .onDisappear {
            reviewQueueHighlightTask?.cancel()
            reviewQueueHighlightTask = nil
            reviewQueueHighlighted = false
        }
        .sheet(item: $sharingEntry) { entry in
            ShareServerSheet(coordinator: coordinator, entry: entry)
        }
        .sheet(item: $toolsEntry) { entry in
            if let serverId = entry.serverId, !serverId.isEmpty {
                ServerToolsSheet(coordinator: coordinator, entry: entry, serverId: serverId)
            }
        }
    }

    private func initializeDefaultFilterIfNeeded() {
        guard vm.mcpStatusFilter == nil, let snap = coordinator.snapshot else { return }
        vm.mcpStatusFilter = McpFilterState.defaultStatusFilter(for: snap.mcps)
    }

    // MARK: - Autopilot Hero Card & Simple Toolbar

    private var autopilotHeroCard: some View {
        let cleanableMb = coordinator.estimatedCleanableMb
        let wrapCount = coordinator.wrapEligibleUnwrappedCount
        let needsAction = cleanableMb > 0 || wrapCount > 0
        let isAutopilotOn = coordinator.isAutopilotEnabled

        let (iconName, accentColor, headline): (String, Color, String) = {
            if needsAction {
                return (
                    "bolt.circle.fill",
                    .orange,
                    l10n.autopilotHeroActionNeeded(cleanableMb: cleanableMb, wrapCount: wrapCount)
                )
            }
            if isAutopilotOn {
                return (
                    "moon.stars.fill",
                    .teal,
                    l10n.autopilotHeroActive(
                        savedMb: coordinator.estimatedSavedMb,
                        sleepingCount: coordinator.sleepingMcpCount
                    )
                )
            }
            return ("sparkles", .secondary, l10n.autopilotHeroPaused)
        }()

        return HStack(spacing: 14) {
            Image(systemName: iconName)
                .font(.title2)
                .foregroundStyle(accentColor)

            VStack(alignment: .leading, spacing: 2) {
                Text(headline)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
                Text(l10n.autopilotToggleSubtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer(minLength: 12)

            HStack(spacing: 12) {
                HStack(spacing: 6) {
                    Text(l10n.autopilotToggleTitle)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Toggle(
                        "",
                        isOn: Binding(
                            get: { coordinator.isAutopilotEnabled },
                            set: { coordinator.setAutopilotEnabled($0) }
                        )
                    )
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }

                Button {
                    coordinator.optimizeEverythingNow()
                } label: {
                    Label(l10n.autopilotOptimizeNowButton, systemImage: "bolt.fill")
                }
                .buttonStyle(.borderedProminent)
                .tint(needsAction ? .orange : .teal)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(accentColor.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(accentColor.opacity(0.28), lineWidth: 1)
        )
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }

    private var simpleToolbar: some View {
        HStack(spacing: 10) {
            TextField(l10n.mcpSearchPlaceholder, text: $vm.mcpSearchText)
                .textFieldStyle(.roundedBorder)
                .frame(minWidth: 180, maxWidth: 260)
                .focused($isSearchFocused)

            HStack(spacing: 6) {
                ForEach(SimpleMcpFilter.allCases) { filter in
                    let count = allMcps.filter { matchesSimpleFilter($0, filter: filter) }.count
                    FilterPillButton(
                        title: "\(simpleFilterTitle(filter)) (\(count))",
                        selected: simpleQuickFilter == filter,
                        tint: filter == .duplicates && count > 0 ? .orange : .accentColor
                    ) {
                        simpleQuickFilter = filter
                    }
                }
            }

            Spacer()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    private func simpleFilterTitle(_ filter: SimpleMcpFilter) -> String {
        switch filter {
        case .all: return l10n.simpleFilterAll
        case .running: return l10n.simpleFilterRunning
        case .duplicates: return l10n.simpleFilterDuplicates
        }
    }

    // MARK: - Toolbar & Filter Pills

    private var toolbar: some View {
        HStack(spacing: 10) {
            TextField(l10n.mcpSearchPlaceholder, text: $vm.mcpSearchText)
                .textFieldStyle(.roundedBorder)
                .frame(minWidth: 160, maxWidth: 230)
                .focused($isSearchFocused)

            Picker("", selection: $vm.mcpGroupingMode) {
                ForEach(McpGroupingMode.allCases) { mode in
                    Text(l10n.groupingTitle(mode)).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()

            Spacer()

            if McpCardHelper.canSleepAll(supportsV25: coordinator.supportsV25) {
                Button {
                    coordinator.proxySleepAll()
                } label: {
                    Label(
                        l10n.mcpSleepAllIdleButton,
                        systemImage: "moon.zzz.fill"
                    )
                }
                .buttonStyle(.bordered)
                .help(l10n.mcpSleepAllIdleHelp)
                .disabled(!coordinator.isConnected || sleepEligibleActiveCount == 0 || coordinator.isBusyAction)
            }

            Button {
                coordinator.showWrapAllSafeSheet = true
            } label: {
                Label(
                    l10n.mcpWrapAllSafeButton(count: eligibleWrapAllSafeCount),
                    systemImage: "bolt.shield.fill"
                )
            }
            .buttonStyle(.borderedProminent)
            .tint(eligibleWrapAllSafeCount > 0 ? .teal : .secondary)
            .disabled(!coordinator.isConnected || coordinator.isBusyAction)

            Button(l10n.mcpCleanDuplicatesButton) {
                coordinator.cleanTrashNow()
            }
            .buttonStyle(.bordered)
            .disabled(
                !coordinator.isConnected
                    || coordinator.duplicateOrOrphanMcps.isEmpty
                    || coordinator.isBusyAction
            )
        }
        .padding(.horizontal, 16)
        .padding(.top, 10)
        .padding(.bottom, 6)
    }

    private var filterPillsBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    ForEach(McpStatusFilter.allCases) { filter in
                        let count = McpFilterState.count(for: filter, in: allMcps)
                        let selected = statusFilter == filter
                        FilterPillButton(
                            title: "\(statusFilterTitle(filter)) (\(count))",
                            selected: selected,
                            tint: .accentColor
                        ) {
                            vm.mcpStatusFilter = filter
                        }
                    }
                }

                if !availableClients.isEmpty {
                    Divider()
                        .frame(height: 16)

                    HStack(spacing: 6) {
                        FilterPillButton(
                            title: l10n.mcpClientFilterAllApps,
                            selected: filterState.effectiveClientFilter(in: allMcps) == nil,
                            tint: .teal
                        ) {
                            vm.mcpClientFilter = nil
                        }

                        ForEach(availableClients, id: \.self) { client in
                            let selected = filterState.effectiveClientFilter(in: allMcps) == client
                            FilterPillButton(
                                title: l10n.clientDisplayName(client),
                                selected: selected,
                                tint: .teal
                            ) {
                                vm.mcpClientFilter = client
                            }
                        }
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 8)
        }
    }

    private func statusFilterTitle(_ filter: McpStatusFilter) -> String {
        switch filter {
        case .running: return l10n.mcpFilterRunning
        case .startOnDemand: return l10n.mcpFilterStartOnDemand
        case .direct: return l10n.mcpFilterDirect
        case .all: return l10n.mcpFilterAll
        }
    }

    // MARK: - Pending Restart Banners (Aggregate & Single)

    @ViewBuilder
    private var pendingRestartsSection: some View {
        switch restartBannerSummary.mode {
        case .hidden:
            EmptyView()
        case .single(let item):
            restartItemRow(item, compact: false)
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background((item.hostWasRunning ? Color.orange : Color.teal).opacity(0.11))
        case .aggregate(let count, let items):
            DisclosureGroup(isExpanded: $restartBannerExpanded) {
                VStack(spacing: 6) {
                    ForEach(items) { item in
                        restartItemRow(item, compact: true)
                    }
                }
                .padding(.top, 8)
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: "arrow.clockwise.circle.fill")
                        .foregroundStyle(.orange)
                    Text(l10n.mcpAggregateRestartBanner(count: count))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.primary)
                    Spacer()
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(Color.orange.opacity(0.11))
        }
    }

    private func restartItemRow(_ item: PendingClientRestartDto, compact: Bool) -> some View {
        let displayName = item.clientDisplayName.isEmpty
            ? l10n.clientDisplayName(item.client)
            : item.clientDisplayName
        let color: Color = item.hostWasRunning ? .orange : .teal
        let slug = SyncClientTarget.canonicalSlug(item.client)
        let isCliHost = AppTerminator.cliOnlyClientSlugs.contains(slug)
        let matchingApp = matchingRunningApp(forClient: item.client)

        return HStack(spacing: 10) {
            if !compact {
                Image(systemName: item.hostWasRunning ? "arrow.clockwise.circle.fill" : "checkmark.circle.fill")
                    .foregroundStyle(color)
            }

            Text(
                isCliHost
                    ? l10n.noticeCliReloadHint(item.client)
                    : l10n.mcpPendingRestartBanner(
                        clientDisplay: displayName,
                        serverCount: item.serverCount,
                        hostWasRunning: item.hostWasRunning
                    )
            )
            .font(.caption.weight(.medium))
            .foregroundStyle(.primary)
            .fixedSize(horizontal: false, vertical: true)

            Spacer()

            if !isCliHost, item.hostStillRunning, let app = matchingApp {
                Button(l10n.mcpQuitAppButton) {
                    coordinator.quitUserApp(app)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .tint(.orange)
                .disabled(coordinator.isBusyAction)
            }

            Button(l10n.mcpDismissButton) {
                coordinator.dismissRestartBanner(client: item.client)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(!coordinator.isConnected || coordinator.isBusyAction)
        }
    }

    private func pendingUnwrapRestartsSection(_ items: [PendingUnwrapRestartDto]) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(l10n.pendingUnwrapRestartsTitle, systemImage: "arrow.uturn.backward.circle.fill")
                .font(.caption.weight(.bold))
                .foregroundStyle(.orange)
            ForEach(items) { item in
                HStack(spacing: 8) {
                    Text("\(l10n.clientDisplayName(item.client)) · \(item.serverName)")
                        .font(.caption.weight(.medium))
                    Spacer()
                    let isCliHost = AppTerminator.cliOnlyClientSlugs.contains(
                        SyncClientTarget.canonicalSlug(item.client)
                    )
                    if isCliHost {
                        Text(l10n.noticeCliReloadHint(item.client))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    } else if let app = matchingRunningApp(forClient: item.client) {
                        Button(l10n.mcpQuitAppButton) {
                            coordinator.quitUserApp(app)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(Color.orange.opacity(0.09))
    }

    private func reviewQueueSection(_ items: [ReviewQueueItemDto]) -> some View {
        let hasSecurityRisk = items.contains(where: \.hasSecurityRiskFlags)
        let accentColor: Color = hasSecurityRisk ? .red : .orange

        return GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Label(
                        l10n.reviewQueueSectionTitle,
                        systemImage: hasSecurityRisk ? "exclamationmark.shield.fill" : "checklist.unchecked"
                    )
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(accentColor)
                    StatusPillBadge(text: "\(items.count)", color: accentColor)
                    Text(l10n.reviewQueueSummary(items.count))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }

                ForEach(items) { item in
                    if item.isToolDrift {
                        toolDriftReviewCard(item)
                    } else {
                        autoWrapReviewCard(item)
                    }
                }
            }
            .padding(4)
        }
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(
                    reviewQueueHighlighted ? accentColor.opacity(0.85) : Color.clear,
                    lineWidth: 2
                )
        )
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }

    private func toolDriftReviewCard(_ item: ReviewQueueItemDto) -> some View {
        let detail = item.driftDetail
        let isSecurityRisk = item.hasSecurityRiskFlags
        let accentColor: Color = isSecurityRisk ? .red : .orange
        let iconName = isSecurityRisk ? "exclamationmark.shield.fill" : "arrow.triangle.2.circlepath.circle.fill"
        let cardTitle = isSecurityRisk ? l10n.reviewDriftSecurityAlertTitle : l10n.reviewDriftBenignUpdateTitle
        let approveLabel = isSecurityRisk ? l10n.reviewDriftApproveButton : l10n.reviewDriftApproveBenignButton
        let displayedFlags: [String] = {
            let merged = Array(NSOrderedSet(array: (detail?.riskFlags ?? []) + item.reasonCodes))
                .compactMap { $0 as? String }
            if isSecurityRisk {
                return merged
            }
            return merged.filter { $0 != "tool_drift" }
        }()

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: iconName)
                    .foregroundStyle(accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(item.serverName)
                            .font(.callout.weight(.semibold))
                        StatusPillBadge(text: l10n.clientDisplayName(item.client), color: .blue)
                        StatusPillBadge(text: cardTitle, color: accentColor)
                        if detail?.strictBlock == true {
                            StatusPillBadge(text: l10n.reviewDriftStrictBlockedBadge, color: accentColor)
                        }
                    }
                }
                Spacer()
                Button(l10n.reviewDriftBlockButton, role: .destructive) {
                    coordinator.resolveReviewItem(
                        instanceKey: item.instanceKey,
                        approve: false,
                        expectedConfigHmac: item.configHmac
                    )
                }
                .buttonStyle(.bordered)
                .tint(accentColor)
                .controlSize(.small)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction)

                Button(approveLabel) {
                    coordinator.resolveReviewItem(
                        instanceKey: item.instanceKey,
                        approve: true,
                        expectedConfigHmac: item.configHmac
                    )
                }
                .buttonStyle(.borderedProminent)
                .tint(.teal)
                .controlSize(.small)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction)
            }

            if !displayedFlags.isEmpty {
                BadgeFlowLayout(horizontalSpacing: 6, verticalSpacing: 4) {
                    ForEach(displayedFlags, id: \.self) { code in
                        StatusPillBadge(text: l10n.reviewReasonLabel(code), color: accentColor)
                    }
                }
            }

            if let detail {
                VStack(alignment: .leading, spacing: 2) {
                    if !detail.addedTools.isEmpty {
                        Text(l10n.reviewDriftAddedLabel(detail.addedTools))
                            .font(.caption2.monospaced())
                            .foregroundStyle(.orange)
                    }
                    if !detail.modifiedTools.isEmpty {
                        Text(l10n.reviewDriftModifiedLabel(detail.modifiedTools))
                            .font(.caption2.monospaced())
                            .foregroundStyle(accentColor)
                    }
                    if !detail.removedTools.isEmpty {
                        Text(l10n.reviewDriftRemovedLabel(detail.removedTools))
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    if !coordinator.isSimpleMode && (!detail.prevSha256.isEmpty || !detail.observedSha256.isEmpty) {
                        Text(l10n.reviewDriftHashDiff(prev: detail.prevSha256, observed: detail.observedSha256))
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
        .padding(8)
        .background(accentColor.opacity(0.07))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(accentColor.opacity(0.45), lineWidth: 1)
        )
    }

    private func autoWrapReviewCard(_ item: ReviewQueueItemDto) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(item.serverName)
                    .font(.callout.weight(.semibold))
                StatusPillBadge(text: l10n.clientDisplayName(item.client), color: .blue)
                Spacer()
                Button(l10n.reviewRejectButton, role: .destructive) {
                    coordinator.resolveReviewItem(
                        instanceKey: item.instanceKey,
                        approve: false,
                        expectedConfigHmac: item.configHmac
                    )
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction)

                Button(l10n.reviewApproveButton) {
                    coordinator.resolveReviewItem(
                        instanceKey: item.instanceKey,
                        approve: true,
                        expectedConfigHmac: item.configHmac
                    )
                }
                .buttonStyle(.borderedProminent)
                .tint(.teal)
                .controlSize(.small)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction)
            }

            if !item.reasonCodes.isEmpty {
                BadgeFlowLayout(horizontalSpacing: 6, verticalSpacing: 4) {
                    ForEach(item.reasonCodes, id: \.self) { code in
                        StatusPillBadge(text: l10n.reviewReasonLabel(code), color: .orange)
                    }
                }
            }

            VStack(alignment: .leading, spacing: 2) {
                if !item.redactedCommandPreview.isEmpty {
                    Text("\(l10n.reviewCommandLabel): \(item.redactedCommandPreview)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
                if !item.redactedArgsPreview.isEmpty {
                    Text("\(l10n.reviewArgsLabel): \(item.redactedArgsPreview.joined(separator: " "))")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
                if !item.redactedEnvKeys.isEmpty {
                    Text("\(l10n.reviewEnvKeysLabel): \(item.redactedEnvKeys.joined(separator: ", "))")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(8)
        .background(.background)
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private func matchingRunningApp(forClient rawClient: String) -> AppGroupDto? {
        let slug = SyncClientTarget.canonicalSlug(rawClient)
        // Strict CLI safety (`G0-H8`): NEVER map CLI hosts (`claude_code`, `codex`, `opencode*`, `hermes`)
        // to GUI `.app` processes such as Claude Desktop.
        if AppTerminator.cliOnlyClientSlugs.contains(slug) {
            return nil
        }

        let targetBundleIds: Set<String>
        switch slug {
        case "claude", "claude_desktop":
            targetBundleIds = ["com.anthropic.claudefordesktop"]
        case "cursor":
            targetBundleIds = ["com.todesktop.230313mzl4w4u92"]
        case "vscode", "cline", "roo_code":
            targetBundleIds = ["com.microsoft.VSCode"]
        case "vscode_insiders":
            targetBundleIds = ["com.microsoft.VSCodeInsiders"]
        case "windsurf":
            targetBundleIds = ["com.exafunction.windsurf"]
        case "antigravity":
            targetBundleIds = ["com.google.antigravity"]
        case "orca":
            targetBundleIds = ["com.stablyai.orca"]
        default:
            targetBundleIds = []
        }

        guard !targetBundleIds.isEmpty else { return nil }
        return (coordinator.snapshot?.apps ?? []).first { app in
            guard app.canQuit, let bundleId = app.bundleId else { return false }
            return targetBundleIds.contains(bundleId)
        }
    }

    // MARK: - Unified MCP List Section

    @ViewBuilder
    private var mcpListSection: some View {
        let effectiveGrouping: McpGroupingMode = coordinator.isSimpleMode ? .byRealHost : vm.mcpGroupingMode
        switch effectiveGrouping {
        case .byRealHost:
            ForEach(groupedByRealHost, id: \.host) { group in
                Section {
                    ForEach(group.items) { entry in
                        rowView(for: entry)
                    }
                } header: {
                    let groupTax = coordinator.isSimpleMode
                        ? nil
                        : McpCardHelper.clientTokenTaxForGroup(
                            host: group.host,
                            items: group.items,
                            clientTokenTax: coordinator.snapshot?.clientTokenTax ?? [],
                            clientDisplayName: { l10n.clientDisplayName($0) }
                        )
                    HStack(spacing: 8) {
                        Text(group.host)
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.secondary)
                        Text("(\(group.items.count))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        if let tax = groupTax, tax.estimatedTokens > 0 {
                            StatusPillBadge(
                                text: l10n.clientTokenTaxSummary(tax),
                                color: ServerToolsFilterHelper.gradeColor(tax.grade)
                            )
                            if tax.savedTokens > 0 {
                                StatusPillBadge(
                                    text: l10n.tokenSavedShortLabel(tax.savedTokens),
                                    color: .green
                                )
                            }
                        }
                        Spacer()
                    }
                    .padding(.top, 4)
                }
            }
        case .byDuplicateGroup:
            ForEach(groupedByDuplicateFamily) { family in
                if family.items.count > 1 || family.totalCount > 1 {
                    DuplicateFamilySection(
                        coordinator: coordinator,
                        vm: vm,
                        sharedPoolByServerId: sharedPoolByServerId,
                        referenceUnixMs: snapshotReferenceUnixMs,
                        title: family.title,
                        totalCount: family.totalCount,
                        totalMb: family.totalMb,
                        items: family.items,
                        onShare: { sharingEntry = $0 },
                        onInspectTools: { toolsEntry = $0 },
                        onRequestCascadeUnwrap: { coordinator.pendingCascadeUnwrap = $0 }
                    )
                } else if let single = family.items.first {
                    rowView(for: single)
                }
            }
        case .all:
            ForEach(filteredMcps) { entry in
                rowView(for: entry)
            }
        }
    }

    private func rowView(for entry: McpEntryDto) -> some View {
        let poolEntry = entry.serverId.flatMap { sharedPoolByServerId[$0] }
        return McpCardRow(
            coordinator: coordinator,
            entry: entry,
            poolEntry: poolEntry,
            referenceUnixMs: snapshotReferenceUnixMs,
            probeResult: vm.probeResult(for: entry),
            isProbingRemote: vm.isProbingRemote(for: entry),
            onShare: { sharingEntry = entry },
            onInspectTools: { toolsEntry = entry },
            onRequestCascadeUnwrap: { coordinator.pendingCascadeUnwrap = $0 }
        )
    }
}

// MARK: - Subviews

private struct FilterPillButton: View {
    let title: String
    let selected: Bool
    let tint: Color
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.caption.weight(selected ? .semibold : .medium))
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(selected ? tint.opacity(0.18) : Color.secondary.opacity(0.1))
                .foregroundStyle(selected ? tint : .primary)
                .overlay(
                    Capsule()
                        .stroke(selected ? tint.opacity(0.6) : Color.clear, lineWidth: 1)
                )
                .clipShape(Capsule())
        }
        .buttonStyle(.plain)
    }
}

private struct DuplicateFamilySection: View {
    @Bindable var coordinator: AppCoordinator
    @Bindable var vm: DashboardViewModel
    let sharedPoolByServerId: [String: SharedPoolEntryDto]
    let referenceUnixMs: UInt64
    let title: String
    let totalCount: Int
    let totalMb: UInt64
    let items: [McpEntryDto]
    let onShare: (McpEntryDto) -> Void
    let onInspectTools: (McpEntryDto) -> Void
    let onRequestCascadeUnwrap: (CascadeUnwrapPrompt) -> Void
    @State private var isExpanded = true

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        DisclosureGroup(isExpanded: $isExpanded) {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(items) { entry in
                    let poolEntry = entry.serverId.flatMap { sharedPoolByServerId[$0] }
                    McpCardRow(
                        coordinator: coordinator,
                        entry: entry,
                        poolEntry: poolEntry,
                        referenceUnixMs: referenceUnixMs,
                        probeResult: vm.probeResult(for: entry),
                        isProbingRemote: vm.isProbingRemote(for: entry),
                        onShare: { onShare(entry) },
                        onInspectTools: { onInspectTools(entry) },
                        onRequestCascadeUnwrap: onRequestCascadeUnwrap
                    )
                }
            }
            .padding(.top, 6)
        } label: {
            HStack(spacing: 8) {
                Text("\(title) ×\(totalCount)")
                    .font(.subheadline.weight(.bold))
                StatusPillBadge(
                    text: l10n.formatMemoryMB(totalMb),
                    color: totalMb > 0 ? .orange : .secondary
                )
                let staleCount = items.filter(\.staleCwd).count
                if staleCount > 0 {
                    StatusPillBadge(text: l10n.mcpStaleWorkspaceBadge(staleCount), color: .red)
                }
                Spacer()
            }
        }
        .padding(10)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }
}

private struct McpCardRow: View {
    @Bindable var coordinator: AppCoordinator
    let entry: McpEntryDto
    let poolEntry: SharedPoolEntryDto?
    let referenceUnixMs: UInt64
    let probeResult: RemoteProbeResultDto?
    let isProbingRemote: Bool
    let onShare: () -> Void
    let onInspectTools: () -> Void
    let onRequestCascadeUnwrap: (CascadeUnwrapPrompt) -> Void

    private var l10n: L10n { coordinator.l10n }

    private var realHostLabel: String {
        let host = entry.realHost.trimmingCharacters(in: .whitespacesAndNewlines)
        return host.isEmpty ? l10n.clientDisplayName(entry.client) : host
    }

    private var isWrapped: Bool {
        entry.proxyState != .direct
    }

    private var canShareToApps: Bool {
        McpCardHelper.canShareToApps(entry, supportsV25: coordinator.supportsV25)
    }

    private var revealConfigPath: String? {
        if let path = entry.configPath, !path.isEmpty {
            return path
        }
        if let projPath = entry.projectConfigPath, !projPath.isEmpty {
            return projPath
        }
        return nil
    }

    private var remoteTransportColor: Color {
        switch (entry.remoteTransport ?? "").lowercased() {
        case "streamable_http": return .teal
        case "sse_deprecated", "sse": return .orange
        case "websocket", "ws": return .indigo
        default: return .cyan
        }
    }

    var body: some View {
        if coordinator.isSimpleMode {
            simpleRowBody
        } else {
            proRowBody
        }
    }

    private func colorFromName(_ name: String) -> Color {
        switch name {
        case "cyan": return .cyan
        case "orange": return .orange
        case "teal": return .teal
        case "green": return .green
        case "red": return .red
        default: return .secondary
        }
    }

    private var simpleSubtitle: String {
        let processCount = (entry.pid != nil ? 1 : 0) + entry.childPids.count
        if entry.isRemote {
            return l10n.simpleSubtitleRemote
        }
        if !entry.configuredEnabled && processCount == 0 {
            return l10n.simpleSubtitleDisabled
        }
        if entry.status == .duplicate
            || entry.status == .orphan
            || entry.status == .suspectedOrphan
            || (!isWrapped && entry.logicalDuplicateCount > 1)
        {
            return l10n.simpleSubtitleDuplicate
        }
        if isWrapped {
            return l10n.simpleSubtitleWrapped
        }
        if entry.canWrap {
            return l10n.simpleSubtitleCanWrap
        }
        return l10n.simpleSubtitleDirectToggleOnly
    }

    private var simpleRowBody: some View {
        let badge = McpCardHelper.simpleStatusBadge(for: entry, poolEntry: poolEntry, l10n: l10n)
        let savedMb = poolEntry?.savedMb ?? 0
        let isBroken = McpCardHelper.hasUnhealthyBinary(for: entry)
        let isBlocked = entry.driftStatus == "blocked"
        let canEnableAutoSleep = entry.configuredEnabled
            && entry.canWrap
            && entry.proxyState == .direct
            && !entry.isRemote
            && !entry.projectScoped
        let isCleanable = entry.status == .duplicate
            || entry.status == .orphan
            || entry.status == .suspectedOrphan
            || (!isWrapped && entry.logicalDuplicateCount > 1)

        return HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                BadgeFlowLayout(horizontalSpacing: 6, verticalSpacing: 4) {
                    Text(entry.name)
                        .font(.headline)

                    StatusPillBadge(text: realHostLabel, color: .blue)

                    StatusPillBadge(
                        text: badge.label,
                        color: colorFromName(badge.colorName),
                        icon: badge.icon
                    )

                    if savedMb > 0 {
                        StatusPillBadge(text: l10n.simpleSavedPill(savedMb), color: .green)
                    }

                    if isBroken {
                        StatusPillBadge(
                            text: l10n.simpleWarningBroken,
                            color: .red,
                            icon: "exclamationmark.triangle.fill"
                        )
                    } else if isBlocked {
                        StatusPillBadge(
                            text: l10n.simpleWarningBlocked,
                            color: .red,
                            icon: "exclamationmark.shield.fill"
                        )
                    }
                }

                Text(simpleSubtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            Spacer(minLength: 10)

            HStack(spacing: 8) {
                if entry.canToggle && !entry.projectScoped && entry.client != "unknown" {
                    Toggle(
                        "",
                        isOn: Binding(
                            get: { entry.configuredEnabled },
                            set: { newValue in
                                coordinator.toggleMcp(
                                    client: entry.client,
                                    server: entry.name,
                                    enabled: newValue
                                )
                            }
                        )
                    )
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .disabled(!coordinator.isConnected)
                    .help(l10n.mcpToggleConfigHelp(l10n.clientDisplayName(entry.client)))
                }

                if canEnableAutoSleep {
                    Button(l10n.simpleEnableAutoSleepButton) {
                        coordinator.wrapMcp(
                            client: entry.client,
                            server: entry.name,
                            shareMode: entry.shareMode.isEmpty ? nil : entry.shareMode,
                            dryRun: false
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.teal)
                    .controlSize(.small)
                    .disabled(
                        coordinator.v2KillSwitchActive
                            || !coordinator.isConnected
                            || coordinator.isBusyAction
                    )
                } else if isCleanable {
                    Button(l10n.simpleCleanButton) {
                        coordinator.cleanTrashNow()
                    }
                    .buttonStyle(.bordered)
                    .tint(.orange)
                    .controlSize(.small)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }

                Menu {
                    if isWrapped, let sid = entry.serverId {
                        if entry.proxyState == .sleeping || entry.proxyState == .unhealthy {
                            Button(l10n.simpleMenuWake) {
                                coordinator.proxyWake(serverId: sid)
                            }
                        } else if entry.proxyState == .active || entry.proxyState == .warming {
                            Button(l10n.simpleMenuSleep) {
                                coordinator.proxySleep(serverId: sid)
                            }
                        }
                    }

                    if canShareToApps {
                        Button(l10n.simpleMenuShare) {
                            onShare()
                        }
                    }

                    if McpCardHelper.canInspectTools(entry, supportsV25: coordinator.supportsV25) {
                        Button(l10n.simpleMenuTools) {
                            onInspectTools()
                        }
                    }

                    if let cfgPath = revealConfigPath {
                        Button(l10n.simpleMenuRevealConfig) {
                            coordinator.revealConfigInFinder(path: cfgPath)
                        }
                    }

                    if isWrapped {
                        Divider()
                        Button(l10n.simpleMenuUnwrap, role: .destructive) {
                            if !entry.syncedLinks.isEmpty {
                                onRequestCascadeUnwrap(
                                    CascadeUnwrapPrompt(
                                        client: entry.client,
                                        server: entry.name,
                                        linkedClients: entry.syncedLinks.map(\.targetClient)
                                    )
                                )
                            } else {
                                coordinator.unwrapMcp(client: entry.client, server: entry.name, dryRun: false)
                            }
                        }
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                        .font(.body)
                        .foregroundStyle(.secondary)
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .help(l10n.simpleMoreActionsHelp)
            }
        }
        .padding(12)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    private var proRowBody: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    BadgeFlowLayout(horizontalSpacing: 6, verticalSpacing: 4) {
                        Text(entry.name)
                            .font(.headline)

                        StatusPillBadge(text: l10n.mcpStatusLabel(entry.status), color: entry.status.badgeColor)
                        StatusPillBadge(text: realHostLabel, color: .blue)

                        if !entry.realHost.isEmpty
                            && entry.realHost.lowercased() != entry.client.lowercased()
                            && entry.realHost.lowercased() != l10n.clientDisplayName(entry.client).lowercased() {
                            StatusPillBadge(
                                text: l10n.mcpConfigSourceBadge(l10n.clientDisplayName(entry.client)),
                                color: .secondary
                            )
                        }

                        if entry.isRemote {
                            if let transport = entry.remoteTransport, !transport.isEmpty {
                                StatusPillBadge(
                                    text: l10n.remoteTransportBadge(transport),
                                    color: remoteTransportColor
                                )
                            } else {
                                StatusPillBadge(text: l10n.mcpRemoteBadge, color: .cyan)
                            }
                            if entry.remoteHasHeaders {
                                StatusPillBadge(text: l10n.remoteHeadersBadge, color: .indigo)
                            }
                        }

                        if let drift = entry.driftStatus, drift == "drifted" || drift == "blocked" {
                            HStack(spacing: 3) {
                                Image(systemName: "exclamationmark.shield.fill")
                                    .font(.caption2)
                                Text(l10n.mcpDriftBadge(drift))
                                    .font(.caption2.weight(.semibold))
                            }
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.red.opacity(0.16))
                            .foregroundStyle(.red)
                            .clipShape(Capsule())
                        }

                        if !entry.keychainEnvKeys.isEmpty {
                            HStack(spacing: 3) {
                                Image(systemName: "key.fill")
                                    .font(.caption2)
                                Text(l10n.mcpKeychainBadge(count: entry.keychainEnvKeys.count))
                                    .font(.caption2.weight(.semibold))
                            }
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.purple.opacity(0.15))
                            .foregroundStyle(.purple)
                            .clipShape(Capsule())
                        }

                        if entry.restartRequired {
                            StatusPillBadge(text: l10n.mcpRestartNeededPill, color: .orange)
                        }

                        if entry.pendingFirstLaunch {
                            StatusPillBadge(text: l10n.mcpPendingFirstLaunchPill, color: .indigo)
                        }

                        if entry.logicalDuplicateCount > 1 {
                            StatusPillBadge(text: "×\(entry.logicalDuplicateCount)", color: .orange)
                        }

                        if entry.staleCwd {
                            StatusPillBadge(text: l10n.mcpStaleWorkspaceSingle, color: .red)
                        }

                        if entry.projectScoped {
                            StatusPillBadge(text: l10n.mcpProjectScopedBadge, color: .indigo)
                        }

                        if !entry.isRemote {
                            StatusPillBadge(
                                text: l10n.proxyStateLabel(entry.proxyState),
                                color: entry.proxyState.badgeColor
                            )
                        }

                        if !entry.correlationStatus.isEmpty {
                            let corrColor: Color = {
                                switch entry.correlationStatus {
                                case "exact": return .green
                                case "strong": return .teal
                                default: return .orange
                                }
                            }()
                            StatusPillBadge(
                                text: l10n.correlationBadge(entry.correlationStatus),
                                color: corrColor
                            )
                        }

                        if let group = entry.crossClientGroup, !group.isEmpty {
                            StatusPillBadge(
                                text: l10n.crossClientGroupLabel(group),
                                color: .secondary
                            )
                        }

                        if let pool = poolEntry, pool.savedMb > 0 {
                            StatusPillBadge(text: l10n.mcpSavedBadge(pool.savedMb), color: .green)
                        }

                        if McpCardHelper.hasUnhealthyBinary(for: entry) {
                            StatusPillBadge(
                                text: l10n.binaryHealthBadge(entry.binaryHealth),
                                color: .red
                            )
                        }

                        if let lock = entry.lockOwner {
                            StatusPillBadge(
                                text: l10n.mcpLockedByLabel(host: lock.ownerHostLabel, pid: lock.ownerStubPid),
                                color: .orange
                            )
                        }

                        if !entry.isRemote && !entry.canWrap && !isWrapped {
                            StatusPillBadge(text: l10n.mcpToggleOnlyBadge, color: .secondary)
                        }
                    }

                    Text(l10n.mcpDescription(entry))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    BadgeFlowLayout(horizontalSpacing: 12, verticalSpacing: 4) {
                        if entry.isRemote {
                            if let urlDisplay = entry.remoteUrlDisplay, !urlDisplay.isEmpty {
                                Text(urlDisplay)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            } else {
                                Text(l10n.mcpRemoteMemoryLabel)
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        } else {
                            Text(l10n.mcpSelfMb(entry.selfPhysFootprintMb))
                                .font(.caption.monospacedDigit())
                            Text(l10n.mcpTreeMb(entry.treeUpperBoundMb))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }

                        if (entry.proxyState == .active || entry.proxyState == .warming),
                           let deadlineMs = entry.idleSleepDeadlineUnixMs,
                           deadlineMs > 0
                        {
                            TimelineView(.periodic(from: .now, by: 1.0)) { context in
                                if let remaining = IdleCountdownHelper.remainingSeconds(
                                    deadlineUnixMs: deadlineMs,
                                    now: context.date
                                ) {
                                    Text(l10n.idleCountdownLabel(remainingSeconds: remaining))
                                        .font(.caption.monospacedDigit().weight(.medium))
                                        .foregroundStyle(.teal)
                                }
                            }
                        }

                        if entry.toolsCount != nil || entry.estimatedTokens != nil {
                            let pillText = l10n.tokenTaxPillLabel(
                                toolsCount: entry.toolsCount,
                                disabledCount: entry.disabledToolsCount,
                                estimatedTokens: entry.estimatedTokens,
                                grade: entry.tokenGrade,
                                cached: entry.toolsCached || entry.proxyState == .sleeping
                            )
                            let pillColor: Color = entry.tokenGrade != nil
                                ? ServerToolsFilterHelper.gradeColor(entry.tokenGrade)
                                : .teal
                            if McpCardHelper.canInspectTools(entry, supportsV25: coordinator.supportsV25) {
                                Button {
                                    onInspectTools()
                                } label: {
                                    HStack(spacing: 4) {
                                        Image(systemName: "slider.horizontal.3")
                                            .font(.caption2)
                                        Text(pillText)
                                            .font(.caption.monospacedDigit().weight(.medium))
                                    }
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 2)
                                    .background(pillColor.opacity(0.15))
                                    .foregroundStyle(pillColor)
                                    .clipShape(Capsule())
                                }
                                .buttonStyle(.plain)
                                .help(l10n.serverToolsClickHint)
                            } else {
                                Text(pillText)
                                    .font(.caption.monospacedDigit().weight(.medium))
                                    .foregroundStyle(pillColor)
                            }
                        }

                        if entry.savedTokens > 0 {
                            StatusPillBadge(
                                text: l10n.tokenSavedShortLabel(entry.savedTokens),
                                color: .green
                            )
                        }

                        if isWrapped && !entry.isRemote && coordinator.supportsV25 {
                            Text(
                                l10n.toolCallActivityCaption(
                                    calls24h: entry.toolCalls24h,
                                    lastCallUnixMs: entry.lastToolCallUnixMs,
                                    referenceUnixMs: referenceUnixMs
                                )
                            )
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(entry.toolCalls24h > 0 ? .primary : .secondary)
                        }

                        if let pid = entry.pid {
                            Text("PID \(pid)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        if !entry.shareMode.isEmpty && !entry.isRemote {
                            Text(entry.shareMode)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        if let projectPath = entry.projectConfigPath {
                            Text(projectPath)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }
                }

                Spacer()

                HStack(spacing: 10) {
                    Toggle(
                        "",
                        isOn: Binding(
                            get: { entry.configuredEnabled },
                            set: { newValue in
                                coordinator.toggleMcp(
                                    client: entry.client,
                                    server: entry.name,
                                    enabled: newValue
                                )
                            }
                        )
                    )
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .disabled(!entry.canToggle || entry.projectScoped || !coordinator.isConnected)
                    .help(
                        entry.projectScoped
                            ? l10n.mcpProjectScopedHelp
                            : l10n.mcpToggleConfigHelp(l10n.clientDisplayName(entry.client))
                    )

                    Button(l10n.mcpStopProcessButton) {
                        if let pid = entry.pid, let startAbstime = entry.startAbstime {
                            coordinator.prepareKillModal(
                                title: "\(entry.name) (\(l10n.clientDisplayName(entry.client)))",
                                pid: pid,
                                startAbstime: startAbstime,
                                isProtected: entry.protected
                            )
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .tint(.red)
                    .disabled(
                        entry.isRemote
                            || !entry.canKill
                            || entry.pid == nil
                            || entry.startAbstime == nil
                            || !coordinator.isConnected
                    )
                }
            }

            proxyControlsBar

            if let probeResult {
                remoteProbeResultCard(probeResult)
            }

            inlineRecoveryAndBlockedDetails

            if !entry.syncedLinks.isEmpty {
                syncedLinksChipsBar
            }
        }
        .padding(12)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    @ViewBuilder
    private var inlineRecoveryAndBlockedDetails: some View {
        if !entry.canWrap && !isWrapped {
            let reasonText: String? = {
                if let code = entry.blockedReasonCode, !code.isEmpty {
                    return l10n.blockedReasonLabel(code, fallback: entry.wrapBlockedReason)
                }
                return entry.wrapBlockedReason
            }()
            if let reasonText, !reasonText.isEmpty {
                Text(reasonText)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }

        if entry.restartState == "duplicate_active" {
            HStack(spacing: 8) {
                Label(l10n.duplicateActiveWarningTitle, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.orange)
                Spacer()
                if entry.legacyDirectPid != nil {
                    Button(l10n.killLegacyDirectButton) {
                        coordinator.killLegacyDirectProcess(for: entry)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .tint(.red)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }
            }
        }

        if entry.restartState == "restore_failed" {
            HStack(spacing: 8) {
                Label(l10n.restoreFailedWarningTitle, systemImage: "xmark.octagon.fill")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.red)
                Spacer()
                Button(l10n.retryUnwrapButton) {
                    coordinator.unwrapMcp(
                        client: entry.client,
                        server: entry.name,
                        dryRun: false,
                        cascadeLinks: !entry.syncedLinks.isEmpty
                    )
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .tint(.red)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction)
            }
        }
    }

    @ViewBuilder
    private var proxyControlsBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                if entry.isRemote {
                    if McpCardHelper.canProbeRemote(entry, supportsV25: coordinator.supportsV25) {
                        Button {
                            coordinator.probeRemoteMcp(for: entry)
                        } label: {
                            if isProbingRemote {
                                HStack(spacing: 4) {
                                    ProgressView()
                                        .controlSize(.mini)
                                    Text(l10n.remoteProbingLabel)
                                }
                            } else {
                                Label(l10n.remoteProbeButton, systemImage: "antenna.radiowaves.left.and.right")
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(!coordinator.isConnected || isProbingRemote)
                    }

                    if canShareToApps {
                        Button {
                            onShare()
                        } label: {
                            Label(l10n.mcpShareToAppsButton, systemImage: "square.and.arrow.up")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                    }
                } else if isWrapped {
                    Button(l10n.mcpUseDirectMode) {
                        if !entry.syncedLinks.isEmpty {
                            onRequestCascadeUnwrap(
                                CascadeUnwrapPrompt(
                                    client: entry.client,
                                    server: entry.name,
                                    linkedClients: entry.syncedLinks.map(\.targetClient)
                                )
                            )
                        } else {
                            coordinator.unwrapMcp(client: entry.client, server: entry.name, dryRun: false)
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)

                    let targetServerId = entry.serverId
                    if entry.proxyState == .sleeping || entry.proxyState == .unhealthy {
                        Button(l10n.mcpWakeButton) {
                            if let sid = targetServerId {
                                coordinator.proxyWake(serverId: sid)
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(targetServerId == nil || !coordinator.isConnected || coordinator.isBusyAction)
                    } else if entry.proxyState == .active || entry.proxyState == .warming {
                        Button(l10n.mcpSleepButton) {
                            if let sid = targetServerId {
                                coordinator.proxySleep(serverId: sid)
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(targetServerId == nil || !coordinator.isConnected || coordinator.isBusyAction)
                    }

                    Button(l10n.mcpRefreshToolsButton) {
                        if let sid = targetServerId {
                            coordinator.proxyRefresh(serverId: sid)
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(targetServerId == nil || !coordinator.isConnected || coordinator.isBusyAction)

                    if entry.binaryHealth != "ok" && entry.binaryHealth != "healthy" && !entry.binaryHealth.isEmpty {
                        Button(l10n.reResolveBinaryButton) {
                            coordinator.reResolveWrappedBinary(client: entry.client, serverName: entry.name)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.small)
                        .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                    }

                    Toggle(
                        l10n.autoSleepToggleLabel,
                        isOn: Binding(
                            get: { entry.autoSleepEligible ?? true },
                            set: { newVal in
                                coordinator.setServerAutoSleepEligible(
                                    client: entry.client,
                                    serverName: entry.name,
                                    eligible: newVal
                                )
                            }
                        )
                    )
                    .toggleStyle(.checkbox)
                    .font(.caption)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)

                    let helperInstalled = coordinator.cachedProxyBinaryInstalled
                    Button {
                        if let sid = targetServerId {
                            coordinator.copyProxyCommand(serverId: sid, client: entry.client)
                        }
                    } label: {
                        Label(l10n.mcpCopyProxyCommandButton, systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!helperInstalled || targetServerId == nil)
                    .help(helperInstalled ? l10n.mcpCopyProxyCommandButton : l10n.mcpInstallHelperFirstTooltip)

                    if canShareToApps {
                        Button {
                            onShare()
                        } label: {
                            Label(l10n.mcpShareToAppsButton, systemImage: "square.and.arrow.up")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(!coordinator.isConnected || coordinator.v2KillSwitchActive || coordinator.isBusyAction)
                    }

                    if entry.lockOwner != nil, let sid = targetServerId {
                        Button(l10n.mcpReleaseLockSleepNowButton) {
                            coordinator.breakServerLock(serverId: sid)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .tint(.orange)
                        .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                    }
                } else {
                    if entry.canWrap {
                        Button(l10n.mcpEnableStartOnDemand) {
                            coordinator.wrapMcp(
                                client: entry.client,
                                server: entry.name,
                                shareMode: entry.shareMode.isEmpty ? nil : entry.shareMode,
                                dryRun: false
                            )
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.teal)
                        .controlSize(.small)
                        .disabled(
                            coordinator.v2KillSwitchActive
                                || !coordinator.isConnected
                                || coordinator.isBusyAction
                        )
                        .help(l10n.mcpWrapTooltip)
                    } else {
                        Button(l10n.mcpEnableStartOnDemand) {}
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(true)
                            .help(entry.wrapBlockedReason ?? l10n.mcpToggleOnlyBadge)
                    }

                    if canShareToApps {
                        Button {
                            onShare()
                        } label: {
                            Label(l10n.mcpShareToAppsButton, systemImage: "square.and.arrow.up")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(!coordinator.isConnected || coordinator.v2KillSwitchActive || coordinator.isBusyAction)
                    }
                }

                if let cfgPath = revealConfigPath {
                    Button {
                        coordinator.revealConfigInFinder(path: cfgPath)
                    } label: {
                        Label(l10n.mcpRevealConfigButton, systemImage: "folder")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .help(l10n.mcpRevealConfigHelp(cfgPath))
                }

                if entry.restartRequired || entry.restartState == "restart_required" {
                    Button(l10n.restartActionButtonLabel(entry.restartActionKind, client: entry.client)) {
                        coordinator.restartHostApp(for: entry)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .tint(.orange)
                }
            }
        }
    }

    private func remoteProbeResultCard(_ result: RemoteProbeResultDto) -> some View {
        let accent: Color = result.reachable
            ? (result.deprecatedSse ? .orange : .green)
            : .red

        return VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Image(systemName: result.reachable ? "checkmark.circle.fill" : "xmark.octagon.fill")
                    .foregroundStyle(accent)
                Text(result.reachable ? l10n.remoteProbeReachable : l10n.remoteProbeUnreachable)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(accent)

                if let status = result.statusCode {
                    StatusPillBadge(text: "HTTP \(status)", color: accent)
                }
                if result.latencyMs > 0 {
                    Text("\(result.latencyMs) ms")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                if !result.detectedTransport.isEmpty {
                    StatusPillBadge(
                        text: l10n.remoteTransportBadge(result.detectedTransport),
                        color: result.deprecatedSse ? .orange : .teal
                    )
                }
                if result.oauthRequired {
                    StatusPillBadge(text: l10n.remoteProbeOAuthRequired, color: .indigo)
                }

                Spacer()

                Button {
                    coordinator.dismissRemoteProbeResult(for: entry)
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption2)
                }
                .buttonStyle(.plain)
            }

            if result.deprecatedSse {
                Text(l10n.remoteProbeDeprecatedSseWarning)
                    .font(.caption2)
                    .foregroundStyle(.orange)
            }

            if result.oauthRequired {
                if !result.authorizationServers.isEmpty {
                    Text(l10n.remoteProbeAuthServers(result.authorizationServers))
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
                if !result.scopesSupported.isEmpty {
                    Text(l10n.remoteProbeScopes(result.scopesSupported))
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
            }

            if let error = result.error, !error.isEmpty {
                Text(error)
                    .font(.caption2)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(accent.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(accent.opacity(0.3), lineWidth: 1)
        )
    }

    private var syncedLinksChipsBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(entry.syncedLinks) { link in
                    let clientLabel = l10n.clientDisplayName(link.targetClient)
                    let label = link.targetServerName == entry.name
                        ? clientLabel
                        : "\(clientLabel): \(link.targetServerName)"
                    HStack(spacing: 4) {
                        Image(systemName: "link")
                            .font(.caption2)
                        Text(label)
                            .font(.caption2.weight(.semibold))
                        Button {
                            coordinator.unsyncServer(
                                sourceServerId: link.sourceServerId,
                                targetClient: link.targetClient,
                                targetServerName: link.targetServerName
                            )
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.caption2)
                        }
                        .buttonStyle(.plain)
                        .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                        .help(l10n.mcpUnsyncTooltip(client: link.targetClient, server: link.targetServerName))
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.teal.opacity(0.14))
                    .foregroundStyle(.teal)
                    .clipShape(Capsule())
                }
            }
        }
    }
}

// MARK: - WrapAllSafe Preview & Partial-Failure Recovery Modal

struct WrapAllSafePreviewSheet: View {
    @Bindable var coordinator: AppCoordinator
    @Environment(\.dismiss) private var dismiss

    @State private var preview: WrapAllSafeResult? = nil
    @State private var executionResult: WrapAllSafeResult? = nil
    @State private var confirmed = false
    @State private var isLoading = true
    @State private var isExecuting = false
    @State private var errorMessage: String? = nil

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label(l10n.wrapAllSafeModalTitle, systemImage: "bolt.shield.fill")
                    .font(.headline)
                    .foregroundStyle(.teal)
                Spacer()
            }

            if isLoading {
                HStack(spacing: 10) {
                    ProgressView().controlSize(.small)
                    Text(l10n.initializingDashboard)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, minHeight: 160)
            } else if let result = executionResult {
                executionOutcomeView(result)
            } else if let preview {
                previewContentView(preview)
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            Divider()

            footerButtons
        }
        .padding(20)
        .frame(width: 560)
        .task {
            await loadPreview()
        }
    }

    private func previewContentView(_ preview: WrapAllSafeResult) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(
                l10n.wrapAllSafeCounts(
                    toWrap: preview.candidates.count,
                    alreadyWrapped: preview.skipped.count,
                    excluded: preview.excluded.count
                )
            )
            .font(.subheadline.weight(.semibold))

            if preview.candidates.isEmpty {
                Text(l10n.wrapAllSafeNoCandidates)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 12)
            } else {
                Text(l10n.wrapAllSafeCandidatesTitle)
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.secondary)

                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(preview.candidates) { item in
                            HStack(spacing: 8) {
                                Text(item.serverName)
                                    .font(.callout.weight(.medium))
                                StatusPillBadge(
                                    text: l10n.clientDisplayName(item.client),
                                    color: .blue
                                )
                                StatusPillBadge(
                                    text: l10n.safetyClassLabel(item.safetyClass),
                                    color: safetyClassColor(item.safetyClass)
                                )
                                if item.hasEnv {
                                    StatusPillBadge(
                                        text: l10n.wrapAllSafeHasEnvBadge,
                                        color: .secondary
                                    )
                                }
                                Spacer()
                            }
                            .padding(.vertical, 3)
                        }
                    }
                }
                .frame(maxHeight: 180)
            }

            if !preview.excluded.isEmpty {
                DisclosureGroup("\(l10n.wrapAllSafeExcludedTitle) (\(preview.excluded.count))") {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(preview.excluded) { item in
                                HStack(spacing: 8) {
                                    Text("\(item.serverName) (\(l10n.clientDisplayName(item.client)))")
                                        .font(.caption.weight(.medium))
                                    Spacer()
                                    if let reason = item.excludedReason {
                                        Text(reason)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                    }
                    .frame(maxHeight: 100)
                }
                .font(.caption.weight(.semibold))
            }

            if !preview.candidates.isEmpty {
                Toggle(l10n.wrapAllSafeConfirmCheckbox, isOn: $confirmed)
                    .toggleStyle(.checkbox)
                    .font(.callout)
            }
        }
    }

    private func executionOutcomeView(_ result: WrapAllSafeResult) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            if WrapAllSafeHelper.isPartialFailure(result) {
                Label(
                    l10n.wrapAllSafePartialFailureTitle(
                        wrapped: result.wrapped.count,
                        failed: result.failed.count
                    ),
                    systemImage: "exclamationmark.triangle.fill"
                )
                .font(.subheadline.weight(.bold))
                .foregroundStyle(.red)

                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(l10n.wrapAllSafeColumnClient)
                                .frame(width: 110, alignment: .leading)
                            Text(l10n.wrapAllSafeColumnServer)
                                .frame(width: 120, alignment: .leading)
                            Text(l10n.wrapAllSafeColumnError)
                            Spacer()
                        }
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(.secondary)

                        Divider()

                        ForEach(result.failed) { failure in
                            HStack(alignment: .top) {
                                Text(l10n.clientDisplayName(failure.client))
                                    .font(.caption.weight(.medium))
                                    .frame(width: 110, alignment: .leading)
                                Text(failure.serverName)
                                    .font(.caption.monospaced())
                                    .frame(width: 120, alignment: .leading)
                                Text(failure.error)
                                    .font(.caption)
                                    .foregroundStyle(.red)
                                    .fixedSize(horizontal: false, vertical: true)
                                Spacer()
                            }
                            .padding(.vertical, 2)
                        }
                    }
                    .padding(8)
                }
                .frame(maxHeight: 190)
                .background(Color.red.opacity(0.06))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            } else {
                Label(
                    l10n.wrapAllSafeSuccessSummary(
                        wrapped: result.wrapped.count,
                        skipped: result.skipped.count
                    ),
                    systemImage: "checkmark.circle.fill"
                )
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.green)
            }
        }
    }

    private var footerButtons: some View {
        HStack {
            if let result = executionResult {
                if WrapAllSafeHelper.isPartialFailure(result) {
                    Button(l10n.cancel) {
                        dismiss()
                    }
                    .keyboardShortcut(.cancelAction)

                    Spacer()

                    Button(l10n.wrapAllSafeRetryFailedOnly) {
                        let retryTargets = WrapAllSafeHelper.retryTargets(from: result)
                        Task {
                            await runExecute(targets: retryTargets)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .disabled(isExecuting)
                } else {
                    Spacer()
                    Button(l10n.done) {
                        dismiss()
                    }
                    .buttonStyle(.borderedProminent)
                }
            } else {
                Button(l10n.cancel) {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                let candidateCount = preview?.candidates.count ?? 0
                Button(l10n.wrapAllSafeExecuteButton(count: candidateCount)) {
                    Task {
                        await runExecute(targets: nil)
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(.teal)
                .disabled(isLoading || isExecuting || !confirmed || candidateCount == 0)
            }
        }
    }

    private func loadPreview() async {
        isLoading = true
        errorMessage = nil
        do {
            preview = try await coordinator.previewWrapAllSafe()
        } catch {
            errorMessage = l10n.friendlyError(error)
        }
        isLoading = false
    }

    private func runExecute(targets: [[String]]?) async {
        isExecuting = true
        errorMessage = nil
        do {
            executionResult = try await coordinator.executeWrapAllSafe(targets: targets)
        } catch {
            errorMessage = l10n.friendlyError(error)
        }
        isExecuting = false
    }

    private func safetyClassColor(_ safetyClass: String) -> Color {
        switch safetyClass.lowercased() {
        case "browser": return .orange
        case "stateful": return .yellow
        default: return .green
        }
    }
}

// MARK: - Share-to-Apps Sheet (Cross-App Sync + Single-Consumer Lock + Conflict Resolution)

private struct ShareServerSheet: View {
    @Bindable var coordinator: AppCoordinator
    let entry: McpEntryDto
    @Environment(\.dismiss) private var dismiss

    @State private var selectedTargets: Set<String> = []
    @State private var allowStatefulSync = false
    @State private var isSubmitting = false
    @State private var errorMessage: String? = nil
    @State private var activeConflict: ConflictDetail? = nil
    @State private var remainingConflictQueue: [ConflictDetail] = []

    private var l10n: L10n { coordinator.l10n }

    private var targets: [SyncClientTarget.TargetInfo] {
        SyncClientTarget.availableTargets(excluding: entry.client)
    }

    private var syncedTargetSlugs: Set<String> {
        Set(entry.syncedLinks.map { SyncClientTarget.canonicalSlug($0.targetClient) })
    }

    private var requiresStatefulOptIn: Bool {
        let sc = entry.safetyClass.lowercased()
        return sc == "browser" || sc == "stateful"
    }

    private var submitDisabled: Bool {
        isSubmitting
            || selectedTargets.subtracting(syncedTargetSlugs).isEmpty
            || (requiresStatefulOptIn && !allowStatefulSync)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(l10n.shareSheetTitle(server: entry.name))
                        .font(.headline)
                    if !entry.safetyClass.isEmpty {
                        StatusPillBadge(
                            text: l10n.safetyClassLabel(entry.safetyClass),
                            color: requiresStatefulOptIn ? .orange : .green
                        )
                    }
                }
                Text(l10n.shareSheetSubtitle(sourceClient: entry.client))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Text(l10n.shareTargetAppsTitle)
                .font(.caption.weight(.bold))
                .foregroundStyle(.secondary)

            ScrollView {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(targets) { target in
                        let alreadySynced = syncedTargetSlugs.contains(target.slug)
                        HStack {
                            Toggle(
                                target.displayName,
                                isOn: Binding(
                                    get: { !alreadySynced && selectedTargets.contains(target.slug) },
                                    set: { checked in
                                        guard !alreadySynced else { return }
                                        if checked {
                                            selectedTargets.insert(target.slug)
                                        } else {
                                            selectedTargets.remove(target.slug)
                                        }
                                    }
                                )
                            )
                            .toggleStyle(.checkbox)
                            .disabled(alreadySynced)

                            Spacer()

                            if alreadySynced {
                                StatusPillBadge(text: l10n.shareAlreadySyncedBadge, color: .teal)
                            }
                        }
                        .padding(.vertical, 2)
                    }

                    Divider()
                        .padding(.vertical, 4)

                    HStack(spacing: 8) {
                        Toggle(l10n.clientDisplayName("hermes"), isOn: .constant(false))
                            .toggleStyle(.checkbox)
                            .disabled(true)
                        Text(l10n.shareHermesUnsupportedNote)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .frame(maxHeight: 220)

            if requiresStatefulOptIn {
                VStack(alignment: .leading, spacing: 8) {
                    Label(l10n.shareStatefulWarningTitle, systemImage: "lock.trianglebadge.exclamationmark")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.orange)
                    Text(l10n.shareStatefulWarningBody(safetyClass: entry.safetyClass))
                        .font(.caption)
                        .fixedSize(horizontal: false, vertical: true)
                    Toggle(l10n.shareStatefulConfirmToggle, isOn: $allowStatefulSync)
                        .toggleStyle(.checkbox)
                        .font(.caption.weight(.medium))
                }
                .padding(10)
                .background(Color.orange.opacity(0.1))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            Divider()

            HStack {
                Button(l10n.cancel) {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                let validTargets = Array(selectedTargets.subtracting(syncedTargetSlugs)).sorted()
                Button(l10n.shareConfirmSyncButton(count: validTargets.count)) {
                    Task {
                        await runSync(targetClients: validTargets, conflictPolicy: "skip")
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(.teal)
                .disabled(submitDisabled)
            }
        }
        .padding(20)
        .frame(width: 500)
        .confirmationDialog(
            l10n.shareConflictDialogTitle,
            isPresented: Binding(
                get: { activeConflict != nil },
                set: { if !$0 { activeConflict = nil } }
            ),
            titleVisibility: .visible,
            presenting: activeConflict
        ) { conflict in
            let alias = SyncClientTarget.suggestedAlias(for: conflict.targetServerName)
            Button(l10n.shareConflictUseAliasButton(alias: alias)) {
                Task {
                    await resolveCurrentConflict(usingAlias: true, current: conflict)
                }
            }
            Button(l10n.shareConflictSkipButton, role: .cancel) {
                Task {
                    await resolveCurrentConflict(usingAlias: false, current: conflict)
                }
            }
        } message: { conflict in
            Text(l10n.shareConflictMessage(conflict: conflict))
        }
    }

    private func resolveCurrentConflict(usingAlias: Bool, current: ConflictDetail) async {
        activeConflict = nil
        if usingAlias {
            await runSync(targetClients: [current.targetClient], conflictPolicy: "alias", advanceQueueAfter: true)
            return
        }
        advanceOrDismissConflictQueue()
    }

    private func advanceOrDismissConflictQueue() {
        if !remainingConflictQueue.isEmpty {
            activeConflict = remainingConflictQueue.removeFirst()
        } else {
            dismiss()
        }
    }

    private func runSync(
        targetClients: [String],
        conflictPolicy: String,
        advanceQueueAfter: Bool = false
    ) async {
        isSubmitting = true
        errorMessage = nil
        defer { isSubmitting = false }

        do {
            let result = try await coordinator.syncServerToClients(
                sourceClient: entry.client,
                sourceServer: entry.name,
                targetClients: targetClients,
                conflictPolicy: conflictPolicy,
                allowStatefulSync: allowStatefulSync,
                dryRun: false
            )
            if conflictPolicy == "skip", !result.skippedConflicts.isEmpty {
                var queue = result.skippedConflicts
                activeConflict = queue.removeFirst()
                remainingConflictQueue = queue
            } else if advanceQueueAfter {
                advanceOrDismissConflictQueue()
            } else {
                dismiss()
            }
        } catch let apiErr as ApiError where apiErr.code == .errConfigConflict {
            if let conflict = apiErr.conflict {
                activeConflict = conflict
            } else {
                errorMessage = l10n.friendlyError(apiErr)
            }
        } catch {
            errorMessage = l10n.friendlyError(error)
        }
    }
}

private struct StatusPillBadge: View {
    let text: String
    let color: Color
    var icon: String? = nil

    var body: some View {
        HStack(spacing: 4) {
            if let icon {
                Image(systemName: icon)
                    .font(.caption2)
            }
            Text(text)
                .font(.caption2.weight(.semibold))
        }
        .padding(.horizontal, 7)
        .padding(.vertical, 2)
        .background(color.opacity(0.15))
        .foregroundStyle(color)
        .clipShape(Capsule())
    }
}
