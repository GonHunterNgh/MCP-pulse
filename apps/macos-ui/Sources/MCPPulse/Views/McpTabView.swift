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

    public static func retryTargets(from result: WrapAllSafeResult) -> [[String]] {
        result.failed.map { [$0.client, $0.serverName] }
    }

    public static func isPartialFailure(_ result: WrapAllSafeResult) -> Bool {
        !result.failed.isEmpty
    }
}

// MARK: - McpTabView

struct McpTabView: View {
    @Bindable var coordinator: AppCoordinator
    @Bindable var vm: DashboardViewModel

    @State private var statusFilter: McpStatusFilter = .running
    @State private var hasInitializedDefaultFilter = false
    @State private var clientFilter: String? = nil
    @State private var restartBannerExpanded = false
    @State private var showWrapAllSafeSheet = false
    @State private var sharingEntry: McpEntryDto? = nil
    @State private var cascadeCandidate: CascadeUnwrapPrompt? = nil

    private var l10n: L10n { coordinator.l10n }

    private var allMcps: [McpEntryDto] {
        coordinator.snapshot?.mcps ?? []
    }

    private var filterState: McpFilterState {
        McpFilterState(
            statusFilter: statusFilter,
            clientFilter: clientFilter,
            searchText: vm.searchText
        )
    }

    private var availableClients: [String] {
        McpFilterState.availableClients(in: allMcps)
    }

    private var eligibleWrapAllSafeCount: Int {
        WrapAllSafeHelper.eligibleCount(in: allMcps)
    }

    private var restartBannerSummary: RestartBannerSummary {
        RestartBannerSummary(pendingRestarts: coordinator.snapshot?.pendingRestarts ?? [])
    }

    private var filteredSharedPool: [SharedPoolEntryDto] {
        filterState.filterSharedPool(coordinator.sharedPool)
    }

    private var filteredMcps: [McpEntryDto] {
        filterState.filterMcps(allMcps) { l10n.clientDisplayName($0) }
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
        VStack(spacing: 0) {
            toolbar
            filterPillsBar
            Divider()

            if restartBannerSummary.mode != .hidden {
                pendingRestartsSection
                Divider()
            }

            if filteredMcps.isEmpty && filteredSharedPool.isEmpty {
                ContentUnavailableView(
                    l10n.mcpEmptyTitle,
                    systemImage: "server.rack",
                    description: Text(
                        coordinator.isConnected
                            ? l10n.mcpEmptyFiltered
                            : l10n.mcpEmptyWaiting
                    )
                )
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 14) {
                        if !filteredSharedPool.isEmpty {
                            sharedPoolSection
                        }

                        if !filteredMcps.isEmpty {
                            mcpListSection
                        }
                    }
                    .padding(16)
                }
            }
        }
        .onAppear {
            initializeDefaultFilterIfNeeded()
        }
        .onChange(of: coordinator.snapshot) { _, newSnapshot in
            guard let newSnapshot else { return }
            if !hasInitializedDefaultFilter {
                hasInitializedDefaultFilter = true
                statusFilter = McpFilterState.defaultStatusFilter(for: newSnapshot.mcps)
            }
            if let currentClient = clientFilter,
               !McpFilterState.availableClients(in: newSnapshot.mcps).contains(currentClient) {
                clientFilter = nil
            }
        }
        .sheet(isPresented: $showWrapAllSafeSheet) {
            WrapAllSafePreviewSheet(coordinator: coordinator)
        }
        .sheet(item: $sharingEntry) { entry in
            ShareServerSheet(coordinator: coordinator, entry: entry)
        }
        .confirmationDialog(
            cascadeCandidate.map { l10n.unwrapCascadeDialogTitle(server: $0.server) } ?? "",
            isPresented: Binding(
                get: { cascadeCandidate != nil },
                set: { if !$0 { cascadeCandidate = nil } }
            ),
            titleVisibility: .visible,
            presenting: cascadeCandidate
        ) { prompt in
            Button(l10n.unwrapCascadeConfirmButton, role: .destructive) {
                cascadeCandidate = nil
                coordinator.unwrapMcp(
                    client: prompt.client,
                    server: prompt.server,
                    dryRun: false,
                    cascadeLinks: true
                )
            }
            Button(l10n.cancel, role: .cancel) {
                cascadeCandidate = nil
            }
        } message: { prompt in
            Text(l10n.unwrapCascadeDialogMessage(server: prompt.server, clients: prompt.linkedClients))
        }
    }

    private func initializeDefaultFilterIfNeeded() {
        guard !hasInitializedDefaultFilter, let snap = coordinator.snapshot else { return }
        hasInitializedDefaultFilter = true
        statusFilter = McpFilterState.defaultStatusFilter(for: snap.mcps)
    }

    // MARK: - Toolbar & Filter Pills

    private var toolbar: some View {
        HStack(spacing: 10) {
            TextField(l10n.mcpSearchPlaceholder, text: $vm.searchText)
                .textFieldStyle(.roundedBorder)
                .frame(minWidth: 160, maxWidth: 230)

            Picker("", selection: $vm.mcpGroupingMode) {
                ForEach(McpGroupingMode.allCases) { mode in
                    Text(l10n.groupingTitle(mode)).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()

            Spacer()

            if eligibleWrapAllSafeCount > 0 {
                Button {
                    showWrapAllSafeSheet = true
                } label: {
                    Label(
                        l10n.mcpWrapAllSafeButton(count: eligibleWrapAllSafeCount),
                        systemImage: "bolt.shield.fill"
                    )
                }
                .buttonStyle(.borderedProminent)
                .tint(.teal)
                .disabled(
                    !coordinator.isConnected
                        || coordinator.v2KillSwitchActive
                        || coordinator.isBusyAction
                )
            }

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
                            statusFilter = filter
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
                            clientFilter = nil
                        }

                        ForEach(availableClients, id: \.self) { client in
                            let selected = filterState.effectiveClientFilter(in: allMcps) == client
                            FilterPillButton(
                                title: l10n.clientDisplayName(client),
                                selected: selected,
                                tint: .teal
                            ) {
                                clientFilter = client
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
        let matchingApp = matchingRunningApp(forClient: item.client)

        return HStack(spacing: 10) {
            if !compact {
                Image(systemName: item.hostWasRunning ? "arrow.clockwise.circle.fill" : "checkmark.circle.fill")
                    .foregroundStyle(color)
            }

            Text(
                l10n.mcpPendingRestartBanner(
                    clientDisplay: displayName,
                    serverCount: item.serverCount,
                    hostWasRunning: item.hostWasRunning
                )
            )
            .font(.caption.weight(.medium))
            .foregroundStyle(.primary)
            .fixedSize(horizontal: false, vertical: true)

            Spacer()

            if item.hostStillRunning, let app = matchingApp {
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

    private func matchingRunningApp(forClient rawClient: String) -> AppGroupDto? {
        let slug = SyncClientTarget.canonicalSlug(rawClient)
        let targetNames: [String]
        switch slug {
        case "antigravity": targetNames = ["Antigravity"]
        case "opencode", "opencode_jsonc", "opencode_json": targetNames = ["OpenCode"]
        case "cursor": targetNames = ["Cursor"]
        case "windsurf": targetNames = ["Windsurf"]
        case "claude", "claude_desktop", "claude_code": targetNames = ["Claude", "Claude Desktop"]
        case "vscode": targetNames = ["VS Code", "Visual Studio Code", "Code"]
        case "codex": targetNames = ["Codex"]
        case "hermes": targetNames = ["Hermes"]
        default: targetNames = [l10n.clientDisplayName(rawClient)]
        }

        let loweredTargets = Set(targetNames.map { $0.lowercased() })
        return (coordinator.snapshot?.apps ?? []).first { app in
            !app.isSystem && app.bundleId != nil && loweredTargets.contains(app.name.lowercased())
        }
    }

    // MARK: - Shared Pool & MCP Sections

    private var sharedPoolSection: some View {
        let poolTotalMb = filteredSharedPool.reduce(0) { $0 + $1.physFootprintMb }
        let poolSavedMb = filteredSharedPool.reduce(0) { $0 + $1.savedMb }

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Label(l10n.mcpSharedPoolTitle, systemImage: "square.stack.3d.up.fill")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(.teal)

                StatusPillBadge(text: l10n.instanceCount(filteredSharedPool.count), color: .teal)
                StatusPillBadge(text: l10n.formatMemoryMB(poolTotalMb), color: .secondary)

                if poolSavedMb > 0 {
                    StatusPillBadge(
                        text: l10n.mcpSavedBadge(poolSavedMb),
                        color: .green
                    )
                }

                Spacer()
            }

            ForEach(filteredSharedPool) { entry in
                SharedPoolRow(coordinator: coordinator, entry: entry)
            }
        }
        .padding(12)
        .background(Color.teal.opacity(0.06))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    @ViewBuilder
    private var mcpListSection: some View {
        switch vm.mcpGroupingMode {
        case .byRealHost:
            ForEach(groupedByRealHost, id: \.host) { group in
                Section {
                    ForEach(group.items) { entry in
                        rowView(for: entry)
                    }
                } header: {
                    HStack(spacing: 6) {
                        Text(group.host)
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.secondary)
                        Text("(\(group.items.count))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.top, 4)
                }
            }
        case .byDuplicateGroup:
            ForEach(groupedByDuplicateFamily) { family in
                if family.items.count > 1 || family.totalCount > 1 {
                    DuplicateFamilySection(
                        coordinator: coordinator,
                        title: family.title,
                        totalCount: family.totalCount,
                        totalMb: family.totalMb,
                        items: family.items,
                        onShare: { sharingEntry = $0 },
                        onRequestCascadeUnwrap: { prompt in cascadeCandidate = prompt }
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
        McpCardRow(
            coordinator: coordinator,
            entry: entry,
            onShare: { sharingEntry = entry },
            onRequestCascadeUnwrap: { prompt in cascadeCandidate = prompt }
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
    let title: String
    let totalCount: Int
    let totalMb: UInt64
    let items: [McpEntryDto]
    let onShare: (McpEntryDto) -> Void
    let onRequestCascadeUnwrap: (CascadeUnwrapPrompt) -> Void
    @State private var isExpanded = true

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        DisclosureGroup(isExpanded: $isExpanded) {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(items) { entry in
                    McpCardRow(
                        coordinator: coordinator,
                        entry: entry,
                        onShare: { onShare(entry) },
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

private struct SharedPoolRow: View {
    @Bindable var coordinator: AppCoordinator
    let entry: SharedPoolEntryDto

    private var l10n: L10n { coordinator.l10n }

    private var clientsAndMemorySummary: String {
        let clientsText: String
        if entry.attachedClients.isEmpty {
            clientsText = entry.serverId
        } else {
            clientsText = entry.attachedClients.map { l10n.clientDisplayName($0) }.joined(separator: " · ")
        }
        return "\(clientsText) — \(l10n.formatMemoryMB(entry.physFootprintMb))"
    }

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(entry.serverName)
                        .font(.headline)

                    StatusPillBadge(text: l10n.proxyStateLabel(entry.state), color: entry.state.badgeColor)
                    StatusPillBadge(text: entry.shareMode, color: .indigo)

                    if entry.savedMb > 0 {
                        StatusPillBadge(text: l10n.mcpSavedBadge(entry.savedMb), color: .green)
                    }

                    if let lock = entry.lockOwner {
                        StatusPillBadge(
                            text: l10n.mcpLockedByLabel(host: lock.ownerHostLabel, pid: lock.ownerStubPid),
                            color: .orange
                        )
                    }
                }

                Text(clientsAndMemorySummary)
                    .font(.subheadline.weight(.medium))

                HStack(spacing: 12) {
                    if let pid = entry.pid {
                        Text("PID \(pid)")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    if entry.inFlightCalls > 0 {
                        Text(l10n.mcpInFlightCalls(entry.inFlightCalls))
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                    if entry.manifestCached {
                        Text(l10n.mcpManifestCached)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if let cwd = entry.cwd, !cwd.isEmpty {
                        Text(cwd)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }

                if let reason = entry.unhealthyReason, !reason.isEmpty {
                    Text(reason)
                        .font(.caption2)
                        .foregroundStyle(.red)
                }
            }

            Spacer()

            HStack(spacing: 8) {
                if entry.lockOwner != nil {
                    Button(l10n.mcpReleaseLockSleepNowButton) {
                        coordinator.breakServerLock(serverId: entry.serverId)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .tint(.orange)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }

                if entry.state == .sleeping || entry.state == .unhealthy {
                    Button(l10n.mcpWakeButton) {
                        coordinator.proxyWake(serverId: entry.serverId)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                } else if entry.state == .active || entry.state == .warming {
                    Button(l10n.mcpSleepButton) {
                        coordinator.proxySleep(serverId: entry.serverId)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }

                Button(l10n.mcpRefreshToolsButton) {
                    coordinator.proxyRefresh(serverId: entry.serverId)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction)
            }
        }
        .padding(10)
        .background(.background)
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

private struct McpCardRow: View {
    @Bindable var coordinator: AppCoordinator
    let entry: McpEntryDto
    let onShare: () -> Void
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
        !entry.isRemote
            && !entry.projectScoped
            && SyncClientTarget.canonicalSlug(entry.client) != "hermes"
            && (isWrapped || entry.canWrap)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Text(entry.name)
                            .font(.headline)

                        StatusPillBadge(text: l10n.mcpStatusLabel(entry.status), color: entry.status.badgeColor)
                        StatusPillBadge(text: realHostLabel, color: .blue)

                        if !entry.realHost.isEmpty
                            && entry.realHost.lowercased() != entry.client.lowercased()
                            && entry.realHost.lowercased() != l10n.clientDisplayName(entry.client).lowercased() {
                            StatusPillBadge(text: "Config: \(l10n.clientDisplayName(entry.client))", color: .secondary)
                        }

                        if entry.isRemote {
                            StatusPillBadge(text: l10n.mcpRemoteBadge, color: .cyan)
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

                    HStack(spacing: 14) {
                        if entry.isRemote {
                            Text(l10n.mcpRemoteMemoryLabel)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        } else {
                            Text(l10n.mcpSelfMb(entry.selfPhysFootprintMb))
                                .font(.caption.monospacedDigit())
                            Text(l10n.mcpTreeMb(entry.treeUpperBoundMb))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }

                        if let toolsCount = entry.toolsCount {
                            Text(
                                l10n.toolCount(
                                    toolsCount,
                                    cached: entry.toolsCached || entry.proxyState == .sleeping
                                )
                            )
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.teal)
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

            if !entry.syncedLinks.isEmpty {
                syncedLinksChipsBar
            }
        }
        .padding(12)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    @ViewBuilder
    private var proxyControlsBar: some View {
        HStack(spacing: 8) {
            if entry.isRemote {
                Button(l10n.mcpEnableStartOnDemand) {}
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(true)
                    .help(l10n.mcpRemoteTooltip)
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

                let helperInstalled = coordinator.isProxyBinaryInstalled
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

            Spacer()
        }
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

private struct WrapAllSafePreviewSheet: View {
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
    @State private var pendingRetryClients: [String] = []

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
            || selectedTargets.isEmpty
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
                                    get: { selectedTargets.contains(target.slug) },
                                    set: { checked in
                                        if checked {
                                            selectedTargets.insert(target.slug)
                                        } else {
                                            selectedTargets.remove(target.slug)
                                        }
                                    }
                                )
                            )
                            .toggleStyle(.checkbox)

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

                Button(l10n.shareConfirmSyncButton(count: selectedTargets.count)) {
                    let chosen = Array(selectedTargets).sorted()
                    Task {
                        await runSync(targetClients: chosen, conflictPolicy: "skip")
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
                let retryList = pendingRetryClients.isEmpty ? [conflict.targetClient] : pendingRetryClients
                activeConflict = nil
                Task {
                    await runSync(targetClients: retryList, conflictPolicy: "alias")
                }
            }
            Button(l10n.shareConflictSkipButton, role: .cancel) {
                let remaining = pendingRetryClients.filter { $0 != conflict.targetClient }
                activeConflict = nil
                if remaining.isEmpty {
                    dismiss()
                } else {
                    Task {
                        await runSync(targetClients: remaining, conflictPolicy: "skip")
                    }
                }
            }
        } message: { conflict in
            Text(l10n.shareConflictMessage(conflict: conflict))
        }
    }

    private func runSync(targetClients: [String], conflictPolicy: String) async {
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
            if let conflict = result.skippedConflicts.first, conflictPolicy == "skip" {
                pendingRetryClients = result.skippedConflicts.map(\.targetClient)
                activeConflict = conflict
            } else {
                dismiss()
            }
        } catch let apiErr as ApiError where apiErr.code == .errConfigConflict {
            if let conflict = apiErr.conflict {
                pendingRetryClients = targetClients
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

    var body: some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}
