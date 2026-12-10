import SwiftUI

struct McpTabView: View {
    @Bindable var coordinator: AppCoordinator
    @Bindable var vm: DashboardViewModel

    private var l10n: L10n { coordinator.l10n }

    private var normalizedQuery: String {
        vm.searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    private var visiblePendingRestarts: [PendingClientRestartDto] {
        (coordinator.snapshot?.pendingRestarts ?? []).filter { !$0.bannerDismissed }
    }

    private var filteredSharedPool: [SharedPoolEntryDto] {
        let all = coordinator.sharedPool
        guard !normalizedQuery.isEmpty else { return all }
        return all.filter { entry in
            entry.serverName.lowercased().contains(normalizedQuery)
                || entry.serverId.lowercased().contains(normalizedQuery)
                || entry.shareMode.lowercased().contains(normalizedQuery)
                || (entry.cwd?.lowercased().contains(normalizedQuery) ?? false)
                || entry.attachedClients.contains { $0.lowercased().contains(normalizedQuery) }
        }
    }

    private var filteredMcps: [McpEntryDto] {
        let all = coordinator.snapshot?.mcps ?? []
        guard !normalizedQuery.isEmpty else { return all }
        return all.filter { entry in
            entry.name.lowercased().contains(normalizedQuery)
                || entry.client.lowercased().contains(normalizedQuery)
                || l10n.clientDisplayName(entry.client).lowercased().contains(normalizedQuery)
                || entry.realHost.lowercased().contains(normalizedQuery)
                || entry.descriptionVi.lowercased().contains(normalizedQuery)
                || entry.descriptionEn.lowercased().contains(normalizedQuery)
                || entry.logicalFingerprint.lowercased().contains(normalizedQuery)
                || (entry.serverId?.lowercased().contains(normalizedQuery) ?? false)
                || (entry.projectConfigPath?.lowercased().contains(normalizedQuery) ?? false)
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
        VStack(spacing: 0) {
            toolbar
            Divider()

            if !visiblePendingRestarts.isEmpty {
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
    }

    private var pendingRestartsSection: some View {
        VStack(spacing: 6) {
            ForEach(visiblePendingRestarts) { item in
                let displayName = item.clientDisplayName.isEmpty
                    ? l10n.clientDisplayName(item.client)
                    : item.clientDisplayName
                let color: Color = item.hostWasRunning ? .orange : .teal
                HStack(spacing: 10) {
                    Image(systemName: item.hostWasRunning ? "arrow.clockwise.circle.fill" : "checkmark.circle.fill")
                        .foregroundStyle(color)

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

                    Button(l10n.mcpDismissButton) {
                        coordinator.dismissRestartBanner(client: item.client)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(color.opacity(0.11))
            }
        }
    }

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
                        McpCardRow(coordinator: coordinator, entry: entry)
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
                        items: family.items
                    )
                } else if let single = family.items.first {
                    McpCardRow(coordinator: coordinator, entry: single)
                }
            }
        case .all:
            ForEach(filteredMcps) { entry in
                McpCardRow(coordinator: coordinator, entry: entry)
            }
        }
    }

    private var toolbar: some View {
        HStack(spacing: 10) {
            TextField(l10n.mcpSearchPlaceholder, text: $vm.searchText)
                .textFieldStyle(.roundedBorder)
                .frame(minWidth: 180, maxWidth: 240)

            Picker("", selection: $vm.mcpGroupingMode) {
                ForEach(McpGroupingMode.allCases) { mode in
                    Text(l10n.groupingTitle(mode)).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()

            Spacer()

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
        .padding(.vertical, 10)
    }
}

private struct DuplicateFamilySection: View {
    @Bindable var coordinator: AppCoordinator
    let title: String
    let totalCount: Int
    let totalMb: UInt64
    let items: [McpEntryDto]
    @State private var isExpanded = true

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        DisclosureGroup(isExpanded: $isExpanded) {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(items) { entry in
                    McpCardRow(coordinator: coordinator, entry: entry)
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

    private var l10n: L10n { coordinator.l10n }

    private var realHostLabel: String {
        let host = entry.realHost.trimmingCharacters(in: .whitespacesAndNewlines)
        return host.isEmpty ? l10n.clientDisplayName(entry.client) : host
    }

    private var isWrapped: Bool {
        entry.proxyState != .direct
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
                    coordinator.unwrapMcp(client: entry.client, server: entry.name, dryRun: false)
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
            } else {
                Button(l10n.mcpEnableStartOnDemand) {
                    coordinator.wrapMcp(
                        client: entry.client,
                        server: entry.name,
                        shareMode: entry.shareMode.isEmpty ? nil : entry.shareMode,
                        dryRun: false
                    )
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(
                    !entry.canWrap
                        || coordinator.v2KillSwitchActive
                        || !coordinator.isConnected
                        || coordinator.isBusyAction
                )
                .help(
                    !entry.canWrap
                        ? (entry.wrapBlockedReason ?? l10n.mcpToggleOnlyBadge)
                        : l10n.mcpWrapTooltip
                )
            }

            Spacer()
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
