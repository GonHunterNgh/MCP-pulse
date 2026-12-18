import AppKit
import SwiftUI

public enum PortsFilterHelper: Sendable {
    public static func filterGroups(
        _ groups: [DevPortGroupDto],
        searchText: String
    ) -> [DevPortGroupDto] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let sorted = groups.sorted { $0.port < $1.port }
        guard !query.isEmpty else { return sorted }

        let normalizedQuery = query.hasPrefix(":") ? String(query.dropFirst()) : query
        return sorted.filter { group in
            if String(group.port).contains(normalizedQuery) || ":\(group.port)".contains(query) {
                return true
            }
            return group.sockets.contains { socket in
                if socket.bindAddr.lowercased().contains(query) {
                    return true
                }
                return socket.owners.contains { owner in
                    owner.exeBasename.lowercased().contains(query)
                        || (owner.hostAppName?.lowercased().contains(query) ?? false)
                        || (owner.bundleId?.lowercased().contains(query) ?? false)
                        || (owner.cwdSnippet?.lowercased().contains(query) ?? false)
                        || owner.runtimeHint.rawValue.lowercased().contains(query)
                        || String(owner.pid).contains(normalizedQuery)
                }
            }
        }
    }

    public static func distinctOwners(in group: DevPortGroupDto) -> [DevPortOwnerDto] {
        var seen = Set<PortOwnerRef>()
        var result: [DevPortOwnerDto] = []
        for socket in group.sockets {
            for owner in socket.owners {
                let ref = PortOwnerRef(pid: owner.pid, startAbstime: owner.startAbstime)
                if seen.insert(ref).inserted {
                    result.append(owner)
                }
            }
        }
        return result
    }

    public static func isOwnerHardDenied(_ owner: DevPortOwnerDto) -> Bool {
        owner.protection == .absoluteHardDeny
            || owner.protection.isUnknown
            || owner.protectionCompleteness == .identityOrRegistryUnknown
            || owner.protectionCompleteness.isUnknown
    }

    public static func canStopAllOwners(in group: DevPortGroupDto) -> Bool {
        let owners = distinctOwners(in: group)
        guard owners.count > 1 else { return false }
        return !owners.contains(where: isOwnerHardDenied)
    }
}

struct PortsTabView: View {
    @Bindable var coordinator: AppCoordinator
    @Bindable var vm: DashboardViewModel
    @FocusState private var isSearchFocused: Bool

    private var l10n: L10n { coordinator.l10n }

    private var filteredGroups: [DevPortGroupDto] {
        PortsFilterHelper.filterGroups(
            vm.devPortsSnapshot?.groups ?? [],
            searchText: vm.portsSearchText
        )
    }

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()

            if coordinator.isConnected && !coordinator.supportsDevPorts {
                daemonUpgradeRequiredView
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                bannersSection

                if vm.isLoadingDevPorts && vm.devPortsSnapshot == nil {
                    VStack(spacing: 10) {
                        ProgressView()
                        Text(l10n.portsLoadingText)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if filteredGroups.isEmpty {
                    ContentUnavailableView(
                        l10n.portsEmptyTitle,
                        systemImage: "network",
                        description: Text(
                            vm.devPortsSnapshot == nil
                                ? l10n.portsEmptyInitial
                                : l10n.portsEmptyDevFiltered
                        )
                    )
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(spacing: 10) {
                            ForEach(filteredGroups) { group in
                                PortGroupCard(
                                    coordinator: coordinator,
                                    snapshotId: vm.devPortsSnapshot?.snapshotId ?? "",
                                    group: group
                                )
                            }
                        }
                        .padding(16)
                    }
                }
            }
        }
        .onAppear {
            if coordinator.isConnected && coordinator.supportsDevPorts && vm.devPortsSnapshot == nil && !vm.isLoadingDevPorts {
                coordinator.refreshDevPorts(refresh: false)
            }
        }
        .onChange(of: vm.portsShowAll) { _, _ in
            coordinator.refreshDevPorts(refresh: false)
        }
        .onChange(of: vm.searchFocusNonce) { _, _ in
            isSearchFocused = true
        }
    }

    private var toolbar: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                TextField(l10n.portsSearchPlaceholder, text: $vm.portsSearchText)
                    .textFieldStyle(.roundedBorder)
                    .frame(minWidth: 200, maxWidth: 300)
                    .focused($isSearchFocused)
                    .disabled(!coordinator.supportsDevPorts)

                Picker("", selection: $vm.portsShowAll) {
                    Text(l10n.portsFilterDevDebug).tag(false)
                    Text(l10n.portsFilterAllListening).tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                .disabled(!coordinator.isConnected || !coordinator.supportsDevPorts)

                Spacer()

                if vm.isLoadingDevPorts {
                    ProgressView()
                        .controlSize(.small)
                }

                if let snap = vm.devPortsSnapshot {
                    Text(l10n.portsGroupCount(filteredGroups.count))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Text("·")
                        .foregroundStyle(.secondary)
                    Text(l10n.formatTime(unixMs: snap.scannedAtUnixMs))
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                Button {
                    coordinator.refreshDevPorts(refresh: true)
                } label: {
                    Label(l10n.portsRefreshButton, systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .disabled(!coordinator.isConnected || !coordinator.supportsDevPorts || vm.isLoadingDevPorts)
            }

            if let snap = vm.devPortsSnapshot {
                Text(l10n.portsScopeCaption(otherUidSkipped: snap.otherUidPidsSkipped))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    @ViewBuilder
    private var bannersSection: some View {
        if let error = vm.devPortsError {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
                Spacer()
                Button {
                    vm.devPortsError = nil
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption2)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(Color.red.opacity(0.1))
            Divider()
        }

        if let snap = vm.devPortsSnapshot, snap.verificationCompleteness == .sameUidPartial {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.shield.fill")
                    .foregroundStyle(.orange)
                Text(l10n.portsPartialScanBanner(reasons: snap.partialReasons))
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(Color.orange.opacity(0.1))
            Divider()
        }

        if let outcome = vm.lastPortKillOutcome {
            PortKillOutcomeBanner(
                outcome: outcome,
                l10n: l10n,
                onDismiss: { vm.lastPortKillOutcome = nil }
            )
            Divider()
        }
    }

    private var daemonUpgradeRequiredView: some View {
        let daemonVersion = coordinator.handshakeReply?.daemonVersion ?? ""
        return VStack(spacing: 14) {
            Image(systemName: "arrow.up.circle.fill")
                .font(.system(size: 40))
                .foregroundStyle(.orange)

            Text(l10n.portsRequiresDaemonV24Title)
                .font(.title3.weight(.semibold))

            Text(l10n.portsRequiresDaemonV24Body(daemonVersion: daemonVersion))
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 480)

            HStack(spacing: 10) {
                Button {
                    coordinator.installOrStartHelpers()
                } label: {
                    Label(l10n.portsUpgradeHelperCTA, systemImage: "wrench.and.screwdriver.fill")
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    coordinator.helperInstallState == .installing
                        || coordinator.helperInstallState == .uninstalling
                )

                Button(l10n.setupGuideButton) {
                    coordinator.reopenOnboarding()
                }
                .buttonStyle(.bordered)
            }

            HelperInstallFeedbackCard(coordinator: coordinator)
                .frame(maxWidth: 520)
        }
        .padding(28)
    }
}

private struct PortKillOutcomeBanner: View {
    let outcome: KillPortResponse
    let l10n: L10n
    let onDismiss: () -> Void

    private var accentColor: Color {
        let hasWarnings = (outcome.persistenceWarning?.isEmpty == false)
            || (outcome.auditWarning?.isEmpty == false)
            || outcome.respawnSuspected
        if outcome.outcome == .freedObserved && !hasWarnings {
            return .green
        }
        if outcome.outcome == .stillListeningSameOwner {
            return .red
        }
        return .orange
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Image(systemName: outcome.outcome == .freedObserved ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(accentColor)
                Text(l10n.portKillOutcomeTitle(outcome.outcome))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(accentColor)
                Spacer()
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.caption2)
                }
                .buttonStyle(.plain)
            }
            Text(l10n.portKillOutcomeBannerText(outcome))
                .font(.caption)
                .fixedSize(horizontal: false, vertical: true)

            if !outcome.perOwnerResults.isEmpty {
                HStack(spacing: 6) {
                    ForEach(outcome.perOwnerResults) { item in
                        Text("\(item.exeBasename) (\(item.pid)): \(l10n.portOwnerSignalResultLabel(item.result))")
                            .font(.caption2.monospaced())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.12))
                            .clipShape(Capsule())
                    }
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(accentColor.opacity(0.08))
    }
}

private struct PortGroupCard: View {
    @Bindable var coordinator: AppCoordinator
    let snapshotId: String
    let group: DevPortGroupDto

    private var l10n: L10n { coordinator.l10n }
    private var distinctOwners: [DevPortOwnerDto] {
        PortsFilterHelper.distinctOwners(in: group)
    }
    private var canStopAll: Bool {
        PortsFilterHelper.canStopAllOwners(in: group)
    }
    private var hasHardDeniedOwner: Bool {
        distinctOwners.contains(where: PortsFilterHelper.isOwnerHardDenied)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            headerRow
            Divider()
            ForEach(group.sockets) { socket in
                PortSocketSection(
                    coordinator: coordinator,
                    snapshotId: snapshotId,
                    port: group.port,
                    socket: socket
                )
                if socket.id != group.sockets.last?.id {
                    Divider()
                }
            }
        }
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(group.anyLanExposed ? Color.orange.opacity(0.35) : Color.secondary.opacity(0.18), lineWidth: 1)
        )
    }

    private var headerRow: some View {
        HStack(spacing: 8) {
            Text(":\(group.port)")
                .font(.title3.monospacedDigit().weight(.bold))

            if group.isKnownDevPortHint {
                portPill(l10n.portsKnownDevHintBadge, color: .blue)
            }

            if group.anyLanExposed {
                portPill(l10n.portsLanExposedGroupBadge, color: .orange)
            } else {
                portPill(l10n.portExposureBadge(.loopback), color: .green)
            }

            Spacer()

            Text(l10n.formatMemoryMB(group.totalRssMb))
                .font(.callout.monospacedDigit().weight(.semibold))
                .foregroundStyle(.secondary)

            if distinctOwners.count > 1 {
                let refs = distinctOwners.map { PortOwnerRef(pid: $0.pid, startAbstime: $0.startAbstime) }
                Button(l10n.portStopAllOwnersButton(count: distinctOwners.count)) {
                    coordinator.preparePortKillModal(
                        snapshotId: snapshotId,
                        port: group.port,
                        targetOwners: refs,
                        immediateKill: false
                    )
                }
                .buttonStyle(.bordered)
                .tint(.red)
                .controlSize(.small)
                .disabled(!canStopAll || snapshotId.isEmpty)
                .help(hasHardDeniedOwner ? l10n.portGroupHardDeniedTooltip : "")
                .accessibilityLabel(l10n.a11yStopAllPortOwners(count: distinctOwners.count, port: group.port))
            }
        }
    }

    private func portPill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}

private struct PortSocketSection: View {
    @Bindable var coordinator: AppCoordinator
    let snapshotId: String
    let port: UInt16
    let socket: DevPortSocketDto

    private var l10n: L10n { coordinator.l10n }
    private var openInBrowserUrl: URL? {
        PortUrlBuilder.url(forBindAddr: socket.bindAddr, port: port)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text("\(socket.bindAddr) · \(socket.family.rawValue.uppercased())")
                    .font(.caption.monospaced().weight(.semibold))

                let exposureColor: Color = socket.exposure == .loopback ? .teal : .orange
                Text(l10n.portExposureBadge(socket.exposure))
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(exposureColor.opacity(0.15))
                    .foregroundStyle(exposureColor)
                    .clipShape(Capsule())

                Spacer()

                if let url = openInBrowserUrl {
                    Button {
                        coordinator.copyToClipboard(
                            url.absoluteString,
                            notice: l10n.portsCopiedUrlNotice(url.absoluteString)
                        )
                    } label: {
                        Label(l10n.portsCopyUrlButton, systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .help(l10n.portsCopyUrlHelp(url.absoluteString))

                    Button {
                        NSWorkspace.shared.open(url)
                    } label: {
                        Label(l10n.portsOpenInBrowserButton, systemImage: "safari")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .help(url.absoluteString)
                    .accessibilityLabel(l10n.a11yOpenInBrowser(urlString: url.absoluteString, port: port))
                }
            }

            ForEach(socket.owners) { owner in
                PortOwnerRow(
                    coordinator: coordinator,
                    snapshotId: snapshotId,
                    port: port,
                    owner: owner
                )
            }
        }
    }
}

private struct PortOwnerRow: View {
    @Bindable var coordinator: AppCoordinator
    let snapshotId: String
    let port: UInt16
    let owner: DevPortOwnerDto

    private var l10n: L10n { coordinator.l10n }
    private var isHardDenied: Bool {
        PortsFilterHelper.isOwnerHardDenied(owner)
    }

    private var protectionColor: Color {
        switch owner.protection {
        case .absoluteHardDeny, .unknown:
            return .red
        case .protectedOverrideableByUi:
            return .orange
        case .unprotected:
            return owner.protectionCompleteness == .complete ? .green : .orange
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(owner.hostAppName ?? owner.exeBasename)
                            .font(.subheadline.weight(.medium))

                        if owner.hostAppName != nil && owner.hostAppName != owner.exeBasename {
                            Text("(\(owner.exeBasename))")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }

                        ownerPill(l10n.portRuntimeHintLabel(owner.runtimeHint), color: .blue)

                        if owner.protection != .unprotected {
                            Label(l10n.portProtectionBadge(owner.protection), systemImage: owner.protection == .absoluteHardDeny ? "lock.fill" : "shield.fill")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(protectionColor.opacity(0.15))
                                .foregroundStyle(protectionColor)
                                .clipShape(Capsule())
                        }

                        if owner.protectionCompleteness != .complete {
                            ownerPill(l10n.portProtectionCompletenessBadge(owner.protectionCompleteness), color: .red)
                        }

                        if let parentPid = owner.parentInSamePortGroup {
                            ownerPill(l10n.portParentInGroupBadge(parentPid: parentPid), color: .purple)
                        }

                        if let supervisorLabel = l10n.portSupervisorBadge(owner.supervisorTier) {
                            ownerPill(supervisorLabel, color: .secondary)
                        }
                    }

                    HStack(spacing: 10) {
                        Button {
                            coordinator.copyToClipboard(
                                String(owner.pid),
                                notice: l10n.portsCopiedPidNotice(owner.pid)
                            )
                        } label: {
                            HStack(spacing: 3) {
                                Text("PID \(owner.pid)")
                                    .font(.caption.monospaced())
                                Image(systemName: "doc.on.doc")
                                    .font(.caption2)
                            }
                            .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help(l10n.portsCopyPidHelp(owner.pid))

                        Text(l10n.portUptime(owner.uptimeSecs))
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        if let cwd = owner.cwdSnippet, !cwd.isEmpty {
                            HStack(spacing: 3) {
                                Image(systemName: "folder")
                                    .font(.caption2)
                                Text(cwd)
                                    .font(.caption2.monospaced())
                                    .lineLimit(1)
                                    .truncationMode(.head)
                            }
                            .foregroundStyle(.secondary)
                            .help(l10n.portsCwdHelp(cwd))
                        }

                        if let bundleId = owner.bundleId, !bundleId.isEmpty {
                            Text(bundleId)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                }

                Spacer()

                Text(l10n.formatMemoryMB(owner.rssMb))
                    .font(.callout.monospacedDigit())
                    .frame(minWidth: 68, alignment: .trailing)

                Button(l10n.portStopOwnerButton()) {
                    coordinator.preparePortKillModal(
                        snapshotId: snapshotId,
                        port: port,
                        targetOwners: [PortOwnerRef(pid: owner.pid, startAbstime: owner.startAbstime)],
                        immediateKill: false
                    )
                }
                .buttonStyle(.bordered)
                .tint(isHardDenied ? .secondary : .red)
                .controlSize(.small)
                .disabled(isHardDenied || snapshotId.isEmpty)
                .help(isHardDenied ? l10n.portHardDeniedTooltip : "")
                .accessibilityLabel(l10n.a11yStopPortOwner(exe: owner.exeBasename, pid: owner.pid, port: port))
            }

            if !owner.otherListeningPorts.isEmpty || owner.collateralPortsCount > 0 {
                Text(
                    l10n.portOtherListeningPortsSummary(
                        displayed: owner.otherListeningPorts,
                        totalCount: owner.collateralPortsCount,
                        truncated: owner.otherListeningPortsTruncated
                    )
                )
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
            }
        }
        .padding(8)
        .background(Color.primary.opacity(0.03))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    private func ownerPill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .background(color.opacity(0.14))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}
