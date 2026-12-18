import SwiftUI

public enum ServerToolSortOrder: String, CaseIterable, Identifiable, Sendable {
    case tokens
    case calls
    case name

    public var id: String { rawValue }
}

public enum ServerToolsFilterHelper: Sendable {
    public static func filterAndSort(
        _ tools: [ServerToolInfoDto],
        searchText: String,
        sortOrder: ServerToolSortOrder
    ) -> [ServerToolInfoDto] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered: [ServerToolInfoDto]
        if query.isEmpty {
            filtered = tools
        } else {
            filtered = tools.filter { tool in
                tool.name.lowercased().contains(query)
                    || tool.description.lowercased().contains(query)
                    || tool.riskFlags.contains { $0.lowercased().contains(query) }
            }
        }

        switch sortOrder {
        case .tokens:
            return filtered.sorted { lhs, rhs in
                if lhs.estimatedTokens != rhs.estimatedTokens {
                    return lhs.estimatedTokens > rhs.estimatedTokens
                }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        case .calls:
            return filtered.sorted { lhs, rhs in
                if lhs.calls24h != rhs.calls24h {
                    return lhs.calls24h > rhs.calls24h
                }
                if lhs.estimatedTokens != rhs.estimatedTokens {
                    return lhs.estimatedTokens > rhs.estimatedTokens
                }
                return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            }
        case .name:
            return filtered.sorted {
                $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
            }
        }
    }

    public static func gradeColor(_ grade: String?) -> Color {
        switch (grade ?? "").uppercased() {
        case "A": return .green
        case "B": return .teal
        case "C": return .orange
        case "D": return .orange
        case "F": return .red
        default: return .secondary
        }
    }
}

public enum ServerToolsBrokerSyncChannel: String, CaseIterable, Hashable, Identifiable, Sendable {
    case toolPolicy
    case toolPin

    public var id: String { rawValue }
}

public enum ServerToolsWriteIntent: Equatable, Sendable {
    case toggleTool(toolName: String, enabled: Bool)
    case updatePolicyMode(mode: String)
    case updateStrictBlock(enabled: Bool)
    case resetPolicy

    public var brokerSyncChannel: ServerToolsBrokerSyncChannel {
        switch self {
        case .toggleTool, .updatePolicyMode, .resetPolicy:
            return .toolPolicy
        case .updateStrictBlock:
            return .toolPin
        }
    }
}

public struct PendingBrokerSync: Equatable, Sendable, Identifiable {
    public let intent: ServerToolsWriteIntent
    public let warningMessage: String

    public var id: ServerToolsBrokerSyncChannel { intent.brokerSyncChannel }

    public init(intent: ServerToolsWriteIntent, warningMessage: String) {
        self.intent = intent
        self.warningMessage = warningMessage
    }
}

/// Tracks live vs post-write-stale state and unconfirmed broker-enforcement syncs
/// separately for `ServerToolsSheet` so DB refreshes never clear unconfirmed broker warnings
/// and users can retry the exact original write intent without flipping controls backwards.
public struct ServerToolsSheetState: Equatable, Sendable {
    public var response: ServerToolsResponseDto?
    public var isLoading: Bool
    public var isMutating: Bool
    public var isStaleAfterWrite: Bool
    public var errorMessage: String?
    public var pendingBrokerSyncByChannel: [ServerToolsBrokerSyncChannel: PendingBrokerSync]

    public var pendingBrokerSyncs: [PendingBrokerSync] {
        ServerToolsBrokerSyncChannel.allCases.compactMap { pendingBrokerSyncByChannel[$0] }
    }

    public var hasUnconfirmedBrokerSync: Bool {
        !pendingBrokerSyncByChannel.isEmpty
    }

    public init(
        response: ServerToolsResponseDto? = nil,
        isLoading: Bool = true,
        isMutating: Bool = false,
        isStaleAfterWrite: Bool = false,
        errorMessage: String? = nil,
        pendingBrokerSyncByChannel: [ServerToolsBrokerSyncChannel: PendingBrokerSync] = [:]
    ) {
        self.response = response
        self.isLoading = isLoading
        self.isMutating = isMutating
        self.isStaleAfterWrite = isStaleAfterWrite
        self.errorMessage = errorMessage
        self.pendingBrokerSyncByChannel = pendingBrokerSyncByChannel
    }

    public func controlsDisabled(isConnected: Bool) -> Bool {
        isMutating || isLoading || isStaleAfterWrite || !isConnected
    }

    /// Returns true when a failed policy/strict-block write may have already persisted
    /// to `state.db` (e.g., `ERR_BROKER_UNAVAILABLE` after DB commit, timeouts, disconnects,
    /// or other non-terminal/uncertain errors).
    public static func writeErrorMayFollowPersistence(_ error: Error) -> Bool {
        if let sockErr = error as? SocketClientError, case .missingIdempotencyKey = sockErr {
            return false
        }
        return !IntentIdempotencyTracker.isTerminalError(error)
    }

    public mutating func applyWriteConfirmed(for intent: ServerToolsWriteIntent) {
        pendingBrokerSyncByChannel.removeValue(forKey: intent.brokerSyncChannel)
    }

    /// Updates displayed DB policy without clearing any unconfirmed broker-sync warnings
    /// (reading `state.db` does not confirm live broker enforcement).
    public mutating func applyReloadSucceeded(_ fresh: ServerToolsResponseDto) {
        response = fresh
        isStaleAfterWrite = false
        errorMessage = nil
    }

    public mutating func applyReloadAfterWriteErrorSucceeded(
        _ fresh: ServerToolsResponseDto,
        preservingWarning warning: String? = nil
    ) {
        response = fresh
        isStaleAfterWrite = false
        errorMessage = warning
    }

    public mutating func applyReloadFailed(message: String, afterWrite: Bool) {
        if afterWrite {
            isStaleAfterWrite = true
        }
        errorMessage = message
    }

    public mutating func applyWriteFailed(
        message: String,
        intent: ServerToolsWriteIntent? = nil,
        mayFollowPersistence: Bool = false
    ) {
        if mayFollowPersistence {
            isStaleAfterWrite = true
            if let intent {
                pendingBrokerSyncByChannel[intent.brokerSyncChannel] = PendingBrokerSync(
                    intent: intent,
                    warningMessage: message
                )
            }
        }
        errorMessage = message
    }

    @MainActor
    public static func performWriteAndReload(
        intent: ServerToolsWriteIntent,
        getState: () -> ServerToolsSheetState,
        setState: (ServerToolsSheetState) -> Void,
        l10n: L10n,
        write: () async throws -> Void,
        reload: () async throws -> ServerToolsResponseDto
    ) async {
        var state = getState()
        state.isMutating = true
        state.errorMessage = nil
        setState(state)
        defer {
            var finished = getState()
            finished.isMutating = false
            setState(finished)
        }

        do {
            try await write()
            var confirmed = getState()
            confirmed.applyWriteConfirmed(for: intent)
            setState(confirmed)
        } catch {
            let writeMessage = l10n.friendlyError(error)
            if writeErrorMayFollowPersistence(error) {
                var stale = getState()
                stale.applyWriteFailed(
                    message: writeMessage,
                    intent: intent,
                    mayFollowPersistence: true
                )
                setState(stale)

                do {
                    let fresh = try await reload()
                    var refreshed = getState()
                    refreshed.applyReloadAfterWriteErrorSucceeded(fresh, preservingWarning: nil)
                    setState(refreshed)
                } catch {
                    let reloadDetail = l10n.friendlyError(error)
                    var failed = getState()
                    failed.applyReloadFailed(
                        message: l10n.serverToolsReloadRequiredError(detail: reloadDetail),
                        afterWrite: true
                    )
                    setState(failed)
                }
            } else {
                var failed = getState()
                failed.applyWriteFailed(
                    message: writeMessage,
                    intent: nil,
                    mayFollowPersistence: false
                )
                setState(failed)
            }
            return
        }

        do {
            let fresh = try await reload()
            var updated = getState()
            updated.applyReloadSucceeded(fresh)
            setState(updated)
        } catch {
            var failed = getState()
            failed.applyReloadFailed(
                message: l10n.serverToolsReloadRequiredError(detail: l10n.friendlyError(error)),
                afterWrite: true
            )
            setState(failed)
        }
    }
}

struct ServerToolsSheet: View {
    @Bindable var coordinator: AppCoordinator
    let entry: McpEntryDto
    let serverId: String
    @Environment(\.dismiss) private var dismiss

    @State private var sheetState = ServerToolsSheetState()
    @State private var searchText: String = ""
    @State private var sortOrder: ServerToolSortOrder = .tokens

    private var l10n: L10n { coordinator.l10n }
    private var response: ServerToolsResponseDto? { sheetState.response }
    private var isLoading: Bool { sheetState.isLoading }
    private var isMutating: Bool { sheetState.isMutating }
    private var isStaleAfterWrite: Bool { sheetState.isStaleAfterWrite }
    private var errorMessage: String? { sheetState.errorMessage }
    private var controlsDisabled: Bool {
        sheetState.controlsDisabled(isConnected: coordinator.isConnected && coordinator.supportsV25)
    }

    private var referenceUnixMs: UInt64 {
        coordinator.snapshot?.timestampUnixMs
            ?? UInt64(max(0, Date().timeIntervalSince1970 * 1000.0))
    }

    private var visibleTools: [ServerToolInfoDto] {
        ServerToolsFilterHelper.filterAndSort(
            response?.tools ?? [],
            searchText: searchText,
            sortOrder: sortOrder
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerSection

            if let response, response.driftState == "drifted" || response.driftState == "blocked" {
                driftWarningBanner(state: response.driftState)
            }

            controlsSection

            ForEach(sheetState.pendingBrokerSyncs) { pending in
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text(pending.warningMessage)
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button(l10n.serverToolsRetryBrokerSyncButton) {
                        Task {
                            await executeIntent(pending.intent)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .controlSize(.small)
                    .disabled(isLoading || isMutating || !coordinator.isConnected || !coordinator.supportsV25)
                }
                .padding(8)
                .background(Color.orange.opacity(0.1))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            if let errorMessage {
                let bannerColor: Color = isStaleAfterWrite ? .orange : .red
                HStack(spacing: 8) {
                    Image(systemName: isStaleAfterWrite ? "arrow.clockwise.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(bannerColor)
                    Text(errorMessage)
                        .font(.caption)
                        .foregroundStyle(bannerColor)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    if isStaleAfterWrite {
                        Button(l10n.serverToolsReloadNowButton) {
                            Task {
                                await loadTools()
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .controlSize(.small)
                        .disabled(isLoading || isMutating || !coordinator.isConnected || !coordinator.supportsV25)
                    }
                }
                .padding(8)
                .background(bannerColor.opacity(0.1))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            Divider()

            toolsContentSection
                .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()

            footerSection
        }
        .padding(20)
        .frame(width: 680, height: 560)
        .task(id: serverId) {
            await loadTools()
        }
    }

    private var headerSection: some View {
        HStack(alignment: .top, spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(l10n.serverToolsSheetTitle(serverName: entry.name))
                        .font(.headline)

                    pill(l10n.clientDisplayName(entry.client), color: .blue)

                    if let resp = response, !resp.tokenGrade.isEmpty {
                        pill(
                            l10n.tokenGradeLabel(resp.tokenGrade),
                            color: ServerToolsFilterHelper.gradeColor(resp.tokenGrade)
                        )
                    }
                }

                if let resp = response {
                    let enabledCount = resp.tools.filter(\.enabled).count
                    HStack(spacing: 10) {
                        Text(l10n.serverToolsEnabledCount(enabled: enabledCount, total: resp.tools.count))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Text("·")
                            .foregroundStyle(.secondary)
                        Text(
                            l10n.serverToolsSummaryTokens(
                                enabled: resp.enabledTokens,
                                raw: resp.rawTokens,
                                saved: resp.savedTokens
                            )
                        )
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(resp.savedTokens > 0 ? .teal : .secondary)
                    }
                }
            }

            Spacer()

            Button {
                Task {
                    await loadTools()
                }
            } label: {
                Label(l10n.serverToolsRefreshButton, systemImage: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(isLoading || isMutating || !coordinator.isConnected || !coordinator.supportsV25)
        }
    }

    private func driftWarningBanner(state: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.shield.fill")
                .foregroundStyle(.red)
            Text(l10n.serverToolsDriftBanner(state: state))
                .font(.caption)
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
        .padding(10)
        .background(Color.red.opacity(0.1))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private var controlsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                TextField(l10n.serverToolsSearchPlaceholder, text: $searchText)
                    .textFieldStyle(.roundedBorder)

                Picker(l10n.serverToolsSortLabel, selection: $sortOrder) {
                    Text(l10n.serverToolsSortTokens).tag(ServerToolSortOrder.tokens)
                    Text(l10n.serverToolsSortCalls).tag(ServerToolSortOrder.calls)
                    Text(l10n.serverToolsSortName).tag(ServerToolSortOrder.name)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
            }

            if let resp = response {
                HStack(spacing: 12) {
                    HStack(spacing: 6) {
                        Text(l10n.serverToolsModeLabel)
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                        Picker(
                            "",
                            selection: Binding(
                                get: { resp.mode.isEmpty ? "denylist" : resp.mode },
                                set: { newMode in
                                    guard newMode != resp.mode else { return }
                                    Task {
                                        await updatePolicyMode(newMode)
                                    }
                                }
                            )
                        ) {
                            Text(l10n.serverToolsModeDenylist).tag("denylist")
                            Text(l10n.serverToolsModeAllowlist).tag("allowlist")
                        }
                        .labelsHidden()
                        .frame(maxWidth: 210)
                        .disabled(controlsDisabled)
                    }

                    Toggle(
                        l10n.serverToolsStrictBlockToggle,
                        isOn: Binding(
                            get: { resp.strictBlock },
                            set: { newVal in
                                guard newVal != resp.strictBlock else { return }
                                Task {
                                    await updateStrictBlock(newVal)
                                }
                            }
                        )
                    )
                    .toggleStyle(.checkbox)
                    .font(.caption.weight(.medium))
                    .help(l10n.serverToolsStrictBlockHint)
                    .disabled(controlsDisabled)

                    Spacer()

                    Button(l10n.serverToolsResetButton) {
                        Task {
                            await resetPolicy()
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(controlsDisabled)
                }
            }
        }
    }

    @ViewBuilder
    private var toolsContentSection: some View {
        if isLoading && response == nil {
            VStack(spacing: 10) {
                ProgressView()
                Text(l10n.serverToolsLoading)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if let resp = response, resp.tools.isEmpty {
            ContentUnavailableView(
                l10n.serverToolsEmpty,
                systemImage: "wrench.and.screwdriver"
            )
        } else if visibleTools.isEmpty {
            ContentUnavailableView(
                l10n.serverToolsNoMatches,
                systemImage: "magnifyingglass"
            )
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(visibleTools) { tool in
                        toolRow(tool)
                    }
                }
                .padding(.vertical, 2)
            }
        }
    }

    private func toolRow(_ tool: ServerToolInfoDto) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Toggle(
                "",
                isOn: Binding(
                    get: { tool.enabled },
                    set: { newValue in
                        guard newValue != tool.enabled else { return }
                        Task {
                            await toggleTool(tool, enabled: newValue)
                        }
                    }
                )
            )
            .labelsHidden()
            .toggleStyle(.switch)
            .controlSize(.small)
            .disabled(controlsDisabled)

            VStack(alignment: .leading, spacing: 4) {
                BadgeFlowLayout(horizontalSpacing: 6, verticalSpacing: 4) {
                    Text(tool.name)
                        .font(.callout.monospaced().weight(.semibold))
                        .foregroundStyle(tool.enabled ? .primary : .secondary)

                    pill("~\(l10n.formatTokenCount(tool.estimatedTokens)) tok", color: tool.enabled ? .teal : .secondary)

                    Text(
                        l10n.toolCallActivityCaption(
                            calls24h: tool.calls24h,
                            lastCallUnixMs: tool.lastCalledUnixMs,
                            referenceUnixMs: referenceUnixMs
                        )
                    )
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)

                    if !tool.pinStatus.isEmpty && tool.pinStatus != "clean" && tool.pinStatus != "pinned" {
                        let pinColor: Color = tool.pinStatus == "added" ? .orange : .red
                        pill(l10n.serverToolsPinStatusLabel(tool.pinStatus), color: pinColor)
                    }

                    ForEach(tool.riskFlags, id: \.self) { flag in
                        Label(l10n.serverToolsPoisonFlagLabel(flag), systemImage: "exclamationmark.shield.fill")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.red.opacity(0.15))
                            .foregroundStyle(.red)
                            .clipShape(Capsule())
                    }
                }

                if !tool.description.isEmpty {
                    Text(tool.description)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(3)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Spacer(minLength: 0)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            tool.riskFlags.isEmpty
                ? Color(nsColor: .controlBackgroundColor)
                : Color.red.opacity(0.06)
        )
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(
                    tool.riskFlags.isEmpty ? Color.secondary.opacity(0.18) : Color.red.opacity(0.35),
                    lineWidth: 1
                )
        )
    }

    private var footerSection: some View {
        HStack {
            if isMutating || isLoading {
                ProgressView()
                    .controlSize(.small)
            }
            Spacer()
            Button(l10n.done) {
                dismiss()
            }
            .keyboardShortcut(.cancelAction)
            .buttonStyle(.borderedProminent)
        }
    }

    private func pill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }

    // MARK: - Actions

    private func loadTools() async {
        sheetState.isLoading = true
        sheetState.errorMessage = nil
        defer { sheetState.isLoading = false }

        do {
            let fresh = try await coordinator.listServerTools(serverId: serverId)
            sheetState.applyReloadSucceeded(fresh)
        } catch {
            sheetState.applyReloadFailed(message: l10n.friendlyError(error), afterWrite: false)
        }
    }

    private func executeIntent(_ intent: ServerToolsWriteIntent) async {
        await ServerToolsSheetState.performWriteAndReload(
            intent: intent,
            getState: { self.sheetState },
            setState: { self.sheetState = $0 },
            l10n: l10n,
            write: {
                switch intent {
                case .toggleTool(let toolName, let enabled):
                    try await coordinator.setServerToolPolicy(
                        serverId: serverId,
                        serverName: entry.name,
                        mode: nil,
                        setTools: [ToolPolicyEntryDto(toolName: toolName, enabled: enabled)],
                        reset: false
                    )
                case .updatePolicyMode(let mode):
                    try await coordinator.setServerToolPolicy(
                        serverId: serverId,
                        serverName: entry.name,
                        mode: mode,
                        setTools: [],
                        reset: false
                    )
                case .updateStrictBlock(let enabled):
                    try await coordinator.setToolPinStrictBlock(
                        serverId: serverId,
                        serverName: entry.name,
                        strictBlock: enabled
                    )
                case .resetPolicy:
                    try await coordinator.setServerToolPolicy(
                        serverId: serverId,
                        serverName: entry.name,
                        mode: nil,
                        setTools: [],
                        reset: true
                    )
                }
            },
            reload: { try await coordinator.listServerTools(serverId: serverId) }
        )
    }

    private func toggleTool(_ tool: ServerToolInfoDto, enabled: Bool) async {
        await executeIntent(.toggleTool(toolName: tool.name, enabled: enabled))
    }

    private func updatePolicyMode(_ mode: String) async {
        await executeIntent(.updatePolicyMode(mode: mode))
    }

    private func updateStrictBlock(_ enabled: Bool) async {
        await executeIntent(.updateStrictBlock(enabled: enabled))
    }

    private func resetPolicy() async {
        await executeIntent(.resetPolicy)
    }
}
