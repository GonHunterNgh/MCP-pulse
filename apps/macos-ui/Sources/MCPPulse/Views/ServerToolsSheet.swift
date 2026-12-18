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

struct ServerToolsSheet: View {
    @Bindable var coordinator: AppCoordinator
    let entry: McpEntryDto
    let serverId: String
    @Environment(\.dismiss) private var dismiss

    @State private var response: ServerToolsResponseDto? = nil
    @State private var searchText: String = ""
    @State private var sortOrder: ServerToolSortOrder = .tokens
    @State private var isLoading: Bool = true
    @State private var isMutating: Bool = false
    @State private var errorMessage: String? = nil

    private var l10n: L10n { coordinator.l10n }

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

            if let errorMessage {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    Text(errorMessage)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                }
                .padding(8)
                .background(Color.red.opacity(0.1))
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
            .disabled(isLoading || isMutating || !coordinator.isConnected)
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
                        .disabled(isMutating || !coordinator.isConnected)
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
                    .disabled(isMutating || !coordinator.isConnected)

                    Spacer()

                    Button(l10n.serverToolsResetButton) {
                        Task {
                            await resetPolicy()
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(isMutating || !coordinator.isConnected)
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
            .disabled(isMutating || !coordinator.isConnected)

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
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }

        do {
            response = try await coordinator.listServerTools(serverId: serverId)
        } catch {
            errorMessage = l10n.friendlyError(error)
        }
    }

    private func toggleTool(_ tool: ServerToolInfoDto, enabled: Bool) async {
        isMutating = true
        errorMessage = nil
        defer { isMutating = false }

        do {
            try await coordinator.setServerToolPolicy(
                serverId: serverId,
                serverName: entry.name,
                mode: nil,
                setTools: [ToolPolicyEntryDto(toolName: tool.name, enabled: enabled)],
                reset: false
            )
            response = try await coordinator.listServerTools(serverId: serverId)
        } catch {
            errorMessage = l10n.friendlyError(error)
        }
    }

    private func updatePolicyMode(_ mode: String) async {
        isMutating = true
        errorMessage = nil
        defer { isMutating = false }

        do {
            try await coordinator.setServerToolPolicy(
                serverId: serverId,
                serverName: entry.name,
                mode: mode,
                setTools: [],
                reset: false
            )
            response = try await coordinator.listServerTools(serverId: serverId)
        } catch {
            errorMessage = l10n.friendlyError(error)
        }
    }

    private func updateStrictBlock(_ enabled: Bool) async {
        isMutating = true
        errorMessage = nil
        defer { isMutating = false }

        do {
            try await coordinator.setToolPinStrictBlock(
                serverId: serverId,
                serverName: entry.name,
                strictBlock: enabled
            )
            response = try await coordinator.listServerTools(serverId: serverId)
        } catch {
            errorMessage = l10n.friendlyError(error)
        }
    }

    private func resetPolicy() async {
        isMutating = true
        errorMessage = nil
        defer { isMutating = false }

        do {
            try await coordinator.setServerToolPolicy(
                serverId: serverId,
                serverName: entry.name,
                mode: nil,
                setTools: [],
                reset: true
            )
            response = try await coordinator.listServerTools(serverId: serverId)
        } catch {
            errorMessage = l10n.friendlyError(error)
        }
    }
}
