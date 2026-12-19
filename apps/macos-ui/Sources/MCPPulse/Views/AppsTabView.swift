import Charts
import SwiftUI

struct AppsTabView: View {
    @Bindable var coordinator: AppCoordinator
    @Bindable var vm: DashboardViewModel
    @FocusState private var isSearchFocused: Bool

    private var l10n: L10n { coordinator.l10n }

    private var visibleApps: [AppGroupDto] {
        let all = coordinator.snapshot?.apps ?? []
        let filtered = vm.showSystemProcesses ? all : all.filter { !$0.isSystem }
        let query = vm.appSearchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let searched = query.isEmpty ? filtered : filtered.filter {
            $0.name.lowercased().contains(query)
                || ($0.bundleId?.lowercased().contains(query) ?? false)
        }
        return searched.sorted { $0.selfPhysFootprintMb > $1.selfPhysFootprintMb }
    }

    var body: some View {
        VStack(spacing: 0) {
            sparklinePanel
            Divider()
            toolbar
            Divider()

            if visibleApps.isEmpty {
                ContentUnavailableView(
                    l10n.appsEmptyTitle,
                    systemImage: "macwindow",
                    description: Text(
                        coordinator.isConnected
                            ? l10n.appsEmptyFiltered
                            : l10n.mcpEmptyWaiting
                    )
                )
            } else {
                List(visibleApps) { app in
                    AppGroupRow(coordinator: coordinator, app: app)
                }
                .listStyle(.inset)
            }
        }
        .onChange(of: vm.searchFocusNonce) { _, _ in
            isSearchFocused = true
        }
    }

    private var sparklinePanel: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(l10n.appsChartTitle)
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text(l10n.sampleCount(coordinator.ramHistory.count, max: 120))
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            if coordinator.ramHistory.isEmpty {
                Text(l10n.appsCollectingSamples)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(height: 90)
            } else {
                let yUpper = max(1.0, coordinator.totalGb)
                Chart(coordinator.ramHistory.elements) { sample in
                    AreaMark(
                        x: .value("Time", sample.timestamp),
                        y: .value("RAM (GB)", sample.usedGb)
                    )
                    .foregroundStyle(coordinator.pressure.swiftUIColor.opacity(0.2))

                    LineMark(
                        x: .value("Time", sample.timestamp),
                        y: .value("RAM (GB)", sample.usedGb)
                    )
                    .foregroundStyle(coordinator.pressure.swiftUIColor)
                    .lineStyle(StrokeStyle(lineWidth: 2))
                }
                .chartYScale(domain: 0...yUpper)
                .chartXAxis(.hidden)
                .frame(height: 90)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    private var toolbar: some View {
        HStack(spacing: 12) {
            TextField(l10n.appsSearchPlaceholder, text: $vm.appSearchText)
                .textFieldStyle(.roundedBorder)
                .frame(minWidth: 180, maxWidth: 260)
                .focused($isSearchFocused)

            Toggle(l10n.appsShowSystem, isOn: $vm.showSystemProcesses)
                .toggleStyle(.switch)

            Spacer()

            Text(l10n.appsGroupCount(visibleApps.count))
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }
}

private struct AppGroupRow: View {
    @Bindable var coordinator: AppCoordinator
    let app: AppGroupDto
    @State private var isExpanded = false

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        DisclosureGroup(isExpanded: $isExpanded) {
            if app.children.isEmpty {
                Text(l10n.appsNoChildProcesses)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(app.children) { child in
                    HStack {
                        Text(child.name)
                            .font(.caption)
                        Spacer()
                        Text("PID \(child.pid)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                        Text(l10n.formatMemoryMB(child.selfPhysFootprintMb))
                            .font(.caption.monospacedDigit())
                            .frame(minWidth: 72, alignment: .trailing)
                    }
                }
            }
        } label: {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(app.name)
                            .font(.body.weight(.medium))

                        if app.isAiHost {
                            tag(l10n.appsTagAiHost, color: .teal)
                        }
                        if app.protected {
                            tag(l10n.appsTagProtected, color: .purple)
                        }
                        if app.isSystem {
                            tag(l10n.systemGroupLabel(app.systemGroupKind), color: .secondary)
                        }
                    }

                    HStack(spacing: 10) {
                        Text(l10n.processCount(app.processCount))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        if let bundleId = app.bundleId {
                            Text(bundleId)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                Spacer()

                VStack(alignment: .trailing, spacing: 2) {
                    Text(l10n.formatMemoryMB(app.selfPhysFootprintMb))
                        .font(.body.monospacedDigit().weight(.semibold))
                    Text(l10n.mcpTreeMb(app.treeUpperBoundMb))
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

                HStack(spacing: 6) {
                    Button {
                        coordinator.toggleProtectApp(app.bundleId ?? app.name)
                    } label: {
                        Image(systemName: app.protected ? "lock.fill" : "lock.open")
                    }
                    .buttonStyle(.bordered)
                    .help(app.protected ? l10n.appsProtectHelpRemove : l10n.appsProtectHelpAdd)
                    .disabled(!coordinator.isConnected || !app.canLock || coordinator.isBusyAction || coordinator.isUpdatingProtectedApps)

                    Button(l10n.appsQuitButton) {
                        coordinator.quitUserApp(app)
                    }
                    .buttonStyle(.bordered)
                    .disabled(!app.canQuit || (app.bundleId ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                    Button(l10n.appsForceStopButton) {
                        coordinator.prepareKillModal(
                            title: app.name,
                            pid: app.rootPid,
                            startAbstime: app.rootStartAbstime,
                            isProtected: app.protected || app.isAiHost,
                            force: true
                        )
                    }
                    .buttonStyle(.bordered)
                    .tint(.red)
                    .disabled(app.isSystem || !coordinator.isConnected)
                }
            }
            .padding(.vertical, 2)
        }
    }

    private func tag(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}
