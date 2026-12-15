import SwiftUI

struct AuditTabView: View {
    @Bindable var coordinator: AppCoordinator
    @Bindable var vm: DashboardViewModel

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()

            if vm.auditRecords.isEmpty {
                ContentUnavailableView(
                    l10n.auditEmptyTitle,
                    systemImage: "clock.arrow.circlepath",
                    description: Text(
                        vm.isLoadingAudit
                            ? l10n.auditLoadingText
                            : l10n.auditEmptyDescription
                    )
                )
            } else {
                List(vm.auditRecords) { record in
                    AuditRecordRow(
                        coordinator: coordinator,
                        record: record,
                        timeText: l10n.formatTime(unixMs: record.timestampUnixMs)
                    )
                }
                .listStyle(.inset)
            }
        }
        .onAppear {
            coordinator.refreshAudit()
        }
    }

    private var toolbar: some View {
        HStack {
            Text(l10n.auditHeaderTitle)
                .font(.subheadline.weight(.semibold))
            Spacer()
            if vm.isLoadingAudit {
                ProgressView()
                    .controlSize(.small)
            }
            Button(l10n.auditRefreshButton) {
                coordinator.refreshAudit()
            }
            .buttonStyle(.bordered)
            .disabled(!coordinator.isConnected || vm.isLoadingAudit)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }
}

private struct AuditRecordRow: View {
    @Bindable var coordinator: AppCoordinator
    let record: AuditRecordDto
    let timeText: String

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            Text(timeText)
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .frame(minWidth: 64, alignment: .leading)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    callerBadge(callerKind: record.callerKind, fallbackCaller: record.caller)

                    Text(record.summary.isEmpty ? "\(record.action) → \(record.target)" : record.summary)
                        .font(.subheadline.weight(.medium))

                    if record.dryRun {
                        Text(l10n.auditPreviewBadge)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Color.secondary.opacity(0.15))
                            .clipShape(Capsule())
                    }
                }

                HStack(spacing: 10) {
                    Text(record.target)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    if let exe = record.callerExe {
                        Text(exe)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.head)
                    }
                }
            }

            Spacer()

            if record.freedMb > 0 {
                Text("-\(l10n.formatMemoryMB(record.freedMb))")
                    .font(.caption.monospacedDigit().weight(.semibold))
                    .foregroundStyle(.green)
            }

            if (record.canUndo || record.undoable) && !record.dryRun && !record.txId.isEmpty {
                Button(l10n.auditUndoButton) {
                    coordinator.undoAuditConfig(record)
                }
                .buttonStyle(.bordered)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction)
            }
        }
        .padding(.vertical, 4)
    }

    private func callerBadge(callerKind: String, fallbackCaller: String) -> some View {
        let label = l10n.callerKindBadge(callerKind, fallbackCaller: fallbackCaller)
        let color: Color = {
            switch callerKind {
            case "ui": return .blue
            case "cli": return .teal
            case "auto_reaper", "auto_wrap": return .orange
            case "broker": return .purple
            default:
                let lower = fallbackCaller.lowercased()
                if lower.contains("auto") || lower.contains("reap") { return .orange }
                return .secondary
            }
        }()

        return Text(label)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.16))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}
