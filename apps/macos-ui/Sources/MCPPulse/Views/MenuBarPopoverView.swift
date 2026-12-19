import AppKit
import SwiftUI

struct MenuBarPopoverView: View {
    @Bindable var coordinator: AppCoordinator
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            connectionBanner

            inlineAlertsSection

            if !coordinator.isConnected {
                offlineRecoverySection
            }

            Divider()

            memorySection

            Divider()

            mcpSection

            if !coordinator.isSimpleMode {
                Divider()

                profileSection
            }

            Divider()

            topAppsSection

            Divider()

            devPortsDeepLinkSection

            Divider()

            footerSection
        }
        .padding(14)
        .frame(width: 390)
    }

    private var connectionBanner: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(coordinator.isConnected ? Color.green : Color.orange)
                .frame(width: 8, height: 8)

            switch coordinator.connectionState {
            case .connected:
                Text(l10n.menuHelperOnline)
                    .font(.caption.weight(.medium))
                Spacer()
                if let snap = coordinator.snapshot {
                    Text(l10n.menuDaemonSelfMb(snap.daemonSelfMb))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            case .connecting:
                Text(l10n.menuConnecting)
                    .font(.caption.weight(.medium))
                Spacer()
            case .reconnecting(let attempt, _):
                VStack(alignment: .leading, spacing: 2) {
                    Text(l10n.menuReconnecting(attempt))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.orange)
                    Text(l10n.menuReconnectingHint)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            case .disconnected:
                Text(l10n.menuDisconnected)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                Spacer()
            }
        }
    }

    @ViewBuilder
    private var inlineAlertsSection: some View {
        if let handshakeErr = coordinator.handshakeError {
            popoverNoticeBanner(text: handshakeErr, color: .red, onDismiss: nil)
        } else if let compat = coordinator.handshakeCompatibilityNotice, coordinator.isConnected {
            popoverNoticeBanner(text: compat, color: .orange) {
                coordinator.handshakeCompatibilityNotice = nil
            }
        }
        if let err = coordinator.lastErrorMessage {
            popoverNoticeBanner(text: err, color: .red) {
                coordinator.lastErrorMessage = nil
            }
        }
        if let notice = coordinator.bannerNotice {
            popoverNoticeBanner(text: notice, color: .accentColor) {
                coordinator.bannerNotice = nil
            }
        }
    }

    private func popoverNoticeBanner(text: String, color: Color, onDismiss: (() -> Void)?) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text(text)
                .font(.caption2)
                .foregroundStyle(color)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 4)
            if let onDismiss {
                Button {
                    onDismiss()
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption2)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(7)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(color.opacity(0.1))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }

    @ViewBuilder
    private var offlineRecoverySection: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let startupErr = coordinator.daemonStartupError {
                VStack(alignment: .leading, spacing: 4) {
                    Label(l10n.quarantineTitle, systemImage: "exclamationmark.shield.fill")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.red)
                    Text("[\(startupErr.code)] \(startupErr.message)")
                        .font(.caption2)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 6) {
                        Button(l10n.kickstartDaemonButton) {
                            coordinator.kickstartDaemon()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                        .disabled(coordinator.helperInstallState == .installing)

                        Button(l10n.copyCommand) {
                            coordinator.copyToClipboard(l10n.quarantineResolveCommandHint)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.red.opacity(0.1))
                .clipShape(RoundedRectangle(cornerRadius: 6))
            } else {
                HStack(spacing: 8) {
                    Button {
                        coordinator.installOrStartHelpers()
                    } label: {
                        Label(l10n.menuBarStartHelperButton, systemImage: "wrench.and.screwdriver.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(
                        coordinator.helperInstallState == .installing
                            || coordinator.helperInstallState == .uninstalling
                    )

                    if coordinator.helperInstallState == .installing {
                        ProgressView()
                            .controlSize(.small)
                    }
                }
            }

            if coordinator.helperInstallState != .idle && coordinator.helperInstallState != .installing {
                HelperInstallFeedbackCard(coordinator: coordinator)
            }
        }
    }

    private var memorySection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(
                    "RAM: \(l10n.formatDecimal(coordinator.usedGb)) / \(l10n.formatDecimal(coordinator.totalGb, fractionDigits: 0)) GB (\(coordinator.usedPercent)%)"
                )
                .font(.headline.monospacedDigit())

                Spacer()

                Text(l10n.menuPressure(coordinator.pressure))
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(coordinator.pressure.swiftUIColor.opacity(0.16))
                    .foregroundStyle(coordinator.pressure.swiftUIColor)
                    .clipShape(Capsule())
                    .fixedSize()
            }

            ProgressView(value: Double(min(max(coordinator.usedPercent, 0), 100)), total: 100)
                .tint(coordinator.pressure.swiftUIColor)

            HStack {
                Text("Swap: \(l10n.formatDecimal(coordinator.swapUsedGb, fractionDigits: 2)) GB")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                if let snap = coordinator.snapshot, snap.foregroundStateUnknown {
                    Text(l10n.menuAutoSleepPaused)
                        .font(.caption2)
                        .foregroundStyle(.orange)
                }
            }
        }
    }

    private var mcpSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(
                    l10n.menuRunningMcps(
                        count: coordinator.activeMcpCount,
                        mb: coordinator.activeMcpTotalMb
                    )
                )
                .font(.subheadline.weight(.medium))
                Spacer()
                let trashCount = coordinator.duplicateOrOrphanMcps.count
                if trashCount > 0 {
                    Text(l10n.duplicateOrOrphanBadge(trashCount))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.orange)
                        .fixedSize()
                }
            }

            HStack(spacing: 8) {
                Text(
                    l10n.menuSleepingSummary(
                        count: coordinator.sleepingMcpCount,
                        savedMb: coordinator.estimatedSavedMb
                    )
                )
                .font(.caption)
                .foregroundStyle(coordinator.sleepingMcpCount > 0 ? .teal : .secondary)

                Spacer()

                brokerStatusPill
            }

            let pendingRestarts = coordinator.pendingRestartCount
            let reviewCount = coordinator.reviewQueueCount
            if pendingRestarts > 0 || reviewCount > 0 {
                BadgeFlowLayout(horizontalSpacing: 6, verticalSpacing: 4) {
                    if pendingRestarts > 0 {
                        Text(l10n.menuBarPendingRestartsBadge(pendingRestarts))
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.orange.opacity(0.16))
                            .foregroundStyle(.orange)
                            .clipShape(Capsule())
                    }

                    if reviewCount > 0 {
                        let hasSecurityRisk = coordinator.hasSecurityRiskDriftInReviewQueue
                        let pillColor: Color = hasSecurityRisk ? .red : .orange
                        Button {
                            coordinator.openMcpTab(scrollToReviewQueue: true)
                            NSApp.activate(ignoringOtherApps: true)
                            openWindow(id: "dashboard")
                            dismiss()
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: hasSecurityRisk ? "exclamationmark.shield.fill" : "checklist.unchecked")
                                    .font(.caption2)
                                Text(l10n.menuBarReviewQueueBadge(count: reviewCount, hasDrift: hasSecurityRisk))
                                    .font(.caption2.weight(.semibold))
                            }
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(pillColor.opacity(0.16))
                            .foregroundStyle(pillColor)
                            .clipShape(Capsule())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            if coordinator.isSimpleMode {
                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(l10n.autopilotToggleTitle)
                            .font(.subheadline.weight(.semibold))
                        Text(l10n.autopilotToggleSubtitle)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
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
                .padding(.vertical, 2)

                let needsAction = coordinator.estimatedCleanableMb > 0 || coordinator.wrapEligibleUnwrappedCount > 0
                Button {
                    coordinator.optimizeEverythingNow()
                } label: {
                    HStack {
                        Image(systemName: "bolt.fill")
                        Text(l10n.autopilotOptimizeNowButton)
                            .fontWeight(.semibold)
                        Spacer()
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(needsAction ? .orange : .teal)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction)
            } else {
                HStack(spacing: 6) {
                    Button {
                        coordinator.openWrapAllSafePreview()
                        NSApp.activate(ignoringOtherApps: true)
                        openWindow(id: "dashboard")
                        dismiss()
                    } label: {
                        Label(l10n.menuBarWrapAllSafeButton, systemImage: "moon.zzz.fill")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)

                    let isPaused = coordinator.snapshot?.autoWrap?.isPaused ?? false
                    Button {
                        coordinator.pauseAutoWrap24h(resume: isPaused)
                    } label: {
                        Text(isPaused ? l10n.menuBarResumeAutoWrapButton : l10n.menuBarPause24hButton)
                            .lineLimit(1)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }

                Button {
                    coordinator.cleanTrashNow()
                } label: {
                    HStack {
                        Image(systemName: "bolt.fill")
                        Text(l10n.menuCleanNow(mb: coordinator.estimatedCleanableMb))
                        Spacer()
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
                .disabled(
                    !coordinator.isConnected
                        || coordinator.duplicateOrOrphanMcps.isEmpty
                        || coordinator.isBusyAction
                )
            }
        }
    }

    private var brokerStatusPill: some View {
        let (label, color): (String, Color) = {
            if coordinator.v2KillSwitchActive {
                return (l10n.menuKillSwitchPill, .red)
            }
            if coordinator.brokerAlive {
                return (l10n.menuHelperOnDemandActive, .teal)
            }
            return (l10n.menuHelperOnDemandStandby, .secondary)
        }()

        return Text(label)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
            .fixedSize()
    }

    private var profileSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(l10n.menuQuickProfiles)
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)

            let profiles = coordinator.snapshot?.profiles ?? []
            if profiles.isEmpty {
                HStack(spacing: 6) {
                    quickFallbackButton(name: "memory_saver", label: l10n.t("Memory Saver", "Tiết kiệm RAM"))
                    quickFallbackButton(name: "all_enabled", label: l10n.t("Enable All", "Bật tất cả"))
                }
            } else {
                ScrollView {
                    LazyVGrid(
                        columns: [
                            GridItem(.flexible(), spacing: 6),
                            GridItem(.flexible(), spacing: 6),
                        ],
                        spacing: 6
                    ) {
                        ForEach(profiles) { profile in
                            let badge = l10n.profileMatchBadge(profile.matchState, active: profile.active)
                            Button {
                                coordinator.applyProfile(name: profile.name)
                            } label: {
                                HStack(spacing: 4) {
                                    if badge.isMatched {
                                        Image(systemName: "checkmark.circle.fill")
                                            .font(.caption2)
                                    }
                                    Text(l10n.profileDisplayName(profile))
                                        .lineLimit(1)
                                        .minimumScaleFactor(0.85)
                                }
                                .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                            .tint(badge.isMatched ? .accentColor : .secondary)
                            .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                        }
                    }
                }
                .frame(maxHeight: 110)
            }
        }
    }

    private func quickFallbackButton(name: String, label: String) -> some View {
        Button(label) {
            coordinator.applyProfile(name: name)
        }
        .buttonStyle(.bordered)
        .frame(maxWidth: .infinity)
        .disabled(true)
    }

    private var topAppsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(l10n.menuTopApps)
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)

            if coordinator.topUserApps.isEmpty {
                Text(coordinator.isConnected ? l10n.menuNoAppsData : l10n.menuWaitingHelper)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(coordinator.topUserApps) { app in
                    HStack(spacing: 6) {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(app.name)
                                .font(.caption.weight(.medium))
                                .lineLimit(1)
                            Text(l10n.processCount(app.processCount))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(l10n.formatMemoryMB(app.selfPhysFootprintMb))
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)

                        Button {
                            coordinator.quitUserApp(app)
                        } label: {
                            Image(systemName: "xmark.circle")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help(l10n.menuGracefulQuitHelp(app.name))
                        .disabled(!app.canQuit || (app.bundleId ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }
            }
        }
    }

    private var devPortsDeepLinkSection: some View {
        Button {
            coordinator.openPortsTab()
            NSApp.activate(ignoringOtherApps: true)
            openWindow(id: "dashboard")
            dismiss()
        } label: {
            HStack(spacing: 6) {
                Image(systemName: "network")
                Text(l10n.menuDevPortsLink)
                    .font(.caption.weight(.medium))
                Spacer()
                if let count = coordinator.cachedDevPortsCount {
                    Text(l10n.menuDevPortsCachedCount(count))
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Image(systemName: "arrow.right")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity)
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .accessibilityLabel(l10n.a11yMenuDevPortsLink(cachedCount: coordinator.cachedDevPortsCount))
    }

    private var footerSection: some View {
        HStack {
            Button(l10n.menuOpenDashboard) {
                NSApp.activate(ignoringOtherApps: true)
                openWindow(id: "dashboard")
                dismiss()
            }
            .keyboardShortcut("d", modifiers: .command)
            .buttonStyle(.bordered)

            Spacer()

            Button(l10n.menuQuitApp) {
                NSApp.terminate(nil)
            }
            .buttonStyle(.borderless)
            .foregroundStyle(.secondary)
        }
    }
}
