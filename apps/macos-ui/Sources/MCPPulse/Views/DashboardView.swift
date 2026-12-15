import AppKit
import SwiftUI

// MARK: - Shared Color Helpers

extension MemoryPressureDto {
    var swiftUIColor: Color {
        switch self {
        case .normal: return .green
        case .warn: return .orange
        case .critical: return .red
        case .unknown: return .secondary
        }
    }
}

extension McpStatusDto {
    var badgeColor: Color {
        switch self {
        case .active: return .green
        case .idle: return .secondary
        case .duplicate: return .orange
        case .orphan: return .red
        case .suspectedOrphan: return .orange
        case .indexing: return .blue
        case .protected: return .purple
        case .hostManaged: return .teal
        case .stopped: return .gray
        case .unknown: return .secondary
        }
    }
}

extension ProxyInstanceStateDto {
    var badgeColor: Color {
        switch self {
        case .sleeping: return .teal
        case .warming: return .orange
        case .active: return .green
        case .dirtyDraining: return .orange
        case .unhealthy: return .red
        case .direct: return .secondary
        case .unknown: return .secondary
        }
    }
}

// MARK: - Dashboard Container (4 Tabs + Lazy ViewModel Teardown)

struct DashboardView: View {
    @Bindable var coordinator: AppCoordinator

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()
            statusBanners

            if !coordinator.isConnected {
                BackgroundHelperDisconnectedView(coordinator: coordinator)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let vm = coordinator.dashboardViewModel {
                tabContent(vm: vm)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ProgressView(l10n.initializingDashboard)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .onAppear {
            coordinator.openDashboard()
        }
        .onDisappear {
            coordinator.closeDashboard()
        }
        .sheet(isPresented: $coordinator.showOnboardingSheet) {
            OnboardingSheetView(coordinator: coordinator)
        }
        .sheet(
            item: Binding(
                get: { coordinator.dashboardViewModel?.killModal },
                set: { newValue in
                    if newValue == nil {
                        coordinator.dismissKillModal()
                    } else {
                        coordinator.dashboardViewModel?.killModal = newValue
                    }
                }
            )
        ) { modal in
            KillConfirmationSheet(coordinator: coordinator, modal: modal)
        }
        .confirmationDialog(
            coordinator.pendingCascadeUnwrap.map { l10n.unwrapCascadeDialogTitle(server: $0.server) } ?? "",
            isPresented: Binding(
                get: { coordinator.pendingCascadeUnwrap != nil },
                set: { isPresented in
                    if !isPresented {
                        coordinator.pendingCascadeUnwrap = nil
                    }
                }
            ),
            titleVisibility: .visible,
            presenting: coordinator.pendingCascadeUnwrap
        ) { prompt in
            Button(l10n.unwrapCascadeConfirmButton, role: .destructive) {
                coordinator.pendingCascadeUnwrap = nil
                coordinator.unwrapMcp(
                    client: prompt.client,
                    server: prompt.server,
                    dryRun: false,
                    cascadeLinks: true
                )
            }
            Button(l10n.cancel, role: .cancel) {
                coordinator.pendingCascadeUnwrap = nil
            }
        } message: { prompt in
            if !prompt.linkedClients.isEmpty {
                Text(l10n.unwrapCascadeDialogMessage(server: prompt.server, clients: prompt.linkedClients))
            } else {
                Text(prompt.serverMessage ?? l10n.unwrapCascadeDialogMessage(server: prompt.server, clients: []))
            }
        }
        .confirmationDialog(
            l10n.reconcileModalTitle,
            isPresented: Binding(
                get: { coordinator.pendingReconcilePrompt != nil },
                set: { isPresented in
                    if !isPresented {
                        coordinator.dismissReconcilePrompt()
                    }
                }
            ),
            titleVisibility: .visible,
            presenting: coordinator.pendingReconcilePrompt
        ) { _ in
            Button(l10n.reconcileConfirmButton, role: .destructive) {
                coordinator.confirmReconcileLegacyIdempotency()
            }
            Button(l10n.reconcileCancelButton, role: .cancel) {
                coordinator.dismissReconcilePrompt()
            }
        } message: { prompt in
            Text(l10n.reconcilePromptBody(key: prompt.legacyKey, opHint: prompt.opHint, targetHint: prompt.targetHint))
        }
    }

    private var headerBar: some View {
        HStack(spacing: 10) {
            if let vm = coordinator.dashboardViewModel {
                Picker("", selection: Bindable(vm).selectedTab) {
                    ForEach(DashboardTab.allCases) { tab in
                        Text(l10n.tabTitle(tab)).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .disabled(!coordinator.isConnected)
            }

            Spacer()

            HStack(spacing: 8) {
                Picker("", selection: $coordinator.language) {
                    ForEach(AppLanguage.allCases) { lang in
                        Text(lang.shortLabel).tag(lang)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()

                Circle()
                    .fill(coordinator.isConnected ? Color.green : Color.orange)
                    .frame(width: 8, height: 8)

                Text(
                    "\(l10n.formatDecimal(coordinator.usedGb))/\(l10n.formatDecimal(coordinator.totalGb, fractionDigits: 0)) GB (\(coordinator.usedPercent)%)"
                )
                .font(.callout.monospacedDigit())
                .fixedSize()

                Text(coordinator.pressureLabel)
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(coordinator.pressure.swiftUIColor.opacity(0.16))
                    .foregroundStyle(coordinator.pressure.swiftUIColor)
                    .clipShape(Capsule())
                    .fixedSize()

                Button {
                    coordinator.reopenOnboarding()
                } label: {
                    Image(systemName: "questionmark.circle")
                }
                .buttonStyle(.bordered)
                .help(l10n.setupGuideButton)

                Button {
                    coordinator.refreshSnapshot()
                    coordinator.refreshAudit()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .help(l10n.refreshDataHelp)
                .disabled(!coordinator.isConnected)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    @ViewBuilder
    private var statusBanners: some View {
        if let handshakeErr = coordinator.handshakeError {
            bannerView(text: handshakeErr, color: .red, onDismiss: nil)
        }
        if let compatNotice = coordinator.handshakeCompatibilityNotice, coordinator.isConnected {
            bannerView(text: compatNotice, color: .orange) {
                coordinator.handshakeCompatibilityNotice = nil
            }
        }
        if let snap = coordinator.snapshot, snap.foregroundStateUnknown, coordinator.isConnected {
            bannerView(
                text: l10n.autoIdlePausedBanner,
                color: .orange,
                onDismiss: nil
            )
        }
        if let notice = coordinator.bannerNotice {
            bannerView(text: notice, color: .accentColor) {
                coordinator.bannerNotice = nil
            }
        }
        if let warning = coordinator.warningNotice {
            bannerView(text: warning, color: .orange) {
                coordinator.warningNotice = nil
            }
        }
        if let err = coordinator.lastErrorMessage {
            bannerView(text: err, color: .red) {
                coordinator.lastErrorMessage = nil
            }
        }
    }

    private func bannerView(text: String, color: Color, onDismiss: (() -> Void)?) -> some View {
        HStack {
            Text(text)
                .font(.caption)
                .foregroundStyle(color)
            Spacer()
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
        .padding(.horizontal, 16)
        .padding(.vertical, 6)
        .background(color.opacity(0.1))
    }

    @ViewBuilder
    private func tabContent(vm: DashboardViewModel) -> some View {
        switch vm.selectedTab {
        case .mcp:
            McpTabView(coordinator: coordinator, vm: vm)
        case .apps:
            AppsTabView(coordinator: coordinator, vm: vm)
        case .profiles:
            ProfilesAutoTabView(coordinator: coordinator)
        case .audit:
            AuditTabView(coordinator: coordinator, vm: vm)
        }
    }
}

// MARK: - Blocking Disconnected State & Shared Helper Install Feedback Card

struct BackgroundHelperDisconnectedView: View {
    @Bindable var coordinator: AppCoordinator

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        ScrollView {
            VStack(spacing: 18) {
                Image(systemName: "bolt.slash.circle.fill")
                    .font(.system(size: 46))
                    .foregroundStyle(.orange)

                VStack(spacing: 6) {
                    Text(l10n.disconnectedHeadline)
                        .font(.title2.weight(.bold))

                    Text(l10n.disconnectedSubtitle)
                        .font(.body)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 520)

                    if case .reconnecting(let attempt, _) = coordinator.connectionState {
                        Text(l10n.reconnectAttemptCaption(attempt))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                HStack(spacing: 12) {
                    Button {
                        coordinator.installOrStartHelpers()
                    } label: {
                        Label(l10n.installStartHelperCTA, systemImage: "wrench.and.screwdriver.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(
                        coordinator.helperInstallState == .installing
                            || coordinator.helperInstallState == .uninstalling
                    )

                    Button {
                        coordinator.reopenOnboarding()
                    } label: {
                        Label(l10n.setupGuideButton, systemImage: "questionmark.circle")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                }

                HelperInstallFeedbackCard(coordinator: coordinator)
                    .frame(maxWidth: 620)

                if let startupError = coordinator.daemonStartupError {
                    VStack(alignment: .leading, spacing: 10) {
                        Label(l10n.quarantineTitle, systemImage: "exclamationmark.shield.fill")
                            .font(.headline)
                            .foregroundStyle(.red)
                        Text("[\(startupError.code)] \(startupError.message)")
                            .font(.callout)
                            .fixedSize(horizontal: false, vertical: true)
                        if let qPath = startupError.quarantinePath, !qPath.isEmpty {
                            Text(l10n.quarantinePathLabel(qPath))
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                                .foregroundStyle(.secondary)
                        }
                        Text(l10n.quarantineResolveGuide)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(l10n.quarantineResolveCommandHint)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.background)
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                        HStack(spacing: 8) {
                            Button {
                                coordinator.copyToClipboard(l10n.quarantineResolveCommandHint)
                            } label: {
                                Label(l10n.copyCommand, systemImage: "doc.on.doc")
                            }
                            .buttonStyle(.bordered)
                            Button(l10n.kickstartDaemonButton) {
                                coordinator.kickstartDaemon()
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(
                                coordinator.helperInstallState == .installing
                                    || coordinator.helperInstallState == .uninstalling
                            )
                        }
                    }
                    .padding(14)
                    .frame(maxWidth: 620, alignment: .leading)
                    .background(Color.red.opacity(0.1))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                }
            }
            .padding(32)
            .frame(maxWidth: .infinity)
        }
    }
}

struct HelperInstallFeedbackCard: View {
    @Bindable var coordinator: AppCoordinator

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        switch coordinator.helperInstallState {
        case .idle:
            EmptyView()
        case .installing:
            HStack(spacing: 10) {
                ProgressView()
                    .controlSize(.small)
                Text(l10n.helperInstallingText)
                    .font(.callout)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.accentColor.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 10))

        case .uninstalling:
            HStack(spacing: 10) {
                ProgressView()
                    .controlSize(.small)
                Text(l10n.helperUninstallingText)
                    .font(.callout)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.orange.opacity(0.08))
            .clipShape(RoundedRectangle(cornerRadius: 10))

        case .alreadyInProgress:
            HStack(spacing: 10) {
                Image(systemName: "hourglass")
                    .foregroundStyle(.orange)
                Text(l10n.helperAlreadyInProgressText)
                    .font(.callout)
                Spacer()
                Button(l10n.mcpDismissButton) {
                    coordinator.dismissHelperInstallState()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(12)
            .background(Color.orange.opacity(0.1))
            .clipShape(RoundedRectangle(cornerRadius: 10))

        case .translocated(let bundlePath):
            VStack(alignment: .leading, spacing: 10) {
                Label(l10n.translocatedTitle, systemImage: "exclamationmark.triangle.fill")
                    .font(.headline)
                    .foregroundStyle(.orange)
                Text(l10n.translocatedBody(bundlePath))
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Button(l10n.openApplicationsFolder) {
                        NSWorkspace.shared.open(URL(fileURLWithPath: "/Applications"))
                    }
                    .buttonStyle(.borderedProminent)
                    Button(l10n.mcpDismissButton) {
                        coordinator.dismissHelperInstallState()
                    }
                    .buttonStyle(.bordered)
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.orange.opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 10))

        case .confirmDowngrade(let installed, let bundled):
            VStack(alignment: .leading, spacing: 10) {
                Label(l10n.downgradeTitle, systemImage: "arrow.down.circle.fill")
                    .font(.headline)
                    .foregroundStyle(.orange)
                Text(l10n.downgradeBody(installed: installed, bundled: bundled))
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Button(l10n.overwriteWithVersion(bundled)) {
                        coordinator.installOrStartHelpers(allowDowngrade: true)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    Button(l10n.cancel) {
                        coordinator.dismissHelperInstallState()
                    }
                    .buttonStyle(.bordered)
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.orange.opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 10))

        case .blockedByGatekeeper(let command):
            VStack(alignment: .leading, spacing: 10) {
                Label(l10n.gatekeeperTitle, systemImage: "lock.shield.fill")
                    .font(.headline)
                    .foregroundStyle(.red)
                Text(l10n.gatekeeperBody)
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                Text(command)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.background)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                HStack {
                    Button {
                        coordinator.copyToClipboard(command)
                    } label: {
                        Label(l10n.copyCommand, systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.borderedProminent)

                    Button(l10n.checkAgain) {
                        coordinator.installOrStartHelpers()
                    }
                    .buttonStyle(.bordered)

                    Button(l10n.mcpDismissButton) {
                        coordinator.dismissHelperInstallState()
                    }
                    .buttonStyle(.borderless)
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.red.opacity(0.1))
            .clipShape(RoundedRectangle(cornerRadius: 10))

        case .error(let msg):
            VStack(alignment: .leading, spacing: 8) {
                Label(msg, systemImage: "xmark.octagon.fill")
                    .font(.callout)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Button(l10n.retryInstall) {
                        coordinator.installOrStartHelpers()
                    }
                    .buttonStyle(.bordered)
                    Button(l10n.mcpDismissButton) {
                        coordinator.dismissHelperInstallState()
                    }
                    .buttonStyle(.borderless)
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.red.opacity(0.1))
            .clipShape(RoundedRectangle(cornerRadius: 10))
        }
    }
}

// MARK: - Dry-Run Subtree Preview & 2-Step Protected Kill Confirmation Modal

private struct KillConfirmationSheet: View {
    @Bindable var coordinator: AppCoordinator
    let modal: KillModalState

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Image(systemName: modal.isProtected ? "shield.lefthalf.filled" : "exclamationmark.triangle.fill")
                    .foregroundStyle(modal.isProtected ? .purple : .orange)
                    .font(.title2)
                VStack(alignment: .leading, spacing: 2) {
                    Text(l10n.killSheetTitle)
                        .font(.headline)
                    Text(modal.title)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            GroupBox(l10n.killDryRunTitle) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(l10n.killRootPid(modal.pid, start: modal.startAbstime))
                        .font(.caption.monospaced())
                    Text(l10n.killTargetCount(modal.targetPids.count, pids: modal.targetPids.map(String.init).joined(separator: ", ")))
                        .font(.caption)
                    if let freeMb = modal.estimatedFreeMb {
                        Text(l10n.killEstimatedFree(freeMb))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.green)
                    }
                    Toggle(l10n.killForceToggle, isOn: Binding(
                        get: { coordinator.dashboardViewModel?.killModal?.force ?? modal.force },
                        set: { coordinator.dashboardViewModel?.killModal?.force = $0 }
                    ))
                    .font(.caption)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(4)
            }

            if modal.isProtected {
                GroupBox(l10n.killProtectedGroupTitle) {
                    VStack(alignment: .leading, spacing: 8) {
                        if modal.nonceExpired || modal.confirmNonce == nil {
                            Text(l10n.killNonceExpiredMessage)
                                .font(.caption)
                                .foregroundStyle(.orange)
                            Button(l10n.killReissueNonce) {
                                coordinator.refreshKillConfirmationNonce()
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(modal.isSubmitting)
                        } else {
                            Text(l10n.killTypePhrasePrompt(modal.expectedConfirmationPhrase))
                                .font(.caption)
                            TextField(
                                modal.expectedConfirmationPhrase,
                                text: Binding(
                                    get: { coordinator.dashboardViewModel?.killModal?.typedConfirmation ?? "" },
                                    set: { coordinator.dashboardViewModel?.killModal?.typedConfirmation = $0 }
                                )
                            )
                            .textFieldStyle(.roundedBorder)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(4)
                }
            }

            if let errorMessage = modal.errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            HStack {
                Button(l10n.cancel) {
                    coordinator.dismissKillModal()
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                if modal.isSubmitting {
                    ProgressView()
                        .controlSize(.small)
                }

                Button(l10n.confirmStop, role: .destructive) {
                    coordinator.executeConfirmedKill()
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .disabled(confirmDisabled)
            }
        }
        .padding(20)
        .frame(width: 460)
    }

    private var confirmDisabled: Bool {
        if modal.isSubmitting { return true }
        if modal.isProtected {
            if modal.nonceExpired || modal.confirmNonce == nil { return true }
            let typed = (coordinator.dashboardViewModel?.killModal?.typedConfirmation ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            return typed != modal.expectedConfirmationPhrase
        }
        return false
    }
}
