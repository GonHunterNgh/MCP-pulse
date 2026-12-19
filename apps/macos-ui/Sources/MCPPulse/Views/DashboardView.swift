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
    @State private var contentMinSizeCap: CGSize = DashboardWindowFrameHelper.effectiveContentMinSize(
        visibleFrame: NSScreen.main?.visibleFrame
    )

    private var l10n: L10n { coordinator.l10n }

    private var visibleTabs: [DashboardTab] {
        coordinator.isSimpleMode ? [.mcp, .apps, .profiles, .ports] : DashboardTab.allCases
    }

    var body: some View {
        Group {
            if let vm = coordinator.dashboardViewModel {
                VStack(spacing: 0) {
                    headerBar
                    Divider()
                    statusBanners

                    if !coordinator.isConnected {
                        BackgroundHelperDisconnectedView(coordinator: coordinator)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else {
                        tabContent(vm: vm)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                }
            } else {
                Color.clear
            }
        }
        .frame(
            minWidth: contentMinSizeCap.width,
            idealWidth: DashboardWindowFrameHelper.defaultWindowSize.width,
            maxWidth: .infinity,
            minHeight: contentMinSizeCap.height,
            idealHeight: DashboardWindowFrameHelper.defaultWindowSize.height,
            maxHeight: .infinity
        )
        .background(
            WindowVisibilityObserver(
                onVisibilityChange: { visible in
                    coordinator.setDashboardVisibility(visible)
                },
                onWindowClose: {
                    coordinator.closeDashboard()
                },
                onContentMinSizeCapChange: { newCap in
                    if contentMinSizeCap != newCap {
                        contentMinSizeCap = newCap
                    }
                }
            )
        )
        .onAppear {
            coordinator.openDashboard()
        }
        .onDisappear {
            coordinator.closeDashboard()
        }
        .sheet(isPresented: $coordinator.showOnboardingSheet) {
            OnboardingSheetView(coordinator: coordinator)
        }
        .sheet(isPresented: $coordinator.showWrapAllSafeSheet) {
            WrapAllSafePreviewSheet(coordinator: coordinator)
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
        .sheet(
            item: Binding(
                get: { coordinator.dashboardViewModel?.portKillModal },
                set: { newValue in
                    if newValue == nil {
                        coordinator.dismissPortKillModal()
                    } else {
                        coordinator.dashboardViewModel?.portKillModal = newValue
                    }
                }
            )
        ) { modal in
            PortKillConfirmationSheet(coordinator: coordinator, modal: modal)
        }
        .onChange(of: coordinator.dashboardViewModel?.selectedTab) { _, newTab in
            if let newTab {
                coordinator.handleSelectedTabChange(newTab)
            }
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
                    ForEach(visibleTabs) { tab in
                        Text(l10n.tabTitle(tab, simpleMode: coordinator.isSimpleMode)).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .disabled(!coordinator.isConnected)
            }

            Spacer()

            HStack(spacing: 8) {
                Picker("", selection: $coordinator.uiExperienceMode) {
                    ForEach(UiExperienceMode.allCases) { mode in
                        Text(l10n.uiModeLabel(mode)).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
                .help(l10n.uiModePickerHelp)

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
                    coordinator.refreshCurrentTab()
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
        case .ports:
            PortsTabView(coordinator: coordinator, vm: vm)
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

// MARK: - Frozen Dev Port Kill Confirmation Sheet

private struct PortKillConfirmationSheet: View {
    @Bindable var coordinator: AppCoordinator
    let modal: PortKillModalState
    @State private var isPlanExpired: Bool = false

    private var l10n: L10n { coordinator.l10n }
    private var liveModal: PortKillModalState {
        coordinator.dashboardViewModel?.portKillModal ?? modal
    }

    var body: some View {
        let current = liveModal
        let plan = current.plan
        let isExpired = isPlanExpired || current.isExpired(at: Date())

        VStack(alignment: .leading, spacing: 12) {
            headerView(plan: plan, isExpired: isExpired)

            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    bannersView(current: current, plan: plan, isExpired: isExpired)

                    ForEach(plan.verifiedOwners) { owner in
                        ownerBreakdownCard(owner: owner, warningCode: plan.warningCode)
                    }

                    immediateKillCard(current: current, plan: plan)

                    if current.requiresTypedConfirmation
                        && !current.isHardBlocked
                        && !isExpired
                        && !current.needsRePrepareForImmediateKillChange
                        && !current.requiresReReview
                    {
                        typedConfirmationCard(current: current)
                    }
                }
                .padding(.vertical, 2)
            }
            .frame(maxHeight: 420)

            if let errorMessage = current.errorMessage {
                VStack(alignment: .leading, spacing: 4) {
                    Text(errorMessage)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                    if current.retryableErrorCode != nil {
                        Text(l10n.portKillRetrySameKeyHint)
                            .font(.caption2)
                            .foregroundStyle(.orange)
                    }
                }
            }

            footerView(current: current, plan: plan, isExpired: isExpired)
        }
        .padding(20)
        .frame(width: 560)
        .task(id: current.plan.expiresAtUnixMs) {
            guard let expiresAt = current.plan.expiresAtUnixMs else {
                isPlanExpired = false
                return
            }
            let nowMs = Int64(max(0, Date().timeIntervalSince1970 * 1000.0))
            let deltaMs = Int64(expiresAt) - nowMs
            if deltaMs <= 0 {
                isPlanExpired = true
                return
            }
            isPlanExpired = false
            let sleepNs = UInt64(deltaMs) * 1_000_000
            try? await Task.sleep(nanoseconds: sleepNs)
            if !Task.isCancelled {
                isPlanExpired = liveModal.isExpired(at: Date())
            }
        }
    }

    private func headerView(plan: KillPortPlanDto, isExpired: Bool) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: liveModal.isHardBlocked ? "lock.octagon.fill" : "exclamationmark.shield.fill")
                .foregroundStyle(liveModal.isHardBlocked || plan.protectionCompleteness == .collateralUnknown ? .red : .orange)
                .font(.title2)

            VStack(alignment: .leading, spacing: 3) {
                Text(l10n.portKillSheetTitle(port: plan.port))
                    .font(.headline)
                HStack(spacing: 8) {
                    Text(l10n.portKillRiskDigestLabel(plan.riskDigest))
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                    Text("·")
                        .foregroundStyle(.secondary)
                    Text(l10n.formatMemoryMB(plan.targetRssMb))
                        .font(.caption.monospacedDigit().weight(.semibold))
                }
            }

            Spacer()

            if let expiresAt = plan.expiresAtUnixMs {
                PortKillCountdownBadge(
                    expiresAtUnixMs: expiresAt,
                    isExpired: isExpired,
                    l10n: l10n
                )
            }
        }
    }

    @ViewBuilder
    private func bannersView(current: PortKillModalState, plan: KillPortPlanDto, isExpired: Bool) -> some View {
        if current.isHardBlocked {
            sheetBanner(
                text: l10n.portKillHardBlockedBanner,
                icon: "lock.fill",
                color: .red
            )
        }

        if isExpired {
            HStack(spacing: 8) {
                Image(systemName: "clock.badge.exclamationmark.fill")
                    .foregroundStyle(.red)
                Text(l10n.portKillPlanExpiredBanner)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button(l10n.portKillReReviewButton) {
                    coordinator.reReviewPortKillModal()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(current.isPreparing || current.isSubmitting)
            }
            .padding(10)
            .background(Color.red.opacity(0.1))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }

        if plan.subsetLeavesRemainingOwners {
            sheetBanner(
                text: l10n.portKillSubsetWarningBanner(port: plan.port),
                icon: "exclamationmark.triangle.fill",
                color: .orange
            )
        }

        if plan.protectionCompleteness == .collateralUnknown {
            sheetBanner(
                text: l10n.portKillCollateralUnknownBanner,
                icon: "exclamationmark.octagon.fill",
                color: .red
            )
        }
    }

    private func ownerBreakdownCard(owner: VerifiedPortOwnerDto, warningCode: String?) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text(owner.hostAppName ?? owner.exeBasename)
                    .font(.subheadline.weight(.semibold))
                if owner.hostAppName != nil && owner.hostAppName != owner.exeBasename {
                    Text("(\(owner.exeBasename))")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                sheetTag(l10n.portRuntimeHintLabel(owner.runtimeHint), color: .blue)
                sheetTag(l10n.portProtectionBadge(owner.protection), color: owner.protection == .unprotected ? .green : (owner.protection == .absoluteHardDeny ? .red : .orange))
                if owner.protectionCompleteness != .complete {
                    sheetTag(l10n.portProtectionCompletenessBadge(owner.protectionCompleteness), color: .red)
                }
                Spacer()
                Text("PID \(owner.pid) · \(l10n.formatMemoryMB(owner.rssMb))")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            if !owner.targetEndpoints.isEmpty {
                VStack(alignment: .leading, spacing: 3) {
                    Text(l10n.portKillTargetEndpointsLabel)
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                    HStack(spacing: 6) {
                        ForEach(owner.targetEndpoints) { endpoint in
                            Text("\(endpoint.bindAddr) (\(endpoint.family.rawValue.uppercased()) · \(l10n.portExposureBadge(endpoint.exposure)))")
                                .font(.caption2.monospaced())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.secondary.opacity(0.12))
                                .clipShape(Capsule())
                        }
                    }
                }
            }

            if let consequence = l10n.portKillConsequenceNotice(for: owner, warningCode: warningCode) {
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "info.circle.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                    Text(consequence)
                        .font(.caption)
                        .foregroundStyle(.primary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.1))
                .clipShape(RoundedRectangle(cornerRadius: 6))
            }

            if owner.collateralPortsCount > 0 || !owner.otherListeningPorts.isEmpty || !owner.protectedCollateralPorts.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text(l10n.portKillCollateralHeader(totalCount: owner.collateralPortsCount))
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)

                    if !owner.protectedCollateralPorts.isEmpty {
                        Text(l10n.portKillProtectedCollateralAlert(owner.protectedCollateralPorts))
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.red)
                    }

                    if !owner.otherListeningPorts.isEmpty {
                        let protectedSet = Set(owner.protectedCollateralPorts)
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 72), spacing: 4)], alignment: .leading, spacing: 4) {
                            ForEach(owner.otherListeningPorts, id: \.self) { collateralPort in
                                let isProtectedCollateral = protectedSet.contains(collateralPort)
                                Text(":\(collateralPort)")
                                    .font(.caption2.monospaced().weight(isProtectedCollateral ? .bold : .regular))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background((isProtectedCollateral ? Color.red : Color.secondary).opacity(isProtectedCollateral ? 0.18 : 0.12))
                                    .foregroundStyle(isProtectedCollateral ? .red : .primary)
                                    .clipShape(Capsule())
                            }
                        }
                    }

                    if owner.otherListeningPortsTruncated || owner.collateralPortsCount > owner.otherListeningPorts.count {
                        Text(l10n.portKillTruncationNotice(shown: owner.otherListeningPorts.count, total: owner.collateralPortsCount))
                            .font(.caption2)
                            .foregroundStyle(.orange)
                    }
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(Color.secondary.opacity(0.2), lineWidth: 1)
        )
    }

    private func immediateKillCard(current: PortKillModalState, plan: KillPortPlanDto) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Toggle(
                l10n.portKillImmediateToggle,
                isOn: Binding(
                    get: { coordinator.dashboardViewModel?.portKillModal?.immediateKill ?? current.immediateKill },
                    set: { coordinator.dashboardViewModel?.portKillModal?.immediateKill = $0 }
                )
            )
            .font(.caption.weight(.medium))
            .disabled(current.isPreparing || current.isSubmitting)

            if current.immediateKill || plan.immediateKill {
                sheetBanner(
                    text: l10n.portKillImmediateWarning,
                    icon: "bolt.trianglebadge.exclamationmark.fill",
                    color: .red
                )
            }

            if current.needsRePrepareForImmediateKillChange {
                HStack(spacing: 8) {
                    Text(l10n.portKillImmediateChangedNotice)
                        .font(.caption2)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button(l10n.portKillRePrepareButton) {
                        coordinator.rePreparePortKillModalForImmediateKillChange()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .controlSize(.small)
                    .disabled(current.isPreparing || current.isSubmitting)
                }
            }
        }
        .padding(10)
        .background(Color.secondary.opacity(0.06))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private func typedConfirmationCard(current: PortKillModalState) -> some View {
        GroupBox(l10n.killProtectedGroupTitle) {
            VStack(alignment: .leading, spacing: 6) {
                Text(l10n.killTypePhrasePrompt(l10n.killConfirmPhrase))
                    .font(.caption)
                TextField(
                    l10n.killConfirmPhrase,
                    text: Binding(
                        get: { coordinator.dashboardViewModel?.portKillModal?.typedConfirmation ?? current.typedConfirmation },
                        set: { coordinator.dashboardViewModel?.portKillModal?.typedConfirmation = $0 }
                    )
                )
                .textFieldStyle(.roundedBorder)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(4)
        }
    }

    private func footerView(
        current: PortKillModalState,
        plan: KillPortPlanDto,
        isExpired: Bool
    ) -> some View {
        HStack {
            Button(l10n.cancel) {
                coordinator.dismissPortKillModal()
            }
            .keyboardShortcut(.cancelAction)

            Spacer()

            if current.isPreparing || current.isSubmitting {
                ProgressView()
                    .controlSize(.small)
            }

            if isExpired || current.requiresReReview {
                Button(l10n.portKillReReviewButton) {
                    coordinator.reReviewPortKillModal()
                }
                .buttonStyle(.bordered)
                .disabled(current.isPreparing || current.isSubmitting)
            } else if current.needsRePrepareForImmediateKillChange {
                Button(l10n.portKillRePrepareButton) {
                    coordinator.rePreparePortKillModalForImmediateKillChange()
                }
                .buttonStyle(.bordered)
                .disabled(current.isPreparing || current.isSubmitting)
            }

            let confirmTitle = l10n.portKillConfirmButton(count: plan.verifiedOwners.count, port: plan.port)
            Button(confirmTitle, role: .destructive) {
                coordinator.executePortKill()
            }
            .buttonStyle(.borderedProminent)
            .tint(.red)
            .disabled(isExpired || !current.canConfirm(at: Date(), expectedPhrase: l10n.killConfirmPhrase))
            .accessibilityLabel(l10n.a11yPortKillConfirmButton(count: plan.verifiedOwners.count, port: plan.port))
        }
    }

    private func sheetBanner(text: String, icon: String, color: Color) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: icon)
                .foregroundStyle(color)
            Text(text)
                .font(.caption)
                .foregroundStyle(color)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
        }
        .padding(8)
        .background(color.opacity(0.1))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private func sheetTag(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }
}

/// Scopes the 1Hz `TimelineView` strictly to the expiration countdown pill so the surrounding
/// `PortKillConfirmationSheet` (ScrollView, owner cards, collateral grid, TextField) never re-renders at 1Hz.
private struct PortKillCountdownBadge: View {
    let expiresAtUnixMs: UInt64
    let isExpired: Bool
    let l10n: L10n

    var body: some View {
        if isExpired {
            badgeLabel(text: l10n.portKillReReviewButton, expired: true)
        } else {
            TimelineView(.periodic(from: .now, by: 1.0)) { context in
                let nowMs = Int64(max(0, context.date.timeIntervalSince1970 * 1000.0))
                let deltaMs = Int64(expiresAtUnixMs) - nowMs
                let expired = deltaMs <= 0
                let remainingSecs = expired ? 0 : Int((deltaMs + 999) / 1000)
                badgeLabel(
                    text: expired ? l10n.portKillReReviewButton : l10n.portKillPlanExpiresIn(remainingSecs),
                    expired: expired
                )
            }
        }
    }

    private func badgeLabel(text: String, expired: Bool) -> some View {
        Text(text)
            .font(.caption2.monospacedDigit().weight(.semibold))
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background((expired ? Color.red : Color.secondary).opacity(0.15))
            .foregroundStyle(expired ? .red : .secondary)
            .clipShape(Capsule())
    }
}
