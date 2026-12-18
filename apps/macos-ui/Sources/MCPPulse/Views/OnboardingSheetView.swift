import AppKit
import SwiftUI

struct OnboardingSheetView: View {
    @Bindable var coordinator: AppCoordinator
    @State private var currentStep: Int = 1
    @State private var isApplyingRecommended = false
    @State private var recommendedApplied = false
    @State private var wrapPreviewResult: WrapAllSafeResult?
    @State private var wrapExecutedResult: WrapAllSafeResult?
    @State private var isWrappingSafe = false

    private var l10n: L10n { coordinator.l10n }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            header

            Divider()

            stepContent
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)

            Divider()

            footer
        }
        .padding(20)
        .frame(width: 560, height: 430)
    }

    private var header: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(l10n.onboardingHeaderTitle)
                    .font(.title3.weight(.bold))
                Text(l10n.onboardingStepIndicator(currentStep, total: 3))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Picker("", selection: $coordinator.language) {
                ForEach(AppLanguage.allCases) { lang in
                    Text(lang.shortLabel).tag(lang)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()

            Button(l10n.onboardingSkip) {
                coordinator.completeOnboarding()
            }
            .buttonStyle(.borderless)
            .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var stepContent: some View {
        switch currentStep {
        case 1:
            step1View
        case 2:
            step2View
        default:
            step3View
        }
    }

    private var step1View: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Label(l10n.onboardingStep1Title, systemImage: "cpu.fill")
                    .font(.headline)

                Text(l10n.onboardingStep1Body)
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                let ready = coordinator.isConnected && coordinator.handshakeError == nil
                HStack(spacing: 10) {
                    Circle()
                        .fill(ready ? Color.green : Color.orange)
                        .frame(width: 10, height: 10)
                    Text(
                        ready
                            ? l10n.onboardingHelperRunningBadge
                            : l10n.onboardingHelperOfflineBadge
                    )
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(ready ? .green : .orange)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background((ready ? Color.green : Color.orange).opacity(0.1))
                .clipShape(RoundedRectangle(cornerRadius: 8))

                if let handshakeErr = coordinator.handshakeError {
                    Text(handshakeErr)
                        .font(.caption)
                        .foregroundStyle(.red)
                }

                if let startupErr = coordinator.daemonStartupError, !ready {
                    VStack(alignment: .leading, spacing: 6) {
                        Label(l10n.quarantineTitle, systemImage: "exclamationmark.shield.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.red)
                        Text("[\(startupErr.code)] \(startupErr.message)")
                            .font(.caption)
                        Button(l10n.kickstartDaemonButton) {
                            coordinator.kickstartDaemon()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.red.opacity(0.1))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                }

                if !ready {
                    Button {
                        coordinator.installOrStartHelpers()
                    } label: {
                        Label(l10n.installStartHelperCTA, systemImage: "wrench.and.screwdriver.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(
                        coordinator.helperInstallState == .installing
                            || coordinator.helperInstallState == .uninstalling
                    )
                }

                HelperInstallFeedbackCard(coordinator: coordinator)
            }
        }
    }

    private var step2View: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(l10n.onboardingStep2Title, systemImage: "slider.horizontal.3")
                .font(.headline)

            Text(l10n.onboardingStep2Body)
                .font(.body)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 12) {
                Button {
                    isApplyingRecommended = true
                    recommendedApplied = false
                    Task { @MainActor in
                        let ok = await coordinator.applyRecommendedSettingsFromOnboarding()
                        isApplyingRecommended = false
                        recommendedApplied = ok
                    }
                } label: {
                    Label(l10n.onboardingApplyRecommendedCTA, systemImage: "checkmark.seal.fill")
                }
                .buttonStyle(.borderedProminent)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction || isApplyingRecommended)

                Button(l10n.onboardingCustomizeSettingsCTA) {
                    coordinator.completeOnboarding()
                    coordinator.dashboardViewModel?.selectedTab = .profiles
                }
                .buttonStyle(.bordered)

                if isApplyingRecommended {
                    ProgressView()
                        .controlSize(.small)
                }
            }

            if recommendedApplied {
                Label(l10n.onboardingRecommendedAppliedNote, systemImage: "checkmark.circle.fill")
                    .font(.callout.weight(.medium))
                    .foregroundStyle(.green)
            }
            if let err = coordinator.lastErrorMessage {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        }
    }

    private var step3View: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Label(l10n.onboardingStep3Title, systemImage: "moon.zzz.fill")
                    .font(.headline)

                Text(l10n.onboardingStep3Subtitle)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(spacing: 10) {
                    Button {
                        isWrappingSafe = true
                        coordinator.lastErrorMessage = nil
                        Task { @MainActor in
                            defer { isWrappingSafe = false }
                            do {
                                wrapExecutedResult = try await coordinator.executeWrapAllSafe()
                            } catch {
                                coordinator.lastErrorMessage = l10n.friendlyError(error)
                            }
                        }
                    } label: {
                        Label(l10n.onboardingWrapAllNowButton, systemImage: "bolt.shield.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction || isWrappingSafe)

                    if isWrappingSafe {
                        ProgressView()
                            .controlSize(.small)
                    }
                }

                if let execRes = wrapExecutedResult {
                    if !execRes.failed.isEmpty {
                        Label(
                            l10n.wrapAllSafePartialFailureSummary(
                                wrapped: execRes.wrapped.count,
                                failed: execRes.failed.count
                            ),
                            systemImage: "exclamationmark.triangle.fill"
                        )
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.orange)
                    } else {
                        Label(
                            l10n.wrapAllSafeSuccessSummary(
                                wrapped: execRes.wrapped.count,
                                skipped: execRes.skipped.count
                            ),
                            systemImage: "checkmark.circle.fill"
                        )
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.green)
                    }
                } else if let preview = wrapPreviewResult {
                    Text(l10n.wrapAllSafePreviewReady(count: preview.candidates.count))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                if let err = coordinator.lastErrorMessage {
                    HStack(alignment: .top, spacing: 6) {
                        Text(err)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 4)
                        Button {
                            coordinator.lastErrorMessage = nil
                        } label: {
                            Image(systemName: "xmark")
                                .font(.caption2)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.red.opacity(0.1))
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                }

                if let policies = coordinator.snapshot?.autoWrap?.clients, !policies.isEmpty {
                    GroupBox(l10n.autoWrapSectionTitle) {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(policies) { policy in
                                Toggle(
                                    l10n.clientDisplayName(policy.client),
                                    isOn: Binding(
                                        get: { policy.enabled },
                                        set: { newValue in
                                            coordinator.updateAutoWrapPolicy(client: policy.client, enabled: newValue)
                                        }
                                    )
                                )
                                .font(.caption)
                                .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(4)
                    }
                }

                let reviewItems = coordinator.snapshot?.reviewQueue ?? []
                if !reviewItems.isEmpty {
                    GroupBox(l10n.reviewQueueSectionTitle) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(l10n.reviewQueueSummary(reviewItems.count))
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.orange)
                            ForEach(reviewItems.prefix(4)) { item in
                                Text("• \(l10n.clientDisplayName(item.client)) / \(item.serverName)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(4)
                    }
                }
            }
        }
        .task(id: currentStep) {
            if currentStep == 3, coordinator.isConnected, wrapPreviewResult == nil {
                do {
                    wrapPreviewResult = try await coordinator.previewWrapAllSafe()
                } catch {
                    coordinator.lastErrorMessage = l10n.friendlyError(error)
                }
            }
        }
    }

    private var footer: some View {
        HStack {
            HStack(spacing: 6) {
                ForEach(1...3, id: \.self) { step in
                    Circle()
                        .fill(step == currentStep ? Color.accentColor : Color.secondary.opacity(0.3))
                        .frame(width: 8, height: 8)
                }
            }

            Spacer()

            if currentStep > 1 {
                Button(l10n.onboardingBack) {
                    currentStep -= 1
                }
                .buttonStyle(.bordered)
            }

            if currentStep < 3 {
                Button(l10n.onboardingNext) {
                    currentStep += 1
                }
                .buttonStyle(.borderedProminent)
                .disabled(currentStep == 1 && (!coordinator.isConnected || coordinator.handshakeError != nil))
            } else {
                Button(l10n.onboardingStep3SkipButton) {
                    coordinator.completeOnboarding()
                }
                .buttonStyle(.bordered)

                Button(l10n.onboardingStep3DoneButton) {
                    coordinator.completeOnboarding()
                }
                .buttonStyle(.borderedProminent)
            }
        }
    }
}
