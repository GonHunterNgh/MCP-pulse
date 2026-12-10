import AppKit
import SwiftUI

struct OnboardingSheetView: View {
    @Bindable var coordinator: AppCoordinator
    @State private var currentStep: Int = 1
    @State private var recommendedApplied = false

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

                HStack(spacing: 10) {
                    Circle()
                        .fill(coordinator.isConnected ? Color.green : Color.orange)
                        .frame(width: 10, height: 10)
                    Text(
                        coordinator.isConnected
                            ? l10n.onboardingHelperRunningBadge
                            : l10n.onboardingHelperOfflineBadge
                    )
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(coordinator.isConnected ? .green : .orange)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background((coordinator.isConnected ? Color.green : Color.orange).opacity(0.1))
                .clipShape(RoundedRectangle(cornerRadius: 8))

                if !coordinator.isConnected {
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
                    coordinator.applyRecommendedSettingsFromOnboarding()
                    recommendedApplied = true
                } label: {
                    Label(l10n.onboardingApplyRecommendedCTA, systemImage: "checkmark.seal.fill")
                }
                .buttonStyle(.borderedProminent)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction)

                Button(l10n.onboardingCustomizeSettingsCTA) {
                    coordinator.completeOnboarding()
                    coordinator.dashboardViewModel?.selectedTab = .profiles
                }
                .buttonStyle(.bordered)
            }

            if recommendedApplied {
                Label(l10n.onboardingRecommendedAppliedNote, systemImage: "checkmark.circle.fill")
                    .font(.callout.weight(.medium))
                    .foregroundStyle(.green)
            }
        }
    }

    private var step3View: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(l10n.onboardingStep3Title, systemImage: "moon.zzz.fill")
                .font(.headline)

            Text(l10n.onboardingStep3Body)
                .font(.body)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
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
            } else {
                Button(l10n.onboardingDone) {
                    coordinator.completeOnboarding()
                }
                .buttonStyle(.borderedProminent)
            }
        }
    }
}
