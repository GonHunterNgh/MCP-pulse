import SwiftUI

public enum ProfileDisplayHelper: Sendable {
    public static func splitProfiles(_ profiles: [ProfileDto]) -> (builtins: [ProfileDto], userSnapshots: [ProfileDto]) {
        let builtins = profiles.filter { $0.builtin && !$0.isUserSnapshot }
        let userSnapshots = profiles.filter { $0.isUserSnapshot || !$0.builtin }
        return (builtins: builtins, userSnapshots: userSnapshots)
    }

    public static func canDelete(_ profile: ProfileDto) -> Bool {
        !profile.builtin
    }
}

struct ProfilesAutoTabView: View {
    @Bindable var coordinator: AppCoordinator

    @State private var newProtectedApp: String = ""
    @State private var openCodeDisclosureExpanded = false
    @State private var showKillSwitchConfirm = false
    @State private var showUninstallConfirm = false
    @State private var showSaveProfileSheet = false
    @State private var profilePendingDelete: ProfileDto? = nil

    private var l10n: L10n { coordinator.l10n }

    private var diffItems: [SettingDiffItem] {
        coordinator.settingsEditor.draft.diffItems(from: coordinator.settingsEditor.committed, l10n: l10n)
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if coordinator.isSimpleMode {
                        masterAutopilotCard
                        instantPreferencesCard
                        simpleProtectedAppsSection
                        backgroundHelperSection
                    } else {
                        sectionHeader(
                            title: l10n.settingsInstantSectionHeader,
                            badge: l10n.settingsInstantSectionBadge,
                            subtitle: l10n.settingsInstantSectionSubtitle,
                            icon: "bolt.circle.fill",
                            color: .teal
                        )

                        recommendedSetupCard
                        if coordinator.settingsEditor.showRecommendedSavedNotice {
                            recommendedNoticeCard(
                                text: l10n.useRecommendedSavedNotice,
                                icon: "checkmark.circle.fill",
                                color: .green
                            )
                        } else if coordinator.settingsEditor.showAlreadyRecommendedNotice {
                            recommendedNoticeCard(
                                text: l10n.settingsAlreadyRecommendedNote,
                                icon: "checkmark.circle.fill",
                                color: .green
                            )
                        }
                        instantPreferencesCard
                        profilesSection
                        autoWrapQuickControlsSection
                        pathSnapshotSection
                        backgroundHelperSection

                        Divider()
                            .padding(.vertical, 4)

                        sectionHeader(
                            title: l10n.settingsDraftSectionHeader,
                            badge: l10n.settingsDraftSectionBadge,
                            subtitle: l10n.settingsDraftSectionSubtitle,
                            icon: "doc.badge.gearshape.fill",
                            color: coordinator.settingsEditor.isDirty ? .orange : .accentColor
                        )

                        if coordinator.settingsEditor.isDirty || coordinator.settingsEditor.showRecommendedBanner {
                            pendingDiffCard
                        }
                        autoWrapDraftPoliciesSection
                        startOnDemandSection
                        cleanupSection
                        protectedAppsSection
                        openCodeAutoSleepSection
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 16)
                .padding(.bottom, 28)
            }

            if !coordinator.isSimpleMode {
                Divider()
                stickyBottomBar
            }
        }
        .onChange(of: coordinator.dashboardViewModel?.saveSettingsNonce) { _, newValue in
            guard let newValue, newValue > 0 else { return }
            triggerSaveWithKillSwitchCheck()
        }
        .confirmationDialog(
            l10n.settingsKillSwitchDialogTitle,
            isPresented: $showKillSwitchConfirm,
            titleVisibility: .visible
        ) {
            Button(l10n.settingsKillSwitchDialogConfirm, role: .destructive) {
                commitSaveDraft()
            }
            Button(l10n.cancel, role: .cancel) {}
        } message: {
            Text(l10n.settingsKillSwitchDialogMessage)
        }
        .confirmationDialog(
            l10n.settingsUninstallDialogTitle,
            isPresented: $showUninstallConfirm,
            titleVisibility: .visible
        ) {
            Button(l10n.settingsUninstallConfirmButton, role: .destructive) {
                coordinator.uninstallHelpers()
            }
            Button(l10n.cancel, role: .cancel) {}
        } message: {
            Text(l10n.settingsUninstallDialogMessage(wrappedCount: coordinator.wrappedServerCount))
        }
        .confirmationDialog(
            profilePendingDelete.map { l10n.settingsDeleteProfileConfirmTitle(name: $0.name) } ?? "",
            isPresented: Binding(
                get: { profilePendingDelete != nil },
                set: { if !$0 { profilePendingDelete = nil } }
            ),
            titleVisibility: .visible,
            presenting: profilePendingDelete
        ) { profile in
            Button(l10n.settingsDeleteProfileButton, role: .destructive) {
                let targetName = profile.name
                profilePendingDelete = nil
                coordinator.deleteProfile(name: targetName)
            }
            Button(l10n.cancel, role: .cancel) {
                profilePendingDelete = nil
            }
        } message: { profile in
            Text(l10n.settingsDeleteProfileConfirmMessage(name: profile.name))
        }
        .sheet(isPresented: $showSaveProfileSheet) {
            SaveProfileSheet(coordinator: coordinator)
        }
    }

    private func sectionHeader(
        title: String,
        badge: String,
        subtitle: String,
        icon: String,
        color: Color
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Label(title, systemImage: icon)
                    .font(.title3.weight(.bold))
                    .foregroundStyle(color)
                Text(badge)
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(color.opacity(0.15))
                    .foregroundStyle(color)
                    .clipShape(Capsule())
                Spacer()
            }
            Text(subtitle)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var masterAutopilotCard: some View {
        let currentIdle = coordinator.snapshot.map { Int($0.lazyIdleMinutes) } ?? coordinator.settingsEditor.committed.lazyIdleMinutes
        let presets = [5, 10, 20]
        let isAutopilotOn = coordinator.isAutopilotEnabled
        let needsAction = coordinator.estimatedCleanableMb > 0 || coordinator.wrapEligibleUnwrappedCount > 0

        return GroupBox {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .center, spacing: 14) {
                    Image(systemName: isAutopilotOn ? "moon.stars.fill" : "sparkles")
                        .font(.title)
                        .foregroundStyle(isAutopilotOn ? .teal : .secondary)

                    VStack(alignment: .leading, spacing: 3) {
                        Text(l10n.autopilotCardTitle)
                            .font(.title3.weight(.bold))
                        Text(l10n.autopilotToggleSubtitle)
                            .font(.caption)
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
                    .controlSize(.large)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }

                Divider()

                VStack(alignment: .leading, spacing: 8) {
                    Label(l10n.autopilotBulletSleep, systemImage: "moon.zzz.fill")
                        .font(.callout)
                        .foregroundStyle(.primary)
                    Label(l10n.autopilotBulletClean, systemImage: "wand.and.stars")
                        .font(.callout)
                        .foregroundStyle(.primary)
                    Label(l10n.autopilotBulletProtect, systemImage: "checkmark.shield.fill")
                        .font(.callout)
                        .foregroundStyle(.primary)
                }

                Divider()

                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text(l10n.autopilotPresetLabel)
                            .font(.subheadline.weight(.semibold))
                        Spacer()
                        Text(l10n.autopilotPresetHelp)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }

                    HStack(spacing: 8) {
                        ForEach(presets, id: \.self) { minutes in
                            let selected = isAutopilotOn && currentIdle == minutes
                            Button {
                                coordinator.setAutopilotIdlePreset(minutes: minutes)
                            } label: {
                                Text(l10n.autopilotPresetOption(minutes: minutes))
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                            .tint(selected ? .teal : .secondary)
                            .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                        }
                    }
                }

                HStack {
                    Spacer()
                    Button {
                        coordinator.optimizeEverythingNow()
                    } label: {
                        Label(l10n.autopilotOptimizeNowButton, systemImage: "bolt.fill")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .tint(needsAction ? .orange : .teal)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }
            }
            .padding(10)
        }
    }

    private var instantPreferencesCard: some View {
        GroupBox(l10n.settingsSimplePreferencesTitle) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(l10n.settingsUiModeTitle)
                            .font(.subheadline.weight(.medium))
                        Text(l10n.settingsUiModeSubtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                    Picker("", selection: $coordinator.uiExperienceMode) {
                        ForEach(UiExperienceMode.allCases) { mode in
                            Text(l10n.uiModeLabel(mode)).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .fixedSize()
                    .help(l10n.uiModePickerHelp)
                }

                Divider()

                HStack(alignment: .center, spacing: 12) {
                    Text(l10n.settingsLanguageLabel)
                        .font(.subheadline.weight(.medium))
                    Spacer()
                    Picker("", selection: $coordinator.language) {
                        ForEach(AppLanguage.allCases) { lang in
                            Text(lang.displayName).tag(lang)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .fixedSize()
                }

                Divider()

                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(l10n.settingsMenuBarStyleTitle)
                            .font(.subheadline.weight(.medium))
                        Text(l10n.settingsMenuBarStyleSubtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)

                        HStack(spacing: 6) {
                            Text(l10n.settingsMenuBarPreviewLabel)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            HStack(spacing: 4) {
                                Image(systemName: coordinator.menuBarIconName)
                                    .font(.caption)
                                if !coordinator.menuBarTitle.isEmpty {
                                    Text(coordinator.menuBarTitle)
                                        .font(.caption.monospacedDigit())
                                }
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Color.secondary.opacity(0.12))
                            .clipShape(RoundedRectangle(cornerRadius: 5))
                        }
                    }

                    Spacer()

                    Picker("", selection: $coordinator.menuBarDisplayStyle) {
                        ForEach(MenuBarDisplayStyle.allCases) { style in
                            Text(l10n.menuBarStyleLabel(style)).tag(style)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .fixedSize()
                }
            }
            .padding(8)
        }
    }

    private var simpleProtectedAppsSection: some View {
        let apps = coordinator.snapshot?.autoReapSettings.protectedApps ?? coordinator.settingsEditor.committed.protectedApps
        return GroupBox(l10n.settingsProtectedAppsTitle) {
            VStack(alignment: .leading, spacing: 10) {
                Text(l10n.settingsSimpleProtectedSubtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)

                HStack {
                    TextField(l10n.settingsProtectedAppsPlaceholder, text: $newProtectedApp)
                        .textFieldStyle(.roundedBorder)

                    Button(l10n.settingsAddButton) {
                        let trimmed = newProtectedApp.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !trimmed.isEmpty, !apps.contains(trimmed) else { return }
                        coordinator.toggleProtectApp(trimmed)
                        newProtectedApp = ""
                    }
                    .buttonStyle(.bordered)
                    .disabled(
                        !coordinator.isConnected
                            || coordinator.isBusyAction
                            || coordinator.isUpdatingProtectedApps
                            || newProtectedApp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    )
                }

                if apps.isEmpty {
                    Text(l10n.settingsProtectedEmpty)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(apps, id: \.self) { item in
                        HStack {
                            Image(systemName: "lock.fill")
                                .foregroundStyle(.purple)
                                .font(.caption)
                            Text(item)
                                .font(.callout)
                            Spacer()
                            Button {
                                coordinator.toggleProtectApp(item)
                            } label: {
                                Image(systemName: "trash")
                                    .foregroundStyle(.red)
                            }
                            .buttonStyle(.plain)
                            .disabled(
                                !coordinator.isConnected
                                    || coordinator.isBusyAction
                                    || coordinator.isUpdatingProtectedApps
                            )
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
            .padding(8)
        }
    }

    private var recommendedSetupCard: some View {
        GroupBox {
            HStack(alignment: .center, spacing: 14) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(l10n.settingsUseRecommendedButton)
                        .font(.headline)
                    Text(l10n.settingsRecommendedSubtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer()

                Button {
                    coordinator.saveRecommendedSettingsNow()
                } label: {
                    Label(l10n.settingsUseRecommendedButton, systemImage: "sparkles")
                }
                .buttonStyle(.borderedProminent)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction)
            }
            .padding(6)
        }
    }

    private func recommendedNoticeCard(text: String, icon: String, color: Color) -> some View {
        GroupBox {
            HStack(spacing: 8) {
                Label(text, systemImage: icon)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(color)
                Spacer()
                Button {
                    coordinator.settingsEditor.dismissRecommendedNotices()
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption)
                }
                .buttonStyle(.plain)
            }
            .padding(6)
        }
    }

    private var pendingDiffCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label(l10n.settingsDiffCardTitle, systemImage: "arrow.left.arrow.right.circle.fill")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(diffItems.isEmpty ? .green : .accentColor)
                    Spacer()
                    if diffItems.isEmpty {
                        Button {
                            coordinator.settingsEditor.dismissRecommendedNotices()
                        } label: {
                            Image(systemName: "xmark")
                                .font(.caption)
                        }
                        .buttonStyle(.plain)
                    }
                }

                if diffItems.isEmpty {
                    Text(l10n.settingsAlreadyRecommendedNote)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(diffItems) { item in
                        HStack(spacing: 8) {
                            Text(item.label)
                                .font(.caption.weight(.medium))
                            Spacer()
                            Text(item.oldValue)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                            Image(systemName: "arrow.right")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Text(item.newValue)
                                .font(.caption.monospacedDigit().weight(.semibold))
                                .foregroundStyle(Color.accentColor)
                        }
                    }
                }
            }
            .padding(6)
        }
    }

    private var profilesSection: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text(l10n.settingsProfilesSectionTitle)
                        .font(.headline)
                    Spacer()
                    Button {
                        showSaveProfileSheet = true
                    } label: {
                        Label(l10n.settingsSaveCurrentProfileButton, systemImage: "square.and.arrow.down")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }

                if let applyResult = coordinator.lastApplyProfileResult {
                    profileApplyFeedbackBanner(applyResult)
                }

                let split = ProfileDisplayHelper.splitProfiles(coordinator.snapshot?.profiles ?? [])
                if split.builtins.isEmpty && split.userSnapshots.isEmpty {
                    Text(l10n.settingsNoProfiles)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 4)
                } else {
                    if !split.builtins.isEmpty {
                        Text(l10n.settingsBuiltinProfilesTitle)
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.secondary)

                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 12)], spacing: 12) {
                            ForEach(split.builtins) { profile in
                                profileCard(profile)
                            }
                        }
                    }

                    Divider()

                    HStack {
                        Text(l10n.settingsUserSnapshotsTitle)
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.secondary)
                        Spacer()
                    }

                    if split.userSnapshots.isEmpty {
                        Text(l10n.settingsNoUserSnapshots)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 12)], spacing: 12) {
                            ForEach(split.userSnapshots) { profile in
                                profileCard(profile)
                            }
                        }
                    }
                }
            }
            .padding(6)
        }
    }

    private func profileCard(_ profile: ProfileDto) -> some View {
        let matchBadge = l10n.profileMatchBadge(profile.matchState, active: profile.active)
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(l10n.profileDisplayName(profile))
                    .font(.headline)
                Spacer()
                Text(matchBadge.label)
                    .font(.caption2.weight(.semibold))
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background((matchBadge.isMatched ? Color.green : Color.orange).opacity(0.16))
                    .foregroundStyle(matchBadge.isMatched ? .green : .orange)
                    .clipShape(Capsule())
            }

            let desc = l10n.profileDescription(profile)
            if !desc.isEmpty {
                Text(desc)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 8) {
                if profile.isUserSnapshot || profile.entryCount > 0 {
                    Text(l10n.settingsProfileEntryCount(profile.entryCount))
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                } else {
                    Text(
                        l10n.settingsProfileCounts(
                            enabled: profile.enabledServers.count,
                            disabled: profile.disabledServers.count
                        )
                    )
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                }

                if let created = profile.createdAtUnix {
                    Text("· \(l10n.formatUnixDate(created))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            HStack(spacing: 8) {
                Button(matchBadge.isMatched ? l10n.settingsProfileActiveBadge : l10n.settingsProfileApply) {
                    coordinator.applyProfile(name: profile.name)
                }
                .buttonStyle(.borderedProminent)
                .disabled(!coordinator.isConnected || matchBadge.isMatched || coordinator.isBusyAction)

                if ProfileDisplayHelper.canDelete(profile) {
                    Spacer()
                    Button(role: .destructive) {
                        profilePendingDelete = profile
                    } label: {
                        Label(l10n.settingsDeleteProfileButton, systemImage: "trash")
                    }
                    .buttonStyle(.bordered)
                    .tint(.red)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    @ViewBuilder
    private var autoWrapQuickControlsSection: some View {
        let summary = coordinator.snapshot?.autoWrap
        let trippedClients = (summary?.clients ?? []).filter(\.isCircuitBreakerTripped)
        let decisions = summary?.rejectedDecisions ?? []
        GroupBox(l10n.settingsAutoWrapQuickTitle) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top, spacing: 10) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(l10n.autoWrapSectionDescription)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        if let pausedUntil = summary?.globalPausedUntilWallUnix, summary?.isPaused == true {
                            Text(l10n.autoWrapPausedUntilLabel(pausedUntil))
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.orange)
                        }
                    }

                    Spacer()

                    let isPaused = summary?.isPaused ?? false
                    Button(isPaused ? l10n.autoWrapResumeButton : l10n.autoWrapPause24hButton) {
                        coordinator.pauseAutoWrap24h(resume: isPaused)
                    }
                    .buttonStyle(.bordered)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }

                if !trippedClients.isEmpty {
                    Divider()
                    ForEach(trippedClients) { policy in
                        HStack(spacing: 10) {
                            Text(l10n.clientDisplayName(policy.client))
                                .font(.caption.weight(.semibold))
                            Text(l10n.autoWrapCircuitBreakerBadge)
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.orange.opacity(0.16))
                                .foregroundStyle(.orange)
                                .clipShape(Capsule())
                                .help(policy.circuitBrokenReason ?? "")
                            Spacer()
                            Button(l10n.autoWrapResetBreakerButton) {
                                coordinator.resetAutoWrapCircuitBreaker(client: policy.client)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                        }
                    }
                }

                if !decisions.isEmpty {
                    Divider()
                    Text(l10n.autoWrapOptOutSectionTitle)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.secondary)
                    ForEach(decisions) { item in
                        HStack(spacing: 8) {
                            Text("\(l10n.clientDisplayName(item.client)) · \(item.serverName)")
                                .font(.caption.monospaced())
                            Spacer()
                            Button(l10n.autoWrapUndoOptOutButton) {
                                coordinator.clearAutoWrapOptOut(
                                    client: item.client,
                                    instanceKey: item.instanceKey
                                )
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                        }
                    }
                }
            }
            .padding(8)
        }
    }

    @ViewBuilder
    private var autoWrapDraftPoliciesSection: some View {
        if let clients = coordinator.snapshot?.autoWrap?.clients, !clients.isEmpty {
            GroupBox(l10n.settingsAutoWrapDraftTitle) {
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(clients) { policy in
                        HStack(spacing: 10) {
                            Toggle(
                                l10n.clientDisplayName(policy.client),
                                isOn: Binding(
                                    get: {
                                        coordinator.settingsEditor.draft.autoWrapPolicies[policy.client] ?? policy.enabled
                                    },
                                    set: { newValue in
                                        coordinator.settingsEditor.draft.autoWrapPolicies[policy.client] = newValue
                                    }
                                )
                            )
                            Spacer()
                            if policy.isCircuitBreakerTripped {
                                Text(l10n.autoWrapCircuitBreakerBadge)
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.orange.opacity(0.16))
                                    .foregroundStyle(.orange)
                                    .clipShape(Capsule())
                                    .help(policy.circuitBrokenReason ?? "")
                            }
                        }
                    }
                }
                .padding(8)
            }
        }
    }

    @ViewBuilder
    private func profileApplyFeedbackBanner(_ result: ApplyProfileResult) -> some View {
        let isMemorySaverNoOp = result.profile == "memory_saver"
            && result.appliedCount == 0
            && result.skippedMissing.isEmpty
        let hasWarnings = !result.skippedMissing.isEmpty || !result.warnings.isEmpty
        let tintColor: Color = hasWarnings ? .orange : (isMemorySaverNoOp ? .secondary : .green)

        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: hasWarnings ? "exclamationmark.triangle.fill" : "info.circle.fill")
                    .foregroundStyle(tintColor)

                if isMemorySaverNoOp {
                    Text(l10n.profileMemorySaverNoChanges)
                        .font(.caption.weight(.semibold))
                } else if !result.skippedMissing.isEmpty {
                    Text(
                        l10n.profileRestoreMissingWarning(
                            profile: result.profile,
                            applied: result.appliedCount,
                            missingCount: result.skippedMissing.count
                        )
                    )
                    .font(.caption.weight(.semibold))
                } else {
                    Text(
                        l10n.profileRestoreAppliedSummary(
                            profile: result.profile,
                            count: result.appliedCount
                        )
                    )
                    .font(.caption.weight(.semibold))
                }

                Spacer()

                Button {
                    coordinator.lastApplyProfileResult = nil
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption2)
                }
                .buttonStyle(.plain)
            }

            if !result.skippedMissing.isEmpty {
                Text(l10n.profileRestoreMissingListTitle)
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(.secondary)
                ForEach(Array(result.skippedMissing.enumerated()), id: \.offset) { _, pair in
                    let client = pair.first ?? ""
                    let server = pair.count > 1 ? pair[1] : ""
                    Text("• \(l10n.clientDisplayName(client)) / \(server)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                }
            }

            if !result.warnings.isEmpty {
                Text(l10n.profileRestoreWarningsTitle)
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(.secondary)
                ForEach(result.warnings, id: \.self) { warning in
                    Text("• \(warning)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tintColor.opacity(0.11))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private var startOnDemandSection: some View {
        GroupBox(l10n.settingsStartOnDemandTitle) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Label(
                        coordinator.settingsEditor.draft.v2KillSwitchActive
                            ? l10n.settingsKillSwitchActiveLabel
                            : (coordinator.brokerAlive
                                ? l10n.settingsStartOnDemandReadyLabel
                                : l10n.settingsStartOnDemandWaitingLabel),
                        systemImage: coordinator.settingsEditor.draft.v2KillSwitchActive
                            ? "exclamationmark.shield.fill"
                            : "moon.zzz.fill"
                    )
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(
                        coordinator.settingsEditor.draft.v2KillSwitchActive
                            ? .red
                            : (coordinator.brokerAlive ? .teal : .secondary)
                    )

                    Spacer()

                    if coordinator.settingsEditor.draft.v2KillSwitchActive {
                        Button(l10n.settingsResumeStartOnDemand) {
                            coordinator.settingsEditor.draft.v2KillSwitchActive = false
                        }
                        .buttonStyle(.bordered)
                    } else {
                        Button(l10n.settingsPauseAllDirect, role: .destructive) {
                            coordinator.settingsEditor.draft.v2KillSwitchActive = true
                        }
                        .buttonStyle(.bordered)
                        .tint(.red)
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(l10n.settingsLazyIdleLabel)
                            .font(.subheadline)
                        Spacer()
                        Text(l10n.minuteCount(coordinator.settingsEditor.draft.lazyIdleMinutes))
                            .font(.subheadline.monospacedDigit().weight(.semibold))
                    }

                    Slider(
                        value: Binding(
                            get: { Double(coordinator.settingsEditor.draft.lazyIdleMinutes) },
                            set: { coordinator.settingsEditor.draft.lazyIdleMinutes = Int($0.rounded()) }
                        ),
                        in: 2...60,
                        step: 1
                    ) {
                        Text(l10n.settingsLazyIdleLabel)
                    } minimumValueLabel: {
                        Text(l10n.shortMinuteCount(2)).font(.caption2)
                    } maximumValueLabel: {
                        Text(l10n.shortMinuteCount(60)).font(.caption2)
                    }
                    .labelsHidden()
                    .disabled(coordinator.settingsEditor.draft.v2KillSwitchActive)
                }

                Text(l10n.settingsLazyIdleFootnote)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(8)
        }
    }

    private var cleanupSection: some View {
        GroupBox(l10n.settingsCleanupTitle) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Label(
                        !coordinator.settingsEditor.draft.autoCleanOrphans && !coordinator.settingsEditor.draft.autoIdleEnabled
                            ? l10n.settingsSafeModeLabel
                            : l10n.settingsAutoModeLabel,
                        systemImage: !coordinator.settingsEditor.draft.autoCleanOrphans && !coordinator.settingsEditor.draft.autoIdleEnabled
                            ? "shield.checkered"
                            : "bolt.badge.clock"
                    )
                    .font(.subheadline.weight(.medium))

                    Spacer()

                    Button(l10n.settingsUseSafeModeButton) {
                        coordinator.settingsEditor.draft.autoCleanOrphans = false
                        coordinator.settingsEditor.draft.autoIdleEnabled = false
                    }
                    .buttonStyle(.bordered)
                    .disabled(!coordinator.settingsEditor.draft.autoCleanOrphans && !coordinator.settingsEditor.draft.autoIdleEnabled)
                }

                Divider()

                Toggle(l10n.settingsCleanOrphansToggle, isOn: $coordinator.settingsEditor.draft.autoCleanOrphans)

                Toggle(l10n.settingsStopDirectIdleToggle, isOn: $coordinator.settingsEditor.draft.autoIdleEnabled)

                Stepper(
                    l10n.settingsAutoIdleStepper(coordinator.settingsEditor.draft.autoIdleMinutes),
                    value: $coordinator.settingsEditor.draft.autoIdleMinutes,
                    in: 5...120,
                    step: 5
                )
                .disabled(!coordinator.settingsEditor.draft.autoIdleEnabled)
            }
            .padding(8)
        }
    }

    private var protectedAppsSection: some View {
        GroupBox(l10n.settingsProtectedAppsTitle) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    TextField(l10n.settingsProtectedAppsPlaceholder, text: $newProtectedApp)
                        .textFieldStyle(.roundedBorder)

                    Button(l10n.settingsAddButton) {
                        let trimmed = newProtectedApp.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !trimmed.isEmpty, !coordinator.settingsEditor.draft.protectedApps.contains(trimmed) else { return }
                        coordinator.settingsEditor.draft.protectedApps.append(trimmed)
                        newProtectedApp = ""
                    }
                    .buttonStyle(.bordered)
                    .disabled(newProtectedApp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

                if coordinator.settingsEditor.draft.protectedApps.isEmpty {
                    Text(l10n.settingsProtectedEmpty)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(coordinator.settingsEditor.draft.protectedApps, id: \.self) { item in
                        HStack {
                            Image(systemName: "lock.fill")
                                .foregroundStyle(.purple)
                                .font(.caption)
                            Text(item)
                                .font(.callout.monospaced())
                            Spacer()
                            Button {
                                coordinator.settingsEditor.draft.protectedApps.removeAll { $0 == item }
                            } label: {
                                Image(systemName: "trash")
                                    .foregroundStyle(.red)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
            .padding(8)
        }
    }

    @ViewBuilder
    private var openCodeAutoSleepSection: some View {
        let detected = coordinator.snapshot?.opencodeDetected ?? false
        if detected {
            GroupBox(l10n.settingsOpenCodeTitle) {
                openCodeControlsBody
                    .padding(8)
            }
        } else {
            GroupBox {
                DisclosureGroup(
                    l10n.settingsOpenCodeNotDetectedTitle,
                    isExpanded: $openCodeDisclosureExpanded
                ) {
                    openCodeControlsBody
                        .padding(.top, 8)
                }
                .padding(8)
            }
        }
    }

    private var openCodeControlsBody: some View {
        VStack(alignment: .leading, spacing: 10) {
            Toggle(l10n.settingsOpenCodeEnableToggle, isOn: $coordinator.settingsEditor.draft.openCodeAutoSleepEnabled)

            Toggle(l10n.settingsOpenCodePreviewOnlyToggle, isOn: $coordinator.settingsEditor.draft.openCodeAutoSleepDryRun)
                .disabled(!coordinator.settingsEditor.draft.openCodeAutoSleepEnabled)

            Stepper(
                l10n.settingsOpenCodeStepper(coordinator.settingsEditor.draft.openCodeIdleMinutes),
                value: $coordinator.settingsEditor.draft.openCodeIdleMinutes,
                in: 5...120,
                step: 5
            )
            .disabled(!coordinator.settingsEditor.draft.openCodeAutoSleepEnabled)

            Text(l10n.settingsOpenCodeFootnote)
                .font(.caption)
                .foregroundStyle(.secondary)

            if let cfg = coordinator.snapshot?.opencodeAutoSleep,
               cfg.lastDryRunNote != nil || cfg.lastSleepFreedMb != nil {
                VStack(alignment: .leading, spacing: 2) {
                    if let note = cfg.lastDryRunNote, !note.isEmpty {
                        Text(l10n.settingsOpenCodeLastNote(note))
                            .font(.caption)
                            .foregroundStyle(.teal)
                    }
                    if let freed = cfg.lastSleepFreedMb {
                        Text(l10n.settingsOpenCodeLastFreed(freed))
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.green)
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.background.secondary)
                .clipShape(RoundedRectangle(cornerRadius: 6))
            } else {
                Text(l10n.settingsOpenCodeNoHistory)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var pathSnapshotSection: some View {
        GroupBox(l10n.pathSnapshotSectionTitle) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    if let snap = coordinator.snapshot?.pathSnapshot {
                        Text(l10n.pathSnapshotMetaLabel(source: snap.source, updatedUnix: snap.capturedAt))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Text(l10n.pathSnapshotEmpty)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    Button(l10n.detectShellPathButton) {
                        coordinator.refreshPathSnapshot(probeShell: true)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!coordinator.isConnected || coordinator.isBusyAction)
                }

                if let entries = coordinator.snapshot?.pathSnapshot?.entries, !entries.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(entries, id: \.self) { entry in
                            Text(entry)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(.background.secondary)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                }
            }
            .padding(8)
        }
    }

    private var backgroundHelperSection: some View {
        GroupBox(l10n.settingsHelperCardTitle) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    Circle()
                        .fill(coordinator.isConnected ? Color.green : Color.orange)
                        .frame(width: 9, height: 9)

                    Text(
                        coordinator.isConnected
                            ? l10n.settingsHelperStatusConnected
                            : l10n.settingsHelperStatusOffline
                    )
                    .font(.subheadline.weight(.semibold))

                    Spacer()

                    Text(l10n.settingsHelperVersionLabel(coordinator.snapshot?.daemonVersion ?? ""))
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }

                Text(l10n.settingsWrappedCountLabel(coordinator.wrappedServerCount))
                    .font(.caption)
                    .foregroundStyle(.secondary)

                HStack(spacing: 10) {
                    Button(l10n.setupGuideButton) {
                        coordinator.reopenOnboarding()
                    }
                    .buttonStyle(.bordered)

                    Button(l10n.settingsReinstallHelperButton) {
                        coordinator.installOrStartHelpers()
                    }
                    .buttonStyle(.bordered)
                    .disabled(
                        coordinator.helperInstallState == .installing
                            || coordinator.helperInstallState == .uninstalling
                    )

                    Spacer()

                    Button(l10n.settingsUninstallHelperButton, role: .destructive) {
                        showUninstallConfirm = true
                    }
                    .buttonStyle(.bordered)
                    .tint(.red)
                    .disabled(
                        !coordinator.isConnected
                            || coordinator.helperInstallState == .installing
                            || coordinator.helperInstallState == .uninstalling
                    )
                }

                HelperInstallFeedbackCard(coordinator: coordinator)
            }
            .padding(8)
        }
    }

    private var stickyBottomBar: some View {
        HStack(spacing: 12) {
            HStack(spacing: 6) {
                Circle()
                    .fill(coordinator.settingsEditor.isDirty ? Color.orange : Color.green)
                    .frame(width: 8, height: 8)
                Text(
                    coordinator.settingsEditor.isDirty
                        ? l10n.settingsDraftUnsavedBar(count: diffItems.count)
                        : l10n.settingsDraftSavedBar
                )
                .font(.callout)
                .foregroundStyle(coordinator.settingsEditor.isDirty ? .primary : .secondary)
            }

            Spacer()

            Button(l10n.settingsDiscardChanges) {
                newProtectedApp = ""
                coordinator.settingsEditor.discard()
            }
            .buttonStyle(.bordered)
            .disabled(!coordinator.settingsEditor.isDirty || coordinator.isBusyAction)

            Button(l10n.settingsSaveChanges) {
                triggerSaveWithKillSwitchCheck()
            }
            .buttonStyle(.borderedProminent)
            .disabled(!coordinator.settingsEditor.isDirty || !coordinator.isConnected || coordinator.isBusyAction)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(.bar)
    }

    private func triggerSaveWithKillSwitchCheck() {
        guard coordinator.settingsEditor.isDirty, coordinator.isConnected, !coordinator.isBusyAction else {
            return
        }
        if coordinator.settingsEditor.draft.v2KillSwitchActive && !coordinator.settingsEditor.committed.v2KillSwitchActive {
            showKillSwitchConfirm = true
        } else {
            commitSaveDraft()
        }
    }

    private func commitSaveDraft() {
        let draft = coordinator.settingsEditor.draft
        let committed = coordinator.settingsEditor.committed
        coordinator.saveSettingsDraft(draft, from: committed)
    }
}

private struct SaveProfileSheet: View {
    @Bindable var coordinator: AppCoordinator
    @Environment(\.dismiss) private var dismiss

    @State private var name = ""
    @State private var description = ""
    @State private var isSubmitting = false
    @State private var duplicateNamePrompt: String? = nil
    @State private var errorMessage: String? = nil

    private var l10n: L10n { coordinator.l10n }

    private var trimmedName: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(l10n.saveProfileSheetTitle)
                .font(.headline)

            VStack(alignment: .leading, spacing: 6) {
                Text(l10n.saveProfileNameLabel)
                    .font(.caption.weight(.semibold))
                TextField(l10n.saveProfileNamePlaceholder, text: $name)
                    .textFieldStyle(.roundedBorder)
                    .onChange(of: name) { _, _ in
                        duplicateNamePrompt = nil
                        errorMessage = nil
                    }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text(l10n.saveProfileDescriptionLabel)
                    .font(.caption.weight(.semibold))
                TextField(l10n.saveProfileDescriptionPlaceholder, text: $description)
                    .textFieldStyle(.roundedBorder)
            }

            if let dupName = duplicateNamePrompt {
                VStack(alignment: .leading, spacing: 8) {
                    Text(l10n.saveProfileOverwritePrompt(name: dupName))
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.orange)
                    HStack {
                        Button(l10n.saveProfileOverwriteConfirmButton, role: .destructive) {
                            Task {
                                await performSave(overwrite: true)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .disabled(isSubmitting)

                        Button(l10n.cancel) {
                            duplicateNamePrompt = nil
                        }
                        .buttonStyle(.bordered)
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.1))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            Divider()

            HStack {
                Button(l10n.cancel) {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                Button(l10n.saveProfileSaveButton) {
                    Task {
                        await performSave(overwrite: false)
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(trimmedName.isEmpty || isSubmitting)
            }
        }
        .padding(20)
        .frame(width: 440)
    }

    private func performSave(overwrite: Bool) async {
        guard !trimmedName.isEmpty else { return }
        isSubmitting = true
        errorMessage = nil
        duplicateNamePrompt = nil
        defer { isSubmitting = false }

        do {
            try await coordinator.saveCurrentProfile(
                name: trimmedName,
                description: description.trimmingCharacters(in: .whitespacesAndNewlines),
                overwrite: overwrite
            )
            dismiss()
        } catch let apiErr as ApiError where apiErr.code == .errConfigConflict && !overwrite {
            duplicateNamePrompt = trimmedName
        } catch {
            errorMessage = l10n.friendlyError(error)
        }
    }
}
