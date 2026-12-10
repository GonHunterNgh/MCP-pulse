import SwiftUI

struct ProfilesAutoTabView: View {
    @Bindable var coordinator: AppCoordinator

    @State private var editorState = SettingsEditorState()
    @State private var newProtectedApp: String = ""
    @State private var openCodeDisclosureExpanded = false
    @State private var showKillSwitchConfirm = false
    @State private var showUninstallConfirm = false
    @State private var hasSyncedInitialSnapshot = false

    private var l10n: L10n { coordinator.l10n }

    private var diffItems: [SettingDiffItem] {
        editorState.draft.diffItems(from: editorState.committed, l10n: l10n)
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    recommendedSetupCard
                    if editorState.isDirty || editorState.showRecommendedBanner {
                        pendingDiffCard
                    }
                    profilesSection
                    startOnDemandSection
                    cleanupSection
                    protectedAppsSection
                    openCodeAutoSleepSection
                    backgroundHelperSection
                }
                .padding(16)
            }

            Divider()
            stickyBottomBar
        }
        .onAppear {
            syncInitialIfNeeded()
        }
        .onChange(of: coordinator.snapshot) { _, newSnapshot in
            guard let newSnapshot else { return }
            if !hasSyncedInitialSnapshot {
                hasSyncedInitialSnapshot = true
                editorState.forceResetFromSnapshot(newSnapshot)
            } else {
                editorState.syncFromSnapshot(newSnapshot)
            }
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
                    editorState.applyRecommendedSetup()
                } label: {
                    Label(l10n.settingsUseRecommendedButton, systemImage: "sparkles")
                }
                .buttonStyle(.borderedProminent)
                .disabled(!coordinator.isConnected || coordinator.isBusyAction)
            }
            .padding(6)
        }
    }

    private var pendingDiffCard: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                Label(l10n.settingsDiffCardTitle, systemImage: "arrow.left.arrow.right.circle.fill")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(diffItems.isEmpty ? .green : .accentColor)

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
        GroupBox(l10n.settingsProfilesSectionTitle) {
            let profiles = coordinator.snapshot?.profiles ?? []
            if profiles.isEmpty {
                Text(l10n.settingsNoProfiles)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(8)
            } else {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 12)], spacing: 12) {
                    ForEach(profiles) { profile in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text(l10n.profileDisplayName(profile))
                                    .font(.headline)
                                Spacer()
                                if profile.active {
                                    Text(l10n.settingsProfileActiveBadge)
                                        .font(.caption2.weight(.semibold))
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(Color.green.opacity(0.16))
                                        .foregroundStyle(.green)
                                        .clipShape(Capsule())
                                }
                            }

                            Text(l10n.profileDescription(profile))
                                .font(.caption)
                                .foregroundStyle(.secondary)

                            Text(
                                l10n.settingsProfileCounts(
                                    enabled: profile.enabledServers.count,
                                    disabled: profile.disabledServers.count
                                )
                            )
                            .font(.caption2)
                            .foregroundStyle(.secondary)

                            Button(profile.active ? l10n.settingsProfileActiveBadge : l10n.settingsProfileApply) {
                                coordinator.applyProfile(name: profile.name)
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(!coordinator.isConnected || profile.active || coordinator.isBusyAction)
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.background.secondary)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                }
                .padding(6)
            }
        }
    }

    private var startOnDemandSection: some View {
        GroupBox(l10n.settingsStartOnDemandTitle) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Label(
                        editorState.draft.v2KillSwitchActive
                            ? l10n.settingsKillSwitchActiveLabel
                            : (coordinator.brokerAlive
                                ? l10n.settingsStartOnDemandReadyLabel
                                : l10n.settingsStartOnDemandWaitingLabel),
                        systemImage: editorState.draft.v2KillSwitchActive
                            ? "exclamationmark.shield.fill"
                            : "moon.zzz.fill"
                    )
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(
                        editorState.draft.v2KillSwitchActive
                            ? .red
                            : (coordinator.brokerAlive ? .teal : .secondary)
                    )

                    Spacer()

                    if editorState.draft.v2KillSwitchActive {
                        Button(l10n.settingsResumeStartOnDemand) {
                            editorState.draft.v2KillSwitchActive = false
                        }
                        .buttonStyle(.bordered)
                    } else {
                        Button(l10n.settingsPauseAllDirect, role: .destructive) {
                            editorState.draft.v2KillSwitchActive = true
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
                        Text(l10n.minuteCount(editorState.draft.lazyIdleMinutes))
                            .font(.subheadline.monospacedDigit().weight(.semibold))
                    }

                    Slider(
                        value: Binding(
                            get: { Double(editorState.draft.lazyIdleMinutes) },
                            set: { editorState.draft.lazyIdleMinutes = Int($0.rounded()) }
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
                    .disabled(editorState.draft.v2KillSwitchActive)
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
                        !editorState.draft.autoCleanOrphans && !editorState.draft.autoIdleEnabled
                            ? l10n.settingsSafeModeLabel
                            : l10n.settingsAutoModeLabel,
                        systemImage: !editorState.draft.autoCleanOrphans && !editorState.draft.autoIdleEnabled
                            ? "shield.checkered"
                            : "bolt.badge.clock"
                    )
                    .font(.subheadline.weight(.medium))

                    Spacer()

                    Button(l10n.settingsUseSafeModeButton) {
                        editorState.draft.autoCleanOrphans = false
                        editorState.draft.autoIdleEnabled = false
                    }
                    .buttonStyle(.bordered)
                    .disabled(!editorState.draft.autoCleanOrphans && !editorState.draft.autoIdleEnabled)
                }

                Divider()

                Toggle(l10n.settingsCleanOrphansToggle, isOn: $editorState.draft.autoCleanOrphans)

                Toggle(l10n.settingsStopDirectIdleToggle, isOn: $editorState.draft.autoIdleEnabled)

                Stepper(
                    l10n.settingsAutoIdleStepper(editorState.draft.autoIdleMinutes),
                    value: $editorState.draft.autoIdleMinutes,
                    in: 5...120,
                    step: 5
                )
                .disabled(!editorState.draft.autoIdleEnabled)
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
                        guard !trimmed.isEmpty, !editorState.draft.protectedApps.contains(trimmed) else { return }
                        editorState.draft.protectedApps.append(trimmed)
                        newProtectedApp = ""
                    }
                    .buttonStyle(.bordered)
                    .disabled(newProtectedApp.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }

                if editorState.draft.protectedApps.isEmpty {
                    Text(l10n.settingsProtectedEmpty)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(editorState.draft.protectedApps, id: \.self) { item in
                        HStack {
                            Image(systemName: "lock.fill")
                                .foregroundStyle(.purple)
                                .font(.caption)
                            Text(item)
                                .font(.callout.monospaced())
                            Spacer()
                            Button {
                                editorState.draft.protectedApps.removeAll { $0 == item }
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
            Toggle(l10n.settingsOpenCodeEnableToggle, isOn: $editorState.draft.openCodeAutoSleepEnabled)

            Toggle(l10n.settingsOpenCodePreviewOnlyToggle, isOn: $editorState.draft.openCodeAutoSleepDryRun)
                .disabled(!editorState.draft.openCodeAutoSleepEnabled)

            Stepper(
                l10n.settingsOpenCodeStepper(editorState.draft.openCodeIdleMinutes),
                value: $editorState.draft.openCodeIdleMinutes,
                in: 5...120,
                step: 5
            )
            .disabled(!editorState.draft.openCodeAutoSleepEnabled)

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
                    .fill(editorState.isDirty ? Color.orange : Color.green)
                    .frame(width: 8, height: 8)
                Text(editorState.isDirty ? l10n.settingsUnsavedIndicator : l10n.settingsSavedIndicator)
                    .font(.callout)
                    .foregroundStyle(editorState.isDirty ? .primary : .secondary)
            }

            Spacer()

            Button(l10n.settingsDiscardChanges) {
                newProtectedApp = ""
                editorState.discard()
            }
            .buttonStyle(.bordered)
            .disabled(!editorState.isDirty || coordinator.isBusyAction)

            Button(l10n.settingsSaveChanges) {
                if editorState.draft.v2KillSwitchActive && !editorState.committed.v2KillSwitchActive {
                    showKillSwitchConfirm = true
                } else {
                    commitSaveDraft()
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(!editorState.isDirty || !coordinator.isConnected || coordinator.isBusyAction)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
        .background(.bar)
    }

    private func syncInitialIfNeeded() {
        guard !hasSyncedInitialSnapshot, let snap = coordinator.snapshot else { return }
        hasSyncedInitialSnapshot = true
        editorState.forceResetFromSnapshot(snap)
    }

    private func commitSaveDraft() {
        let draft = editorState.draft
        let committed = editorState.committed
        coordinator.saveSettingsDraft(draft, from: committed) {
            editorState.didCommitSave()
        }
    }
}
