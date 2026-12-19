import Foundation

public struct SettingDiffItem: Equatable, Identifiable, Sendable {
    public let id: String
    public let label: String
    public let oldValue: String
    public let newValue: String

    public init(id: String, label: String, oldValue: String, newValue: String) {
        self.id = id
        self.label = label
        self.oldValue = oldValue
        self.newValue = newValue
    }
}

public struct SettingsDraft: Equatable, Sendable {
    public var lazyIdleMinutes: Int
    public var v2KillSwitchActive: Bool
    public var autoCleanOrphans: Bool
    public var autoIdleEnabled: Bool
    public var autoIdleMinutes: Int
    public var protectedApps: [String]
    public var openCodeAutoSleepEnabled: Bool
    public var openCodeAutoSleepDryRun: Bool
    public var openCodeIdleMinutes: Int
    public var autoWrapPolicies: [String: Bool]

    public init(
        lazyIdleMinutes: Int = 10,
        v2KillSwitchActive: Bool = false,
        autoCleanOrphans: Bool = false,
        autoIdleEnabled: Bool = false,
        autoIdleMinutes: Int = 15,
        protectedApps: [String] = [],
        openCodeAutoSleepEnabled: Bool = false,
        openCodeAutoSleepDryRun: Bool = true,
        openCodeIdleMinutes: Int = 15,
        autoWrapPolicies: [String: Bool] = [:]
    ) {
        self.lazyIdleMinutes = lazyIdleMinutes
        self.v2KillSwitchActive = v2KillSwitchActive
        self.autoCleanOrphans = autoCleanOrphans
        self.autoIdleEnabled = autoIdleEnabled
        self.autoIdleMinutes = autoIdleMinutes
        self.protectedApps = protectedApps
        self.openCodeAutoSleepEnabled = openCodeAutoSleepEnabled
        self.openCodeAutoSleepDryRun = openCodeAutoSleepDryRun
        self.openCodeIdleMinutes = openCodeIdleMinutes
        self.autoWrapPolicies = autoWrapPolicies
    }

    public init(snapshot: FullSnapshotDto) {
        let wrapPolicies = Dictionary(
            (snapshot.autoWrap?.clients ?? []).map {
                ($0.client, $0.enabled)
            },
            uniquingKeysWith: { _, latest in latest }
        )
        self.init(
            lazyIdleMinutes: max(2, min(60, Int(snapshot.lazyIdleMinutes))),
            v2KillSwitchActive: snapshot.v2KillSwitchActive,
            autoCleanOrphans: snapshot.autoReapSettings.autoCleanOrphans,
            autoIdleEnabled: snapshot.autoReapSettings.autoIdleEnabled,
            autoIdleMinutes: max(5, min(120, Int(snapshot.autoReapSettings.idleMinutes))),
            protectedApps: snapshot.autoReapSettings.protectedApps,
            openCodeAutoSleepEnabled: snapshot.opencodeAutoSleep.enabled,
            openCodeAutoSleepDryRun: snapshot.opencodeAutoSleep.dryRun,
            openCodeIdleMinutes: max(5, min(120, Int(snapshot.opencodeAutoSleep.idleMinutes))),
            autoWrapPolicies: wrapPolicies
        )
    }

    public static func recommended(preserving current: SettingsDraft) -> SettingsDraft {
        SettingsDraft(
            lazyIdleMinutes: 10,
            v2KillSwitchActive: false,
            autoCleanOrphans: true,
            autoIdleEnabled: false,
            autoIdleMinutes: max(5, min(120, current.autoIdleMinutes)),
            protectedApps: current.protectedApps,
            openCodeAutoSleepEnabled: true,
            openCodeAutoSleepDryRun: true,
            openCodeIdleMinutes: 15,
            autoWrapPolicies: current.autoWrapPolicies
        )
    }

    public static func autopilot(
        preserving current: SettingsDraft,
        enabled: Bool,
        lazyIdleMinutes: Int = 10
    ) -> SettingsDraft {
        if enabled {
            return SettingsDraft(
                lazyIdleMinutes: max(2, min(60, lazyIdleMinutes)),
                v2KillSwitchActive: false,
                autoCleanOrphans: true,
                autoIdleEnabled: true,
                autoIdleMinutes: 15,
                protectedApps: current.protectedApps,
                openCodeAutoSleepEnabled: true,
                openCodeAutoSleepDryRun: false,
                openCodeIdleMinutes: 15,
                autoWrapPolicies: current.autoWrapPolicies.mapValues { _ in true }
            )
        }
        return SettingsDraft(
            lazyIdleMinutes: current.lazyIdleMinutes,
            v2KillSwitchActive: current.v2KillSwitchActive,
            autoCleanOrphans: false,
            autoIdleEnabled: false,
            autoIdleMinutes: current.autoIdleMinutes,
            protectedApps: current.protectedApps,
            openCodeAutoSleepEnabled: false,
            openCodeAutoSleepDryRun: true,
            openCodeIdleMinutes: current.openCodeIdleMinutes,
            autoWrapPolicies: current.autoWrapPolicies.mapValues { _ in false }
        )
    }

    public static func resolvedAutopilotIdleMinutes(requested: Int?, current: Int) -> Int {
        max(2, min(60, requested ?? current))
    }

    public static func autopilotIdlePresetTarget(
        from committedBase: SettingsDraft,
        minutes: Int
    ) -> SettingsDraft {
        let clamped = max(2, min(60, minutes))
        if committedBase.isAutopilotActive {
            var next = committedBase
            next.lazyIdleMinutes = clamped
            return next
        }
        return SettingsDraft.autopilot(preserving: committedBase, enabled: true, lazyIdleMinutes: clamped)
    }

    public var isAutopilotActive: Bool {
        !v2KillSwitchActive
            && autoCleanOrphans
            && autoIdleEnabled
            && openCodeAutoSleepEnabled
            && !openCodeAutoSleepDryRun
    }

    public func isDirty(comparedTo committed: SettingsDraft) -> Bool {
        self != committed
    }

    public func lazyConfigChangedFrom(_ baseline: SettingsDraft) -> Bool {
        lazyIdleMinutes != baseline.lazyIdleMinutes || v2KillSwitchActive != baseline.v2KillSwitchActive
    }

    public func autoReapChangedFrom(_ baseline: SettingsDraft) -> Bool {
        autoCleanOrphans != baseline.autoCleanOrphans
            || autoIdleEnabled != baseline.autoIdleEnabled
            || autoIdleMinutes != baseline.autoIdleMinutes
            || protectedApps != baseline.protectedApps
    }

    public func openCodeChangedFrom(_ baseline: SettingsDraft) -> Bool {
        openCodeAutoSleepEnabled != baseline.openCodeAutoSleepEnabled
            || openCodeAutoSleepDryRun != baseline.openCodeAutoSleepDryRun
            || openCodeIdleMinutes != baseline.openCodeIdleMinutes
    }

    public func changedAutoWrapClients(from baseline: SettingsDraft) -> [(client: String, enabled: Bool)] {
        let allClients = Set(autoWrapPolicies.keys).union(baseline.autoWrapPolicies.keys).sorted()
        return allClients.compactMap { client in
            let oldVal = baseline.autoWrapPolicies[client] ?? false
            let newVal = autoWrapPolicies[client] ?? false
            guard oldVal != newVal else { return nil }
            return (client: client, enabled: newVal)
        }
    }

    @MainActor
    public func diffItems(from baseline: SettingsDraft, l10n: L10n) -> [SettingDiffItem] {
        var items: [SettingDiffItem] = []

        if v2KillSwitchActive != baseline.v2KillSwitchActive {
            items.append(
                SettingDiffItem(
                    id: "start_on_demand_enabled",
                    label: l10n.diffLabelStartOnDemand,
                    oldValue: baseline.v2KillSwitchActive ? l10n.diffOff : l10n.diffOn,
                    newValue: v2KillSwitchActive ? l10n.diffOff : l10n.diffOn
                )
            )
        }

        if lazyIdleMinutes != baseline.lazyIdleMinutes {
            items.append(
                SettingDiffItem(
                    id: "start_on_demand_idle",
                    label: l10n.diffLabelStartOnDemandIdle,
                    oldValue: l10n.minuteCount(baseline.lazyIdleMinutes),
                    newValue: l10n.minuteCount(lazyIdleMinutes)
                )
            )
        }

        if autoCleanOrphans != baseline.autoCleanOrphans {
            items.append(
                SettingDiffItem(
                    id: "clean_orphans",
                    label: l10n.diffLabelCleanOrphans,
                    oldValue: baseline.autoCleanOrphans ? l10n.diffOn : l10n.diffOff,
                    newValue: autoCleanOrphans ? l10n.diffOn : l10n.diffOff
                )
            )
        }

        if autoIdleEnabled != baseline.autoIdleEnabled {
            items.append(
                SettingDiffItem(
                    id: "stop_direct_idle",
                    label: l10n.diffLabelStopDirectIdle,
                    oldValue: baseline.autoIdleEnabled ? l10n.diffOn : l10n.diffOff,
                    newValue: autoIdleEnabled ? l10n.diffOn : l10n.diffOff
                )
            )
        }

        if autoIdleMinutes != baseline.autoIdleMinutes {
            items.append(
                SettingDiffItem(
                    id: "stop_direct_idle_minutes",
                    label: l10n.diffLabelStopDirectIdleTimer,
                    oldValue: l10n.minuteCount(baseline.autoIdleMinutes),
                    newValue: l10n.minuteCount(autoIdleMinutes)
                )
            )
        }

        if protectedApps != baseline.protectedApps {
            items.append(
                SettingDiffItem(
                    id: "protected_apps",
                    label: l10n.diffLabelProtectedApps,
                    oldValue: "\(baseline.protectedApps.count)",
                    newValue: "\(protectedApps.count)"
                )
            )
        }

        let oldOpenCode = Self.formatOpenCodeMode(
            enabled: baseline.openCodeAutoSleepEnabled,
            dryRun: baseline.openCodeAutoSleepDryRun,
            l10n: l10n
        )
        let newOpenCode = Self.formatOpenCodeMode(
            enabled: openCodeAutoSleepEnabled,
            dryRun: openCodeAutoSleepDryRun,
            l10n: l10n
        )
        if oldOpenCode != newOpenCode {
            items.append(
                SettingDiffItem(
                    id: "opencode_mode",
                    label: l10n.diffLabelOpenCodeMode,
                    oldValue: oldOpenCode,
                    newValue: newOpenCode
                )
            )
        }

        if openCodeIdleMinutes != baseline.openCodeIdleMinutes {
            items.append(
                SettingDiffItem(
                    id: "opencode_idle_minutes",
                    label: l10n.diffLabelOpenCodeTimer,
                    oldValue: l10n.minuteCount(baseline.openCodeIdleMinutes),
                    newValue: l10n.minuteCount(openCodeIdleMinutes)
                )
            )
        }

        for change in changedAutoWrapClients(from: baseline) {
            let oldVal = (baseline.autoWrapPolicies[change.client] ?? false) ? l10n.diffOn : l10n.diffOff
            let newVal = change.enabled ? l10n.diffOn : l10n.diffOff
            items.append(
                SettingDiffItem(
                    id: "auto_wrap_\(change.client)",
                    label: l10n.diffLabelAutoWrapClient(change.client),
                    oldValue: oldVal,
                    newValue: newVal
                )
            )
        }

        return items
    }

    @MainActor
    private static func formatOpenCodeMode(enabled: Bool, dryRun: Bool, l10n: L10n) -> String {
        guard enabled else { return l10n.diffOff }
        return dryRun ? l10n.diffOpenCodePreview : l10n.diffOpenCodeActive
    }
}

public struct SettingsEditorState: Equatable, Sendable {
    public private(set) var committed: SettingsDraft
    public var draft: SettingsDraft
    public var showRecommendedBanner: Bool = false
    public var showAlreadyRecommendedNotice: Bool = false
    public var showRecommendedSavedNotice: Bool = false

    public init(committed: SettingsDraft = SettingsDraft()) {
        self.committed = committed
        self.draft = committed
    }

    public var isDirty: Bool {
        draft != committed
    }

    public mutating func syncFromSnapshot(_ snapshot: FullSnapshotDto) {
        let fresh = SettingsDraft(snapshot: snapshot)
        if !isDirty {
            if committed != fresh {
                committed = fresh
            }
            if draft != fresh {
                draft = fresh
            }
        } else if committed != fresh {
            committed = fresh
        }
    }

    /// Pure non-mutating variant used by `AppCoordinator` to guard `@Observable` writes (`next != settingsEditor`).
    public func synced(from snapshot: FullSnapshotDto) -> SettingsEditorState {
        var next = self
        next.syncFromSnapshot(snapshot)
        return next
    }

    public mutating func forceResetFromSnapshot(_ snapshot: FullSnapshotDto) {
        let fresh = SettingsDraft(snapshot: snapshot)
        committed = fresh
        draft = fresh
        showRecommendedBanner = false
    }

    public mutating func applyRecommendedSetup() {
        draft = SettingsDraft.recommended(preserving: draft)
        showRecommendedBanner = true
        showAlreadyRecommendedNotice = false
        showRecommendedSavedNotice = false
    }

    public mutating func discard() {
        draft = committed
        showRecommendedBanner = false
        showAlreadyRecommendedNotice = false
    }

    public mutating func didCommitSave(recommendedSaved: Bool = false) {
        committed = draft
        showRecommendedBanner = false
        showAlreadyRecommendedNotice = false
        showRecommendedSavedNotice = recommendedSaved
    }

    public mutating func didCommitInstantAutopilot(
        _ newCommitted: SettingsDraft,
        previousCommitted: SettingsDraft
    ) {
        committed = newCommitted
        if newCommitted.lazyIdleMinutes != previousCommitted.lazyIdleMinutes {
            draft.lazyIdleMinutes = newCommitted.lazyIdleMinutes
        }
        if newCommitted.v2KillSwitchActive != previousCommitted.v2KillSwitchActive {
            draft.v2KillSwitchActive = newCommitted.v2KillSwitchActive
        }
        if newCommitted.autoCleanOrphans != previousCommitted.autoCleanOrphans {
            draft.autoCleanOrphans = newCommitted.autoCleanOrphans
        }
        if newCommitted.autoIdleEnabled != previousCommitted.autoIdleEnabled {
            draft.autoIdleEnabled = newCommitted.autoIdleEnabled
        }
        if newCommitted.autoIdleMinutes != previousCommitted.autoIdleMinutes {
            draft.autoIdleMinutes = newCommitted.autoIdleMinutes
        }
        if newCommitted.openCodeAutoSleepEnabled != previousCommitted.openCodeAutoSleepEnabled {
            draft.openCodeAutoSleepEnabled = newCommitted.openCodeAutoSleepEnabled
        }
        if newCommitted.openCodeAutoSleepDryRun != previousCommitted.openCodeAutoSleepDryRun {
            draft.openCodeAutoSleepDryRun = newCommitted.openCodeAutoSleepDryRun
        }
        if newCommitted.openCodeIdleMinutes != previousCommitted.openCodeIdleMinutes {
            draft.openCodeIdleMinutes = newCommitted.openCodeIdleMinutes
        }
        let allWrapClients = Set(newCommitted.autoWrapPolicies.keys).union(previousCommitted.autoWrapPolicies.keys)
        for client in allWrapClients where newCommitted.autoWrapPolicies[client] != previousCommitted.autoWrapPolicies[client] {
            draft.autoWrapPolicies[client] = newCommitted.autoWrapPolicies[client]
        }
        showRecommendedBanner = false
        showAlreadyRecommendedNotice = false
        showRecommendedSavedNotice = false
    }

    public mutating func rebaseProtectedAppToggle(
        identifier: String,
        added: Bool,
        committedList: [String]
    ) {
        committed.protectedApps = committedList
        if added {
            if !draft.protectedApps.contains(identifier) {
                draft.protectedApps.append(identifier)
            }
        } else {
            draft.protectedApps.removeAll { $0 == identifier }
        }
    }

    public mutating func dismissRecommendedNotices() {
        showRecommendedBanner = false
        showAlreadyRecommendedNotice = false
        showRecommendedSavedNotice = false
    }
}
