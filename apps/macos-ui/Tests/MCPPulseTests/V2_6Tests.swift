import Foundation
import XCTest
@testable import MCPPulse

final class V2_6Tests: XCTestCase {

    // MARK: - 1. UiExperienceMode Default, Persistence & Audit Tab Redirect

    @MainActor
    func testUiExperienceModeDefaultsToSimplePersistsAndRedirectsAuditTab() {
        let suite = "dev.mcppulse.tests.v26.uimode.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: "/tmp/nonexistent-\(UUID().uuidString).sock",
            userDefaults: defaults,
            initialLanguage: .vi
        )

        XCTAssertEqual(coord.uiExperienceMode, .simple)
        XCTAssertTrue(coord.isSimpleMode)
        XCTAssertNil(defaults.string(forKey: UiExperienceMode.userDefaultsKey))

        coord.uiExperienceMode = .pro
        XCTAssertFalse(coord.isSimpleMode)
        XCTAssertEqual(defaults.string(forKey: UiExperienceMode.userDefaultsKey), "pro")

        coord.openDashboard()
        coord.selectDashboardTab(.audit)
        XCTAssertEqual(coord.dashboardViewModel?.selectedTab, .audit)

        coord.uiExperienceMode = .simple
        XCTAssertTrue(coord.isSimpleMode)
        XCTAssertEqual(defaults.string(forKey: UiExperienceMode.userDefaultsKey), "simple")
        XCTAssertEqual(coord.dashboardViewModel?.selectedTab, .mcp)

        // Pressing ⌘4 (`selectOrOpenTab(.audit)`) from Simple Mode elevates to Pro Mode so Picker contains `.audit`.
        coord.selectOrOpenTab(.audit)
        XCTAssertEqual(coord.uiExperienceMode, .pro)
        XCTAssertEqual(coord.dashboardViewModel?.selectedTab, .audit)
        coord.closeDashboard()

        // New coordinator reads persisted mode.
        defaults.set(UiExperienceMode.pro.rawValue, forKey: UiExperienceMode.userDefaultsKey)
        let restored = AppCoordinator(
            socketPath: "/tmp/nonexistent-\(UUID().uuidString).sock",
            userDefaults: defaults,
            initialLanguage: .en
        )
        XCTAssertEqual(restored.uiExperienceMode, .pro)
        XCTAssertFalse(restored.isSimpleMode)
    }

    // MARK: - 2. SettingsDraft.autopilot & recommended Backward Compatibility

    func testSettingsDraftAutopilotAndRecommendedBackwardCompat() {
        let baseline = SettingsDraft(
            lazyIdleMinutes: 30,
            v2KillSwitchActive: true,
            autoCleanOrphans: false,
            autoIdleEnabled: false,
            autoIdleMinutes: 45,
            protectedApps: ["com.example.critical"],
            openCodeAutoSleepEnabled: false,
            openCodeAutoSleepDryRun: true,
            openCodeIdleMinutes: 60,
            autoWrapPolicies: ["cursor": false, "opencode": false, "antigravity": true]
        )

        XCTAssertFalse(baseline.isAutopilotActive)

        let enabled = SettingsDraft.autopilot(preserving: baseline, enabled: true)
        XCTAssertEqual(enabled.lazyIdleMinutes, 10)
        XCTAssertFalse(enabled.v2KillSwitchActive)
        XCTAssertTrue(enabled.autoCleanOrphans)
        XCTAssertTrue(enabled.autoIdleEnabled)
        XCTAssertEqual(enabled.autoIdleMinutes, 15)
        XCTAssertEqual(enabled.protectedApps, ["com.example.critical"])
        XCTAssertTrue(enabled.openCodeAutoSleepEnabled)
        XCTAssertFalse(enabled.openCodeAutoSleepDryRun)
        XCTAssertEqual(enabled.openCodeIdleMinutes, 15)
        XCTAssertEqual(
            enabled.autoWrapPolicies,
            ["cursor": true, "opencode": true, "antigravity": true]
        )
        XCTAssertTrue(enabled.isAutopilotActive)

        // Clamping lazyIdleMinutes
        XCTAssertEqual(
            SettingsDraft.autopilot(preserving: baseline, enabled: true, lazyIdleMinutes: 1).lazyIdleMinutes,
            2
        )
        XCTAssertEqual(
            SettingsDraft.autopilot(preserving: baseline, enabled: true, lazyIdleMinutes: 999).lazyIdleMinutes,
            60
        )

        // Disabling autopilot
        let disabled = SettingsDraft.autopilot(preserving: enabled, enabled: false)
        XCTAssertFalse(disabled.autoCleanOrphans)
        XCTAssertFalse(disabled.autoIdleEnabled)
        XCTAssertFalse(disabled.openCodeAutoSleepEnabled)
        XCTAssertTrue(disabled.openCodeAutoSleepDryRun)
        XCTAssertEqual(
            disabled.autoWrapPolicies,
            ["cursor": false, "opencode": false, "antigravity": false]
        )
        XCTAssertFalse(disabled.isAutopilotActive)
        XCTAssertEqual(disabled.protectedApps, ["com.example.critical"])

        // Backward compatibility: recommended() remains untouched (dryRun == true, autoIdleEnabled == false)
        let recommended = SettingsDraft.recommended(preserving: baseline)
        XCTAssertTrue(recommended.autoCleanOrphans)
        XCTAssertFalse(recommended.autoIdleEnabled)
        XCTAssertTrue(recommended.openCodeAutoSleepEnabled)
        XCTAssertTrue(recommended.openCodeAutoSleepDryRun)
        XCTAssertFalse(recommended.isAutopilotActive)
    }

    // MARK: - 3. Severity-Accurate Drift Classification

    @MainActor
    func testReviewQueueHasSecurityRiskFlagsClassification() {
        let autoWrapItem = ReviewQueueItemDto(
            instanceKey: "wrap-1",
            client: "cursor",
            serverName: "fs",
            reasonCodes: ["has_env"],
            kind: "auto_wrap"
        )
        XCTAssertFalse(autoWrapItem.isToolDrift)
        XCTAssertFalse(autoWrapItem.hasSecurityRiskFlags)

        let benignDrift = ReviewQueueItemDto(
            instanceKey: "drift-benign",
            client: "cursor",
            serverName: "github",
            reasonCodes: ["tool_drift"],
            kind: "tool_drift",
            driftDetail: ToolDriftDetailDto(
                serverId: "srv-1",
                prevSha256: "aaaa",
                observedSha256: "bbbb",
                addedTools: ["new_search"],
                riskFlags: [],
                strictBlock: false
            )
        )
        XCTAssertTrue(benignDrift.isToolDrift)
        XCTAssertFalse(benignDrift.hasSecurityRiskFlags)

        let poisonedRiskFlagDrift = ReviewQueueItemDto(
            instanceKey: "drift-risk-flag",
            client: "cursor",
            serverName: "github",
            reasonCodes: ["tool_drift"],
            kind: "tool_drift",
            driftDetail: ToolDriftDetailDto(
                serverId: "srv-2",
                riskFlags: ["poison_concealment_override"],
                strictBlock: true
            )
        )
        XCTAssertTrue(poisonedRiskFlagDrift.hasSecurityRiskFlags)

        let poisonedReasonCodeDrift = ReviewQueueItemDto(
            instanceKey: "drift-reason",
            client: "cursor",
            serverName: "docs",
            reasonCodes: ["tool_drift", "poison_hidden_unicode"],
            kind: "tool_drift",
            driftDetail: ToolDriftDetailDto(serverId: "srv-3", riskFlags: [])
        )
        XCTAssertTrue(poisonedReasonCodeDrift.hasSecurityRiskFlags)

        let suite = "dev.mcppulse.tests.v26.drift.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: "/tmp/nonexistent-\(UUID().uuidString).sock",
            userDefaults: defaults,
            initialLanguage: .en
        )

        coord.applySnapshot(makeSnapshot(reviewQueue: [benignDrift]))
        XCTAssertTrue(coord.hasToolDriftInReviewQueue)
        XCTAssertFalse(coord.hasSecurityRiskDriftInReviewQueue)

        coord.applySnapshot(makeSnapshot(reviewQueue: [benignDrift, poisonedRiskFlagDrift]))
        XCTAssertTrue(coord.hasSecurityRiskDriftInReviewQueue)
    }

    // MARK: - 4. McpCardHelper.simpleStatusBadge

    @MainActor
    func testSimpleStatusBadgeClassifiesAllEntryStatesInEnAndVi() {
        let en = L10n(.en)
        let vi = L10n(.vi)

        let remote = makeEntry(name: "linear", status: .idle, configuredEnabled: true, isRemote: true)
        let remoteEn = McpCardHelper.simpleStatusBadge(for: remote, poolEntry: nil, l10n: en)
        let remoteVi = McpCardHelper.simpleStatusBadge(for: remote, poolEntry: nil, l10n: vi)
        XCTAssertEqual(remoteEn.icon, "cloud.fill")
        XCTAssertEqual(remoteEn.colorName, "cyan")
        XCTAssertTrue(remoteEn.label.contains("0 MB"))
        XCTAssertTrue(remoteVi.label.contains("Cloud"))

        let disabled = makeEntry(name: "slack", status: .stopped, configuredEnabled: false, pid: nil)
        let disabledEn = McpCardHelper.simpleStatusBadge(for: disabled, poolEntry: nil, l10n: en)
        let disabledVi = McpCardHelper.simpleStatusBadge(for: disabled, poolEntry: nil, l10n: vi)
        XCTAssertEqual(disabledEn.colorName, "secondary")
        XCTAssertEqual(disabledEn.label, "Off")
        XCTAssertEqual(disabledVi.label, "Đang tắt")

        let duplicate = makeEntry(
            name: "chrome",
            status: .duplicate,
            configuredEnabled: true,
            pid: 1234,
            memoryMb: 210,
            logicalDuplicateCount: 3
        )
        let dupEn = McpCardHelper.simpleStatusBadge(for: duplicate, poolEntry: nil, l10n: en)
        let dupVi = McpCardHelper.simpleStatusBadge(for: duplicate, poolEntry: nil, l10n: vi)
        XCTAssertEqual(dupEn.colorName, "orange")
        XCTAssertTrue(dupEn.label.contains("×3"))
        XCTAssertTrue(dupVi.label.contains("Chạy trùng ×3"))

        let orphan = makeEntry(
            name: "old-tool",
            status: .orphan,
            configuredEnabled: true,
            pid: 4321,
            memoryMb: 95
        )
        let orphanEn = McpCardHelper.simpleStatusBadge(for: orphan, poolEntry: nil, l10n: en)
        let orphanVi = McpCardHelper.simpleStatusBadge(for: orphan, poolEntry: nil, l10n: vi)
        XCTAssertEqual(orphanEn.colorName, "orange")
        XCTAssertTrue(orphanEn.label.contains("Leftover"))
        XCTAssertTrue(orphanVi.label.contains("Tiến trình thừa"))

        let sleeping = makeEntry(
            name: "github",
            status: .stopped,
            configuredEnabled: true,
            pid: nil,
            memoryMb: 0,
            proxyState: .sleeping,
            serverId: "srv-gh"
        )
        let sleepEn = McpCardHelper.simpleStatusBadge(for: sleeping, poolEntry: nil, l10n: en)
        let sleepVi = McpCardHelper.simpleStatusBadge(for: sleeping, poolEntry: nil, l10n: vi)
        XCTAssertEqual(sleepEn.colorName, "teal")
        XCTAssertEqual(sleepEn.icon, "moon.zzz.fill")
        XCTAssertTrue(sleepEn.label.contains("0 MB"))
        XCTAssertTrue(sleepVi.label.contains("Đang ngủ"))

        let running = makeEntry(
            name: "playwright",
            status: .active,
            configuredEnabled: true,
            pid: 5555,
            memoryMb: 180,
            proxyState: .active,
            serverId: "srv-pw"
        )
        let poolActive = SharedPoolEntryDto(
            serverId: "srv-pw",
            serverName: "playwright",
            shareMode: "shared",
            state: .active,
            physFootprintMb: 180,
            savedMb: 120
        )
        let runEn = McpCardHelper.simpleStatusBadge(for: running, poolEntry: poolActive, l10n: en)
        let runVi = McpCardHelper.simpleStatusBadge(for: running, poolEntry: poolActive, l10n: vi)
        XCTAssertEqual(runEn.colorName, "green")
        XCTAssertTrue(runEn.label.contains("180 MB"))
        XCTAssertTrue(runVi.label.contains("Đang chạy"))

        let standby = makeEntry(name: "notes", status: .stopped, configuredEnabled: true, pid: nil)
        let standbyEn = McpCardHelper.simpleStatusBadge(for: standby, poolEntry: nil, l10n: en)
        let standbyVi = McpCardHelper.simpleStatusBadge(for: standby, poolEntry: nil, l10n: vi)
        XCTAssertEqual(standbyEn.colorName, "secondary")
        XCTAssertTrue(standbyEn.label.contains("Standby"))
        XCTAssertTrue(standbyVi.label.contains("Sẵn sàng"))
    }

    // MARK: - 5. Bilingual L10n Parity (EN & VI non-empty and distinct)

    @MainActor
    func testV26L10nStringsNonEmptyAndDistinctAcrossEnAndVi() {
        let en = L10n(.en)
        let vi = L10n(.vi)

        let pairs: [(String, String, String)] = [
            ("tab.mcp.simple", en.tabTitle(.mcp, simpleMode: true), vi.tabTitle(.mcp, simpleMode: true)),
            ("tab.apps.simple", en.tabTitle(.apps, simpleMode: true), vi.tabTitle(.apps, simpleMode: true)),
            ("tab.profiles.simple", en.tabTitle(.profiles, simpleMode: true), vi.tabTitle(.profiles, simpleMode: true)),
            ("tab.ports.simple", en.tabTitle(.ports, simpleMode: true), vi.tabTitle(.ports, simpleMode: true)),
            ("uiMode.simple", en.uiModeLabel(.simple), vi.uiModeLabel(.simple)),
            ("uiMode.pro", en.uiModeLabel(.pro), vi.uiModeLabel(.pro)),
            ("uiModePickerHelp", en.uiModePickerHelp, vi.uiModePickerHelp),
            ("settingsUiModeTitle", en.settingsUiModeTitle, vi.settingsUiModeTitle),
            ("settingsUiModeSubtitle", en.settingsUiModeSubtitle, vi.settingsUiModeSubtitle),
            ("settingsLanguageLabel", en.settingsLanguageLabel, vi.settingsLanguageLabel),
            ("autopilotToggleTitle", en.autopilotToggleTitle, vi.autopilotToggleTitle),
            ("autopilotToggleSubtitle", en.autopilotToggleSubtitle, vi.autopilotToggleSubtitle),
            ("autopilotOptimizeNowButton", en.autopilotOptimizeNowButton, vi.autopilotOptimizeNowButton),
            ("autopilotEnabledNotice", en.autopilotEnabledNotice, vi.autopilotEnabledNotice),
            ("autopilotDisabledNotice", en.autopilotDisabledNotice, vi.autopilotDisabledNotice),
            ("autopilotOptimizeSummary.active", en.autopilotOptimizeSummary(freedMb: 120, wrappedCount: 2, sleptCount: 1, totalSavedMb: 340), vi.autopilotOptimizeSummary(freedMb: 120, wrappedCount: 2, sleptCount: 1, totalSavedMb: 340)),
            ("autopilotOptimizeSummary.idle", en.autopilotOptimizeSummary(freedMb: 0, wrappedCount: 0, sleptCount: 0, totalSavedMb: 0), vi.autopilotOptimizeSummary(freedMb: 0, wrappedCount: 0, sleptCount: 0, totalSavedMb: 0)),
            ("autopilotHeroActionNeeded", en.autopilotHeroActionNeeded(cleanableMb: 128, wrapCount: 3), vi.autopilotHeroActionNeeded(cleanableMb: 128, wrapCount: 3)),
            ("autopilotHeroActive", en.autopilotHeroActive(savedMb: 256, sleepingCount: 4), vi.autopilotHeroActive(savedMb: 256, sleepingCount: 4)),
            ("autopilotHeroPaused", en.autopilotHeroPaused, vi.autopilotHeroPaused),
            ("autopilotCardTitle", en.autopilotCardTitle, vi.autopilotCardTitle),
            ("autopilotBulletSleep", en.autopilotBulletSleep, vi.autopilotBulletSleep),
            ("autopilotBulletClean", en.autopilotBulletClean, vi.autopilotBulletClean),
            ("autopilotBulletProtect", en.autopilotBulletProtect, vi.autopilotBulletProtect),
            ("autopilotPresetLabel", en.autopilotPresetLabel, vi.autopilotPresetLabel),
            ("autopilotPresetHelp", en.autopilotPresetHelp, vi.autopilotPresetHelp),
            ("autopilotPreset5", en.autopilotPresetOption(minutes: 5), vi.autopilotPresetOption(minutes: 5)),
            ("autopilotPreset10", en.autopilotPresetOption(minutes: 10), vi.autopilotPresetOption(minutes: 10)),
            ("autopilotPreset20", en.autopilotPresetOption(minutes: 20), vi.autopilotPresetOption(minutes: 20)),
            ("settingsSimplePreferencesTitle", en.settingsSimplePreferencesTitle, vi.settingsSimplePreferencesTitle),
            ("settingsSimpleProtectedSubtitle", en.settingsSimpleProtectedSubtitle, vi.settingsSimpleProtectedSubtitle),
            ("reviewDriftSecurityAlertTitle", en.reviewDriftSecurityAlertTitle, vi.reviewDriftSecurityAlertTitle),
            ("reviewDriftBenignUpdateTitle", en.reviewDriftBenignUpdateTitle, vi.reviewDriftBenignUpdateTitle),
            ("reviewDriftApproveBenignButton", en.reviewDriftApproveBenignButton, vi.reviewDriftApproveBenignButton),
            ("simpleFilterAll", en.simpleFilterAll, vi.simpleFilterAll),
            ("simpleFilterRunning", en.simpleFilterRunning, vi.simpleFilterRunning),
            ("simpleFilterDuplicates", en.simpleFilterDuplicates, vi.simpleFilterDuplicates),
            ("simpleStatusRemote", en.simpleStatusRemote, vi.simpleStatusRemote),
            ("simpleStatusOff", en.simpleStatusOff, vi.simpleStatusOff),
            ("simpleStatusDuplicate", en.simpleStatusDuplicate(count: 2, mb: 100), vi.simpleStatusDuplicate(count: 2, mb: 100)),
            ("simpleStatusOrphan", en.simpleStatusOrphan(mb: 80), vi.simpleStatusOrphan(mb: 80)),
            ("simpleStatusSleeping", en.simpleStatusSleeping, vi.simpleStatusSleeping),
            ("simpleStatusRunning", en.simpleStatusRunning(mb: 150), vi.simpleStatusRunning(mb: 150)),
            ("simpleStatusStandby", en.simpleStatusStandby, vi.simpleStatusStandby),
            ("simpleSavedPill", en.simpleSavedPill(200), vi.simpleSavedPill(200)),
            ("simpleSubtitleRemote", en.simpleSubtitleRemote, vi.simpleSubtitleRemote),
            ("simpleSubtitleDisabled", en.simpleSubtitleDisabled, vi.simpleSubtitleDisabled),
            ("simpleSubtitleDuplicate", en.simpleSubtitleDuplicate, vi.simpleSubtitleDuplicate),
            ("simpleSubtitleWrapped", en.simpleSubtitleWrapped, vi.simpleSubtitleWrapped),
            ("simpleSubtitleCanWrap", en.simpleSubtitleCanWrap, vi.simpleSubtitleCanWrap),
            ("simpleSubtitleDirectToggleOnly", en.simpleSubtitleDirectToggleOnly, vi.simpleSubtitleDirectToggleOnly),
            ("simpleEnableAutoSleepButton", en.simpleEnableAutoSleepButton, vi.simpleEnableAutoSleepButton),
            ("simpleCleanButton", en.simpleCleanButton, vi.simpleCleanButton),
            ("simpleMoreActionsHelp", en.simpleMoreActionsHelp, vi.simpleMoreActionsHelp),
            ("simpleMenuWake", en.simpleMenuWake, vi.simpleMenuWake),
            ("simpleMenuSleep", en.simpleMenuSleep, vi.simpleMenuSleep),
            ("simpleMenuShare", en.simpleMenuShare, vi.simpleMenuShare),
            ("simpleMenuTools", en.simpleMenuTools, vi.simpleMenuTools),
            ("simpleMenuRevealConfig", en.simpleMenuRevealConfig, vi.simpleMenuRevealConfig),
            ("simpleMenuUnwrap", en.simpleMenuUnwrap, vi.simpleMenuUnwrap),
            ("simpleWarningBroken", en.simpleWarningBroken, vi.simpleWarningBroken),
            ("simpleWarningBlocked", en.simpleWarningBlocked, vi.simpleWarningBlocked),
        ]

        for (key, enVal, viVal) in pairs {
            XCTAssertFalse(enVal.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty EN string for \(key)")
            XCTAssertFalse(viVal.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, "Empty VI string for \(key)")
            XCTAssertNotEqual(enVal, viVal, "EN and VI strings should differ for \(key)")
        }
    }

    // MARK: - Helpers

    private func makeEntry(
        name: String,
        client: String = "cursor",
        status: McpStatusDto,
        configuredEnabled: Bool,
        pid: UInt32? = nil,
        memoryMb: UInt64 = 0,
        logicalDuplicateCount: Int = 0,
        proxyState: ProxyInstanceStateDto = .direct,
        serverId: String? = nil,
        isRemote: Bool = false
    ) -> McpEntryDto {
        McpEntryDto(
            name: name,
            client: client,
            status: status,
            configuredEnabled: configuredEnabled,
            projectScoped: false,
            pid: pid,
            selfPhysFootprintMb: memoryMb,
            treeUpperBoundMb: memoryMb,
            protected: false,
            canToggle: true,
            canKill: pid != nil,
            logicalDuplicateCount: logicalDuplicateCount,
            proxyState: proxyState,
            serverId: serverId,
            isRemote: isRemote
        )
    }

    private func makeSnapshot(reviewQueue: [ReviewQueueItemDto]) -> FullSnapshotDto {
        FullSnapshotDto(
            seq: 1,
            timestampUnixMs: 1_700_000_000_000,
            systemMemory: SystemMemoryDto(
                totalBytes: 17_179_869_184,
                usedBytes: 8_589_934_592,
                wiredBytes: 2_000_000_000,
                compressedBytes: 500_000_000,
                activeBytes: 4_000_000_000,
                inactiveBytes: 2_000_000_000,
                freeBytes: 8_589_934_592,
                swapTotalBytes: 0,
                swapUsedBytes: 0,
                pressure: .normal,
                pressureRaw: 1
            ),
            mcps: [],
            apps: [],
            profiles: [],
            autoReapSettings: AutoReapConfigDto(
                autoCleanOrphans: false,
                autoIdleEnabled: false,
                idleMinutes: 15,
                protectedApps: []
            ),
            daemonPid: 100,
            daemonSelfMb: 12,
            foregroundStateUnknown: false,
            reviewQueue: reviewQueue
        )
    }
}
