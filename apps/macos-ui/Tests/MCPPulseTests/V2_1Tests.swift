import Darwin
import Foundation
import XCTest
@testable import MCPPulse

final class V2_1Tests: XCTestCase {

    // MARK: - L10n & AppLanguage Tests

    @MainActor
    func testAppLanguageDefaultsToEnglishUnlessFirstPreferredLanguageIsVietnamese() {
        let suite = "dev.mcppulse.tests.lang.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        XCTAssertEqual(
            AppLanguage.resolveInitial(defaults: defaults, preferredLanguages: ["en-US"]),
            .en
        )
        XCTAssertEqual(
            AppLanguage.resolveInitial(defaults: defaults, preferredLanguages: ["ja-JP", "vi-VN"]),
            .en
        )
        XCTAssertEqual(
            AppLanguage.resolveInitial(defaults: defaults, preferredLanguages: ["vi-VN", "en-US"]),
            .vi
        )

        // Persisted preference overrides system locale.
        defaults.set(AppLanguage.en.rawValue, forKey: AppLanguage.userDefaultsKey)
        XCTAssertEqual(
            AppLanguage.resolveInitial(defaults: defaults, preferredLanguages: ["vi-VN"]),
            .en
        )
        defaults.set(AppLanguage.vi.rawValue, forKey: AppLanguage.userDefaultsKey)
        XCTAssertEqual(
            AppLanguage.resolveInitial(defaults: defaults, preferredLanguages: ["en-US"]),
            .vi
        )
    }

    @MainActor
    func testAppCoordinatorLanguageTogglePersistsAndUpdatesImmediately() {
        let suite = "dev.mcppulse.tests.langtoggle.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let coordinator = AppCoordinator(
            socketPath: "/tmp/nonexistent-\(UUID().uuidString).sock",
            userDefaults: defaults,
            initialLanguage: .en
        )
        XCTAssertEqual(coordinator.language, .en)
        XCTAssertEqual(coordinator.l10n.tabTitle(.mcp), "MCP Servers")

        coordinator.language = .vi
        XCTAssertEqual(defaults.string(forKey: AppLanguage.userDefaultsKey), "vi")
        XCTAssertEqual(coordinator.l10n.tabTitle(.mcp), "MCP & AI")
    }

    @MainActor
    func testL10nPluralsFormattersAndClientDisplayNames() {
        let en = L10n(.en)
        let vi = L10n(.vi)

        XCTAssertEqual(en.serverCount(0), "0 servers")
        XCTAssertEqual(en.serverCount(1), "1 server")
        XCTAssertEqual(en.serverCount(3), "3 servers")
        XCTAssertEqual(vi.serverCount(1), "1 server")
        XCTAssertEqual(vi.serverCount(3), "3 server")

        XCTAssertEqual(en.minuteCount(1), "1 minute")
        XCTAssertEqual(en.minuteCount(10), "10 minutes")
        XCTAssertEqual(vi.minuteCount(10), "10 phút")

        XCTAssertTrue(en.duplicateSummary(duplicateCount: 1, orphanCount: 2, cleanableMb: 256).contains("1 duplicate, 2 orphans"))
        XCTAssertTrue(vi.duplicateSummary(duplicateCount: 1, orphanCount: 2, cleanableMb: 256).contains("1 trùng lặp, 2 sót lại"))

        XCTAssertEqual(en.toolCount(12, cached: false), "Tools: 12")
        XCTAssertEqual(en.toolCount(12, cached: true), "Tools: 12 (cached)")
        XCTAssertEqual(vi.toolCount(12, cached: true), "Tools: 12 (đã lưu đệm)")

        XCTAssertFalse(en.formatByteCount(1_073_741_824).isEmpty)
        XCTAssertEqual(en.formatMemoryMB(512), "512 MB")
        XCTAssertEqual(en.formatMemoryMB(2048), "2.0 GB")

        XCTAssertEqual(en.clientDisplayName("cursor"), "Cursor")
        XCTAssertEqual(en.clientDisplayName("windsurf"), "Windsurf")
        XCTAssertEqual(en.clientDisplayName("antigravity"), "Antigravity")
        XCTAssertEqual(en.clientDisplayName("opencode"), "OpenCode")
        XCTAssertEqual(en.clientDisplayName("hermes"), "Hermes")
    }

    @MainActor
    func testL10nExhaustiveErrorMessagesAndUnknownFallback() {
        let knownCodes: [ErrorCode] = [
            .errUnsupportedVersion,
            .errFrameTooLarge,
            .errInvalidJson,
            .errBusy,
            .errMissingIdempotencyKey,
            .errTxInProgress,
            .errCasMismatch,
            .errConfigConflict,
            .errConfigParse,
            .errNeedsManualReview,
            .errForbiddenProtectedTarget,
            .errNonceExpired,
            .errKillInProgress,
            .errPidReused,
            .errNotFound,
            .errDaemonDown,
            .errNotInstalled,
            .errInternal,
            .errProtocolOrder,
            .errChallengeExpired,
            .errBrokerUnavailable,
            .errBrokerBudgetExceeded,
            .errStreamTimeout,
            .errUnsupportedWrap,
            .errAlreadyWrapped,
            .errNotWrapped,
        ]

        for lang in [L10n(.en), L10n(.vi)] {
            for code in knownCodes {
                let msg = lang.errorMessage(for: code, fallback: "detail")
                XCTAssertFalse(msg.isEmpty, "Empty message for \(code)")
            }

            let unknownMsg = lang.errorMessage(
                for: .unknown("ERR_FUTURE_V3"),
                fallback: "Unexpected protocol extension"
            )
            XCTAssertTrue(unknownMsg.contains("ERR_FUTURE_V3"))
            XCTAssertTrue(unknownMsg.contains("Unexpected protocol extension"))

            let emptyFallbackUnknown = lang.errorMessage(for: .unknown("ERR_CUSTOM"), fallback: "")
            XCTAssertTrue(emptyFallbackUnknown.contains("ERR_CUSTOM"))
        }
    }

    // MARK: - SettingsDraft Tests

    @MainActor
    func testSettingsDraftRecommendedSetupDiffAndDiscardRollback() {
        let initial = SettingsDraft(
            lazyIdleMinutes: 25,
            v2KillSwitchActive: true,
            autoCleanOrphans: false,
            autoIdleEnabled: true,
            autoIdleMinutes: 30,
            protectedApps: ["com.google.Chrome"],
            openCodeAutoSleepEnabled: false,
            openCodeAutoSleepDryRun: true,
            openCodeIdleMinutes: 20
        )

        var editor = SettingsEditorState(committed: initial)
        XCTAssertFalse(editor.isDirty)

        editor.applyRecommendedSetup()
        XCTAssertTrue(editor.isDirty)
        XCTAssertTrue(editor.showRecommendedBanner)

        // Verify recommended values & preserved protectedApps.
        XCTAssertFalse(editor.draft.v2KillSwitchActive)
        XCTAssertEqual(editor.draft.lazyIdleMinutes, 10)
        XCTAssertTrue(editor.draft.autoCleanOrphans)
        XCTAssertFalse(editor.draft.autoIdleEnabled)
        XCTAssertEqual(editor.draft.protectedApps, ["com.google.Chrome"])
        XCTAssertTrue(editor.draft.openCodeAutoSleepEnabled)
        XCTAssertTrue(editor.draft.openCodeAutoSleepDryRun)
        XCTAssertEqual(editor.draft.openCodeIdleMinutes, 15)

        let diffs = editor.draft.diffItems(from: editor.committed, l10n: L10n(.en))
        let byId = Dictionary(uniqueKeysWithValues: diffs.map { ($0.id, $0) })
        XCTAssertEqual(byId["start_on_demand_enabled"]?.oldValue, "OFF")
        XCTAssertEqual(byId["start_on_demand_enabled"]?.newValue, "ON")
        XCTAssertEqual(byId["start_on_demand_idle"]?.oldValue, "25 minutes")
        XCTAssertEqual(byId["start_on_demand_idle"]?.newValue, "10 minutes")
        XCTAssertEqual(byId["clean_orphans"]?.oldValue, "OFF")
        XCTAssertEqual(byId["clean_orphans"]?.newValue, "ON")
        XCTAssertEqual(byId["stop_direct_idle"]?.oldValue, "ON")
        XCTAssertEqual(byId["stop_direct_idle"]?.newValue, "OFF")
        XCTAssertEqual(byId["opencode_mode"]?.oldValue, "OFF")
        XCTAssertEqual(byId["opencode_mode"]?.newValue, "Preview only")
        XCTAssertEqual(byId["opencode_idle_minutes"]?.oldValue, "20 minutes")
        XCTAssertEqual(byId["opencode_idle_minutes"]?.newValue, "15 minutes")

        // Discard must strictly revert to committed pre-click values.
        editor.discard()
        XCTAssertFalse(editor.isDirty)
        XCTAssertFalse(editor.showRecommendedBanner)
        XCTAssertEqual(editor.draft, initial)
    }

    // MARK: - HelperInstaller Pure Helper Tests

    func testHelperInstallerTranslocationDetection() {
        XCTAssertFalse(HelperInstaller.isAppTranslocated(bundlePath: "/Applications/MCPPulse.app"))
        XCTAssertFalse(HelperInstaller.isAppTranslocated(bundlePath: "/Users/example/Applications/MCPPulse.app"))
        XCTAssertTrue(
            HelperInstaller.isAppTranslocated(
                bundlePath: "/private/var/folders/xx/abc/T/AppTranslocation/UUID/d/MCPPulse.app"
            )
        )
        XCTAssertTrue(
            HelperInstaller.isAppTranslocated(
                bundlePath: "/private/var/folders/xx/abc/T/MCPPulse.app"
            )
        )
        XCTAssertTrue(
            HelperInstaller.isAppTranslocated(
                bundlePath: "/Volumes/Dmg/AppTranslocation/MCPPulse.app"
            )
        )
    }

    func testHelperInstallerSemverComparisonAndParsing() {
        XCTAssertEqual(HelperInstaller.compareSemver("2.1.0", "2.1.0"), .orderedSame)
        XCTAssertEqual(HelperInstaller.compareSemver("v2.1.0", "2.1.0"), .orderedSame)
        XCTAssertEqual(HelperInstaller.compareSemver("2.2.0", "2.1.0"), .orderedDescending)
        XCTAssertEqual(HelperInstaller.compareSemver("2.10.0", "2.2.0"), .orderedDescending)
        XCTAssertEqual(HelperInstaller.compareSemver("2.0.9", "2.1.0"), .orderedAscending)
        XCTAssertEqual(HelperInstaller.compareSemver("2.1.0-rc.1", "2.1.0"), .orderedAscending)
        XCTAssertEqual(HelperInstaller.compareSemver("2.1.0", "2.1.0-rc.1"), .orderedDescending)

        XCTAssertEqual(
            HelperInstaller.parseSemver(fromVersionOutput: "mcp-pulse 2.2.0 (a1b2c3d)"),
            "2.2.0"
        )
        XCTAssertEqual(
            HelperInstaller.parseSemver(fromVersionOutput: "v2.1.0"),
            "2.1.0"
        )
        XCTAssertNil(HelperInstaller.parseSemver(fromVersionOutput: "unknown"))
    }

    func testHelperInstallerSha256ManifestVerification() throws {
        let tempRoot = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("mcppulse-manifest-\(UUID().uuidString)", isDirectory: true)
        let helpersDir = tempRoot.appendingPathComponent("Contents/Helpers", isDirectory: true)
        try FileManager.default.createDirectory(at: helpersDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        var hashes: [String: String] = [:]
        for bin in HelperInstaller.helperBinaries {
            let content = Data("#!/bin/sh\necho \(bin)\n".utf8)
            try content.write(to: helpersDir.appendingPathComponent(bin))
            hashes[bin] = HelperInstaller.sha256Hex(of: content)
        }

        let manifest = HelpersManifest(
            schemaVersion: 1,
            appVersion: "2.1.0",
            buildTimestamp: 1_700_000_000,
            sha256: hashes
        )
        let manifestData = try JSONEncoder().encode(manifest)
        try manifestData.write(to: helpersDir.appendingPathComponent("helpers-manifest.json"))

        let loaded = try HelperInstaller.loadAndVerifyManifest(in: helpersDir)
        XCTAssertEqual(loaded, manifest)

        // Tamper one binary -> checksum mismatch error.
        try Data("tampered".utf8).write(to: helpersDir.appendingPathComponent("mcp-pulse-broker"))
        XCTAssertThrowsError(try HelperInstaller.loadAndVerifyManifest(in: helpersDir)) { err in
            guard case HelperInstallerError.checksumMismatch(let binary, _, _) = err else {
                return XCTFail("Expected checksumMismatch, got \(err)")
            }
            XCTAssertEqual(binary, "mcp-pulse-broker")
        }
    }

    // MARK: - HelperInstaller Atomic Flow & Uninstall Tests

    func testHelperInstallerAtomicInstallDowngradeGuardRollbackGatekeeperAndUninstall() async throws {
        let sandbox = URL(fileURLWithPath: "/tmp/mcppulse-inst-\(UUID().uuidString)", isDirectory: true)
        let bundleURL = sandbox.appendingPathComponent("Applications/MCPPulse.app", isDirectory: true)
        let helpersDir = bundleURL.appendingPathComponent("Contents/Helpers", isDirectory: true)
        let homeDir = sandbox.appendingPathComponent("home", isDirectory: true)
        let localBin = homeDir.appendingPathComponent(".local/bin", isDirectory: true)
        let dataDir = homeDir.appendingPathComponent(".local/share/mcp-pulse", isDirectory: true)
        let backupsDir = dataDir.appendingPathComponent("backups", isDirectory: true)
        let epochsDir = dataDir.appendingPathComponent("epochs", isDirectory: true)
        let launchAgentsDir = homeDir.appendingPathComponent("Library/LaunchAgents", isDirectory: true)

        try FileManager.default.createDirectory(at: helpersDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: localBin, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: backupsDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: epochsDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: launchAgentsDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: sandbox) }

        var hashes: [String: String] = [:]
        for bin in HelperInstaller.helperBinaries {
            let bytes = Data("bundled-\(bin)-v2.1.0".utf8)
            try bytes.write(to: helpersDir.appendingPathComponent(bin))
            hashes[bin] = HelperInstaller.sha256Hex(of: bytes)
        }
        let manifest = HelpersManifest(
            schemaVersion: 1,
            appVersion: "2.1.0",
            buildTimestamp: 1_700_000_000,
            sha256: hashes
        )
        try JSONEncoder().encode(manifest).write(to: helpersDir.appendingPathComponent("helpers-manifest.json"))

        // Pre-seed older/newer installed binaries in ~/.local/bin for downgrade & rollback tests.
        let prevContent = Data("installed-mcp-pulse-v2.2.0".utf8)
        let cliPath = localBin.appendingPathComponent("mcp-pulse")
        try prevContent.write(to: cliPath)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: cliPath.path)

        let plistURL = launchAgentsDir.appendingPathComponent("dev.mcppulse.daemon.plist")
        try Data("<plist/>".utf8).write(to: plistURL)

        let sockPath = dataDir.appendingPathComponent("pulse.sock").path

        // 1. Downgrade guard blocks when installed 2.2.0 > bundled 2.1.0 and allowDowngrade == false.
        let downgradeEnv = HelperInstallerEnvironment(
            bundleURL: bundleURL,
            homeDirectory: homeDir,
            socketPath: sockPath,
            healthCheckTimeoutSeconds: 0.2,
            bootoutTimeoutSeconds: 0.2,
            pollIntervalNanoseconds: 10_000_000,
            runCommand: { exe, args in
                if exe.hasSuffix("/mcp-pulse") && args == ["--version"] {
                    return HelperCommandResult(exitCode: 0, stdout: "mcp-pulse 2.2.0 (abc)")
                }
                return HelperCommandResult(exitCode: 0)
            },
            probeSocket: { _ in true },
            verifyCodeSignature: { _, _ in }
        )
        let downgradeRes = await HelperInstaller(environment: downgradeEnv).installHelpers(allowDowngrade: false)
        XCTAssertEqual(downgradeRes, .confirmDowngrade(installed: "2.2.0", bundled: "2.1.0"))

        // 2. Rollback restores .prev binary if `mcp-pulse daemon install` fails!
        let failInstallEnv = HelperInstallerEnvironment(
            bundleURL: bundleURL,
            homeDirectory: homeDir,
            socketPath: sockPath,
            healthCheckTimeoutSeconds: 0.2,
            bootoutTimeoutSeconds: 0.2,
            pollIntervalNanoseconds: 10_000_000,
            runCommand: { exe, args in
                if exe == "/bin/launchctl" && args.first == "print" {
                    return HelperCommandResult(exitCode: 113)
                }
                if exe.hasSuffix("/mcp-pulse") && args == ["daemon", "install"] {
                    return HelperCommandResult(exitCode: 1, stderr: "mock daemon install failure")
                }
                return HelperCommandResult(exitCode: 0)
            },
            probeSocket: { _ in true },
            verifyCodeSignature: { _, _ in }
        )
        let failRes = await HelperInstaller(environment: failInstallEnv).installHelpers(allowDowngrade: true)
        guard case .failed = failRes else {
            return XCTFail("Expected .failed with rollback, got \(failRes)")
        }
        // Restored original v2.2.0 bytes!
        XCTAssertEqual(try Data(contentsOf: cliPath), prevContent)

        // 3. Successful install with allowDowngrade: true replaces binaries and cleans .prev.
        let successEnv = HelperInstallerEnvironment(
            bundleURL: bundleURL,
            homeDirectory: homeDir,
            socketPath: sockPath,
            healthCheckTimeoutSeconds: 0.3,
            bootoutTimeoutSeconds: 0.2,
            pollIntervalNanoseconds: 10_000_000,
            runCommand: { exe, args in
                if exe == "/bin/launchctl" && args.first == "print" {
                    return HelperCommandResult(exitCode: 113)
                }
                if exe.hasSuffix("/mcp-pulse") && args == ["--version"] {
                    return HelperCommandResult(exitCode: 0, stdout: "mcp-pulse 2.1.0 (def)")
                }
                return HelperCommandResult(exitCode: 0)
            },
            probeSocket: { _ in true },
            verifyCodeSignature: { _, _ in }
        )
        let okRes = await HelperInstaller(environment: successEnv).installHelpers(allowDowngrade: true)
        XCTAssertEqual(okRes, .installed(version: "2.1.0"))
        XCTAssertEqual(
            HelperInstaller.sha256Hex(of: try Data(contentsOf: cliPath)),
            hashes["mcp-pulse"]
        )
        XCTAssertFalse(FileManager.default.fileExists(atPath: localBin.appendingPathComponent(".mcp-pulse.prev").path))

        // 4. Exact SHA match skips copy and returns .alreadyUpToDate.
        let skipRes = await HelperInstaller(environment: successEnv).installHelpers(allowDowngrade: false)
        XCTAssertEqual(skipRes, .alreadyUpToDate(version: "2.1.0"))

        // 5. Gatekeeper detection (exit 137 / SIGKILL).
        let gatekeeperEnv = HelperInstallerEnvironment(
            bundleURL: bundleURL,
            homeDirectory: homeDir,
            socketPath: sockPath,
            healthCheckTimeoutSeconds: 0.2,
            bootoutTimeoutSeconds: 0.2,
            pollIntervalNanoseconds: 10_000_000,
            runCommand: { exe, args in
                if exe.hasSuffix("/mcp-pulse") && args == ["--version"] {
                    return HelperCommandResult(exitCode: 137, terminatedBySignal: SIGKILL)
                }
                return HelperCommandResult(exitCode: 0)
            },
            probeSocket: { _ in false },
            verifyCodeSignature: { _, _ in }
        )
        let gkRes = await HelperInstaller(environment: gatekeeperEnv).installHelpers(allowDowngrade: false)
        XCTAssertEqual(gkRes, .blockedByGatekeeper(command: HelperInstaller.gatekeeperFixCommand))

        // 6. Uninstall aborts if unwrapAll throws (binaries & plist remain intact).
        let installer = HelperInstaller(environment: successEnv)
        let abortRes = await installer.uninstallHelpers {
            throw HelperInstallerError.remainingWrappedServers(2)
        }
        guard case .aborted = abortRes else {
            return XCTFail("Expected uninstall to abort, got \(abortRes)")
        }
        XCTAssertTrue(FileManager.default.fileExists(atPath: cliPath.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: plistURL.path))

        // 7. Uninstall succeeds when unwrapAll succeeds: removes plist/sockets/epochs/binaries, keeps backups/.
        let backupFile = backupsDir.appendingPathComponent("cursor-backup.json")
        try Data("{}".utf8).write(to: backupFile)
        try Data().write(to: dataDir.appendingPathComponent("pulse.sock"))
        try Data().write(to: dataDir.appendingPathComponent("broker.sock"))
        try Data().write(to: dataDir.appendingPathComponent("broker-ctl.sock"))
        try Data("{}".utf8).write(to: epochsDir.appendingPathComponent("broker-epoch-1.json"))

        let uninstRes = await installer.uninstallHelpers {}
        XCTAssertEqual(uninstRes, .uninstalled)
        XCTAssertFalse(FileManager.default.fileExists(atPath: plistURL.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: cliPath.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: dataDir.appendingPathComponent("pulse.sock").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: dataDir.appendingPathComponent("broker.sock").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: dataDir.appendingPathComponent("broker-ctl.sock").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: epochsDir.appendingPathComponent("broker-epoch-1.json").path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: backupFile.path))

        // 8. Translocated app refuses install before copying.
        let translocatedEnv = HelperInstallerEnvironment(
            bundleURL: URL(fileURLWithPath: "/private/var/folders/xx/abc/T/AppTranslocation/UUID/d/MCPPulse.app"),
            homeDirectory: homeDir,
            socketPath: sockPath
        )
        let transRes = await HelperInstaller(environment: translocatedEnv).installHelpers(allowDowngrade: false)
        guard case .translocated = transRes else {
            return XCTFail("Expected .translocated, got \(transRes)")
        }

        // 9. Exclusive flock contention returns .alreadyInProgress.
        let lockPath = dataDir.appendingPathComponent("install.lock").path
        let lockFd = Darwin.open(lockPath, O_CREAT | O_RDWR, 0o600)
        XCTAssertGreaterThanOrEqual(lockFd, 0)
        defer { Darwin.close(lockFd) }

        typealias FlockFn = @convention(c) (Int32, Int32) -> Int32
        let sym = try XCTUnwrap(Darwin.dlsym(UnsafeMutableRawPointer(bitPattern: -2), "flock"))
        let flockFn = unsafeBitCast(sym, to: FlockFn.self)
        XCTAssertEqual(flockFn(lockFd, LOCK_EX | LOCK_NB), 0)
        defer { _ = flockFn(lockFd, LOCK_UN) }

        let lockRes = await HelperInstaller(environment: successEnv).installHelpers(allowDowngrade: false)
        XCTAssertEqual(lockRes, .alreadyInProgress)
    }

    @MainActor
    func testAppCoordinatorDismissRestartBannerAndSaveSettingsDraftOverSocket() async throws {
        let sockPath = "/tmp/mcppulse-v21-coord-\(getpid()).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let listenFd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(listenFd, 0)
        defer { Darwin.close(listenFd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(sockPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, b) in pathBytes.enumerated() {
                raw[idx] = b
            }
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(listenFd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        XCTAssertEqual(bindResult, 0)
        XCTAssertEqual(Darwin.listen(listenFd, 8), 0)

        let recorder = MockV21ServerState()
        let serverTask = Task.detached {
            for _ in 0..<4 {
                let connFd = Darwin.accept(listenFd, nil, nil)
                if connFd < 0 { break }
                Task.detached {
                    var noSigPipe: Int32 = 1
                    _ = Darwin.setsockopt(
                        connFd,
                        SOL_SOCKET,
                        SO_NOSIGPIPE,
                        &noSigPipe,
                        socklen_t(MemoryLayout<Int32>.size)
                    )
                    defer { Darwin.close(connFd) }

                    while true {
                        var header = [UInt8](repeating: 0, count: 5)
                        var got = 0
                        while got < 5 {
                            let n = header.withUnsafeMutableBytes { buf in
                                Darwin.recv(connFd, buf.baseAddress!.advanced(by: got), 5 - got, 0)
                            }
                            if n <= 0 { return }
                            got += n
                        }
                        let len = Int(header[1..<5].reduce(0 as UInt32) { ($0 << 8) | UInt32($1) })
                        var payload = [UInt8](repeating: 0, count: len)
                        var pGot = 0
                        while pGot < len {
                            let n = payload.withUnsafeMutableBytes { buf in
                                Darwin.recv(connFd, buf.baseAddress!.advanced(by: pGot), len - pGot, 0)
                            }
                            if n <= 0 { return }
                            pGot += n
                        }

                        guard let req = try? JSONDecoder().decode(RequestEnvelope.self, from: Data(payload)) else {
                            return
                        }
                        let reqId = req.requestId.uuidString.lowercased()
                        let respJson: String

                        switch req.command {
                        case .handshake:
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"daemon_major":2,"daemon_minor":3,"daemon_version":"2.3.0","capabilities":[]}}}
                            """
                        case .getSnapshot:
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"seq":1,"timestamp_unix_ms":1700000000000,"system_memory":{"total_bytes":25769803776,"used_bytes":12884901888,"wired_bytes":0,"compressed_bytes":0,"active_bytes":0,"inactive_bytes":0,"free_bytes":12884901888,"swap_total_bytes":0,"swap_used_bytes":0,"pressure":"normal"},"mcps":[],"apps":[],"profiles":[],"auto_reap_settings":{"auto_clean_orphans":false,"auto_idle_enabled":false,"idle_minutes":15,"protected_apps":[]},"daemon_pid":42,"daemon_self_mb":10,"foreground_state_unknown":false,"pending_restarts":[{"client":"cursor","client_display_name":"Cursor","server_count":1,"host_was_running":true,"host_still_running":true,"banner_dismissed":false}],"opencode_detected":false,"daemon_version":"2.1.0"}}}
                            """
                        case .getAudit:
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":[]}}
                            """
                        case .dismissRestartBanner(let client):
                            await recorder.record("dismiss:\(client)")
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}
                            """
                        case .updateLazyProxyConfig(let mins, let ks):
                            await recorder.record("lazy:\(mins):\(ks)")
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}
                            """
                        case .updateAutoReap(let orphans, let idle, let mins, _):
                            await recorder.record("reap:\(orphans):\(idle):\(mins)")
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}
                            """
                        case .updateOpenCodeAutoSleep(let enabled, let dry, let mins):
                            await recorder.record("opencode:\(enabled):\(dry):\(mins)")
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}
                            """
                        case .foregroundHeartbeat:
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}
                            """
                        case .subscribeEvents:
                            try? await Task.sleep(nanoseconds: 2_000_000_000)
                            return
                        default:
                            return
                        }

                        if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                            _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                        }
                    }
                }
            }
        }

        let suite = "dev.mcppulse.tests.v21coord.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coordinator = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )
        coordinator.start()
        defer { coordinator.stop() }

        for _ in 0..<40 {
            if coordinator.snapshot != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(coordinator.snapshot?.daemonVersion, "2.1.0")
        XCTAssertEqual(coordinator.snapshot?.pendingRestarts.first?.client, "cursor")

        coordinator.dismissRestartBanner(client: "cursor")

        let snap = try XCTUnwrap(coordinator.snapshot)
        let committed = SettingsDraft(snapshot: snap)
        let recommended = SettingsDraft.recommended(preserving: committed)
        var savedCallbackCalled = false
        coordinator.saveSettingsDraft(recommended, from: committed) {
            savedCallbackCalled = true
        }

        for _ in 0..<40 {
            let count = await recorder.commands.count
            if count >= 3 && savedCallbackCalled { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }

        let recorded = await recorder.commands
        XCTAssertTrue(recorded.contains("dismiss:cursor"))
        XCTAssertTrue(recorded.contains("reap:true:false:15"))
        XCTAssertTrue(recorded.contains("opencode:true:true:15"))
        XCTAssertTrue(savedCallbackCalled)

        serverTask.cancel()
    }

    // MARK: - v2.1 Wire Contract & Backwards Compatibility Tests

    func testV21CommandDismissRestartBannerAndErrorCodeFallback() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let cmd = Command.dismissRestartBanner(client: "cursor")
        XCTAssertTrue(cmd.isMutation)
        let cmdData = try encoder.encode(cmd)
        let obj = try XCTUnwrap(try JSONSerialization.jsonObject(with: cmdData) as? [String: Any])
        XCTAssertEqual(obj["type"] as? String, "dismiss_restart_banner")
        XCTAssertEqual(obj["client"] as? String, "cursor")
        XCTAssertEqual(try decoder.decode(Command.self, from: cmdData), cmd)

        // ERR_CONFIG_PARSE & unknown ErrorCode fallback
        let parseCode = try decoder.decode(ErrorCode.self, from: Data(#""ERR_CONFIG_PARSE""#.utf8))
        XCTAssertEqual(parseCode, .errConfigParse)
        XCTAssertEqual(String(data: try encoder.encode(parseCode), encoding: .utf8), #""ERR_CONFIG_PARSE""#)

        let unknownCode = try decoder.decode(ErrorCode.self, from: Data(#""ERR_FUTURE_V3_ONLY""#.utf8))
        XCTAssertEqual(unknownCode, .unknown("ERR_FUTURE_V3_ONLY"))
        XCTAssertEqual(String(data: try encoder.encode(unknownCode), encoding: .utf8), #""ERR_FUTURE_V3_ONLY""#)
    }

    func testV21SnapshotDecodingAndV20BackwardsCompatibility() throws {
        let decoder = JSONDecoder()

        // v2.0 JSON omitting all v2.1 fields must still decode with safe defaults.
        let v20Json = Data(
            """
            {
              "seq": 10,
              "timestamp_unix_ms": 1700000000000,
              "system_memory": {
                "total_bytes": 25769803776,
                "used_bytes": 12884901888,
                "wired_bytes": 0,
                "compressed_bytes": 0,
                "active_bytes": 0,
                "inactive_bytes": 0,
                "free_bytes": 12884901888,
                "swap_total_bytes": 0,
                "swap_used_bytes": 0,
                "pressure": "normal"
              },
              "mcps": [
                {
                  "name": "context7",
                  "client": "cursor",
                  "description_vi": "Tra cứu tài liệu",
                  "status": "ACTIVE",
                  "configured_enabled": true,
                  "project_scoped": false,
                  "self_phys_footprint_mb": 40,
                  "tree_upper_bound_mb": 45,
                  "protected": false,
                  "can_toggle": true,
                  "can_kill": true
                }
              ],
              "apps": [],
              "profiles": [
                {
                  "name": "minimal",
                  "display_name_vi": "Tiết kiệm",
                  "description_vi": "Chỉ giữ thiết yếu",
                  "builtin": true,
                  "active": false
                }
              ],
              "auto_reap_settings": {
                "auto_clean_orphans": false,
                "auto_idle_enabled": false,
                "idle_minutes": 15,
                "protected_apps": []
              },
              "daemon_pid": 99,
              "daemon_self_mb": 12,
              "foreground_state_unknown": false
            }
            """.utf8
        )

        let v20Snap = try decoder.decode(FullSnapshotDto.self, from: v20Json)
        XCTAssertTrue(v20Snap.pendingRestarts.isEmpty)
        XCTAssertFalse(v20Snap.opencodeDetected)
        XCTAssertEqual(v20Snap.daemonVersion, "")
        XCTAssertEqual(v20Snap.mcps[0].descriptionEn, "")
        XCTAssertFalse(v20Snap.mcps[0].isRemote)
        XCTAssertNil(v20Snap.mcps[0].toolsCount)
        XCTAssertFalse(v20Snap.mcps[0].toolsCached)
        XCTAssertFalse(v20Snap.mcps[0].restartRequired)
        XCTAssertEqual(v20Snap.profiles[0].displayNameEn, "")
        XCTAssertEqual(v20Snap.profiles[0].descriptionEn, "")

        // Full v2.1 snapshot decoding.
        let v21Json = Data(
            """
            {
              "seq": 11,
              "timestamp_unix_ms": 1700000001000,
              "system_memory": {
                "total_bytes": 25769803776,
                "used_bytes": 12884901888,
                "wired_bytes": 0,
                "compressed_bytes": 0,
                "active_bytes": 0,
                "inactive_bytes": 0,
                "free_bytes": 12884901888,
                "swap_total_bytes": 0,
                "swap_used_bytes": 0,
                "pressure": "normal"
              },
              "mcps": [
                {
                  "name": "context7",
                  "client": "cursor",
                  "description_vi": "Tra cứu tài liệu",
                  "description_en": "Up-to-date library docs",
                  "status": "ACTIVE",
                  "configured_enabled": true,
                  "project_scoped": false,
                  "self_phys_footprint_mb": 0,
                  "tree_upper_bound_mb": 0,
                  "protected": false,
                  "can_toggle": true,
                  "can_kill": false,
                  "proxy_state": "SLEEPING",
                  "can_wrap": true,
                  "is_remote": false,
                  "tools_count": 7,
                  "tools_cached": true,
                  "restart_required": true
                },
                {
                  "name": "remote-figma",
                  "client": "windsurf",
                  "description_vi": "Figma MCP từ xa",
                  "description_en": "Remote Figma MCP",
                  "status": "HOST_MANAGED",
                  "configured_enabled": true,
                  "project_scoped": false,
                  "self_phys_footprint_mb": 0,
                  "tree_upper_bound_mb": 0,
                  "protected": false,
                  "can_toggle": true,
                  "can_kill": false,
                  "proxy_state": "DIRECT",
                  "can_wrap": false,
                  "is_remote": true
                }
              ],
              "apps": [],
              "profiles": [
                {
                  "name": "minimal",
                  "display_name_vi": "Tiết kiệm",
                  "description_vi": "Chỉ giữ thiết yếu",
                  "display_name_en": "Minimal",
                  "description_en": "Keep only essential MCPs",
                  "builtin": true,
                  "active": true
                }
              ],
              "auto_reap_settings": {
                "auto_clean_orphans": true,
                "auto_idle_enabled": false,
                "idle_minutes": 15,
                "protected_apps": []
              },
              "daemon_pid": 99,
              "daemon_self_mb": 14,
              "foreground_state_unknown": false,
              "pending_restarts": [
                {
                  "client": "cursor",
                  "client_display_name": "Cursor",
                  "server_count": 2,
                  "host_was_running": true,
                  "host_still_running": true,
                  "banner_dismissed": false
                }
              ],
              "opencode_detected": true,
              "daemon_version": "2.1.0"
            }
            """.utf8
        )

        let v21Snap = try decoder.decode(FullSnapshotDto.self, from: v21Json)
        XCTAssertTrue(v21Snap.opencodeDetected)
        XCTAssertEqual(v21Snap.daemonVersion, "2.1.0")
        XCTAssertEqual(v21Snap.pendingRestarts.count, 1)
        XCTAssertEqual(v21Snap.pendingRestarts[0].client, "cursor")
        XCTAssertEqual(v21Snap.pendingRestarts[0].clientDisplayName, "Cursor")
        XCTAssertEqual(v21Snap.pendingRestarts[0].serverCount, 2)
        XCTAssertTrue(v21Snap.pendingRestarts[0].hostWasRunning)
        XCTAssertTrue(v21Snap.pendingRestarts[0].hostStillRunning)
        XCTAssertFalse(v21Snap.pendingRestarts[0].bannerDismissed)

        XCTAssertEqual(v21Snap.mcps[0].descriptionEn, "Up-to-date library docs")
        XCTAssertEqual(v21Snap.mcps[0].toolsCount, 7)
        XCTAssertTrue(v21Snap.mcps[0].toolsCached)
        XCTAssertTrue(v21Snap.mcps[0].restartRequired)
        XCTAssertFalse(v21Snap.mcps[0].isRemote)

        XCTAssertTrue(v21Snap.mcps[1].isRemote)
        XCTAssertNil(v21Snap.mcps[1].toolsCount)

        XCTAssertEqual(v21Snap.profiles[0].displayNameEn, "Minimal")
        XCTAssertEqual(v21Snap.profiles[0].descriptionEn, "Keep only essential MCPs")
    }
}

private actor MockV21ServerState {
    private(set) var commands: [String] = []

    func record(_ command: String) {
        commands.append(command)
    }
}
