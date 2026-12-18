import AppKit
import Darwin
import Foundation
import Security

public enum AppTerminatorError: Error, Sendable, Equatable {
    case emptyBundleId
    case unallowedRestartTarget(String)
    case cliHostCannotRestartGui(String)
    case appNotFound(String)
    case unsafeBundlePath(String)
    case invalidCodeSignature(String, OSStatus)
}

public enum RestartHostOutcome: Sendable, Equatable {
    case restarted(bundleId: String)
    case launched(bundleId: String)
    case cliReloadHintNeeded(client: String)
    case failed(AppTerminatorError)
}

public struct InspectedRunningApp: Sendable, Equatable {
    public let pid: pid_t
    public let bundleId: String
    public let bundleExtension: String?
    public let isRegularActivation: Bool
    public let startAbstime: UInt64

    public init(
        pid: pid_t,
        bundleId: String,
        bundleExtension: String? = "app",
        isRegularActivation: Bool = true,
        startAbstime: UInt64
    ) {
        self.pid = pid
        self.bundleId = bundleId
        self.bundleExtension = bundleExtension
        self.isRegularActivation = isRegularActivation
        self.startAbstime = startAbstime
    }
}

public enum AppTerminator {
    /// Strict static allowlist of GUI AI host `.app` bundle IDs (`G0-H8`, `crates/core/src/macos/bundle.rs`).
    /// CLI hosts (`claude_code`, `codex`, `opencode*`, `hermes`) MUST NEVER be mapped to GUI `.app` targets.
    public static let allowedGuiHostBundleIds: Set<String> = [
        "com.anthropic.claudefordesktop",
        "com.todesktop.230313mzl4w4u92",
        "com.microsoft.VSCode",
        "com.microsoft.VSCodeInsiders",
        "com.exafunction.windsurf",
        "com.google.antigravity",
        "com.stablyai.orca",
        "com.openai.chat",
        "com.openai.codex",
    ]

    public static let cliOnlyClientSlugs: Set<String> = [
        "claude_code",
        "codex",
        "opencode",
        "opencode_jsonc",
        "opencode_json",
        "hermes",
        "gemini_cli",
    ]

    public typealias ProcessInspector = @MainActor (pid_t) -> InspectedRunningApp?
    public typealias ProcessTerminator = @MainActor (pid_t) -> Bool
    public typealias BundleLocator = @Sendable (String) -> URL?
    public typealias SignatureVerifier = @Sendable (URL, String) throws -> Void

    /// Reads kernel `ri_proc_start_abstime` via `proc_pid_rusage(RUSAGE_INFO_V2)` to guard against PID reuse (`NEW-H7`).
    public static func readProcessStartAbstime(pid: pid_t) -> UInt64? {
        guard pid > 0 else { return nil }
        var info = Darwin.rusage_info_v2()
        let rc = withUnsafeMutablePointer(to: &info) { ptr -> Int32 in
            ptr.withMemoryRebound(to: Darwin.rusage_info_t?.self, capacity: 1) { reboundPtr in
                Darwin.proc_pid_rusage(pid, RUSAGE_INFO_V2, reboundPtr)
            }
        }
        guard rc == 0, info.ri_proc_start_abstime > 0 else {
            return nil
        }
        return info.ri_proc_start_abstime
    }

    @MainActor
    public static func liveInspectRunningApp(pid: pid_t) -> InspectedRunningApp? {
        guard pid > 0,
              let runningApp = NSRunningApplication(processIdentifier: pid),
              let bundleId = runningApp.bundleIdentifier,
              !bundleId.isEmpty,
              let startAbstime = readProcessStartAbstime(pid: pid)
        else {
            return nil
        }
        return InspectedRunningApp(
            pid: pid,
            bundleId: bundleId,
            bundleExtension: runningApp.bundleURL?.pathExtension.lowercased(),
            isRegularActivation: runningApp.activationPolicy == .regular,
            startAbstime: startAbstime
        )
    }

    @MainActor
    public static func liveTerminateRunningApp(pid: pid_t) -> Bool {
        guard pid > 0, let runningApp = NSRunningApplication(processIdentifier: pid) else {
            return false
        }
        return runningApp.terminate()
    }

    /// Gracefully quits a macOS `.app` User Application using `NSRunningApplication.terminate()`.
    /// Strictly requires a non-empty exact `bundleId` AND `(pid, expectedStartAbstime)` identity match (`NEW-H7`).
    @MainActor
    public static func gracefulQuit(
        bundleId: String,
        pid: pid_t,
        expectedStartAbstime: UInt64,
        inspect: ProcessInspector = AppTerminator.liveInspectRunningApp,
        terminate: ProcessTerminator = AppTerminator.liveTerminateRunningApp
    ) -> Bool {
        let trimmedBundleId = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedBundleId.isEmpty, pid > 0, expectedStartAbstime > 0 else {
            return false
        }
        guard let inspected = inspect(pid), inspected.pid == pid else {
            return false
        }
        guard !inspected.bundleId.isEmpty,
              inspected.bundleId == trimmedBundleId,
              inspected.startAbstime == expectedStartAbstime
        else {
            return false
        }
        let isAppBundle = inspected.bundleExtension?.lowercased() == "app" || inspected.isRegularActivation
        guard isAppBundle else {
            return false
        }
        return terminate(pid)
    }

    public static func isRestartAllowed(
        clientSlug: String,
        restartActionKind: String?,
        targetBundleId: String?
    ) -> Bool {
        let normalizedClient = clientSlug.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if cliOnlyClientSlugs.contains(normalizedClient) {
            return false
        }
        if let kind = restartActionKind?.trimmingCharacters(in: .whitespacesAndNewlines),
           !kind.isEmpty,
           kind != "quit_and_relaunch"
        {
            return false
        }
        guard let targetBundleId = targetBundleId?.trimmingCharacters(in: .whitespacesAndNewlines),
              allowedGuiHostBundleIds.contains(targetBundleId)
        else {
            return false
        }
        return true
    }

    /// Validates that a GUI restart target belongs to the strict static allowlist, resides inside
    /// `/Applications` or `~/Applications` without symlink escape, matches `CFBundleIdentifier`,
    /// and passes Apple/vendor `SecStaticCodeCheckValidity` (`G0-H8`).
    public static func validatedRestartApp(
        bundleId: String,
        homeDirectory: String? = nil,
        bundleLocator: BundleLocator = AppTerminator.liveLocateApplicationBundle,
        signatureVerifier: SignatureVerifier = AppTerminator.liveVerifyAppSignature
    ) throws -> URL {
        let trimmedId = bundleId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedId.isEmpty else {
            throw AppTerminatorError.emptyBundleId
        }
        guard allowedGuiHostBundleIds.contains(trimmedId) else {
            throw AppTerminatorError.unallowedRestartTarget(trimmedId)
        }
        guard let rawURL = bundleLocator(trimmedId) else {
            throw AppTerminatorError.appNotFound(trimmedId)
        }

        let rawPath = rawURL.path
        var st = Darwin.stat()
        guard Darwin.lstat(rawPath, &st) == 0 else {
            throw AppTerminatorError.unsafeBundlePath(rawPath)
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR else {
            throw AppTerminatorError.unsafeBundlePath(rawPath)
        }

        let canonicalURL = rawURL.resolvingSymlinksInPath().standardizedFileURL
        let canonicalPath = canonicalURL.path
        let home = homeDirectory
            ?? ProcessInfo.processInfo.environment["HOME"]
            ?? NSHomeDirectory()
        let userAppsRaw = (home as NSString).appendingPathComponent("Applications")
        let canonicalUserApps = URL(fileURLWithPath: userAppsRaw).resolvingSymlinksInPath().standardizedFileURL.path
        let canonicalSystemApps = URL(fileURLWithPath: "/Applications").resolvingSymlinksInPath().standardizedFileURL.path

        let inSystemApps = canonicalPath.hasPrefix(canonicalSystemApps + "/")
            || canonicalPath.hasPrefix("/Applications/")
        let inUserApps = canonicalPath.hasPrefix(canonicalUserApps + "/")
        guard (inSystemApps || inUserApps), canonicalURL.pathExtension.lowercased() == "app" else {
            throw AppTerminatorError.unsafeBundlePath(canonicalPath)
        }

        guard let bundle = Bundle(url: canonicalURL),
              bundle.bundleIdentifier == trimmedId
        else {
            throw AppTerminatorError.unallowedRestartTarget(trimmedId)
        }

        try signatureVerifier(canonicalURL, trimmedId)
        return canonicalURL
    }

    public static func liveLocateApplicationBundle(bundleId: String) -> URL? {
        if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleId) {
            return url
        }
        let home = ProcessInfo.processInfo.environment["HOME"] ?? NSHomeDirectory()
        let searchRoots = [
            "/Applications",
            (home as NSString).appendingPathComponent("Applications"),
        ]
        for root in searchRoots {
            guard let items = try? FileManager.default.contentsOfDirectory(
                at: URL(fileURLWithPath: root, isDirectory: true),
                includingPropertiesForKeys: nil
            ) else {
                continue
            }
            for item in items where item.pathExtension.lowercased() == "app" {
                var st = Darwin.stat()
                guard Darwin.lstat(item.path, &st) == 0,
                      (st.st_mode & S_IFMT) == S_IFDIR
                else {
                    continue
                }
                if Bundle(url: item)?.bundleIdentifier == bundleId {
                    return item
                }
            }
        }
        return nil
    }

    public static func liveVerifyAppSignature(appURL: URL, expectedBundleId: String) throws {
        var staticCode: SecStaticCode?
        let createStatus = SecStaticCodeCreateWithPath(appURL as CFURL, SecCSFlags(), &staticCode)
        guard createStatus == errSecSuccess, let staticCode else {
            throw AppTerminatorError.invalidCodeSignature(appURL.path, createStatus)
        }

        var requirement: SecRequirement?
        let reqCreateStatus = SecRequirementCreateWithString(
            "anchor apple generic" as CFString,
            SecCSFlags(),
            &requirement
        )
        guard reqCreateStatus == errSecSuccess, let requirement else {
            throw AppTerminatorError.invalidCodeSignature(appURL.path, reqCreateStatus)
        }

        let validStatus = SecStaticCodeCheckValidity(staticCode, SecCSFlags(), requirement)
        guard validStatus == errSecSuccess else {
            throw AppTerminatorError.invalidCodeSignature(appURL.path, validStatus)
        }

        var infoRef: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(staticCode, infoFlags, &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any],
              let actualId = info[kSecCodeInfoIdentifier as String] as? String,
              actualId == expectedBundleId
        else {
            throw AppTerminatorError.invalidCodeSignature(appURL.path, errSecCSInfoPlistFailed)
        }
    }

    @MainActor
    public static func restartGuiHostApp(
        clientSlug: String,
        restartActionKind: String?,
        targetBundleId: String?,
        homeDirectory: String? = nil
    ) async -> RestartHostOutcome {
        guard isRestartAllowed(
            clientSlug: clientSlug,
            restartActionKind: restartActionKind,
            targetBundleId: targetBundleId
        ), let bundleId = targetBundleId?.trimmingCharacters(in: .whitespacesAndNewlines) else {
            let normalized = clientSlug.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if cliOnlyClientSlugs.contains(normalized) || restartActionKind == "cli_reload_hint" {
                return .cliReloadHintNeeded(client: clientSlug)
            }
            return .failed(.unallowedRestartTarget(targetBundleId ?? clientSlug))
        }

        let appURL: URL
        do {
            appURL = try validatedRestartApp(bundleId: bundleId, homeDirectory: homeDirectory)
        } catch let error as AppTerminatorError {
            return .failed(error)
        } catch {
            return .failed(.unsafeBundlePath(bundleId))
        }

        let runningApps = NSRunningApplication.runningApplications(withBundleIdentifier: bundleId)
        var didTerminate = false
        for running in runningApps {
            let pid = running.processIdentifier
            guard let startAbstime = readProcessStartAbstime(pid: pid) else { continue }
            if gracefulQuit(bundleId: bundleId, pid: pid, expectedStartAbstime: startAbstime) {
                didTerminate = true
            }
        }

        if didTerminate {
            let deadline = Date().addingTimeInterval(3.0)
            while Date() < deadline {
                let stillAlive = NSRunningApplication.runningApplications(withBundleIdentifier: bundleId)
                    .contains { !$0.isTerminated }
                if !stillAlive {
                    break
                }
                try? await Task.sleep(nanoseconds: 100_000_000)
            }
        }

        let config = NSWorkspace.OpenConfiguration()
        config.activates = true
        do {
            _ = try await NSWorkspace.shared.openApplication(at: appURL, configuration: config)
            return didTerminate ? .restarted(bundleId: bundleId) : .launched(bundleId: bundleId)
        } catch {
            return .failed(.appNotFound(bundleId))
        }
    }
}
