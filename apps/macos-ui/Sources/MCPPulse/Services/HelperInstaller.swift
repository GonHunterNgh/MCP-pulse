import CryptoKit
import Darwin
import Foundation

public struct HelpersManifest: Codable, Sendable, Equatable {
    public let schemaVersion: Int
    public let appVersion: String
    public let buildTimestamp: UInt64
    public let sha256: [String: String]

    public enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case appVersion = "app_version"
        case buildTimestamp = "build_timestamp"
        case sha256
    }

    public init(
        schemaVersion: Int,
        appVersion: String,
        buildTimestamp: UInt64,
        sha256: [String: String]
    ) {
        self.schemaVersion = schemaVersion
        self.appVersion = appVersion
        self.buildTimestamp = buildTimestamp
        self.sha256 = sha256
    }
}

public enum HelperInstallResult: Sendable, Equatable {
    case installed(version: String)
    case alreadyUpToDate(version: String)
    case translocated(bundlePath: String)
    case alreadyInProgress
    case confirmDowngrade(installed: String, bundled: String)
    case blockedByGatekeeper(command: String)
    case missingBundledHelpers(String)
    case failed(String)
}

public enum HelperUninstallResult: Sendable, Equatable {
    case uninstalled
    case aborted(String)
}

public enum HelperInstallerError: Error, Sendable, Equatable, LocalizedError {
    case missingManifest(String)
    case invalidManifest(String)
    case missingBinary(String)
    case checksumMismatch(binary: String, expected: String, actual: String)
    case posixFailure(String)
    case remainingWrappedServers(Int)
    case remainingSyncedLinks(Int)
    case unwrapErrors([String])

    public var errorDescription: String? {
        switch self {
        case .missingManifest(let path):
            return "Missing helpers manifest at \(path)"
        case .invalidManifest(let detail):
            return "Invalid helpers manifest: \(detail)"
        case .missingBinary(let path):
            return "Missing bundled helper binary at \(path)"
        case .checksumMismatch(let binary, let expected, let actual):
            return "SHA-256 mismatch for \(binary): expected \(expected), got \(actual)"
        case .posixFailure(let detail):
            return detail
        case .remainingWrappedServers(let count):
            return "Cannot uninstall while \(count) wrapped server(s) still remain."
        case .remainingSyncedLinks(let count):
            return "Cannot uninstall while \(count) synced cross-app link(s) still remain."
        case .unwrapErrors(let errors):
            return "Failed to restore wrapped servers: \(errors.joined(separator: "; "))"
        }
    }
}

public struct HelperCommandResult: Sendable, Equatable {
    public let exitCode: Int32
    public let terminatedBySignal: Int32?
    public let stdout: String
    public let stderr: String

    public init(
        exitCode: Int32,
        terminatedBySignal: Int32? = nil,
        stdout: String = "",
        stderr: String = ""
    ) {
        self.exitCode = exitCode
        self.terminatedBySignal = terminatedBySignal
        self.stdout = stdout
        self.stderr = stderr
    }

    public var isSuccess: Bool {
        exitCode == 0 && terminatedBySignal == nil
    }

    public var isGatekeeperKilled: Bool {
        exitCode == 137 || terminatedBySignal == SIGKILL
    }
}

public struct HelperInstallerEnvironment: Sendable {
    public let bundleURL: URL
    public let homeDirectory: URL
    public let uid: uid_t
    public let socketPath: String
    public let healthCheckTimeoutSeconds: TimeInterval
    public let bootoutTimeoutSeconds: TimeInterval
    public let pollIntervalNanoseconds: UInt64
    public let runCommand: @Sendable (String, [String]) async -> HelperCommandResult
    public let probeSocket: @Sendable (String) async -> Bool

    public init(
        bundleURL: URL = Bundle.main.bundleURL,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        uid: uid_t = Darwin.getuid(),
        socketPath: String? = nil,
        healthCheckTimeoutSeconds: TimeInterval = 5.0,
        bootoutTimeoutSeconds: TimeInterval = 3.0,
        pollIntervalNanoseconds: UInt64 = 200_000_000,
        runCommand: @escaping @Sendable (String, [String]) async -> HelperCommandResult = HelperInstallerEnvironment.liveRunCommand,
        probeSocket: @escaping @Sendable (String) async -> Bool = HelperInstallerEnvironment.liveProbeSocket
    ) {
        self.bundleURL = bundleURL
        self.homeDirectory = homeDirectory
        self.uid = uid
        self.socketPath = socketPath
            ?? SocketPathResolver.resolveSocketPath(homeDirectory: homeDirectory.path, uid: uid)
        self.healthCheckTimeoutSeconds = healthCheckTimeoutSeconds
        self.bootoutTimeoutSeconds = bootoutTimeoutSeconds
        self.pollIntervalNanoseconds = pollIntervalNanoseconds
        self.runCommand = runCommand
        self.probeSocket = probeSocket
    }

    public static let live = HelperInstallerEnvironment()

    public var helpersDirectoryURL: URL {
        bundleURL.appendingPathComponent("Contents/Helpers", isDirectory: true)
    }

    public var localBinURL: URL {
        homeDirectory.appendingPathComponent(".local/bin", isDirectory: true)
    }

    public var dataDirURL: URL {
        homeDirectory.appendingPathComponent(".local/share/mcp-pulse", isDirectory: true)
    }

    public var launchAgentsPlistURL: URL {
        homeDirectory
            .appendingPathComponent("Library/LaunchAgents", isDirectory: true)
            .appendingPathComponent("\(HelperInstaller.launchdLabel).plist", isDirectory: false)
    }

    public var launchdServiceTarget: String {
        "gui/\(uid)/\(HelperInstaller.launchdLabel)"
    }

    public var launchdDomainTarget: String {
        "gui/\(uid)"
    }

    public static func liveRunCommand(_ executablePath: String, _ arguments: [String]) async -> HelperCommandResult {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: executablePath)
                process.arguments = arguments

                let outPipe = Pipe()
                let errPipe = Pipe()
                process.standardOutput = outPipe
                process.standardError = errPipe

                do {
                    try process.run()
                } catch {
                    continuation.resume(
                        returning: HelperCommandResult(
                            exitCode: 127,
                            terminatedBySignal: nil,
                            stdout: "",
                            stderr: error.localizedDescription
                        )
                    )
                    return
                }

                let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
                let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()

                let stdout = String(data: outData, encoding: .utf8) ?? ""
                let stderr = String(data: errData, encoding: .utf8) ?? ""
                let sig: Int32? = process.terminationReason == .uncaughtSignal
                    ? process.terminationStatus
                    : nil
                let exitCode: Int32 = process.terminationReason == .uncaughtSignal
                    ? 128 + process.terminationStatus
                    : process.terminationStatus

                continuation.resume(
                    returning: HelperCommandResult(
                        exitCode: exitCode,
                        terminatedBySignal: sig,
                        stdout: stdout,
                        stderr: stderr
                    )
                )
            }
        }
    }

    public static func liveProbeSocket(_ socketPath: String) async -> Bool {
        do {
            let stream = try await POSIXUnixStream.connect(path: socketPath, timeoutSeconds: 0.75)
            do {
                let req = RequestEnvelope(requestId: UUID(), command: .status(compact: true))
                let frame = try IPCFrameCodec.encodeFrame(JSONEncoder().encode(req))
                try await stream.writeAll(frame)
                let responseBytes = try await IPCFrameCodec.readFrame { count in
                    try await stream.readExact(count)
                }
                await stream.close()
                let env = try JSONDecoder().decode(ResponseEnvelope.self, from: responseBytes)
                if case .ok = env.payload {
                    return true
                }
                return false
            } catch {
                await stream.close()
                return false
            }
        } catch {
            return false
        }
    }
}

public struct HelperInstaller: Sendable {
    public static let launchdLabel = "dev.mcppulse.daemon"
    public static let helperBinaries = ["mcp-pulsed", "mcp-pulse-broker", "mcp-pulse"]
    public static let quarantineXattrName = "com.apple.quarantine"
    public static let gatekeeperFixCommand =
        "xattr -dr com.apple.quarantine /Applications/MCPPulse.app ~/.local/bin/mcp-pulse ~/.local/bin/mcp-pulsed ~/.local/bin/mcp-pulse-broker && ~/.local/bin/mcp-pulse daemon install"

    private let env: HelperInstallerEnvironment

    public init(environment: HelperInstallerEnvironment = .live) {
        self.env = environment
    }

    public var proxyBinaryPath: String {
        env.localBinURL.appendingPathComponent("mcp-pulse").path
    }

    public static func validateUnwrapAllResponse(_ result: JSONValue) throws {
        if let errorsValue = result["errors"] {
            if case .array(let arr) = errorsValue, !arr.isEmpty {
                let messages = arr.compactMap(\.stringValue)
                throw HelperInstallerError.unwrapErrors(
                    messages.isEmpty ? ["One or more servers failed to unwrap"] : messages
                )
            }
            if let errorCount = errorsValue.uint64Value, errorCount > 0 {
                throw HelperInstallerError.unwrapErrors(
                    ["\(errorCount) error(s) occurred while restoring configs"]
                )
            }
        }

        if let remaining = result["remaining_wrapped"]?.uint64Value, remaining > 0 {
            throw HelperInstallerError.remainingWrappedServers(Int(remaining))
        }

        if let remainingLinks = result["remaining_links"]?.uint64Value, remainingLinks > 0 {
            throw HelperInstallerError.remainingSyncedLinks(Int(remainingLinks))
        }
    }

    // MARK: - Pure Unit-Testable Helpers

    public static func isAppTranslocated(bundlePath: String) -> Bool {
        bundlePath.contains("/AppTranslocation/")
            || bundlePath.hasPrefix("/private/var/folders/")
            || bundlePath.hasPrefix("/var/folders/")
    }

    public static func sha256Hex(of data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public static func parseSemver(fromVersionOutput output: String) -> String? {
        let tokens = output
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: { $0.isWhitespace })
        for rawToken in tokens {
            var token = String(rawToken)
            if token.hasPrefix("v") || token.hasPrefix("V") {
                token.removeFirst()
            }
            let core = token.split(separator: "+", maxSplits: 1)[0]
            let mainAndPre = core.split(separator: "-", maxSplits: 1)
            let parts = mainAndPre[0].split(separator: ".")
            if parts.count >= 2, parts.allSatisfy({ !$0.isEmpty && $0.allSatisfy(\.isNumber) }) {
                return token
            }
        }
        return nil
    }

    public static func compareSemver(_ a: String, _ b: String) -> ComparisonResult {
        let lhs = ParsedSemver(a)
        let rhs = ParsedSemver(b)
        return lhs.compare(to: rhs)
    }

    public static func loadAndVerifyManifest(in helpersDirectory: URL) throws -> HelpersManifest {
        let manifestURL = helpersDirectory.appendingPathComponent("helpers-manifest.json")
        guard FileManager.default.fileExists(atPath: manifestURL.path) else {
            throw HelperInstallerError.missingManifest(manifestURL.path)
        }
        let manifestData = try Data(contentsOf: manifestURL)
        let manifest: HelpersManifest
        do {
            manifest = try JSONDecoder().decode(HelpersManifest.self, from: manifestData)
        } catch {
            throw HelperInstallerError.invalidManifest(error.localizedDescription)
        }
        guard manifest.schemaVersion == 1 else {
            throw HelperInstallerError.invalidManifest(
                "Unsupported schema_version \(manifest.schemaVersion)"
            )
        }
        try verifyManifest(manifest, in: helpersDirectory)
        return manifest
    }

    public static func verifyManifest(_ manifest: HelpersManifest, in helpersDirectory: URL) throws {
        for binary in helperBinaries {
            guard let expected = manifest.sha256[binary]?.lowercased(),
                  expected.count == 64,
                  expected.allSatisfy({ $0.isHexDigit }) else {
                throw HelperInstallerError.invalidManifest("Missing or invalid sha256 for \(binary)")
            }
            let binURL = helpersDirectory.appendingPathComponent(binary)
            guard FileManager.default.fileExists(atPath: binURL.path) else {
                throw HelperInstallerError.missingBinary(binURL.path)
            }
            let data = try Data(contentsOf: binURL)
            let actual = sha256Hex(of: data)
            guard actual == expected else {
                throw HelperInstallerError.checksumMismatch(
                    binary: binary,
                    expected: expected,
                    actual: actual
                )
            }
        }
    }

    // MARK: - Atomic Install Flow

    public func installHelpers(allowDowngrade: Bool = false) async -> HelperInstallResult {
        // Step 1: Translocation gate
        if Self.isAppTranslocated(bundlePath: env.bundleURL.path) {
            return .translocated(bundlePath: env.bundleURL.path)
        }

        let manifest: HelpersManifest
        do {
            manifest = try Self.loadAndVerifyManifest(in: env.helpersDirectoryURL)
        } catch let err as HelperInstallerError {
            return .missingBundledHelpers(err.localizedDescription)
        } catch {
            return .missingBundledHelpers(error.localizedDescription)
        }

        // Step 2: Create ~/.local/share/mcp-pulse (0700) & acquire exclusive flock on install.lock
        let lockFd: Int32
        do {
            try ensureDirectory(env.dataDirURL, mode: 0o700)
            let lockPath = env.dataDirURL.appendingPathComponent("install.lock").path
            let fd = Darwin.open(lockPath, O_CREAT | O_RDWR, 0o600)
            guard fd >= 0 else {
                let err = errno
                return .failed("Failed to open install.lock: \(String(cString: strerror(err)))")
            }
            if callFlock(fd: fd, operation: LOCK_EX | LOCK_NB) != 0 {
                let err = errno
                Darwin.close(fd)
                if err == EWOULDBLOCK || err == EAGAIN {
                    return .alreadyInProgress
                }
                return .failed("Failed to acquire install.lock: \(String(cString: strerror(err)))")
            }
            lockFd = fd
        } catch {
            return .failed(error.localizedDescription)
        }

        defer {
            _ = callFlock(fd: lockFd, operation: LOCK_UN)
            Darwin.close(lockFd)
        }

        // Step 3: Check installed SHA-256 & --version against manifest
        let allHashesMatch = installedBinariesMatchManifest(manifest)
        let cliDestURL = env.localBinURL.appendingPathComponent("mcp-pulse")

        if allHashesMatch {
            let plistExists = FileManager.default.fileExists(atPath: env.launchAgentsPlistURL.path)
            let socketAlive = await env.probeSocket(env.socketPath)
            if !plistExists || !socketAlive {
                let installRes = await env.runCommand(cliDestURL.path, ["daemon", "install"])
                if installRes.isGatekeeperKilled {
                    return .blockedByGatekeeper(command: Self.gatekeeperFixCommand)
                }
                if !installRes.isSuccess {
                    return .failed(formatCommandFailure(installRes, command: "mcp-pulse daemon install"))
                }
            }
            return await runPostInstallHealthCheck(
                cliPath: cliDestURL.path,
                expectedVersion: manifest.appVersion,
                alreadyMatched: true
            )
        }

        if !allowDowngrade, FileManager.default.isExecutableFile(atPath: cliDestURL.path) {
            let verRes = await env.runCommand(cliDestURL.path, ["--version"])
            if verRes.isSuccess,
               let installedVer = Self.parseSemver(fromVersionOutput: verRes.stdout),
               Self.compareSemver(installedVer, manifest.appVersion) == .orderedDescending {
                return .confirmDowngrade(installed: installedVer, bundled: manifest.appVersion)
            }
        }

        // Step 4: Ensure ~/.local/bin (0755), stage copies, fsync, strip quarantine, verify SHA-256
        do {
            try ensureDirectory(env.localBinURL, mode: 0o755)
        } catch {
            return .failed(error.localizedDescription)
        }

        let pid = ProcessInfo.processInfo.processIdentifier
        var stagedPairs: [(bin: String, staged: URL, dest: URL, prev: URL)] = []
        defer {
            for pair in stagedPairs {
                try? FileManager.default.removeItem(at: pair.staged)
            }
        }

        do {
            for bin in Self.helperBinaries {
                let srcURL = env.helpersDirectoryURL.appendingPathComponent(bin)
                let stagedURL = env.localBinURL.appendingPathComponent(".\(bin).tmp.\(pid)")
                let destURL = env.localBinURL.appendingPathComponent(bin)
                let prevURL = env.localBinURL.appendingPathComponent(".\(bin).prev")

                let bytes = try Data(contentsOf: srcURL)
                try writeExecutableFileAtomicallyStaged(bytes: bytes, to: stagedURL.path)
                try stripQuarantineXattr(at: stagedURL.path)

                let verifiedBytes = try Data(contentsOf: stagedURL)
                let actualSha = Self.sha256Hex(of: verifiedBytes)
                let expectedSha = manifest.sha256[bin]?.lowercased() ?? ""
                guard actualSha == expectedSha else {
                    throw HelperInstallerError.checksumMismatch(
                        binary: bin,
                        expected: expectedSha,
                        actual: actualSha
                    )
                }

                stagedPairs.append((bin: bin, staged: stagedURL, dest: destURL, prev: prevURL))
            }
        } catch {
            return .failed(error.localizedDescription)
        }

        // Step 5: Stop running daemon (current & legacy), backup .prev, atomic rename, fsync dir, daemon install
        await stopDaemonAndWait()

        var backedUpPairs: [(bin: String, staged: URL, dest: URL, prev: URL)] = []
        var installedPairs: [(bin: String, staged: URL, dest: URL, prev: URL)] = []

        do {
            for pair in stagedPairs {
                if FileManager.default.fileExists(atPath: pair.prev.path) {
                    try FileManager.default.removeItem(at: pair.prev)
                }
                if FileManager.default.fileExists(atPath: pair.dest.path) {
                    try renamePOSIX(from: pair.dest.path, to: pair.prev.path)
                    backedUpPairs.append(pair)
                }
            }

            for pair in stagedPairs {
                try renamePOSIX(from: pair.staged.path, to: pair.dest.path)
                installedPairs.append(pair)
            }
            try fsyncDirectory(at: env.localBinURL.path)
        } catch {
            await rollbackAndRebootstrap(installedPairs: installedPairs, backedUpPairs: backedUpPairs)
            return .failed("Failed to swap helper binaries: \(error.localizedDescription)")
        }

        let daemonInstallResult = await env.runCommand(cliDestURL.path, ["daemon", "install"])
        if daemonInstallResult.isGatekeeperKilled {
            return .blockedByGatekeeper(command: Self.gatekeeperFixCommand)
        }
        if !daemonInstallResult.isSuccess {
            await rollbackAndRebootstrap(installedPairs: installedPairs, backedUpPairs: backedUpPairs)
            return .failed(formatCommandFailure(daemonInstallResult, command: "mcp-pulse daemon install"))
        }

        // Step 6: Mandatory 5s health check (--version + pulse.sock connect)
        let healthResult = await runPostInstallHealthCheck(
            cliPath: cliDestURL.path,
            expectedVersion: manifest.appVersion,
            alreadyMatched: false
        )
        if case .installed = healthResult {
            for pair in backedUpPairs {
                try? FileManager.default.removeItem(at: pair.prev)
            }
        } else if case .alreadyUpToDate = healthResult {
            for pair in backedUpPairs {
                try? FileManager.default.removeItem(at: pair.prev)
            }
        }
        return healthResult
    }

    // MARK: - Mandatory Unwrap Uninstall Flow

    public func uninstallHelpers(
        unwrapAll: @Sendable () async throws -> Void
    ) async -> HelperUninstallResult {
        // Step 1/2: Mandatory UnwrapAll before touching launchd or binaries
        do {
            try await unwrapAll()
        } catch {
            return .aborted(error.localizedDescription)
        }

        // Step 3: bootout + wait up to 3s for daemon & broker exit
        await stopDaemonAndWait(alsoWaitForProcesses: ["mcp-pulsed", "mcp-pulse-broker"])

        // Step 4: Remove LaunchAgent plist, sockets, epoch files, and binaries (keep backups/)
        try? FileManager.default.removeItem(at: env.launchAgentsPlistURL)

        let socketNames = ["pulse.sock", "broker.sock", "broker-ctl.sock"]
        let fallbackTmpDir = URL(fileURLWithPath: "/tmp/mcp-pulse-\(env.uid)", isDirectory: true)
        for dir in [env.dataDirURL, fallbackTmpDir] {
            for sock in socketNames {
                try? FileManager.default.removeItem(at: dir.appendingPathComponent(sock))
            }
        }
        try? FileManager.default.removeItem(atPath: env.socketPath)

        let epochsDir = env.dataDirURL.appendingPathComponent("epochs", isDirectory: true)
        if let items = try? FileManager.default.contentsOfDirectory(
            at: epochsDir,
            includingPropertiesForKeys: nil
        ) {
            for item in items {
                let name = item.lastPathComponent
                if name.hasPrefix("broker-epoch-") && name.hasSuffix(".json") {
                    try? FileManager.default.removeItem(at: item)
                }
            }
        }

        for bin in Self.helperBinaries {
            try? FileManager.default.removeItem(at: env.localBinURL.appendingPathComponent(bin))
            try? FileManager.default.removeItem(at: env.localBinURL.appendingPathComponent(".\(bin).prev"))
        }

        return .uninstalled
    }

    // MARK: - Internal Helpers

    private func installedBinariesMatchManifest(_ manifest: HelpersManifest) -> Bool {
        for bin in Self.helperBinaries {
            guard let expected = manifest.sha256[bin]?.lowercased() else { return false }
            let url = env.localBinURL.appendingPathComponent(bin)
            guard let data = try? Data(contentsOf: url) else { return false }
            if Self.sha256Hex(of: data) != expected {
                return false
            }
        }
        return true
    }

    private func runPostInstallHealthCheck(
        cliPath: String,
        expectedVersion: String,
        alreadyMatched: Bool
    ) async -> HelperInstallResult {
        let verResult = await env.runCommand(cliPath, ["--version"])
        if verResult.isGatekeeperKilled || !verResult.isSuccess {
            return .blockedByGatekeeper(command: Self.gatekeeperFixCommand)
        }

        let deadline = Date().addingTimeInterval(env.healthCheckTimeoutSeconds)
        while true {
            if await env.probeSocket(env.socketPath) {
                return alreadyMatched
                    ? .alreadyUpToDate(version: expectedVersion)
                    : .installed(version: expectedVersion)
            }
            if Date() >= deadline {
                return .blockedByGatekeeper(command: Self.gatekeeperFixCommand)
            }
            try? await Task.sleep(nanoseconds: env.pollIntervalNanoseconds)
        }
    }

    private func stopDaemonAndWait(alsoWaitForProcesses processNames: [String] = []) async {
        _ = await env.runCommand("/bin/launchctl", ["bootout", env.launchdServiceTarget])
        let deadline = Date().addingTimeInterval(env.bootoutTimeoutSeconds)
        while Date() < deadline {
            let printRes = await env.runCommand("/bin/launchctl", ["print", env.launchdServiceTarget])
            var procsAlive = false
            for proc in processNames {
                let pgrep = await env.runCommand("/usr/bin/pgrep", ["-x", proc])
                if pgrep.isSuccess {
                    procsAlive = true
                    break
                }
            }
            if !printRes.isSuccess && !procsAlive {
                return
            }
            try? await Task.sleep(nanoseconds: env.pollIntervalNanoseconds)
        }
    }

    private func rollbackAndRebootstrap(
        installedPairs: [(bin: String, staged: URL, dest: URL, prev: URL)],
        backedUpPairs: [(bin: String, staged: URL, dest: URL, prev: URL)]
    ) async {
        for pair in installedPairs {
            try? FileManager.default.removeItem(at: pair.dest)
        }
        for pair in backedUpPairs {
            if FileManager.default.fileExists(atPath: pair.prev.path) {
                try? renamePOSIX(from: pair.prev.path, to: pair.dest.path)
            }
        }
        try? fsyncDirectory(at: env.localBinURL.path)
        if FileManager.default.fileExists(atPath: env.launchAgentsPlistURL.path) {
            _ = await env.runCommand(
                "/bin/launchctl",
                ["bootstrap", env.launchdDomainTarget, env.launchAgentsPlistURL.path]
            )
        }
    }

    private func ensureDirectory(_ url: URL, mode: mode_t) throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: url.path) {
            try fm.createDirectory(at: url, withIntermediateDirectories: true)
        }
        var st = stat()
        if Darwin.lstat(url.path, &st) != 0 {
            let err = errno
            throw HelperInstallerError.posixFailure(
                "lstat failed for \(url.path): \(String(cString: strerror(err)))"
            )
        }
        if (st.st_mode & S_IFMT) == S_IFLNK || (st.st_mode & S_IFMT) != S_IFDIR {
            throw HelperInstallerError.posixFailure("Unsafe non-directory path at \(url.path)")
        }
        if Darwin.chmod(url.path, mode) != 0 {
            let err = errno
            throw HelperInstallerError.posixFailure(
                "chmod failed for \(url.path): \(String(cString: strerror(err)))"
            )
        }
    }

    private func writeExecutableFileAtomicallyStaged(bytes: Data, to path: String) throws {
        let fd = Darwin.open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o755)
        guard fd >= 0 else {
            let err = errno
            throw HelperInstallerError.posixFailure(
                "Failed to create staged binary \(path): \(String(cString: strerror(err)))"
            )
        }
        defer { Darwin.close(fd) }

        try bytes.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var offset = 0
            while offset < bytes.count {
                let written = Darwin.write(fd, base.advanced(by: offset), bytes.count - offset)
                if written > 0 {
                    offset += written
                } else if written == -1 && errno == EINTR {
                    continue
                } else {
                    let err = errno
                    throw HelperInstallerError.posixFailure(
                        "Write failed for \(path): \(String(cString: strerror(err)))"
                    )
                }
            }
        }
        if Darwin.fchmod(fd, 0o755) != 0 {
            let err = errno
            throw HelperInstallerError.posixFailure(
                "fchmod failed for \(path): \(String(cString: strerror(err)))"
            )
        }
        if Darwin.fsync(fd) != 0 {
            let err = errno
            throw HelperInstallerError.posixFailure(
                "fsync failed for \(path): \(String(cString: strerror(err)))"
            )
        }
    }

    private func stripQuarantineXattr(at path: String) throws {
        if Darwin.removexattr(path, Self.quarantineXattrName, 0) != 0 {
            let err = errno
            if err == ENOATTR || err == ENOTSUP {
                return
            }
            throw HelperInstallerError.posixFailure(
                "removexattr failed for \(path): \(String(cString: strerror(err)))"
            )
        }
    }

    private func renamePOSIX(from source: String, to destination: String) throws {
        if Darwin.rename(source, destination) != 0 {
            let err = errno
            throw HelperInstallerError.posixFailure(
                "rename \(source) -> \(destination) failed: \(String(cString: strerror(err)))"
            )
        }
    }

    private func fsyncDirectory(at path: String) throws {
        let fd = Darwin.open(path, O_RDONLY)
        guard fd >= 0 else {
            let err = errno
            throw HelperInstallerError.posixFailure(
                "open directory \(path) for fsync failed: \(String(cString: strerror(err)))"
            )
        }
        defer { Darwin.close(fd) }
        _ = Darwin.fsync(fd)
    }

    private func callFlock(fd: Int32, operation: Int32) -> Int32 {
        typealias FlockFn = @convention(c) (Int32, Int32) -> Int32
        guard let sym = Darwin.dlsym(UnsafeMutableRawPointer(bitPattern: -2), "flock") else {
            errno = ENOSYS
            return -1
        }
        let fn = unsafeBitCast(sym, to: FlockFn.self)
        return fn(fd, operation)
    }

    private func formatCommandFailure(_ res: HelperCommandResult, command: String) -> String {
        let detail = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            : res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        if detail.isEmpty {
            return "\(command) failed with exit code \(res.exitCode)"
        }
        return "\(command) failed (\(res.exitCode)): \(detail)"
    }
}

private struct ParsedSemver {
    let numbers: [Int]
    let prerelease: [String]

    init(_ raw: String) {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("v") || trimmed.hasPrefix("V") {
            trimmed.removeFirst()
        }
        let withoutBuild = String(trimmed.split(separator: "+", maxSplits: 1).first ?? "")
        let mainAndPre = withoutBuild.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
        let rawNums = mainAndPre.first.map(String.init) ?? ""
        var parsed = rawNums.split(separator: ".").map { Int($0) ?? 0 }
        while parsed.count < 3 {
            parsed.append(0)
        }
        self.numbers = parsed
        if mainAndPre.count > 1, !mainAndPre[1].isEmpty {
            self.prerelease = String(mainAndPre[1]).split(separator: ".").map(String.init)
        } else {
            self.prerelease = []
        }
    }

    func compare(to other: ParsedSemver) -> ComparisonResult {
        let count = max(numbers.count, other.numbers.count)
        for idx in 0..<count {
            let a = idx < numbers.count ? numbers[idx] : 0
            let b = idx < other.numbers.count ? other.numbers[idx] : 0
            if a < b { return .orderedAscending }
            if a > b { return .orderedDescending }
        }
        if prerelease.isEmpty && other.prerelease.isEmpty {
            return .orderedSame
        }
        if prerelease.isEmpty {
            return .orderedDescending
        }
        if other.prerelease.isEmpty {
            return .orderedAscending
        }
        let preCount = max(prerelease.count, other.prerelease.count)
        for idx in 0..<preCount {
            if idx >= prerelease.count { return .orderedAscending }
            if idx >= other.prerelease.count { return .orderedDescending }
            let a = prerelease[idx]
            let b = other.prerelease[idx]
            if let ai = Int(a), let bi = Int(b) {
                if ai < bi { return .orderedAscending }
                if ai > bi { return .orderedDescending }
            } else {
                let cmp = a.compare(b)
                if cmp != .orderedSame { return cmp }
            }
        }
        return .orderedSame
    }
}
