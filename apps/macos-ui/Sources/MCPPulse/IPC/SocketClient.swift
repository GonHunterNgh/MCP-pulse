import CryptoKit
import Darwin
import Dispatch
import Foundation
import Security

// MARK: - Binary Framing (crates/ipc/src/framing.rs)

public enum FrameError: Error, Sendable, Equatable {
    case unsupportedVersion(UInt8)
    case frameTooLarge(Int)
    case unexpectedEOF
    case posixIO(Int32, String)
}

public enum IPCFrameCodec {
    public static let protocolVersion: UInt8 = 0x01
    public static let maxFrameSize: Int = 1_048_576
    public static let headerSize: Int = 5

    /// Encodes a single `[version: u8 = 0x01][length: u32 BE][payload]` frame.
    public static func encodeFrame(_ payload: Data) throws -> Data {
        guard payload.count <= maxFrameSize else {
            throw FrameError.frameTooLarge(payload.count)
        }
        var frame = Data(capacity: headerSize + payload.count)
        frame.append(protocolVersion)
        let lengthBE = UInt32(payload.count).bigEndian
        withUnsafeBytes(of: lengthBE) { frame.append(contentsOf: $0) }
        frame.append(payload)
        return frame
    }

    /// Reads a single `[version: u8][length: u32 BE][payload]` frame.
    /// Validates the 5-byte header BEFORE reading or allocating the payload buffer.
    public static func readFrame(
        readExact: @Sendable (Int) async throws -> Data
    ) async throws -> Data {
        let header = try await readExact(headerSize)
        guard header.count == headerSize else {
            throw FrameError.unexpectedEOF
        }

        let ver = header[header.startIndex]
        guard ver == protocolVersion else {
            throw FrameError.unsupportedVersion(ver)
        }

        let length = header.dropFirst().reduce(0 as UInt32) { ($0 << 8) | UInt32($1) }
        let payloadLen = Int(length)
        guard payloadLen <= maxFrameSize else {
            throw FrameError.frameTooLarge(payloadLen)
        }

        if payloadLen == 0 {
            return Data()
        }

        let payload = try await readExact(payloadLen)
        guard payload.count == payloadLen else {
            throw FrameError.unexpectedEOF
        }
        return payload
    }
}

// MARK: - Socket Path Resolution (crates/core/src/paths.rs)

public enum SocketPathResolver {
    public static let maxSunPathBytes = 103

    public static func homeFallbackHash8(homeDirectory: String) -> String {
        let normalized: String
        if homeDirectory.count > 1 && homeDirectory.hasSuffix("/") {
            normalized = String(homeDirectory.dropLast())
        } else {
            normalized = homeDirectory
        }
        let digest = SHA256.hash(data: Data(normalized.utf8))
        return digest.prefix(4).map { String(format: "%02x", $0) }.joined()
    }

    public static func resolveFallbackDirectory(
        homeDirectory: String? = nil,
        uid: uid_t = Darwin.getuid()
    ) -> String {
        let home = normalizedHome(homeDirectory)
        let hash8 = homeFallbackHash8(homeDirectory: home)
        return "/tmp/mcp-pulse-\(uid)-\(hash8)"
    }

    public static func resolveSocketPath(
        homeDirectory: String? = nil,
        uid: uid_t = Darwin.getuid()
    ) -> String {
        let home = normalizedHome(homeDirectory)
        let primary = (home as NSString).appendingPathComponent(".local/share/mcp-pulse/pulse.sock")
        if primary.utf8.count <= maxSunPathBytes {
            return primary
        }
        return (resolveFallbackDirectory(homeDirectory: home, uid: uid) as NSString)
            .appendingPathComponent("pulse.sock")
    }

    public static func resolveStartupErrorPath(homeDirectory: String? = nil) -> String {
        let home = normalizedHome(homeDirectory)
        return (home as NSString).appendingPathComponent(".local/share/mcp-pulse/daemon-startup-error.json")
    }

    private static func normalizedHome(_ homeDirectory: String?) -> String {
        let raw = homeDirectory
            ?? ProcessInfo.processInfo.environment["HOME"]
            ?? NSHomeDirectory()
        if raw.count > 1 && raw.hasSuffix("/") {
            return String(raw.dropLast())
        }
        return raw
    }
}

// MARK: - Daemon Startup Error & Peer Verification

public enum DaemonStartupErrorReader {
    public static func read(homeDirectory: String? = nil) -> DaemonStartupError? {
        let path = SocketPathResolver.resolveStartupErrorPath(homeDirectory: homeDirectory)
        return read(atPath: path)
    }

    public static func read(atPath path: String) -> DaemonStartupError? {
        var st = Darwin.stat()
        guard Darwin.lstat(path, &st) == 0 else {
            return nil
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            return nil
        }
        guard let data = FileManager.default.contents(atPath: path), !data.isEmpty else {
            return nil
        }
        return try? JSONDecoder().decode(DaemonStartupError.self, from: data)
    }
}

public enum DaemonPeerVerifier {
    public typealias PeerVerifier = @Sendable (Int32) throws -> Void

    private static let solLocal: Int32 = 0
    private static let localPeerPidOpt: Int32 = 0x002
    private static let localPeerTokenOpt: Int32 = 0x006

    public static func defaultExpectedDaemonBinaryPaths(
        homeDirectory: String? = nil,
        bundle: Bundle = .main
    ) -> [String] {
        let home = homeDirectory
            ?? ProcessInfo.processInfo.environment["HOME"]
            ?? NSHomeDirectory()
        var paths: [String] = [
            (home as NSString).appendingPathComponent(".local/bin/mcp-pulsed")
        ]
        let helperInBundle = bundle.bundleURL
            .appendingPathComponent("Contents/Helpers/mcp-pulsed", isDirectory: false)
            .path
        if !paths.contains(helperInBundle) {
            paths.append(helperInBundle)
        }
        return paths
    }

    public static func currentBundleTeamIdentifier(bundle: Bundle = .main) -> String? {
        var staticCode: SecStaticCode?
        let status = SecStaticCodeCreateWithPath(bundle.bundleURL as CFURL, SecCSFlags(), &staticCode)
        guard status == errSecSuccess, let staticCode else {
            return nil
        }
        var infoRef: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(staticCode, infoFlags, &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any]
        else {
            return nil
        }
        if let team = info[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty {
            return team
        }
        return nil
    }

    public static func liveVerifyDaemonPeer(fd: Int32) throws {
        try verifyDaemonPeer(
            fd: fd,
            expectedBinaryPaths: defaultExpectedDaemonBinaryPaths(),
            expectedSigningId: "dev.mcppulse.daemon",
            expectedTeamId: currentBundleTeamIdentifier(),
            strictCodeSign: false
        )
    }

    public static func verifyDaemonPeer(
        fd: Int32,
        expectedBinaryPaths: [String],
        expectedSigningId: String = "dev.mcppulse.daemon",
        expectedTeamId: String? = nil,
        strictCodeSign: Bool = false
    ) throws {
        guard fd >= 0 else {
            throw SocketClientError.peerVerificationFailed("invalid socket descriptor")
        }

        // 1. Verify peer EUID matches current process EUID.
        var euid: uid_t = 0
        var egid: gid_t = 0
        guard Darwin.getpeereid(fd, &euid, &egid) == 0 else {
            let err = errno
            throw SocketClientError.peerVerificationFailed(
                "getpeereid failed: \(String(cString: strerror(err)))"
            )
        }
        let selfUid = Darwin.geteuid()
        guard euid == selfUid else {
            throw SocketClientError.peerVerificationFailed(
                "peer UID mismatch (expected \(selfUid), got \(euid))"
            )
        }

        // 2. Verify LOCAL_PEERPID and ensure peer executable is NOT a symlink & matches (dev, ino).
        var peerPid: pid_t = 0
        var pidLen = socklen_t(MemoryLayout<pid_t>.size)
        guard Darwin.getsockopt(fd, solLocal, localPeerPidOpt, &peerPid, &pidLen) == 0,
              peerPid > 0
        else {
            let err = errno
            throw SocketClientError.peerVerificationFailed(
                "LOCAL_PEERPID failed: \(String(cString: strerror(err)))"
            )
        }

        guard let peerPath = readProcessExecutablePath(pid: peerPid) else {
            throw SocketClientError.peerVerificationFailed(
                "unable to resolve proc_pidpath for daemon pid \(peerPid)"
            )
        }
        try verifyExecutableNotSymlinkAndMatchesInode(
            peerExecutablePath: peerPath,
            expectedBinaryPaths: expectedBinaryPaths
        )

        // 3. Verify LOCAL_PEERTOKEN audit_token_t via SecCodeCopyGuestWithAttributes.
        var auditToken = audit_token_t()
        var tokenLen = socklen_t(MemoryLayout<audit_token_t>.size)
        guard Darwin.getsockopt(fd, solLocal, localPeerTokenOpt, &auditToken, &tokenLen) == 0,
              tokenLen == socklen_t(MemoryLayout<audit_token_t>.size)
        else {
            let err = errno
            throw SocketClientError.peerVerificationFailed(
                "LOCAL_PEERTOKEN failed: \(String(cString: strerror(err)))"
            )
        }

        try verifyPeerAuditToken(
            auditToken,
            expectedSigningId: expectedSigningId,
            expectedTeamId: expectedTeamId,
            strict: strictCodeSign || !(expectedTeamId ?? "").isEmpty
        )
    }

    public static func readProcessExecutablePath(pid: pid_t) -> String? {
        guard pid > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let len = buffer.withUnsafeMutableBufferPointer { ptr -> Int32 in
            guard let base = ptr.baseAddress else { return 0 }
            return Darwin.proc_pidpath(pid, base, UInt32(ptr.count))
        }
        guard len > 0 else { return nil }
        let bytes = buffer.prefix(Int(len)).map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    public static func verifyExecutableNotSymlinkAndMatchesInode(
        peerExecutablePath: String,
        expectedBinaryPaths: [String]
    ) throws {
        var peerStat = Darwin.stat()
        guard Darwin.lstat(peerExecutablePath, &peerStat) == 0 else {
            let err = errno
            throw SocketClientError.peerVerificationFailed(
                "lstat failed on peer binary \(peerExecutablePath): \(String(cString: strerror(err)))"
            )
        }
        guard (peerStat.st_mode & S_IFMT) == S_IFREG else {
            throw SocketClientError.peerVerificationFailed(
                "peer binary must be a regular non-symlink file: \(peerExecutablePath)"
            )
        }

        for expectedPath in expectedBinaryPaths {
            var expStat = Darwin.stat()
            guard Darwin.lstat(expectedPath, &expStat) == 0 else {
                continue
            }
            if (expStat.st_mode & S_IFMT) == S_IFREG
                && expStat.st_dev == peerStat.st_dev
                && expStat.st_ino == peerStat.st_ino
            {
                return
            }
        }

        throw SocketClientError.peerVerificationFailed(
            "peer executable \(peerExecutablePath) does not match installed mcp-pulsed binary"
        )
    }

    private static func verifyPeerAuditToken(
        _ auditToken: audit_token_t,
        expectedSigningId: String,
        expectedTeamId: String?,
        strict: Bool
    ) throws {
        var mutableToken = auditToken
        let tokenData = withUnsafeBytes(of: &mutableToken) { Data($0) }
        let attrs: [CFString: Any] = [kSecGuestAttributeAudit: tokenData]
        var guestCode: SecCode?
        let copyStatus = SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, SecCSFlags(), &guestCode)
        if copyStatus != errSecSuccess {
            if !strict && (copyStatus == errSecCSUnsigned || copyStatus == errSecCSNoSuchCode) {
                return
            }
            throw SocketClientError.peerVerificationFailed(
                "SecCodeCopyGuestWithAttributes failed (OSStatus \(copyStatus))"
            )
        }
        guard let guestCode else {
            if !strict { return }
            throw SocketClientError.peerVerificationFailed("missing SecCode for daemon peer")
        }

        let validStatus = SecCodeCheckValidity(guestCode, SecCSFlags(), nil)
        if validStatus == errSecCSUnsigned || validStatus == errSecCSNoSuchCode {
            if !strict { return }
            throw SocketClientError.peerVerificationFailed(
                "daemon peer is unsigned under strict verification (OSStatus \(validStatus))"
            )
        }
        guard validStatus == errSecSuccess else {
            throw SocketClientError.peerVerificationFailed(
                "daemon peer signature invalid (OSStatus \(validStatus))"
            )
        }

        var staticCode: SecStaticCode?
        let staticStatus = SecCodeCopyStaticCode(guestCode, SecCSFlags(), &staticCode)
        guard staticStatus == errSecSuccess, let staticCode else {
            if !strict && (staticStatus == errSecCSUnsigned || staticStatus == errSecCSNoSuchCode) {
                return
            }
            throw SocketClientError.peerVerificationFailed(
                "SecCodeCopyStaticCode failed (OSStatus \(staticStatus))"
            )
        }

        var infoRef: CFDictionary?
        let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation)
        guard SecCodeCopySigningInformation(staticCode, infoFlags, &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any]
        else {
            if strict {
                throw SocketClientError.peerVerificationFailed("unable to inspect daemon signing info")
            }
            return
        }

        let actualId = info[kSecCodeInfoIdentifier as String] as? String
        if strict || (actualId?.hasPrefix("dev.mcppulse.") == true) {
            guard actualId == expectedSigningId else {
                throw SocketClientError.peerVerificationFailed(
                    "daemon signing identifier mismatch (expected \(expectedSigningId), got \(actualId ?? "nil"))"
                )
            }
        }
        if let expectedTeamId, !expectedTeamId.isEmpty {
            let actualTeam = info[kSecCodeInfoTeamIdentifier as String] as? String
            guard actualTeam == expectedTeamId else {
                throw SocketClientError.peerVerificationFailed(
                    "daemon team ID mismatch (expected \(expectedTeamId), got \(actualTeam ?? "nil"))"
                )
            }
        }
    }
}

// MARK: - Non-blocking POSIX AF_UNIX Stream

public enum SocketClientError: Error, Sendable, Equatable {
    case socketPathTooLong(String)
    case connectionFailed(Int32, String)
    case notConnected
    case missingIdempotencyKey
    case invalidResponse
    case peerVerificationFailed(String)
    case handshakeRejected(major: Int, minor: Int, message: String)
}

/// Non-blocking POSIX `AF_UNIX` stream confined to a private serial `DispatchQueue`.
/// Prevents `SIGPIPE` via `SO_NOSIGPIPE` and never blocks Swift's cooperative thread pool.
public final class POSIXUnixStream: @unchecked Sendable {
    private let ioQueue = DispatchQueue(label: "dev.mcppulse.ipc.posix-stream")
    private var fd: Int32
    private var isClosed = false
    private var readBuffer = Data()

    private struct PendingRead {
        let targetCount: Int
        let continuation: CheckedContinuation<Data, Error>
        let source: DispatchSourceRead
    }

    private struct PendingWrite {
        let data: Data
        var offset: Int
        let continuation: CheckedContinuation<Void, Error>
        let source: DispatchSourceWrite
    }

    private var pendingRead: PendingRead?
    private var pendingWrite: PendingWrite?

    public init(adoptingConnectedFileDescriptor fd: Int32) throws {
        guard fd >= 0 else {
            throw SocketClientError.connectionFailed(EBADF, "Invalid file descriptor")
        }
        try Self.configureSocketOptions(fd: fd)
        self.fd = fd
    }

    private init(connectedFd: Int32) {
        self.fd = connectedFd
    }

    public var unsafeFileDescriptor: Int32 {
        ioQueue.sync { isClosed ? -1 : fd }
    }

    deinit {
        if fd >= 0 {
            Darwin.close(fd)
        }
    }

    public static func connect(path: String, timeoutSeconds: TimeInterval = 2.0) async throws -> POSIXUnixStream {
        let sockFd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard sockFd >= 0 else {
            let err = errno
            throw SocketClientError.connectionFailed(err, String(cString: strerror(err)))
        }

        do {
            try configureSocketOptions(fd: sockFd)
            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
            let pathBytes = Array(path.utf8)
            guard pathBytes.count < maxLen else {
                throw SocketClientError.socketPathTooLong(path)
            }
            withUnsafeMutableBytes(of: &addr.sun_path) { rawPtr in
                rawPtr.initializeMemory(as: UInt8.self, repeating: 0)
                for (index, byte) in pathBytes.enumerated() {
                    rawPtr[index] = byte
                }
            }
            addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

            let rc = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.connect(sockFd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }

            if rc == 0 {
                return POSIXUnixStream(connectedFd: sockFd)
            }

            let err = errno
            if err != EINPROGRESS && err != EAGAIN {
                throw SocketClientError.connectionFailed(err, String(cString: strerror(err)))
            }

            try await waitForConnectCompletion(fd: sockFd, timeoutSeconds: timeoutSeconds)
            return POSIXUnixStream(connectedFd: sockFd)
        } catch {
            Darwin.close(sockFd)
            throw error
        }
    }

    private static func configureSocketOptions(fd: Int32) throws {
        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSigPipe,
            socklen_t(MemoryLayout<Int32>.size)
        )
        let currentFlags = Darwin.fcntl(fd, F_GETFL, 0)
        if currentFlags == -1 {
            let err = errno
            throw FrameError.posixIO(err, String(cString: strerror(err)))
        }
        if Darwin.fcntl(fd, F_SETFL, currentFlags | O_NONBLOCK) == -1 {
            let err = errno
            throw FrameError.posixIO(err, String(cString: strerror(err)))
        }
    }

    private static func waitForConnectCompletion(fd: Int32, timeoutSeconds: TimeInterval) async throws {
        let queue = DispatchQueue(label: "dev.mcppulse.ipc.connect-wait")
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            final class ConnectBox: @unchecked Sendable {
                var finished = false
                var source: DispatchSourceWrite?
                var timeoutWork: DispatchWorkItem?
            }
            let box = ConnectBox()

            let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
            let timeout = DispatchWorkItem {
                guard !box.finished else { return }
                box.finished = true
                box.source?.cancel()
                cont.resume(throwing: SocketClientError.connectionFailed(ETIMEDOUT, "Connect timed out"))
            }
            box.source = source
            box.timeoutWork = timeout

            source.setEventHandler {
                guard !box.finished else { return }
                box.finished = true
                box.timeoutWork?.cancel()
                source.cancel()
                var soErr: Int32 = 0
                var len = socklen_t(MemoryLayout<Int32>.size)
                if Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) == -1 {
                    let err = errno
                    cont.resume(throwing: SocketClientError.connectionFailed(err, String(cString: strerror(err))))
                } else if soErr != 0 {
                    cont.resume(throwing: SocketClientError.connectionFailed(soErr, String(cString: strerror(soErr))))
                } else {
                    cont.resume(returning: ())
                }
            }

            queue.asyncAfter(deadline: .now() + timeoutSeconds, execute: timeout)
            source.resume()
        }
    }

    public func readExact(_ count: Int) async throws -> Data {
        if count == 0 {
            return Data()
        }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
                ioQueue.async { [weak self] in
                    guard let self else {
                        continuation.resume(throwing: FrameError.unexpectedEOF)
                        return
                    }
                    self.startReadOnQueue(count: count, continuation: continuation)
                }
            }
        } onCancel: {
            ioQueue.async { [weak self] in
                self?.cancelPendingReadOnQueue(error: CancellationError())
            }
        }
    }

    public func writeAll(_ data: Data) async throws {
        if data.isEmpty {
            return
        }
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                ioQueue.async { [weak self] in
                    guard let self else {
                        continuation.resume(throwing: SocketClientError.notConnected)
                        return
                    }
                    self.startWriteOnQueue(data: data, continuation: continuation)
                }
            }
        } onCancel: {
            ioQueue.async { [weak self] in
                self?.cancelPendingWriteOnQueue(error: CancellationError())
            }
        }
    }

    public func close() async {
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            ioQueue.async { [weak self] in
                self?.closeOnQueue()
                cont.resume()
            }
        }
    }

    // MARK: - Queue-confined implementation

    private func startReadOnQueue(count: Int, continuation: CheckedContinuation<Data, Error>) {
        if isClosed || fd < 0 {
            continuation.resume(throwing: FrameError.unexpectedEOF)
            return
        }
        if pendingRead != nil {
            continuation.resume(throwing: FrameError.posixIO(EBUSY, "Concurrent read on stream"))
            return
        }

        if let ready = drainUntilCountOrBlockedOnQueue(count: count) {
            switch ready {
            case .success(let data):
                continuation.resume(returning: data)
            case .failure(let error):
                continuation.resume(throwing: error)
            }
            return
        }

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        pendingRead = PendingRead(targetCount: count, continuation: continuation, source: source)
        source.setEventHandler { [weak self] in
            self?.handleReadReadyOnQueue()
        }
        source.resume()
    }

    private func handleReadReadyOnQueue() {
        guard let current = pendingRead else { return }
        if isClosed || fd < 0 {
            cancelPendingReadOnQueue(error: FrameError.unexpectedEOF)
            return
        }
        if let result = drainUntilCountOrBlockedOnQueue(count: current.targetCount) {
            pendingRead = nil
            current.source.cancel()
            switch result {
            case .success(let data):
                current.continuation.resume(returning: data)
            case .failure(let error):
                current.continuation.resume(throwing: error)
            }
        }
    }

    private func drainUntilCountOrBlockedOnQueue(count: Int) -> Result<Data, Error>? {
        if readBuffer.count >= count {
            return .success(popReadBufferOnQueue(count))
        }

        var chunk = [UInt8](repeating: 0, count: 8192)
        while readBuffer.count < count {
            let bytesRead = chunk.withUnsafeMutableBytes { buf in
                Darwin.recv(fd, buf.baseAddress, buf.count, 0)
            }
            if bytesRead > 0 {
                readBuffer.append(contentsOf: chunk[0..<bytesRead])
                if readBuffer.count >= count {
                    return .success(popReadBufferOnQueue(count))
                }
            } else if bytesRead == 0 {
                return .failure(FrameError.unexpectedEOF)
            } else {
                let err = errno
                if err == EINTR {
                    continue
                }
                if err == EAGAIN || err == EWOULDBLOCK {
                    return nil
                }
                return .failure(FrameError.posixIO(err, String(cString: strerror(err))))
            }
        }
        return .success(popReadBufferOnQueue(count))
    }

    private func popReadBufferOnQueue(_ count: Int) -> Data {
        let result = Data(readBuffer.prefix(count))
        if readBuffer.count == count {
            readBuffer = Data()
        } else {
            readBuffer = Data(readBuffer.dropFirst(count))
        }
        return result
    }

    private func startWriteOnQueue(data: Data, continuation: CheckedContinuation<Void, Error>) {
        if isClosed || fd < 0 {
            continuation.resume(throwing: SocketClientError.notConnected)
            return
        }
        if pendingWrite != nil {
            continuation.resume(throwing: FrameError.posixIO(EBUSY, "Concurrent write on stream"))
            return
        }

        var offset = 0
        switch writeRemainingOnQueue(data: data, offset: &offset) {
        case .done:
            continuation.resume(returning: ())
        case .blocked:
            let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: ioQueue)
            pendingWrite = PendingWrite(
                data: data,
                offset: offset,
                continuation: continuation,
                source: source
            )
            source.setEventHandler { [weak self] in
                self?.handleWriteReadyOnQueue()
            }
            source.resume()
        case .failed(let error):
            continuation.resume(throwing: error)
        }
    }

    private func handleWriteReadyOnQueue() {
        guard var current = pendingWrite else { return }
        if isClosed || fd < 0 {
            cancelPendingWriteOnQueue(error: SocketClientError.notConnected)
            return
        }
        switch writeRemainingOnQueue(data: current.data, offset: &current.offset) {
        case .done:
            pendingWrite = nil
            current.source.cancel()
            current.continuation.resume(returning: ())
        case .blocked:
            pendingWrite = current
        case .failed(let error):
            pendingWrite = nil
            current.source.cancel()
            current.continuation.resume(throwing: error)
        }
    }

    private enum WriteStep {
        case done
        case blocked
        case failed(Error)
    }

    private func writeRemainingOnQueue(data: Data, offset: inout Int) -> WriteStep {
        while offset < data.count {
            let sent = data.withUnsafeBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return 0 }
                return Darwin.send(fd, base.advanced(by: offset), data.count - offset, 0)
            }
            if sent > 0 {
                offset += sent
            } else if sent == 0 {
                return .failed(FrameError.unexpectedEOF)
            } else {
                let err = errno
                if err == EINTR {
                    continue
                }
                if err == EAGAIN || err == EWOULDBLOCK {
                    return .blocked
                }
                return .failed(FrameError.posixIO(err, String(cString: strerror(err))))
            }
        }
        return .done
    }

    private func cancelPendingReadOnQueue(error: Error) {
        guard let current = pendingRead else { return }
        pendingRead = nil
        current.source.cancel()
        current.continuation.resume(throwing: error)
    }

    private func cancelPendingWriteOnQueue(error: Error) {
        guard let current = pendingWrite else { return }
        pendingWrite = nil
        current.source.cancel()
        current.continuation.resume(throwing: error)
    }

    private func closeOnQueue() {
        guard !isClosed else { return }
        isClosed = true
        cancelPendingReadOnQueue(error: FrameError.unexpectedEOF)
        cancelPendingWriteOnQueue(error: SocketClientError.notConnected)
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
    }
}

// MARK: - Connection State & SocketClient Actor

public enum SocketConnectionState: Sendable, Equatable {
    case disconnected
    case connecting
    case connected
    case reconnecting(attempt: Int, message: String)
}

public actor SocketClient {
    public static let supportedClientMajor: UInt16 = 2
    public static let supportedClientMinor: UInt16 = 5
    public static let supportedClientVersion = "2.6.1"
    public static let processUiSessionId = UUID()

    public let socketPath: String
    public nonisolated let uiSessionId: UUID
    public private(set) var negotiatedDaemonMajor: Int = 0
    public private(set) var negotiatedDaemonMinor: Int = 0
    public var supportsDevPorts: Bool {
        negotiatedDaemonMajor == Int(Self.supportedClientMajor) && negotiatedDaemonMinor >= 4
    }
    public var supportsV25: Bool {
        negotiatedDaemonMajor == Int(Self.supportedClientMajor) && negotiatedDaemonMinor >= 5
    }
    private let peerVerifier: DaemonPeerVerifier.PeerVerifier
    private let backoffNanoseconds: [UInt64] = [
        100_000_000,
        200_000_000,
        400_000_000,
        1_000_000_000,
        2_000_000_000,
    ]

    private var rpcStream: POSIXUnixStream?
    private var eventStream: POSIXUnixStream?
    private var reconnectTask: Task<Void, Never>?
    private var eventTask: Task<Void, Never>?
    private var eventGeneration: UInt64 = 0
    private var eventStreamEnabled: Bool
    private var lastSyncedSeq: UInt64 = 0
    private var isStarted = false

    private var rpcBusy = false
    private var rpcWaiters: [CheckedContinuation<Void, Never>] = []

    private var onStateChange: (@Sendable (SocketConnectionState) -> Void)?
    private var onSnapshotResync: (@Sendable (FullSnapshotDto) -> Void)?
    private var onEvent: (@Sendable (DaemonEvent) -> Void)?
    private var onHandshake: (@Sendable (HandshakeReply) -> Void)?

    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    public init(
        socketPath: String = SocketPathResolver.resolveSocketPath(),
        uiSessionId: UUID = SocketClient.processUiSessionId,
        autoSubscribeEvents: Bool = true,
        peerVerifier: @escaping DaemonPeerVerifier.PeerVerifier = DaemonPeerVerifier.liveVerifyDaemonPeer
    ) {
        self.socketPath = socketPath
        self.uiSessionId = uiSessionId
        self.eventStreamEnabled = autoSubscribeEvents
        self.peerVerifier = peerVerifier
    }

    public func setHandlers(
        onStateChange: (@Sendable (SocketConnectionState) -> Void)?,
        onSnapshotResync: (@Sendable (FullSnapshotDto) -> Void)?,
        onEvent: (@Sendable (DaemonEvent) -> Void)?,
        onHandshake: (@Sendable (HandshakeReply) -> Void)? = nil
    ) {
        self.onStateChange = onStateChange
        self.onSnapshotResync = onSnapshotResync
        self.onEvent = onEvent
        self.onHandshake = onHandshake
    }

    public func start() {
        guard !isStarted else { return }
        isStarted = true
        scheduleReconnect(initialError: nil)
    }

    public func stop() async {
        isStarted = false
        eventGeneration &+= 1
        reconnectTask?.cancel()
        reconnectTask = nil
        eventTask?.cancel()
        eventTask = nil
        if let stream = rpcStream {
            rpcStream = nil
            await stream.close()
        }
        if let stream = eventStream {
            eventStream = nil
            await stream.close()
        }
        onStateChange?(.disconnected)
    }

    public func reconnectNow() {
        guard isStarted, rpcStream == nil else { return }
        reconnectTask?.cancel()
        reconnectTask = nil
        scheduleReconnect(initialError: nil)
    }

    public func setEventStreamEnabled(_ enabled: Bool) async {
        if enabled {
            let wasEnabled = eventStreamEnabled
            eventStreamEnabled = true
            if isStarted && rpcStream != nil && (!wasEnabled || (eventTask == nil && eventStream == nil)) {
                startEventSubscription()
            }
        } else {
            eventStreamEnabled = false
            eventGeneration &+= 1
            eventTask?.cancel()
            eventTask = nil
            if let stream = eventStream {
                eventStream = nil
                await stream.close()
            }
        }
    }

    public var isEventStreamEnabled: Bool {
        eventStreamEnabled
    }

    // MARK: - Typed RPC Methods

    public func handshake(
        clientMajor: UInt16 = supportedClientMajor,
        clientMinor: UInt16 = supportedClientMinor,
        clientVersion: String = supportedClientVersion
    ) async throws -> HandshakeReply {
        try await send(
            .handshake(
                clientMajor: clientMajor,
                clientMinor: clientMinor,
                clientVersion: clientVersion
            ),
            idempotencyKey: nil,
            as: HandshakeReply.self
        )
    }

    public func getSnapshot() async throws -> FullSnapshotDto {
        try await send(.getSnapshot, idempotencyKey: nil, as: FullSnapshotDto.self)
    }

    public func status(compact: Bool = true) async throws -> CompactStatus {
        try await send(.status(compact: compact), idempotencyKey: nil, as: CompactStatus.self)
    }

    public func sendForegroundHeartbeat(bundleId: String, pid: UInt32, tsUnixMs: UInt64) async throws {
        _ = try await sendRaw(
            .foregroundHeartbeat(bundleId: bundleId, pid: pid, tsUnixMs: tsUnixMs),
            idempotencyKey: nil
        )
    }

    public func requestUiConfirmNonce(
        pid: UInt32,
        startAbstime: UInt64,
        action: String
    ) async throws -> UiConfirmNonceDto {
        try await send(
            .requestUiConfirmNonce(pid: pid, startAbstime: startAbstime, action: action),
            idempotencyKey: nil,
            as: UiConfirmNonceDto.self
        )
    }

    public func killProcess(
        pid: UInt32,
        startAbstime: UInt64,
        force: Bool,
        dryRun: Bool,
        confirmNonce: String?,
        idempotencyKey: String?
    ) async throws -> KillJobAccepted {
        try await send(
            .killProcess(
                pid: pid,
                startAbstime: startAbstime,
                force: force,
                dryRun: dryRun,
                confirmNonce: confirmNonce
            ),
            idempotencyKey: idempotencyKey,
            as: KillJobAccepted.self
        )
    }

    public func jobStatus(jobId: UUID) async throws -> KillJobResult {
        try await send(.jobStatus(jobId: jobId), idempotencyKey: nil, as: KillJobResult.self)
    }

    public func clean(
        orphans: Bool,
        idle: Bool,
        dryRun: Bool,
        apply: Bool = false,
        planHash: String? = nil,
        idempotencyKey: String?
    ) async throws -> CleanPlanDto {
        try await send(
            .clean(orphans: orphans, idle: idle, dryRun: dryRun, apply: apply, planHash: planHash),
            idempotencyKey: idempotencyKey,
            as: CleanPlanDto.self
        )
    }

    public func setMcp(
        client: String,
        server: String,
        enabled: Bool,
        dryRun: Bool,
        idempotencyKey: String?
    ) async throws -> JSONValue {
        try await send(
            .setMcp(client: client, server: server, enabled: enabled, dryRun: dryRun),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func listProfiles() async throws -> [ProfileDto] {
        try await send(.listProfiles, idempotencyKey: nil, as: [ProfileDto].self)
    }

    public func applyProfile(
        name: String,
        dryRun: Bool,
        idempotencyKey: String?
    ) async throws -> ApplyProfileResult {
        try await send(
            .applyProfile(name: name, dryRun: dryRun),
            idempotencyKey: idempotencyKey,
            as: ApplyProfileResult.self
        )
    }

    public func getAudit(limit: Int = 100) async throws -> [AuditRecordDto] {
        try await send(.getAudit(limit: limit), idempotencyKey: nil, as: [AuditRecordDto].self)
    }

    public func updateAutoReap(
        autoCleanOrphans: Bool,
        autoIdleEnabled: Bool,
        idleMinutes: UInt32,
        protectedApps: [String],
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .updateAutoReap(
                autoCleanOrphans: autoCleanOrphans,
                autoIdleEnabled: autoIdleEnabled,
                idleMinutes: idleMinutes,
                protectedApps: protectedApps
            ),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func wrapMcp(
        client: String,
        server: String,
        shareMode: String?,
        dryRun: Bool,
        idempotencyKey: String?
    ) async throws -> JSONValue {
        try await send(
            .wrapMcp(client: client, server: server, shareMode: shareMode, dryRun: dryRun),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func unwrapMcp(
        client: String,
        server: String,
        dryRun: Bool,
        cascadeLinks: Bool = false,
        idempotencyKey: String?
    ) async throws -> JSONValue {
        try await send(
            .unwrapMcp(client: client, server: server, dryRun: dryRun, cascadeLinks: cascadeLinks),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func unwrapAll(
        dryRun: Bool,
        idempotencyKey: String?
    ) async throws -> JSONValue {
        try await send(
            .unwrapAll(dryRun: dryRun),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func proxyList() async throws -> JSONValue {
        try await send(.proxyList, idempotencyKey: nil, as: JSONValue.self)
    }

    public func proxyWake(serverId: String, idempotencyKey: String) async throws -> JSONValue {
        try await send(
            .proxyWake(serverId: serverId),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func proxySleep(serverId: String, idempotencyKey: String) async throws -> JSONValue {
        try await send(
            .proxySleep(serverId: serverId),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func proxyRefresh(serverId: String, idempotencyKey: String) async throws -> JSONValue {
        try await send(
            .proxyRefresh(serverId: serverId),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func updateOpenCodeAutoSleep(
        enabled: Bool,
        dryRun: Bool,
        idleMinutes: UInt32,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .updateOpenCodeAutoSleep(enabled: enabled, dryRun: dryRun, idleMinutes: idleMinutes),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func updateLazyProxyConfig(
        idleMinutes: UInt32,
        killSwitch: Bool,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .updateLazyProxyConfig(idleMinutes: idleMinutes, killSwitch: killSwitch),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func dismissRestartBanner(
        client: String,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .dismissRestartBanner(client: client),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func saveCurrentProfile(
        name: String,
        description: String,
        overwrite: Bool,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .saveCurrentProfile(name: name, description: description, overwrite: overwrite),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func deleteProfile(
        name: String,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .deleteProfile(name: name),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func wrapAllSafe(
        dryRun: Bool,
        targets: [[String]]? = nil,
        idempotencyKey: String?
    ) async throws -> WrapAllSafeResult {
        try await send(
            .wrapAllSafe(dryRun: dryRun, targets: targets),
            idempotencyKey: idempotencyKey,
            as: WrapAllSafeResult.self
        )
    }

    public func syncServerToClients(
        sourceClient: String,
        sourceServer: String,
        targetClients: [String],
        conflictPolicy: String,
        allowStatefulSync: Bool,
        dryRun: Bool,
        idempotencyKey: String?
    ) async throws -> SyncServerResult {
        try await send(
            .syncServerToClients(
                sourceClient: sourceClient,
                sourceServer: sourceServer,
                targetClients: targetClients,
                conflictPolicy: conflictPolicy,
                allowStatefulSync: allowStatefulSync,
                dryRun: dryRun
            ),
            idempotencyKey: idempotencyKey,
            as: SyncServerResult.self
        )
    }

    public func unsyncServer(
        sourceServerId: String,
        targetClient: String,
        targetServerName: String,
        dryRun: Bool,
        idempotencyKey: String?
    ) async throws -> JSONValue {
        try await send(
            .unsyncServer(
                sourceServerId: sourceServerId,
                targetClient: targetClient,
                targetServerName: targetServerName,
                dryRun: dryRun
            ),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func breakServerLock(
        serverId: String,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .breakServerLock(serverId: serverId),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func updateAutoWrapPolicy(
        client: String,
        enabled: Bool,
        resetCircuitBreaker: Bool = false,
        clearOptOutInstanceKey: String? = nil,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .updateAutoWrapPolicy(
                client: client,
                enabled: enabled,
                resetCircuitBreaker: resetCircuitBreaker,
                clearOptOutInstanceKey: clearOptOutInstanceKey
            ),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func pauseAutoWrap24h(
        client: String? = nil,
        resume: Bool = false,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .pauseAutoWrap24h(client: client, resume: resume),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func resolveReviewItem(
        instanceKey: String,
        approve: Bool,
        expectedConfigHmac: String,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .resolveReviewItem(
                instanceKey: instanceKey,
                approve: approve,
                expectedConfigHmac: expectedConfigHmac
            ),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func reResolveWrappedBinary(
        client: String,
        serverName: String,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .reResolveWrappedBinary(client: client, serverName: serverName),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func setServerAutoSleepEligible(
        client: String,
        serverName: String,
        eligible: Bool,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .setServerAutoSleepEligible(client: client, serverName: serverName, eligible: eligible),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func refreshPathSnapshot(
        probeShell: Bool,
        confirmEntries: [String]? = nil,
        idempotencyKey: String
    ) async throws -> PathSnapshotDto {
        try await send(
            .refreshPathSnapshot(probeShell: probeShell, confirmEntries: confirmEntries),
            idempotencyKey: idempotencyKey,
            as: PathSnapshotDto.self
        )
    }

    public func reconcileLegacyIdempotency(
        key: String,
        expectedStateHash: String?,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .reconcileLegacyIdempotency(key: key, expectedStateHash: expectedStateHash),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func undoAuditEntry(
        txId: String,
        expectedSha256: String?,
        dryRun: Bool = false,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await send(
            .undoAuditEntry(txId: txId, expectedSha256: expectedSha256, dryRun: dryRun),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    // MARK: - v2.4 Dev Ports RPCs

    public func listDevPorts(
        refresh: Bool = false,
        includeAll: Bool = false
    ) async throws -> ListDevPortsResponse {
        try await send(
            .listDevPorts(refresh: refresh, includeAll: includeAll),
            idempotencyKey: nil,
            as: ListDevPortsResponse.self
        )
    }

    public func prepareKillPort(
        snapshotId: String?,
        port: UInt16,
        targetOwners: [PortOwnerRef],
        immediateKill: Bool = false,
        dryRun: Bool = false,
        replayProbeOnly: Bool = false,
        expectRiskDigest: String? = nil,
        idempotencyKey: String?
    ) async throws -> PrepareKillPortResponse {
        if (!dryRun || replayProbeOnly), (idempotencyKey ?? "").isEmpty {
            throw SocketClientError.missingIdempotencyKey
        }
        return try await send(
            .prepareKillPort(
                snapshotId: snapshotId,
                port: port,
                targetOwners: targetOwners,
                immediateKill: immediateKill,
                dryRun: dryRun,
                replayProbeOnly: replayProbeOnly,
                expectRiskDigest: expectRiskDigest
            ),
            idempotencyKey: idempotencyKey,
            as: PrepareKillPortResponse.self
        )
    }

    public func killPort(
        planId: String,
        confirmNonce: String?,
        idempotencyKey: String
    ) async throws -> KillPortResponse {
        try await send(
            .killPort(planId: planId, confirmNonce: confirmNonce),
            idempotencyKey: idempotencyKey,
            as: KillPortResponse.self
        )
    }

    // MARK: - v2.5 Tool Governance, Token Tax, Activity & Remote Probe RPCs

    public func listServerTools(serverId: String) async throws -> ServerToolsResponseDto {
        try await send(
            .listServerTools(serverId: serverId),
            idempotencyKey: nil,
            as: ServerToolsResponseDto.self
        )
    }

    public func setServerToolPolicy(
        serverId: String,
        mode: String? = nil,
        setTools: [ToolPolicyEntryDto] = [],
        reset: Bool = false,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await setServerToolPolicyWithReplay(
            serverId: serverId,
            mode: mode,
            setTools: setTools,
            reset: reset,
            idempotencyKey: idempotencyKey
        ).value
    }

    public func setServerToolPolicyWithReplay(
        serverId: String,
        mode: String? = nil,
        setTools: [ToolPolicyEntryDto] = [],
        reset: Bool = false,
        idempotencyKey: String
    ) async throws -> (value: JSONValue, replayed: Bool) {
        try await sendWithReplayInfo(
            .setServerToolPolicy(
                serverId: serverId,
                mode: mode,
                setTools: setTools,
                reset: reset
            ),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func setToolPinStrictBlock(
        serverId: String,
        strictBlock: Bool,
        reloadOnly: Bool = false,
        idempotencyKey: String
    ) async throws -> JSONValue {
        try await setToolPinStrictBlockWithReplay(
            serverId: serverId,
            strictBlock: strictBlock,
            reloadOnly: reloadOnly,
            idempotencyKey: idempotencyKey
        ).value
    }

    public func setToolPinStrictBlockWithReplay(
        serverId: String,
        strictBlock: Bool,
        reloadOnly: Bool = false,
        idempotencyKey: String
    ) async throws -> (value: JSONValue, replayed: Bool) {
        try await sendWithReplayInfo(
            .setToolPinStrictBlock(
                serverId: serverId,
                strictBlock: strictBlock,
                reloadOnly: reloadOnly
            ),
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func proxySleepAll(idempotencyKey: String) async throws -> JSONValue {
        try await send(
            .proxySleepAll,
            idempotencyKey: idempotencyKey,
            as: JSONValue.self
        )
    }

    public func getToolCallStats(
        serverId: String? = nil,
        limit: UInt32? = nil
    ) async throws -> ToolCallStatsResponseDto {
        try await send(
            .getToolCallStats(serverId: serverId, limit: limit),
            idempotencyKey: nil,
            as: ToolCallStatsResponseDto.self
        )
    }

    public func probeRemoteMcp(
        client: String,
        serverName: String
    ) async throws -> RemoteProbeResultDto {
        try await send(
            .probeRemoteMcp(client: client, serverName: serverName),
            idempotencyKey: nil,
            as: RemoteProbeResultDto.self
        )
    }

    // MARK: - Core Framed RPC Execution

    public func send<T: Decodable & Sendable>(
        _ command: Command,
        idempotencyKey: String?,
        as responseType: T.Type
    ) async throws -> T {
        try await sendWithReplayInfo(
            command,
            idempotencyKey: idempotencyKey,
            as: responseType
        ).value
    }

    public func sendWithReplayInfo<T: Decodable & Sendable>(
        _ command: Command,
        idempotencyKey: String?,
        as responseType: T.Type
    ) async throws -> (value: T, replayed: Bool) {
        let data = try await executeFramedRequest(command: command, idempotencyKey: idempotencyKey)
        let envelope = try decoder.decode(TypedResponseEnvelope<T>.self, from: data)
        switch envelope.payload {
        case .ok(let value):
            return (value, envelope.replayed)
        case .error(let apiError):
            throw apiError
        }
    }

    public func sendRaw(_ command: Command, idempotencyKey: String?) async throws -> JSONValue {
        try await send(command, idempotencyKey: idempotencyKey, as: JSONValue.self)
    }

    private func executeFramedRequest(
        command: Command,
        idempotencyKey: String?
    ) async throws -> Data {
        if command.isMutation, (idempotencyKey ?? "").isEmpty {
            throw SocketClientError.missingIdempotencyKey
        }

        await acquireRpcLock()
        defer { releaseRpcLock() }

        guard let stream = rpcStream else {
            scheduleReconnect(initialError: "mcp-pulsed disconnected")
            throw SocketClientError.notConnected
        }

        do {
            return try await performFramedRequest(
                on: stream,
                command: command,
                idempotencyKey: idempotencyKey
            )
        } catch {
            if rpcStream === stream {
                rpcStream = nil
                await stream.close()
            }
            scheduleReconnect(initialError: describeTransportError(error))
            throw error
        }
    }

    private func performFramedRequest(
        on stream: POSIXUnixStream,
        command: Command,
        idempotencyKey: String?
    ) async throws -> Data {
        let envelope = RequestEnvelope(
            requestId: UUID(),
            idempotencyKey: idempotencyKey,
            command: command
        )
        let payload = try encoder.encode(envelope)
        let frame = try IPCFrameCodec.encodeFrame(payload)
        try await stream.writeAll(frame)
        return try await IPCFrameCodec.readFrame { count in
            try await stream.readExact(count)
        }
    }

    private func sendDirect<T: Decodable & Sendable>(
        on stream: POSIXUnixStream,
        _ command: Command,
        idempotencyKey: String?,
        as responseType: T.Type
    ) async throws -> T {
        let data = try await performFramedRequest(
            on: stream,
            command: command,
            idempotencyKey: idempotencyKey
        )
        let envelope = try decoder.decode(TypedResponseEnvelope<T>.self, from: data)
        switch envelope.payload {
        case .ok(let value):
            return value
        case .error(let apiError):
            throw apiError
        }
    }

    private func acquireRpcLock() async {
        if !rpcBusy {
            rpcBusy = true
            return
        }
        await withCheckedContinuation { continuation in
            rpcWaiters.append(continuation)
        }
    }

    private func releaseRpcLock() {
        if !rpcWaiters.isEmpty {
            let next = rpcWaiters.removeFirst()
            next.resume()
        } else {
            rpcBusy = false
        }
    }

    // MARK: - Exponential Backoff Reconnect & Event Stream

    private func scheduleReconnect(initialError: String?) {
        guard isStarted, reconnectTask == nil else { return }
        onStateChange?(.connecting)
        reconnectTask = Task { [weak self] in
            await self?.runReconnectLoop(initialError: initialError)
        }
    }

    private func runReconnectLoop(initialError: String?) async {
        var attempt = 0
        var lastError = initialError ?? "Connecting to mcp-pulsed..."

        while isStarted && !Task.isCancelled {
            attempt += 1
            onStateChange?(.reconnecting(attempt: attempt, message: lastError))

            var candidateRpc: POSIXUnixStream?
            do {
                let newRpc = try await POSIXUnixStream.connect(path: socketPath)
                candidateRpc = newRpc
                try peerVerifier(newRpc.unsafeFileDescriptor)

                let handshakeReply = try await performHandshakeOnStream(newRpc)
                negotiatedDaemonMajor = Int(handshakeReply.daemonMajor)
                negotiatedDaemonMinor = Int(handshakeReply.daemonMinor)
                onHandshake?(handshakeReply)
                if handshakeReply.daemonMajor != Self.supportedClientMajor {
                    throw SocketClientError.handshakeRejected(
                        major: Int(handshakeReply.daemonMajor),
                        minor: Int(handshakeReply.daemonMinor),
                        message: "Protocol mismatch: daemon v\(handshakeReply.daemonMajor).\(handshakeReply.daemonMinor)"
                    )
                }

                // Fetch FullSnapshotDto BEFORE publishing `rpcStream` or starting the event loop
                // so no RPC caller or stale event observes a pre-resync connection.
                let snapshot = try await sendDirect(
                    on: newRpc,
                    .getSnapshot,
                    idempotencyKey: nil,
                    as: FullSnapshotDto.self
                )

                guard isStarted && !Task.isCancelled else {
                    await newRpc.close()
                    reconnectTask = nil
                    return
                }

                if let oldRpc = rpcStream {
                    await oldRpc.close()
                }
                rpcStream = newRpc
                candidateRpc = nil
                lastSyncedSeq = max(lastSyncedSeq, snapshot.seq)

                onSnapshotResync?(snapshot)
                onStateChange?(.connected)

                if eventStreamEnabled {
                    startEventSubscription()
                }
                reconnectTask = nil
                return
            } catch {
                if let candidate = candidateRpc {
                    await candidate.close()
                }
                lastError = describeTransportError(error)
                if let sockErr = error as? SocketClientError,
                   case .handshakeRejected = sockErr
                {
                    onStateChange?(.reconnecting(attempt: attempt, message: lastError))
                }
            }

            let delayIndex = min(attempt - 1, backoffNanoseconds.count - 1)
            let delay = backoffNanoseconds[delayIndex]
            try? await Task.sleep(nanoseconds: delay)
        }
        reconnectTask = nil
    }

    private func performHandshakeOnStream(_ stream: POSIXUnixStream) async throws -> HandshakeReply {
        do {
            return try await sendDirect(
                on: stream,
                .handshake(
                    clientMajor: Self.supportedClientMajor,
                    clientMinor: Self.supportedClientMinor,
                    clientVersion: Self.supportedClientVersion
                ),
                idempotencyKey: nil,
                as: HandshakeReply.self
            )
        } catch let apiError as ApiError {
            if apiError.code == .errUnsupportedVersion {
                throw SocketClientError.handshakeRejected(
                    major: 0,
                    minor: 0,
                    message: apiError.message
                )
            }
            if apiError.code == .errUnsupportedCommand || apiError.code == .errInvalidJson {
                return HandshakeReply(
                    daemonMajor: Self.supportedClientMajor,
                    daemonMinor: 2,
                    daemonVersion: "2.2",
                    capabilities: []
                )
            }
            throw apiError
        }
    }

    private func startEventSubscription() {
        eventGeneration &+= 1
        let gen = eventGeneration
        eventTask?.cancel()
        eventTask = Task { [weak self] in
            await self?.runEventStreamLoop(generation: gen)
        }
    }

    private func runEventStreamLoop(generation: UInt64) async {
        var stream: POSIXUnixStream?
        do {
            let connected = try await POSIXUnixStream.connect(path: socketPath)
            stream = connected
            try peerVerifier(connected.unsafeFileDescriptor)

            guard isStarted && eventStreamEnabled && !Task.isCancelled && eventGeneration == generation else {
                await connected.close()
                return
            }

            if let old = eventStream, old !== connected {
                await old.close()
            }
            eventStream = connected

            let subscribeEnv = RequestEnvelope(requestId: UUID(), command: .subscribeEvents)
            let frame = try IPCFrameCodec.encodeFrame(encoder.encode(subscribeEnv))
            try await connected.writeAll(frame)

            while isStarted && eventStreamEnabled && !Task.isCancelled && eventGeneration == generation {
                let bytes = try await IPCFrameCodec.readFrame { count in
                    try await connected.readExact(count)
                }
                guard eventGeneration == generation else {
                    break
                }
                if let event = try? decoder.decode(DaemonEvent.self, from: bytes) {
                    if case .snapshotUpdated(let seq) = event {
                        if seq <= lastSyncedSeq {
                            continue
                        }
                        lastSyncedSeq = seq
                    }
                    onEvent?(event)
                } else if let resp = try? decoder.decode(ResponseEnvelope.self, from: bytes),
                          case .error(let apiError) = resp.payload {
                    throw apiError
                }
            }

            if let owned = stream {
                if eventGeneration == generation && eventStream === owned {
                    eventStream = nil
                }
                await owned.close()
            }
        } catch {
            if let owned = stream {
                if eventGeneration == generation && eventStream === owned {
                    eventStream = nil
                }
                await owned.close()
            }
            if isStarted && eventStreamEnabled && !Task.isCancelled && eventGeneration == generation {
                scheduleReconnect(initialError: describeTransportError(error))
            }
        }
    }

    private func describeTransportError(_ error: Error) -> String {
        if let sockErr = error as? SocketClientError {
            switch sockErr {
            case .connectionFailed(_, let msg):
                return "mcp-pulsed offline (\(msg))"
            case .notConnected:
                return "Not connected to mcp-pulsed"
            case .socketPathTooLong(let path):
                return "Socket path too long: \(path)"
            case .missingIdempotencyKey:
                return "Missing idempotency_key"
            case .invalidResponse:
                return "Invalid IPC response"
            case .peerVerificationFailed(let reason):
                return "Daemon peer verification failed: \(reason)"
            case .handshakeRejected(_, _, let message):
                return "Daemon protocol rejected: \(message)"
            }
        }
        if let frameErr = error as? FrameError {
            return "IPC frame error: \(frameErr)"
        }
        return error.localizedDescription
    }
}
