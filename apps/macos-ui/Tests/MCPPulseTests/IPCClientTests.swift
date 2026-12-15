import Darwin
import Foundation
import XCTest
@testable import MCPPulse

private actor ReadCallCounter {
    private(set) var value = 0

    func increment() -> Int {
        value += 1
        return value
    }
}

final class IPCClientTests: XCTestCase {

    // MARK: - Framing Tests

    func testEncodeAndDecodeWithOneByteSplitChunks() async throws {
        let reqId = UUID(uuidString: "550e8400-e29b-41d4-a716-446655440000")!
        let envelope = RequestEnvelope(
            requestId: reqId,
            idempotencyKey: "k-1",
            command: .status(compact: true)
        )
        let payload = try JSONEncoder().encode(envelope)
        let wire = try IPCFrameCodec.encodeFrame(payload)

        XCTAssertEqual(wire[0], IPCFrameCodec.protocolVersion)
        let encodedLen = wire[1..<5].reduce(0 as UInt32) { ($0 << 8) | UInt32($1) }
        XCTAssertEqual(Int(encodedLen), payload.count)
        XCTAssertEqual(wire.dropFirst(5), payload)

        // Feed 1 byte at a time to simulate worst-case fragmented Unix socket reads.
        final class ByteCursor: @unchecked Sendable {
            private let data: [UInt8]
            private var offset = 0

            init(_ data: Data) {
                self.data = Array(data)
            }

            func readExact(_ count: Int) throws -> Data {
                guard offset + count <= data.count else {
                    throw FrameError.unexpectedEOF
                }
                // Yield byte-by-byte internally even if count > 1 to mirror split reads.
                var out = Data()
                out.reserveCapacity(count)
                for _ in 0..<count {
                    out.append(data[offset])
                    offset += 1
                }
                return out
            }
        }

        let cursor = ByteCursor(wire)
        let decodedBytes = try await IPCFrameCodec.readFrame { count in
            // Force 1-byte chunk reads via loop over single-byte pulls.
            var assembled = Data()
            while assembled.count < count {
                let single = try cursor.readExact(1)
                assembled.append(single)
            }
            return assembled
        }

        let decoded = try JSONDecoder().decode(RequestEnvelope.self, from: decodedBytes)
        XCTAssertEqual(decoded, envelope)
    }

    func testReadFrameRejectsUnsupportedVersionBeforeReadingPayload() async {
        let wire = Data([0x02, 0x00, 0x00, 0x00, 0x02, 0x7B, 0x7D])
        let counter = ReadCallCounter()

        do {
            _ = try await IPCFrameCodec.readFrame { count in
                let call = await counter.increment()
                if call == 1 {
                    XCTAssertEqual(count, 5)
                    return wire.prefix(5)
                }
                XCTFail("Payload read must NOT happen when header version != 1")
                return Data()
            }
            XCTFail("Expected unsupportedVersion error")
        } catch let error as FrameError {
            XCTAssertEqual(error, .unsupportedVersion(0x02))
            let totalCalls = await counter.value
            XCTAssertEqual(totalCalls, 1)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testReadFrameRejectsOversizedFramePreAlloc() async {
        // 0xFFFF_FFFF = 4 GiB header with NO payload bytes following.
        let headerOnly = Data([IPCFrameCodec.protocolVersion, 0xFF, 0xFF, 0xFF, 0xFF])
        let counter = ReadCallCounter()

        do {
            _ = try await IPCFrameCodec.readFrame { count in
                let call = await counter.increment()
                if call == 1 {
                    XCTAssertEqual(count, 5)
                    return headerOnly
                }
                XCTFail("Payload read/allocation must NOT occur for len > 1_048_576")
                return Data()
            }
            XCTFail("Expected frameTooLarge error")
        } catch let error as FrameError {
            XCTAssertEqual(error, .frameTooLarge(0xFFFF_FFFF))
            let totalCalls = await counter.value
            XCTAssertEqual(totalCalls, 1)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        // Exact boundary + 1 (1_048_577) must also reject pre-alloc on read and on encode.
        let plusOneLen = UInt32(IPCFrameCodec.maxFrameSize + 1).bigEndian
        var mutableBoundaryHeader = Data([IPCFrameCodec.protocolVersion])
        withUnsafeBytes(of: plusOneLen) { mutableBoundaryHeader.append(contentsOf: $0) }
        let boundaryHeader = mutableBoundaryHeader

        do {
            _ = try await IPCFrameCodec.readFrame { _ in boundaryHeader }
            XCTFail("Expected frameTooLarge for MAX_FRAME_SIZE + 1")
        } catch let error as FrameError {
            XCTAssertEqual(error, .frameTooLarge(IPCFrameCodec.maxFrameSize + 1))
        } catch {
            XCTFail("Unexpected error: \(error)")
        }

        XCTAssertThrowsError(
            try IPCFrameCodec.encodeFrame(Data(repeating: 0x61, count: IPCFrameCodec.maxFrameSize + 1))
        ) { err in
            XCTAssertEqual(err as? FrameError, .frameTooLarge(IPCFrameCodec.maxFrameSize + 1))
        }
    }

    func testPOSIXUnixSocketPairHandlesOneByteSplitChunksAndCoalescedFrames() async throws {
        var fds: [Int32] = [-1, -1]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)

        let readerStream = try POSIXUnixStream(adoptingConnectedFileDescriptor: fds[0])
        let writerFd = fds[1]
        defer {
            Darwin.close(writerFd)
        }

        let cmd1 = RequestEnvelope(
            requestId: UUID(),
            idempotencyKey: nil,
            command: .getSnapshot
        )
        let cmd2 = RequestEnvelope(
            requestId: UUID(),
            idempotencyKey: "intent-2",
            command: .applyProfile(name: "minimal", dryRun: true)
        )

        let frame1 = try IPCFrameCodec.encodeFrame(JSONEncoder().encode(cmd1))
        let frame2 = try IPCFrameCodec.encodeFrame(JSONEncoder().encode(cmd2))
        let combined = frame1 + frame2

        let writerTask = Task.detached {
            // Send frame1 byte-by-byte, then frame2 coalesced right after.
            let bytes = Array(combined)
            for (idx, b) in bytes.enumerated() {
                var byte = b
                let written = Darwin.send(writerFd, &byte, 1, 0)
                XCTAssertEqual(written, 1)
                if idx < frame1.count && idx % 7 == 0 {
                    try await Task.sleep(nanoseconds: 100_000)
                }
            }
        }

        let got1Data = try await IPCFrameCodec.readFrame { count in
            try await readerStream.readExact(count)
        }
        let got2Data = try await IPCFrameCodec.readFrame { count in
            try await readerStream.readExact(count)
        }
        try await writerTask.value
        await readerStream.close()

        let got1 = try JSONDecoder().decode(RequestEnvelope.self, from: got1Data)
        let got2 = try JSONDecoder().decode(RequestEnvelope.self, from: got2Data)
        XCTAssertEqual(got1, cmd1)
        XCTAssertEqual(got2, cmd2)
    }

    // MARK: - RingBuffer Tests

    func testRingBufferCapsStrictlyAt120SamplesAfter1000Pushes() {
        var buffer = RingBuffer<Int>(capacity: 120)
        for value in 1...1_000 {
            buffer.append(value)
        }

        XCTAssertEqual(buffer.count, 120)
        XCTAssertEqual(buffer.elements.count, 120)
        XCTAssertEqual(buffer.elements.first, 881)
        XCTAssertEqual(buffer.elements.last, 1_000)
    }

    // MARK: - Command JSON Encoding Parity Tests

    func testCommandJsonEncodingMatchesRustSerdeSnakeCaseTag() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let commands: [(Command, String)] = [
            (.status(compact: true), "status"),
            (
                .killProcess(
                    pid: 4242,
                    startAbstime: 999_111,
                    force: false,
                    dryRun: true,
                    confirmNonce: "nonce-123"
                ),
                "kill_process"
            ),
            (
                .setMcp(
                    client: "antigravity",
                    server: "claude-mem",
                    enabled: false,
                    dryRun: false
                ),
                "set_mcp"
            ),
            (
                .foregroundHeartbeat(
                    bundleId: "com.apple.Terminal",
                    pid: 123,
                    tsUnixMs: 1_700_000_000_000
                ),
                "foreground_heartbeat"
            ),
            (.applyProfile(name: "dev", dryRun: true), "apply_profile"),
            (.getSnapshot, "get_snapshot"),
            (
                .updateAutoReap(
                    autoCleanOrphans: true,
                    autoIdleEnabled: false,
                    idleMinutes: 15,
                    protectedApps: ["com.google.Chrome"]
                ),
                "update_auto_reap"
            ),
        ]

        for (command, expectedType) in commands {
            let data = try encoder.encode(command)
            let obj = try XCTUnwrap(
                try JSONSerialization.jsonObject(with: data) as? [String: Any]
            )
            XCTAssertEqual(obj["type"] as? String, expectedType)

            let roundTripped = try decoder.decode(Command.self, from: data)
            XCTAssertEqual(roundTripped, command)
        }

        // Verify snake_case field names specifically on each required variant.
        let killJson = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(
                    Command.killProcess(
                        pid: 777,
                        startAbstime: 123_456,
                        force: false,
                        dryRun: true,
                        confirmNonce: nil
                    )
                )
            ) as? [String: Any]
        )
        XCTAssertEqual(killJson["type"] as? String, "kill_process")
        XCTAssertEqual(killJson["pid"] as? UInt32, 777)
        XCTAssertEqual(killJson["start_abstime"] as? UInt64, 123_456)
        XCTAssertEqual(killJson["dry_run"] as? Bool, true)
        XCTAssertNil(killJson["confirm_nonce"])

        let hbJson = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(
                    Command.foregroundHeartbeat(
                        bundleId: "com.google.Chrome",
                        pid: 1001,
                        tsUnixMs: 1_700_000_000_000
                    )
                )
            ) as? [String: Any]
        )
        XCTAssertEqual(hbJson["type"] as? String, "foreground_heartbeat")
        XCTAssertEqual(hbJson["bundle_id"] as? String, "com.google.Chrome")
        XCTAssertEqual(hbJson["ts_unix_ms"] as? UInt64, 1_700_000_000_000)

        let rustReqJson = Data(
            #"{"request_id":"550e8400-e29b-41d4-a716-446655440000","command":{"type":"status"}}"#
                .utf8
        )
        let decodedFromRust = try decoder.decode(RequestEnvelope.self, from: rustReqJson)
        XCTAssertNil(decodedFromRust.idempotencyKey)
        XCTAssertEqual(decodedFromRust.command, .status(compact: false))
    }

    func testResponseAndSnapshotDtoDecodingWithOmittedEmptyVecs() throws {
        // Rust omits empty Vec fields with skip_serializing_if = "Vec::is_empty".
        let json = Data(
            """
            {
              "request_id": "550e8400-e29b-41d4-a716-446655440000",
              "replayed": false,
              "payload": {
                "ok": {
                  "seq": 42,
                  "timestamp_unix_ms": 1700000000000,
                  "system_memory": {
                    "total_bytes": 25769803776,
                    "used_bytes": 15032385536,
                    "wired_bytes": 2147483648,
                    "compressed_bytes": 1073741824,
                    "active_bytes": 8589934592,
                    "inactive_bytes": 3221225472,
                    "free_bytes": 6442450944,
                    "swap_total_bytes": 2147483648,
                    "swap_used_bytes": 419430400,
                    "pressure": "normal"
                  },
                  "mcps": [
                    {
                      "name": "claude-mem",
                      "client": "antigravity",
                      "description_vi": "Ghi nhớ dài hạn AI",
                      "status": "ACTIVE",
                      "configured_enabled": true,
                      "project_scoped": false,
                      "self_phys_footprint_mb": 128,
                      "tree_upper_bound_mb": 140,
                      "protected": false,
                      "can_toggle": true,
                      "can_kill": true
                    }
                  ],
                  "apps": [
                    {
                      "name": "Google Chrome",
                      "bundle_id": "com.google.Chrome",
                      "root_pid": 1001,
                      "root_start_abstime": 888000,
                      "process_count": 14,
                      "self_phys_footprint_mb": 1900,
                      "tree_upper_bound_mb": 2100,
                      "is_system": false,
                      "is_ai_host": false,
                      "protected": false
                    }
                  ],
                  "profiles": [
                    {
                      "name": "minimal",
                      "display_name_vi": "Tiết kiệm",
                      "description_vi": "Chỉ giữ MCP thiết yếu",
                      "builtin": true,
                      "active": false
                    }
                  ],
                  "auto_reap_settings": {
                    "auto_clean_orphans": false,
                    "auto_idle_enabled": false,
                    "idle_minutes": 15,
                    "protected_apps": ["com.google.Chrome"]
                  },
                  "daemon_pid": 99,
                  "daemon_self_mb": 12,
                  "foreground_state_unknown": false
                }
              }
            }
            """.utf8
        )

        let decoded = try JSONDecoder().decode(
            TypedResponseEnvelope<FullSnapshotDto>.self,
            from: json
        )
        guard case .ok(let snapshot) = decoded.payload else {
            return XCTFail("Expected .ok payload")
        }
        XCTAssertEqual(snapshot.seq, 42)
        XCTAssertEqual(snapshot.mcps.first?.childPids, [])
        XCTAssertEqual(snapshot.apps.first?.children, [])
        XCTAssertEqual(snapshot.profiles.first?.enabledServers, [])
        XCTAssertEqual(snapshot.profiles.first?.disabledServers, [])

        // Error envelope decoding
        let errJson = Data(
            """
            {
              "request_id": "550e8400-e29b-41d4-a716-446655440000",
              "replayed": true,
              "payload": {
                "error": {
                  "code": "ERR_NONCE_EXPIRED",
                  "message": "nonce expired"
                }
              }
            }
            """.utf8
        )
        let errEnv = try JSONDecoder().decode(ResponseEnvelope.self, from: errJson)
        XCTAssertTrue(errEnv.replayed)
        guard case .error(let apiErr) = errEnv.payload else {
            return XCTFail("Expected .error payload")
        }
        XCTAssertEqual(apiErr.code, .errNonceExpired)
    }

    // MARK: - Intent Idempotency Key Stability Tests

    func testIntentIdempotencyKeyStableAcrossRetriesAndResetsAfterCompletion() {
        var tracker = IntentIdempotencyTracker()

        let actionId = "kill:4242:999111"
        let firstKey = tracker.key(forAction: actionId)
        XCTAssertNotNil(UUID(uuidString: firstKey))

        // Retries for the same unsettled user button action MUST reuse the exact UUID.
        let retryKey1 = tracker.key(forAction: actionId)
        let retryKey2 = tracker.key(forAction: actionId)
        XCTAssertEqual(retryKey1, firstKey)
        XCTAssertEqual(retryKey2, firstKey)

        // Different action gets a different key.
        let otherKey = tracker.key(forAction: "clean:true:false")
        XCTAssertNotEqual(otherKey, firstKey)

        // Settling completes the intent and generates a fresh UUID on the next click.
        tracker.settle(actionId: actionId)
        let nextClickKey = tracker.key(forAction: actionId)
        XCTAssertNotEqual(nextClickKey, firstKey)
    }

    func testSocketPathResolverFallsBackWhenHomePathExceeds103Bytes() {
        let shortPath = SocketPathResolver.resolveSocketPath(homeDirectory: "/Users/demo", uid: 501)
        XCTAssertEqual(shortPath, "/Users/demo/.local/share/mcp-pulse/pulse.sock")
        XCTAssertLessThanOrEqual(shortPath.utf8.count, SocketPathResolver.maxSunPathBytes)

        let longHome = "/Users/" + String(repeating: "very_long_dir_", count: 8)
        let fallbackPath = SocketPathResolver.resolveSocketPath(homeDirectory: longHome, uid: 501)
        let hash8 = SocketPathResolver.homeFallbackHash8(homeDirectory: longHome)
        XCTAssertEqual(hash8.count, 8)
        XCTAssertEqual(fallbackPath, "/tmp/mcp-pulse-501-\(hash8)/pulse.sock")
        XCTAssertLessThanOrEqual(fallbackPath.utf8.count, SocketPathResolver.maxSunPathBytes)
    }

    func testDaemonEventRoundTripAcrossAllVariants() throws {
        let events: [DaemonEvent] = [
            .snapshotUpdated(seq: 77),
            .configChanged(client: "opencode", server: "codegraph", enabled: false),
            .autoReapTriggered(reason: "orphan", pids: [101, 102], freedMb: 95),
            .flagIgnored(client: "hermes", server: "browser", reason: "process respawned"),
            .foregroundStateChanged(bundleId: nil, unknown: true),
            .foregroundStateChanged(bundleId: "com.apple.Terminal", unknown: false),
        ]

        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        for event in events {
            let data = try encoder.encode(event)
            let decoded = try decoder.decode(DaemonEvent.self, from: data)
            XCTAssertEqual(decoded, event)
        }
    }

    func testSocketClientConnectsResyncsSnapshotAndHandlesNonceExpired() async throws {
        let sockPath = "/tmp/mcppulse-ui-test-\(getpid()).sock"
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

        let serverTask = Task.detached {
            // Accept RPC connection and Event connection.
            for _ in 0..<2 {
                let connFd = Darwin.accept(listenFd, nil, nil)
                guard connFd >= 0 else { continue }
                Task.detached {
                    var noSigPipe: Int32 = 1
                    _ = Darwin.setsockopt(connFd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
                    defer { Darwin.close(connFd) }

                    while true {
                        // Read 5-byte header blocking on mock server task.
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

                        switch req.command {
                        case .handshake:
                            let respJson = """
                            {"request_id":"\(req.requestId.uuidString.lowercased())","replayed":false,"payload":{"ok":{"daemon_major":2,"daemon_minor":3,"daemon_version":"2.3.0","capabilities":[]}}}
                            """
                            if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                                _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                            }
                        case .getSnapshot:
                            let respJson = """
                            {"request_id":"\(req.requestId.uuidString.lowercased())","replayed":false,"payload":{"ok":{"seq":11,"timestamp_unix_ms":1700000000000,"system_memory":{"total_bytes":25769803776,"used_bytes":12884901888,"wired_bytes":0,"compressed_bytes":0,"active_bytes":0,"inactive_bytes":0,"free_bytes":12884901888,"swap_total_bytes":0,"swap_used_bytes":0,"pressure":"normal"},"mcps":[],"apps":[],"profiles":[],"auto_reap_settings":{"auto_clean_orphans":false,"auto_idle_enabled":false,"idle_minutes":15,"protected_apps":[]},"daemon_pid":42,"daemon_self_mb":10,"foreground_state_unknown":false}}}
                            """
                            if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                                _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                            }
                        case .killProcess:
                            let errJson = """
                            {"request_id":"\(req.requestId.uuidString.lowercased())","replayed":false,"payload":{"error":{"code":"ERR_NONCE_EXPIRED","message":"nonce expired"}}}
                            """
                            if let frame = try? IPCFrameCodec.encodeFrame(Data(errJson.utf8)) {
                                _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                            }
                        case .subscribeEvents:
                            // Hold event stream open briefly then exit cleanly.
                            try? await Task.sleep(nanoseconds: 300_000_000)
                            return
                        default:
                            return
                        }
                    }
                }
            }
        }

        let resyncBox = SnapshotSyncBox()
        let client = SocketClient(socketPath: sockPath, peerVerifier: { _ in })
        await client.setHandlers(
            onStateChange: nil,
            onSnapshotResync: { snap in
                Task { await resyncBox.record(snap) }
            },
            onEvent: nil
        )
        await client.start()

        // Wait up to 2s for initial snapshot resync.
        var synced: FullSnapshotDto?
        for _ in 0..<40 {
            if let s = await resyncBox.snapshot {
                synced = s
                break
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(synced?.seq, 11)

        do {
            _ = try await client.killProcess(
                pid: 123,
                startAbstime: 456,
                force: false,
                dryRun: false,
                confirmNonce: "expired-nonce",
                idempotencyKey: UUID().uuidString.lowercased()
            )
            XCTFail("Expected ERR_NONCE_EXPIRED ApiError")
        } catch let apiError as ApiError {
            XCTAssertEqual(apiError.code, .errNonceExpired)
        }

        await client.stop()
        serverTask.cancel()
    }

    @MainActor
    func testAppCoordinatorSettlesIntentKeyOnNonceExpiredAndRefresh() async throws {
        let sockPath = "/tmp/mcppulse-coord-test-\(getpid()).sock"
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

        let recorder = MockKillServerState()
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
                        switch req.command {
                        case .handshake:
                            let respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"daemon_major":2,"daemon_minor":3,"daemon_version":"2.3.0","capabilities":[]}}}
                            """
                            if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                                _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                            }
                        case .getSnapshot:
                            let respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"seq":1,"timestamp_unix_ms":1700000000000,"system_memory":{"total_bytes":25769803776,"used_bytes":12884901888,"wired_bytes":0,"compressed_bytes":0,"active_bytes":0,"inactive_bytes":0,"free_bytes":12884901888,"swap_total_bytes":0,"swap_used_bytes":0,"pressure":"normal"},"mcps":[],"apps":[],"profiles":[],"auto_reap_settings":{"auto_clean_orphans":false,"auto_idle_enabled":false,"idle_minutes":15,"protected_apps":[]},"daemon_pid":42,"daemon_self_mb":10,"foreground_state_unknown":false}}}
                            """
                            if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                                _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                            }
                        case .getAudit:
                            let respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":[]}}
                            """
                            if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                                _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                            }
                        case .requestUiConfirmNonce(let pid, let startAbstime, let action):
                            let nonce = await recorder.nextNonce()
                            let respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"nonce":"\(nonce)","pid":\(pid),"start_abstime":\(startAbstime),"action":"\(action)","expires_at_unix_ms":1900000000000}}}
                            """
                            if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                                _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                            }
                        case .killProcess(let pid, let startAbstime, _, let dryRun, let confirmNonce):
                            let respJson: String
                            if dryRun {
                                respJson = """
                                {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"job_id":"\(UUID().uuidString.lowercased())","status":"DRY_RUN","pid":\(pid),"start_abstime":\(startAbstime),"dry_run":true,"target_pids":[\(pid)],"estimated_free_mb":10}}}
                                """
                            } else {
                                let attempt = await recorder.recordKillAttempt(
                                    idempotencyKey: req.idempotencyKey,
                                    nonce: confirmNonce
                                )
                                if attempt == 1 {
                                    respJson = """
                                    {"request_id":"\(reqId)","replayed":false,"payload":{"error":{"code":"ERR_NONCE_EXPIRED","message":"UI confirmation nonce expired"}}}
                                    """
                                } else {
                                    respJson = """
                                    {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"job_id":"\(UUID().uuidString.lowercased())","status":"ACCEPTED","pid":\(pid),"start_abstime":\(startAbstime),"dry_run":false,"target_pids":[\(pid)],"estimated_free_mb":10}}}
                                    """
                                }
                            }
                            if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                                _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                            }
                        case .jobStatus(let jobId):
                            let respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"job_id":"\(jobId.uuidString.lowercased())","state":"COMPLETED","pid":777,"start_abstime":888,"killed_pids":[777],"freed_mb":10}}}
                            """
                            if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                                _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                            }
                        case .foregroundHeartbeat:
                            let respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"ok":true,"ts_unix_ms":1700000000000}}}
                            """
                            if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                                _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                            }
                        case .subscribeEvents:
                            try? await Task.sleep(nanoseconds: 2_000_000_000)
                            return
                        default:
                            return
                        }
                    }
                }
            }
        }

        let suiteName = "dev.mcppulse.tests.nonce.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let coordinator = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )
        coordinator.start()
        defer { coordinator.stop() }

        // Wait for initial snapshot resync.
        for _ in 0..<40 {
            if coordinator.snapshot != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNotNil(coordinator.snapshot)

        coordinator.openDashboard()
        coordinator.prepareKillModal(title: "Claude", pid: 777, startAbstime: 888, isProtected: true)

        for _ in 0..<40 {
            if coordinator.dashboardViewModel?.killModal?.confirmNonce != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(coordinator.dashboardViewModel?.killModal?.confirmNonce?.nonce, "nonce-1")

        // First confirm fails with ERR_NONCE_EXPIRED.
        let confirmPhrase = try XCTUnwrap(coordinator.dashboardViewModel?.killModal?.expectedConfirmationPhrase)
        coordinator.dashboardViewModel?.killModal?.typedConfirmation = confirmPhrase
        coordinator.executeConfirmedKill()

        for _ in 0..<40 {
            if coordinator.dashboardViewModel?.killModal?.nonceExpired == true { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(coordinator.dashboardViewModel?.killModal?.nonceExpired, true)

        // Refresh nonce and confirm again.
        coordinator.refreshKillConfirmationNonce()
        for _ in 0..<40 {
            if coordinator.dashboardViewModel?.killModal?.confirmNonce?.nonce == "nonce-2" { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(coordinator.dashboardViewModel?.killModal?.confirmNonce?.nonce, "nonce-2")
        XCTAssertEqual(coordinator.dashboardViewModel?.killModal?.nonceExpired, false)

        coordinator.dashboardViewModel?.killModal?.typedConfirmation = confirmPhrase
        coordinator.executeConfirmedKill()

        for _ in 0..<40 {
            if coordinator.dashboardViewModel?.killModal == nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNil(coordinator.dashboardViewModel?.killModal)

        let attempts = await recorder.attempts
        XCTAssertEqual(attempts.count, 2)
        let firstKey = try XCTUnwrap(attempts[0].idempotencyKey)
        let secondKey = try XCTUnwrap(attempts[1].idempotencyKey)
        XCTAssertNotEqual(firstKey, secondKey, "re-confirm after ERR_NONCE_EXPIRED must use a fresh idempotency_key")
        XCTAssertEqual(attempts[0].nonce, "nonce-1")
        XCTAssertEqual(attempts[1].nonce, "nonce-2")

        serverTask.cancel()
    }

    // MARK: - v2 IPC Parity & Backwards-Compatibility Tests

    func testV2ErrorCodesDecodeFromScreamingSnakeCase() throws {
        let cases: [(String, ErrorCode)] = [
            ("ERR_PROTOCOL_ORDER", .errProtocolOrder),
            ("ERR_CHALLENGE_EXPIRED", .errChallengeExpired),
            ("ERR_BROKER_UNAVAILABLE", .errBrokerUnavailable),
            ("ERR_BROKER_BUDGET_EXCEEDED", .errBrokerBudgetExceeded),
            ("ERR_STREAM_TIMEOUT", .errStreamTimeout),
            ("ERR_UNSUPPORTED_WRAP", .errUnsupportedWrap),
            ("ERR_ALREADY_WRAPPED", .errAlreadyWrapped),
            ("ERR_NOT_WRAPPED", .errNotWrapped),
        ]

        let decoder = JSONDecoder()
        let encoder = JSONEncoder()
        for (raw, expected) in cases {
            let errJson = Data(
                """
                {
                  "request_id": "550e8400-e29b-41d4-a716-446655440000",
                  "replayed": false,
                  "payload": {
                    "error": {
                      "code": "\(raw)",
                      "message": "detail-\(raw)"
                    }
                  }
                }
                """.utf8
            )
            let env = try decoder.decode(ResponseEnvelope.self, from: errJson)
            guard case .error(let apiError) = env.payload else {
                return XCTFail("Expected .error payload for \(raw)")
            }
            XCTAssertEqual(apiError.code, expected)
            let encoded = try encoder.encode(apiError.code)
            XCTAssertEqual(String(data: encoded, encoding: .utf8), "\"\(raw)\"")
        }
    }

    func testV2CommandsJsonEncodingMatchesRustSerdeSnakeCaseTagVerbatim() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let commands: [(Command, String, Bool)] = [
            (.wrapMcp(client: "opencode", server: "codegraph", shareMode: nil, dryRun: true), "wrap_mcp", false),
            (.wrapMcp(client: "opencode", server: "codegraph", shareMode: "ISOLATE_PER_CWD", dryRun: false), "wrap_mcp", true),
            (.unwrapMcp(client: "opencode", server: "codegraph", dryRun: true), "unwrap_mcp", false),
            (.unwrapMcp(client: "opencode", server: "codegraph", dryRun: false), "unwrap_mcp", true),
            (.unwrapAll(dryRun: true), "unwrap_all", false),
            (.unwrapAll(dryRun: false), "unwrap_all", true),
            (.proxyList, "proxy_list", false),
            (.proxyWake(serverId: "codegraph-1"), "proxy_wake", true),
            (.proxySleep(serverId: "codegraph-1"), "proxy_sleep", true),
            (.proxyRefresh(serverId: "codegraph-1"), "proxy_refresh", true),
            (.updateOpenCodeAutoSleep(enabled: true, dryRun: true, idleMinutes: 15), "update_open_code_auto_sleep", true),
            (.updateLazyProxyConfig(idleMinutes: 10, killSwitch: false), "update_lazy_proxy_config", true),
        ]

        for (command, expectedType, expectedMutation) in commands {
            XCTAssertEqual(command.isMutation, expectedMutation, "isMutation mismatch for \(expectedType)")
            let data = try encoder.encode(command)
            let obj = try XCTUnwrap(
                try JSONSerialization.jsonObject(with: data) as? [String: Any]
            )
            XCTAssertEqual(obj["type"] as? String, expectedType)

            let roundTripped = try decoder.decode(Command.self, from: data)
            XCTAssertEqual(roundTripped, command)
        }

        // Verify exact snake_case fields for specific v2 variants matching crates/ipc/src/protocol.rs.
        let wrapWithNilShare = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(Command.wrapMcp(client: "opencode", server: "codegraph", shareMode: nil, dryRun: false))
            ) as? [String: Any]
        )
        XCTAssertEqual(wrapWithNilShare["type"] as? String, "wrap_mcp")
        XCTAssertEqual(wrapWithNilShare["client"] as? String, "opencode")
        XCTAssertEqual(wrapWithNilShare["server"] as? String, "codegraph")
        XCTAssertNil(wrapWithNilShare["share_mode"])
        XCTAssertEqual(wrapWithNilShare["dry_run"] as? Bool, false)

        let wrapWithMode = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(Command.wrapMcp(client: "antigravity", server: "context7", shareMode: "SHARED_GLOBAL", dryRun: true))
            ) as? [String: Any]
        )
        XCTAssertEqual(wrapWithMode["share_mode"] as? String, "SHARED_GLOBAL")
        XCTAssertEqual(wrapWithMode["dry_run"] as? Bool, true)

        let wakeJson = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(Command.proxyWake(serverId: "codegraph-abc"))
            ) as? [String: Any]
        )
        XCTAssertEqual(wakeJson["type"] as? String, "proxy_wake")
        XCTAssertEqual(wakeJson["server_id"] as? String, "codegraph-abc")

        let autoSleepJson = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(Command.updateOpenCodeAutoSleep(enabled: true, dryRun: true, idleMinutes: 15))
            ) as? [String: Any]
        )
        XCTAssertEqual(autoSleepJson["type"] as? String, "update_open_code_auto_sleep")
        XCTAssertEqual(autoSleepJson["enabled"] as? Bool, true)
        XCTAssertEqual(autoSleepJson["dry_run"] as? Bool, true)
        XCTAssertEqual(autoSleepJson["idle_minutes"] as? UInt32, 15)

        let lazyCfgJson = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(Command.updateLazyProxyConfig(idleMinutes: 20, killSwitch: true))
            ) as? [String: Any]
        )
        XCTAssertEqual(lazyCfgJson["type"] as? String, "update_lazy_proxy_config")
        XCTAssertEqual(lazyCfgJson["idle_minutes"] as? UInt32, 20)
        XCTAssertEqual(lazyCfgJson["kill_switch"] as? Bool, true)
    }

    func testV2FullSnapshotDecodingAndV1BackwardsCompatibility() throws {
        let decoder = JSONDecoder()

        // 1. Minimal v1 snapshot without any v2 fields must still decode with safe defaults.
        let v1Json = Data(
            """
            {
              "seq": 7,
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
                  "name": "claude-mem",
                  "client": "antigravity",
                  "description_vi": "Ghi nhớ dài hạn",
                  "status": "ACTIVE",
                  "configured_enabled": true,
                  "project_scoped": false,
                  "self_phys_footprint_mb": 64,
                  "tree_upper_bound_mb": 70,
                  "protected": false,
                  "can_toggle": true,
                  "can_kill": true
                }
              ],
              "apps": [],
              "profiles": [],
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

        let v1Snapshot = try decoder.decode(FullSnapshotDto.self, from: v1Json)
        XCTAssertTrue(v1Snapshot.sharedPool.isEmpty)
        XCTAssertEqual(
            v1Snapshot.opencodeAutoSleep,
            OpenCodeAutoSleepConfigDto(
                enabled: false,
                dryRun: true,
                idleMinutes: 15,
                lastDryRunNote: nil,
                lastSleepFreedMb: nil
            )
        )
        XCTAssertFalse(v1Snapshot.v2KillSwitchActive)
        XCTAssertFalse(v1Snapshot.brokerAlive)
        XCTAssertEqual(v1Snapshot.lazyIdleMinutes, 10)

        let v1Mcp = try XCTUnwrap(v1Snapshot.mcps.first)
        XCTAssertEqual(v1Mcp.realHost, "")
        XCTAssertEqual(v1Mcp.logicalFingerprint, "")
        XCTAssertEqual(v1Mcp.logicalDuplicateCount, 0)
        XCTAssertFalse(v1Mcp.staleCwd)
        XCTAssertEqual(v1Mcp.proxyState, .direct)
        XCTAssertEqual(v1Mcp.shareMode, "")
        XCTAssertFalse(v1Mcp.canWrap)
        XCTAssertNil(v1Mcp.wrapBlockedReason)
        XCTAssertNil(v1Mcp.serverId)

        // 2. Full v2 snapshot with shared_pool, opencode_auto_sleep, all ProxyInstanceStateDto states,
        // stale_cwd, duplicate counts, and Hermes NO_WRAP.
        let v2Json = Data(
            """
            {
              "seq": 88,
              "timestamp_unix_ms": 1700000005000,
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
                  "name": "codegraph",
                  "client": "opencode",
                  "description_vi": "Đồ thị mã nguồn",
                  "status": "ACTIVE",
                  "configured_enabled": true,
                  "project_scoped": true,
                  "project_config_path": "/Users/demo/old-repo",
                  "pid": 2001,
                  "start_abstime": 555,
                  "self_phys_footprint_mb": 81,
                  "tree_upper_bound_mb": 90,
                  "protected": false,
                  "can_toggle": true,
                  "can_kill": true,
                  "real_host": "OpenCode",
                  "logical_fingerprint": "fp-codegraph",
                  "logical_duplicate_count": 6,
                  "stale_cwd": true,
                  "proxy_state": "SLEEPING",
                  "share_mode": "ISOLATE_PER_CWD",
                  "can_wrap": true,
                  "server_id": "opencode-codegraph"
                },
                {
                  "name": "browser",
                  "client": "hermes",
                  "description_vi": "Trình duyệt tự động",
                  "status": "HOST_MANAGED",
                  "configured_enabled": true,
                  "project_scoped": false,
                  "self_phys_footprint_mb": 0,
                  "tree_upper_bound_mb": 0,
                  "protected": false,
                  "can_toggle": true,
                  "can_kill": false,
                  "real_host": "Hermes",
                  "logical_fingerprint": "fp-browser",
                  "logical_duplicate_count": 1,
                  "stale_cwd": false,
                  "proxy_state": "DIRECT",
                  "share_mode": "LAZY_ONLY_NO_SHARE",
                  "can_wrap": false,
                  "wrap_blocked_reason": "NO_WRAP_V2: Hermes dùng config.yaml",
                  "server_id": "hermes-browser"
                }
              ],
              "apps": [],
              "profiles": [],
              "auto_reap_settings": {
                "auto_clean_orphans": false,
                "auto_idle_enabled": false,
                "idle_minutes": 15,
                "protected_apps": []
              },
              "daemon_pid": 99,
              "daemon_self_mb": 12,
              "foreground_state_unknown": false,
              "shared_pool": [
                {
                  "server_id": "context7-shared",
                  "server_name": "context7",
                  "share_mode": "SHARED_GLOBAL",
                  "state": "ACTIVE",
                  "attached_clients": ["antigravity", "opencode"],
                  "phys_footprint_mb": 42,
                  "saved_mb": 84,
                  "in_flight_calls": 1,
                  "last_call_unix_ms": 1700000004000,
                  "idle_seconds_remaining": 540,
                  "manifest_cached": true
                },
                {
                  "server_id": "opencode-codegraph",
                  "server_name": "codegraph",
                  "share_mode": "ISOLATE_PER_CWD",
                  "state": "SLEEPING",
                  "attached_clients": ["opencode"],
                  "cwd": "/Users/demo/old-repo",
                  "phys_footprint_mb": 0,
                  "saved_mb": 120,
                  "in_flight_calls": 0,
                  "manifest_cached": true
                }
              ],
              "opencode_auto_sleep": {
                "enabled": true,
                "dry_run": true,
                "idle_minutes": 15,
                "last_dry_run_note": "Dry-run: sẵn sàng ngủ sidecar (~1700 MB)",
                "last_sleep_freed_mb": 1700
              },
              "v2_kill_switch_active": false,
              "broker_alive": true,
              "lazy_idle_minutes": 12
            }
            """.utf8
        )

        let v2Snapshot = try decoder.decode(FullSnapshotDto.self, from: v2Json)
        XCTAssertTrue(v2Snapshot.brokerAlive)
        XCTAssertFalse(v2Snapshot.v2KillSwitchActive)
        XCTAssertEqual(v2Snapshot.lazyIdleMinutes, 12)
        XCTAssertEqual(v2Snapshot.sharedPool.count, 2)
        XCTAssertEqual(v2Snapshot.sharedPool[0].attachedClients, ["antigravity", "opencode"])
        XCTAssertEqual(v2Snapshot.sharedPool[0].physFootprintMb, 42)
        XCTAssertEqual(v2Snapshot.sharedPool[0].savedMb, 84)
        XCTAssertEqual(v2Snapshot.sharedPool[0].state, .active)
        XCTAssertEqual(v2Snapshot.sharedPool[1].state, .sleeping)

        XCTAssertEqual(v2Snapshot.opencodeAutoSleep.enabled, true)
        XCTAssertEqual(v2Snapshot.opencodeAutoSleep.dryRun, true)
        XCTAssertEqual(v2Snapshot.opencodeAutoSleep.idleMinutes, 15)
        XCTAssertEqual(v2Snapshot.opencodeAutoSleep.lastDryRunNote, "Dry-run: sẵn sàng ngủ sidecar (~1700 MB)")
        XCTAssertEqual(v2Snapshot.opencodeAutoSleep.lastSleepFreedMb, 1700)

        let codegraph = v2Snapshot.mcps[0]
        XCTAssertEqual(codegraph.realHost, "OpenCode")
        XCTAssertEqual(codegraph.logicalFingerprint, "fp-codegraph")
        XCTAssertEqual(codegraph.logicalDuplicateCount, 6)
        XCTAssertTrue(codegraph.staleCwd)
        XCTAssertEqual(codegraph.proxyState, .sleeping)
        XCTAssertEqual(codegraph.shareMode, "ISOLATE_PER_CWD")
        XCTAssertTrue(codegraph.canWrap)
        XCTAssertEqual(codegraph.serverId, "opencode-codegraph")

        let hermes = v2Snapshot.mcps[1]
        XCTAssertEqual(hermes.realHost, "Hermes")
        XCTAssertEqual(hermes.proxyState, .direct)
        XCTAssertFalse(hermes.canWrap)
        XCTAssertEqual(hermes.wrapBlockedReason, "NO_WRAP_V2: Hermes dùng config.yaml")

        // All ProxyInstanceStateDto raw tags match Rust SCREAMING_SNAKE_CASE.
        XCTAssertEqual(try decoder.decode(ProxyInstanceStateDto.self, from: Data(#""WARMING""#.utf8)), .warming)
        XCTAssertEqual(try decoder.decode(ProxyInstanceStateDto.self, from: Data(#""DIRTY_DRAINING""#.utf8)), .dirtyDraining)
        XCTAssertEqual(try decoder.decode(ProxyInstanceStateDto.self, from: Data(#""UNHEALTHY""#.utf8)), .unhealthy)
    }

    @MainActor
    func testAppCoordinatorV2ActionsSendIdempotencyKeysAndTranslateUnsupportedWrapError() async throws {
        let sockPath = "/tmp/mcppulse-v2-coord-test-\(getpid()).sock"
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

        let recorder = MockV2ServerState()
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
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"seq":5,"timestamp_unix_ms":1700000000000,"system_memory":{"total_bytes":25769803776,"used_bytes":12884901888,"wired_bytes":0,"compressed_bytes":0,"active_bytes":0,"inactive_bytes":0,"free_bytes":12884901888,"swap_total_bytes":0,"swap_used_bytes":0,"pressure":"normal"},"mcps":[{"name":"codegraph","client":"opencode","description_vi":"Đồ thị","status":"ACTIVE","configured_enabled":true,"project_scoped":false,"self_phys_footprint_mb":0,"tree_upper_bound_mb":0,"protected":false,"can_toggle":true,"can_kill":false,"real_host":"OpenCode","logical_fingerprint":"fp-codegraph","logical_duplicate_count":1,"stale_cwd":false,"proxy_state":"SLEEPING","share_mode":"ISOLATE_PER_CWD","can_wrap":true,"server_id":"opencode-codegraph"}],"apps":[],"profiles":[],"auto_reap_settings":{"auto_clean_orphans":false,"auto_idle_enabled":false,"idle_minutes":15,"protected_apps":[]},"daemon_pid":42,"daemon_self_mb":10,"foreground_state_unknown":false,"shared_pool":[{"server_id":"opencode-codegraph","server_name":"codegraph","share_mode":"ISOLATE_PER_CWD","state":"SLEEPING","attached_clients":["opencode"],"phys_footprint_mb":0,"saved_mb":120,"in_flight_calls":0,"manifest_cached":true}],"opencode_auto_sleep":{"enabled":false,"dry_run":true,"idle_minutes":15},"v2_kill_switch_active":false,"broker_alive":true,"lazy_idle_minutes":10}}}
                            """
                        case .getAudit:
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":[]}}
                            """
                        case .wrapMcp(let client, let server, _, let dryRun):
                            await recorder.record(command: "wrap:\(client):\(server):\(dryRun)", key: req.idempotencyKey)
                            if client == "hermes" {
                                respJson = """
                                {"request_id":"\(reqId)","replayed":false,"payload":{"error":{"code":"ERR_UNSUPPORTED_WRAP","message":"NO_WRAP_V2"}}}
                                """
                            } else {
                                respJson = """
                                {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"wrapped":true}}}
                                """
                            }
                        case .unwrapMcp(let client, let server, let dryRun, _):
                            await recorder.record(command: "unwrap:\(client):\(server):\(dryRun)", key: req.idempotencyKey)
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"unwrapped":true}}}
                            """
                        case .unwrapAll(let dryRun):
                            await recorder.record(command: "unwrap_all:\(dryRun)", key: req.idempotencyKey)
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"unwrapped":1}}}
                            """
                        case .proxyWake(let serverId):
                            await recorder.record(command: "wake:\(serverId)", key: req.idempotencyKey)
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}
                            """
                        case .proxySleep(let serverId):
                            await recorder.record(command: "sleep:\(serverId)", key: req.idempotencyKey)
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}
                            """
                        case .proxyRefresh(let serverId):
                            await recorder.record(command: "refresh:\(serverId)", key: req.idempotencyKey)
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}
                            """
                        case .updateOpenCodeAutoSleep(let enabled, let dryRun, let idleMinutes):
                            await recorder.record(command: "autosleep:\(enabled):\(dryRun):\(idleMinutes)", key: req.idempotencyKey)
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}
                            """
                        case .updateLazyProxyConfig(let idleMinutes, let killSwitch):
                            await recorder.record(command: "lazycfg:\(idleMinutes):\(killSwitch)", key: req.idempotencyKey)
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

        let suiteName = "dev.mcppulse.tests.v2coord.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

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
        XCTAssertNotNil(coordinator.snapshot)
        // Must not double-count sleeping instance present in both shared_pool and mcps.
        XCTAssertEqual(coordinator.sleepingMcpCount, 1)
        XCTAssertEqual(coordinator.estimatedSavedMb, 120)
        XCTAssertTrue(coordinator.brokerAlive)

        coordinator.wrapMcp(client: "hermes", server: "browser", shareMode: nil, dryRun: false)
        for _ in 0..<40 {
            if coordinator.lastErrorMessage != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(
            coordinator.lastErrorMessage,
            L10n(.en).errorMessage(for: .errUnsupportedWrap, fallback: "NO_WRAP_V2")
        )

        coordinator.wrapMcp(client: "opencode", server: "codegraph", shareMode: "ISOLATE_PER_CWD", dryRun: false)
        coordinator.unwrapMcp(client: "opencode", server: "codegraph", dryRun: false)
        coordinator.unwrapAll(dryRun: false)
        coordinator.proxyWake(serverId: "opencode-codegraph")
        coordinator.proxySleep(serverId: "opencode-codegraph")
        coordinator.proxyRefresh(serverId: "opencode-codegraph")
        coordinator.updateOpenCodeAutoSleep(enabled: true, dryRun: true, idleMinutes: 15)
        coordinator.updateLazyProxyConfig(idleMinutes: 10, killSwitch: false)

        for _ in 0..<60 {
            let count = await recorder.recorded.count
            if count >= 9 { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }

        let recorded = await recorder.recorded
        XCTAssertEqual(recorded.count, 9)
        for item in recorded {
            XCTAssertNotNil(UUID(uuidString: item.key ?? ""), "Missing idempotency_key for \(item.command)")
        }

        serverTask.cancel()
    }
}

private actor MockV2ServerState {
    struct Entry: Sendable {
        let command: String
        let key: String?
    }

    private(set) var recorded: [Entry] = []

    func record(command: String, key: String?) {
        recorded.append(Entry(command: command, key: key))
    }
}

private actor MockKillServerState {
    struct KillAttempt: Sendable {
        let idempotencyKey: String?
        let nonce: String?
    }

    private var nonceCounter = 0
    private(set) var attempts: [KillAttempt] = []

    func nextNonce() -> String {
        nonceCounter += 1
        return "nonce-\(nonceCounter)"
    }

    func recordKillAttempt(idempotencyKey: String?, nonce: String?) -> Int {
        attempts.append(KillAttempt(idempotencyKey: idempotencyKey, nonce: nonce))
        return attempts.count
    }
}

private actor SnapshotSyncBox {
    private(set) var snapshot: FullSnapshotDto?

    func record(_ snap: FullSnapshotDto) {
        snapshot = snap
    }
}
