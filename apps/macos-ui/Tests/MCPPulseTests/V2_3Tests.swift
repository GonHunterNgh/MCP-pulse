import CryptoKit
import Darwin
import Foundation
import XCTest
@testable import MCPPulse

final class V2_3Tests: XCTestCase {

    // MARK: - 1. Resilient Enum Decoding & Full v2.3 Wire Round-Trip

    func testResilientEnumDecodingFallsBackToUnknownWithoutCrashing() throws {
        let decoder = JSONDecoder()

        XCTAssertEqual(
            try decoder.decode(McpStatusDto.self, from: Data(#""FUTURE_STATUS_V9""#.utf8)),
            .unknown("FUTURE_STATUS_V9")
        )
        XCTAssertEqual(
            try decoder.decode(ProxyInstanceStateDto.self, from: Data(#""HIBERNATING_DEEP""#.utf8)),
            .unknown("HIBERNATING_DEEP")
        )
        XCTAssertEqual(
            try decoder.decode(MemoryPressureDto.self, from: Data(#""super_critical""#.utf8)),
            .unknown("super_critical")
        )
        XCTAssertEqual(
            try decoder.decode(KillJobState.self, from: Data(#""PAUSED""#.utf8)),
            .unknown("PAUSED")
        )
        XCTAssertEqual(
            try decoder.decode(ErrorCode.self, from: Data(#""ERR_FUTURE_CHECK""#.utf8)),
            .unknown("ERR_FUTURE_CHECK")
        )

        let unknownEvent = try decoder.decode(
            DaemonEvent.self,
            from: Data(#"{"event":"future_event","x":1}"#.utf8)
        )
        XCTAssertEqual(unknownEvent, .unknown("future_event"))

        let killJobJson = Data(#"{"job_id":"11111111-1111-1111-1111-111111111111","state":"FUTURE_STATE","pid":10,"start_abstime":20,"killed_pids":[],"freed_mb":0}"#.utf8)
        let jobResult = try decoder.decode(KillJobResult.self, from: killJobJson)
        XCTAssertEqual(jobResult.state, .unknown("FUTURE_STATE"))
    }

    func testV23CommandsAndDtosRoundTripMatchingRustSnakeCase() throws {
        let commands: [(Command, String)] = [
            (.handshake(clientMajor: 2, clientMinor: 3, clientVersion: "2.3.0"), "handshake"),
            (.updateAutoWrapPolicy(client: "cursor", enabled: true, resetCircuitBreaker: true, clearOptOutInstanceKey: "k1"), "update_auto_wrap_policy"),
            (.pauseAutoWrap24h(client: "cursor", resume: false), "pause_auto_wrap24h"),
            (.resolveReviewItem(instanceKey: "cursor::srv", approve: true, expectedConfigHmac: "hmac-abc"), "resolve_review_item"),
            (.reResolveWrappedBinary(client: "cursor", serverName: "srv"), "re_resolve_wrapped_binary"),
            (.setServerAutoSleepEligible(client: "cursor", serverName: "srv", eligible: false), "set_server_auto_sleep_eligible"),
            (.refreshPathSnapshot(probeShell: true, confirmEntries: ["/opt/homebrew/bin"]), "refresh_path_snapshot"),
            (.reconcileLegacyIdempotency(key: "legacy-k", expectedStateHash: "hash-xyz"), "reconcile_legacy_idempotency"),
            (.undoAuditEntry(txId: "tx-9", expectedSha256: "sha-9", dryRun: false), "undo_audit_entry"),
            (.clean(orphans: true, idle: false, dryRun: false, apply: true, planHash: "plan-hash-1"), "clean"),
        ]

        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        for (cmd, expectedType) in commands {
            let data = try encoder.encode(cmd)
            let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(obj["type"] as? String, expectedType)
            let decoded = try decoder.decode(Command.self, from: data)
            XCTAssertEqual(decoded, cmd)
        }

        // Verify mutation flags for idempotency enforcement
        XCTAssertFalse(Command.handshake(clientMajor: 2, clientMinor: 3, clientVersion: "2.3.0").isMutation)
        XCTAssertTrue(Command.pauseAutoWrap24h(client: nil, resume: false).isMutation)
        XCTAssertTrue(Command.resolveReviewItem(instanceKey: "a", approve: true, expectedConfigHmac: "h").isMutation)
        XCTAssertTrue(Command.reconcileLegacyIdempotency(key: "k", expectedStateHash: nil).isMutation)
        XCTAssertTrue(Command.undoAuditEntry(txId: "tx", expectedSha256: nil, dryRun: false).isMutation)
        XCTAssertFalse(Command.undoAuditEntry(txId: "tx", expectedSha256: nil, dryRun: true).isMutation)

        // Verify FullSnapshotDto v2.3 extensions decode verbatim from Rust-shaped JSON
        let snapshotJson = """
        {
          "seq": 99,
          "timestamp_unix_ms": 1730000000000,
          "system_memory": {
            "total_bytes": 17179869184,
            "used_bytes": 8589934592,
            "wired_bytes": 100,
            "compressed_bytes": 100,
            "active_bytes": 100,
            "inactive_bytes": 100,
            "free_bytes": 100,
            "swap_total_bytes": 0,
            "swap_used_bytes": 0,
            "pressure": "normal"
          },
          "mcps": [{
            "name": "context7",
            "client": "claude_code",
            "description_vi": "Docs",
            "status": "ACTIVE",
            "configured_enabled": true,
            "project_scoped": false,
            "self_phys_footprint_mb": 42,
            "tree_upper_bound_mb": 50,
            "protected": false,
            "can_toggle": true,
            "can_kill": true,
            "logical_id": "log-1",
            "instance_id": "inst-1",
            "cross_client_group": "grp-docs",
            "correlation_status": "exact",
            "can_lock": true,
            "can_quit": false,
            "restart_action_kind": "cli_reload_hint",
            "blocked_reason_code": "hermes_no_wrap_v2",
            "binary_health": "changed",
            "restart_state": "duplicate_active",
            "active_stub_count": 2,
            "idle_sleep_deadline_unix_ms": 1730000600000,
            "legacy_direct_pid": 9001,
            "auto_sleep_eligible": false
          }],
          "apps": [{
            "name": "Spotlight",
            "bundle_id": "com.apple.Spotlight",
            "root_pid": 120,
            "root_start_abstime": 5000,
            "process_count": 1,
            "self_phys_footprint_mb": 20,
            "tree_upper_bound_mb": 20,
            "is_system": true,
            "is_ai_host": false,
            "protected": true,
            "can_lock": false,
            "can_quit": false,
            "system_group_kind": "macos_system"
          }],
          "profiles": [{
            "name": "focus",
            "display_name_vi": "Tap trung",
            "display_name_en": "Focus",
            "description_vi": "",
            "builtin": true,
            "active": false,
            "match_state": "partial"
          }],
          "auto_reap_settings": {
            "auto_clean_orphans": false,
            "auto_idle_enabled": false,
            "idle_minutes": 15,
            "protected_apps": []
          },
          "daemon_pid": 1001,
          "daemon_self_mb": 12,
          "foreground_state_unknown": false,
          "review_queue": [{
            "instance_key": "cursor::npx-srv",
            "client": "cursor",
            "server_name": "npx-srv",
            "config_path": "/Users/example/.cursor/mcp.json",
            "config_hmac": "hmac-1",
            "reason_codes": ["package_runner_or_container", "non_tier1_env"],
            "redacted_env_keys": ["API_TOKEN"],
            "redacted_args_preview": ["-y", "pkg"],
            "redacted_command_preview": "npx",
            "created_at": 100,
            "updated_at": 200
          }],
          "auto_wrap": {
            "global_paused_until_wall_unix": 1999999999,
            "clients": [{
              "client": "cursor",
              "enabled": true,
              "circuit_broken_reason": "hash_mismatch",
              "consecutive_failures": 3
            }],
            "rejected_decisions": [{
              "instance_key": "cursor::opt-out",
              "client": "cursor",
              "server_name": "opt-out",
              "decision": "rejected",
              "updated_at": 300
            }]
          },
          "path_snapshot": {
            "entries": ["/usr/bin", "/opt/homebrew/bin"],
            "source": "shell_probe",
            "captured_at": 1730000000,
            "path_sha256": "abc123"
          },
          "pending_unwrap_restarts": [{
            "client": "cursor",
            "server_name": "srv",
            "unwrapped_wall_unix": 1730000000,
            "dismissed": false
          }]
        }
        """
        let snap = try decoder.decode(FullSnapshotDto.self, from: Data(snapshotJson.utf8))
        XCTAssertEqual(snap.mcps.first?.logicalId, "log-1")
        XCTAssertEqual(snap.mcps.first?.instanceId, "inst-1")
        XCTAssertEqual(snap.mcps.first?.crossClientGroup, "grp-docs")
        XCTAssertEqual(snap.mcps.first?.correlationStatus, "exact")
        XCTAssertEqual(snap.mcps.first?.restartActionKind, "cli_reload_hint")
        XCTAssertEqual(snap.mcps.first?.binaryHealth, "changed")
        XCTAssertEqual(snap.mcps.first?.restartState, "duplicate_active")
        XCTAssertEqual(snap.mcps.first?.legacyDirectPid, 9001)
        XCTAssertEqual(snap.mcps.first?.autoSleepEligible, false)
        XCTAssertEqual(snap.apps.first?.canLock, false)
        XCTAssertEqual(snap.apps.first?.canQuit, false)
        XCTAssertEqual(snap.apps.first?.systemGroupKind, "macos_system")
        XCTAssertEqual(snap.profiles.first?.matchState, "partial")
        XCTAssertEqual(snap.reviewQueue.first?.redactedEnvKeys, ["API_TOKEN"])
        XCTAssertEqual(snap.autoWrap?.clients.first?.isCircuitBreakerTripped, true)
        XCTAssertEqual(snap.autoWrap?.rejectedDecisions.first?.instanceKey, "cursor::opt-out")
        XCTAssertEqual(snap.pathSnapshot?.entries.count, 2)
        XCTAssertEqual(snap.pendingUnwrapRestarts.first?.serverName, "srv")

        let apiErrJson = Data(#"{"code":"ERR_IDEMPOTENCY_RECONCILE_REQUIRED","message":"reconcile needed","reconcile_summary":{"op_hint":"wrap_mcp","target_hint":"cursor:srv","key":"k-old"}}"#.utf8)
        let apiErr = try decoder.decode(ApiError.self, from: apiErrJson)
        XCTAssertEqual(apiErr.code, .errIdempotencyReconcileRequired)
        XCTAssertEqual(apiErr.reconcileSummary?["op_hint"]?.stringValue, "wrap_mcp")

        let auditJson = Data(#"{"tx_id":"tx-1","timestamp_unix_ms":100,"caller":"ui","action":"wrap","target":"cursor/srv","caller_kind":"ui","can_undo":true,"undo_target_sha256":"sha-target"}"#.utf8)
        let audit = try decoder.decode(AuditRecordDto.self, from: auditJson)
        XCTAssertEqual(audit.callerKind, "ui")
        XCTAssertTrue(audit.canUndo)
        XCTAssertEqual(audit.undoTargetSha256, "sha-target")
    }

    // MARK: - 2. SocketPathResolver (`NEW-15`), Quarantine Reader & Peer Inode Verification

    func testNew15HomeHashFallbackPreventsCollisionBetweenLongHomes() {
        let homeA = "/Users/example/" + String(repeating: "alpha_long_dir_", count: 7)
        let homeB = "/Users/example/" + String(repeating: "bravo_long_dir_", count: 7)

        let sockA = SocketPathResolver.resolveSocketPath(homeDirectory: homeA, uid: 502)
        let sockB = SocketPathResolver.resolveSocketPath(homeDirectory: homeB, uid: 502)
        let hashA = SocketPathResolver.homeFallbackHash8(homeDirectory: homeA)
        let hashB = SocketPathResolver.homeFallbackHash8(homeDirectory: homeB)

        XCTAssertNotEqual(hashA, hashB)
        XCTAssertNotEqual(sockA, sockB)
        XCTAssertEqual(sockA, "/tmp/mcp-pulse-502-\(hashA)/pulse.sock")
        XCTAssertLessThanOrEqual(sockA.utf8.count, SocketPathResolver.maxSunPathBytes)
        XCTAssertLessThanOrEqual(sockB.utf8.count, SocketPathResolver.maxSunPathBytes)
    }

    func testStartupQuarantineReaderReadsValidFileAndRejectsSymlink() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mcppulse-quarantine-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let realFile = tmpDir.appendingPathComponent("daemon-startup-error.json")
        let payload = """
        {"schema":1,"code":"ERR_NEEDS_MANUAL_REVIEW","message":"WAL checksum mismatch","quarantine_path":"/Users/example/.local/share/mcp-pulse/quarantine.json","timestamp_unix":1730000000}
        """
        try Data(payload.utf8).write(to: realFile)

        let decoded = DaemonStartupErrorReader.read(atPath: realFile.path)
        XCTAssertEqual(decoded?.code, "ERR_NEEDS_MANUAL_REVIEW")
        XCTAssertEqual(decoded?.quarantinePath, "/Users/example/.local/share/mcp-pulse/quarantine.json")

        let symlinkFile = tmpDir.appendingPathComponent("sym-error.json")
        try FileManager.default.createSymbolicLink(at: symlinkFile, withDestinationURL: realFile)
        XCTAssertNil(DaemonStartupErrorReader.read(atPath: symlinkFile.path))
    }

    func testDaemonPeerVerifierRejectsSymlinkAndMismatchedInode() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("mcppulse-peer-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let expectedBin = tmpDir.appendingPathComponent("mcp-pulsed")
        let wrongBin = tmpDir.appendingPathComponent("rogue-daemon")
        let symlinkBin = tmpDir.appendingPathComponent("sym-daemon")
        try Data("bin-a".utf8).write(to: expectedBin)
        try Data("bin-b".utf8).write(to: wrongBin)
        try FileManager.default.createSymbolicLink(at: symlinkBin, withDestinationURL: expectedBin)

        XCTAssertNoThrow(
            try DaemonPeerVerifier.verifyExecutableNotSymlinkAndMatchesInode(
                peerExecutablePath: expectedBin.path,
                expectedBinaryPaths: [expectedBin.path]
            )
        )
        XCTAssertThrowsError(
            try DaemonPeerVerifier.verifyExecutableNotSymlinkAndMatchesInode(
                peerExecutablePath: symlinkBin.path,
                expectedBinaryPaths: [expectedBin.path]
            )
        )
        XCTAssertThrowsError(
            try DaemonPeerVerifier.verifyExecutableNotSymlinkAndMatchesInode(
                peerExecutablePath: wrongBin.path,
                expectedBinaryPaths: [expectedBin.path]
            )
        )
    }

    // MARK: - 3. SocketClient (`NEW-10` Stream Generation Isolation & Handshake)

    @MainActor
    func testSocketClientNew10GenerationIsolationDropsStaleEventsAndHandlesHandshakeCompat() async throws {
        let sockPath = "/tmp/mcppulse-v23-new10-\(getpid())-\(Int.random(in: 1...9999)).sock"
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
        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(listenFd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        XCTAssertEqual(bindRes, 0)
        XCTAssertEqual(Darwin.listen(listenFd, 8), 0)

        let eventBox = EventRecorderBox()
        let handshakeBox = HandshakeRecorderBox()

        let serverTask = Task.detached {
            for _ in 0..<8 {
                let connFd = Darwin.accept(listenFd, nil, nil)
                if connFd < 0 { break }
                Task.detached {
                    var noSigPipe: Int32 = 1
                    _ = Darwin.setsockopt(connFd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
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
                            // Simulate older v2.2 daemon minor version -> should show compat notice without rejecting.
                            let resp = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"daemon_major":2,"daemon_minor":2,"daemon_version":"2.2.0","capabilities":[]}}}
                            """
                            if let frame = try? IPCFrameCodec.encodeFrame(Data(resp.utf8)) {
                                _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                            }
                        case .getSnapshot:
                            let resp = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"seq":10,"timestamp_unix_ms":1730000000000,"system_memory":{"total_bytes":8589934592,"used_bytes":4294967296,"wired_bytes":0,"compressed_bytes":0,"active_bytes":0,"inactive_bytes":0,"free_bytes":4294967296,"swap_total_bytes":0,"swap_used_bytes":0,"pressure":"normal"},"mcps":[],"apps":[],"profiles":[],"auto_reap_settings":{"auto_clean_orphans":false,"auto_idle_enabled":false,"idle_minutes":15,"protected_apps":[]},"daemon_pid":42,"daemon_self_mb":10,"foreground_state_unknown":false}}}
                            """
                            if let frame = try? IPCFrameCodec.encodeFrame(Data(resp.utf8)) {
                                _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                            }
                        case .subscribeEvents:
                            // Emit a stale seq=5 event (<= resync seq=10, MUST be dropped!) then seq=11,
                            // and on a restarted stream also emit seq=12 so replacement stream health is verified.
                            let seqToSend = await eventBox.bumpSubscriptionGeneration() == 1 ? UInt64(11) : UInt64(12)
                            let staleEvt = #"{"event":"snapshot_updated","seq":5}"#
                            let freshEvt = #"{"event":"snapshot_updated","seq":\#(seqToSend)}"#
                            if let f1 = try? IPCFrameCodec.encodeFrame(Data(staleEvt.utf8)) {
                                _ = f1.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, f1.count, 0) }
                            }
                            try? await Task.sleep(nanoseconds: 50_000_000)
                            if let f2 = try? IPCFrameCodec.encodeFrame(Data(freshEvt.utf8)) {
                                _ = f2.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, f2.count, 0) }
                            }
                            try? await Task.sleep(nanoseconds: 1_500_000_000)
                            return
                        default:
                            return
                        }
                    }
                }
            }
        }
        defer { serverTask.cancel() }

        let client = SocketClient(socketPath: sockPath, peerVerifier: { _ in })
        await client.setHandlers(
            onStateChange: nil,
            onSnapshotResync: nil,
            onEvent: { evt in
                Task { await eventBox.record(evt) }
            },
            onHandshake: { reply in
                Task { await handshakeBox.record(reply) }
            }
        )
        await client.start()

        for _ in 0..<40 {
            let count = await eventBox.events.count
            if count >= 1 { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }

        let reply = await handshakeBox.lastReply
        XCTAssertEqual(reply?.daemonMajor, 2)
        XCTAssertEqual(reply?.daemonMinor, 2)

        let events = await eventBox.events
        XCTAssertEqual(events, [.snapshotUpdated(seq: 11)])

        // Trigger forced reconnect by cycling stop -> start rapidly so an older cancelled event loop
        // exits asynchronously while a new generation's event stream opens and emits seq=12.
        await client.stop()
        await client.start()

        for _ in 0..<40 {
            let latest = await eventBox.events
            if latest.contains(.snapshotUpdated(seq: 12)) { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        let afterRestartEvents = await eventBox.events
        XCTAssertTrue(afterRestartEvents.contains(.snapshotUpdated(seq: 12)))

        await client.stop()
    }

    @MainActor
    func testHandshakeMajorMismatchSurfacesHardError() async throws {
        let sockPath = "/tmp/mcppulse-v23-badver-\(getpid())-\(Int.random(in: 1...9999)).sock"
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
        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(listenFd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        XCTAssertEqual(bindRes, 0)
        XCTAssertEqual(Darwin.listen(listenFd, 4), 0)

        let serverTask = Task.detached {
            for _ in 0..<2 {
                let connFd = Darwin.accept(listenFd, nil, nil)
                if connFd < 0 { break }
                Task.detached {
                    defer { Darwin.close(connFd) }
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
                    let resp = """
                    {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"daemon_major":1,"daemon_minor":0,"daemon_version":"1.0.0","capabilities":[]}}}
                    """
                    if let frame = try? IPCFrameCodec.encodeFrame(Data(resp.utf8)) {
                        _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                    }
                }
            }
        }
        defer { serverTask.cancel() }

        let suite = "dev.mcppulse.tests.badver.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )
        coord.start()
        defer { coord.stop() }

        for _ in 0..<40 {
            if coord.handshakeError != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNotNil(coord.handshakeError)
        XCTAssertFalse(coord.isConnected)
    }

    // MARK: - 4. HelperInstaller (`NEW-H3`, `NEW-H4`, `NEW-09`)

    func testHelperInstallerNewH3AndNewH4SignatureAndSymlinkGatesAndNew09Rollback() async throws {
        let tmp = URL(fileURLWithPath: "/tmp/mcppulse-v23-inst-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let bundleURL = tmp.appendingPathComponent("Applications/MCPPulse.app", isDirectory: true)
        let helpersDir = bundleURL.appendingPathComponent("Contents/Helpers", isDirectory: true)
        let homeDir = tmp.appendingPathComponent("home", isDirectory: true)
        let dataDir = homeDir.appendingPathComponent(".local/share/mcp-pulse", isDirectory: true)
        let localBin = homeDir.appendingPathComponent(".local/bin", isDirectory: true)
        let launchAgents = homeDir.appendingPathComponent("Library/LaunchAgents", isDirectory: true)

        try FileManager.default.createDirectory(at: helpersDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: localBin, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: launchAgents, withIntermediateDirectories: true)

        var hashes: [String: String] = [:]
        for bin in HelperInstaller.helperBinaries {
            let content = Data("new-helper-\(bin)".utf8)
            hashes[bin] = HelperInstaller.sha256Hex(of: content)
            try content.write(to: helpersDir.appendingPathComponent(bin))
        }
        let manifest = HelpersManifest(
            schemaVersion: 1,
            appVersion: "2.3.0",
            buildTimestamp: 1_730_000_000,
            sha256: hashes
        )
        try JSONEncoder().encode(manifest).write(to: helpersDir.appendingPathComponent("helpers-manifest.json"))

        // NEW-H3 / NEW-H4: Real signature verification on unsigned dummy bundle MUST reject BEFORE executing anything!
        let cmdBox = CommandLogBox()
        let strictEnv = HelperInstallerEnvironment(
            bundleURL: bundleURL,
            homeDirectory: homeDir,
            healthCheckTimeoutSeconds: 0.2,
            bootoutTimeoutSeconds: 0.1,
            pollIntervalNanoseconds: 10_000_000,
            locale: .en,
            runCommand: { exe, args in
                await cmdBox.record("\(exe) \(args.joined(separator: " "))")
                return HelperCommandResult(exitCode: 0)
            },
            probeSocket: { _ in true }
        )
        let sigRejectRes = await HelperInstaller(environment: strictEnv).installHelpers(allowDowngrade: false)
        guard case .missingBundledHelpers = sigRejectRes else {
            return XCTFail("Expected .missingBundledHelpers from SecStaticCodeCheckValidity, got \(sigRejectRes)")
        }
        let invokedBeforeSig = await cmdBox.commands
        XCTAssertTrue(invokedBeforeSig.isEmpty, "CLI MUST NEVER be invoked prior to signature verification")

        // NEW-H4: Symlink install.lock MUST fail safely without following symlink!
        let lockPath = dataDir.appendingPathComponent("install.lock")
        let victimPath = tmp.appendingPathComponent("victim.txt")
        try Data("untouched".utf8).write(to: victimPath)
        try FileManager.default.createSymbolicLink(at: lockPath, withDestinationURL: victimPath)

        let symlinkLockEnv = HelperInstallerEnvironment(
            bundleURL: bundleURL,
            homeDirectory: homeDir,
            healthCheckTimeoutSeconds: 0.2,
            bootoutTimeoutSeconds: 0.1,
            pollIntervalNanoseconds: 10_000_000,
            locale: .en,
            verifyCodeSignature: { _, _ in }
        )
        let lockRes = await HelperInstaller(environment: symlinkLockEnv).installHelpers(allowDowngrade: true)
        guard case .failed = lockRes else {
            return XCTFail("Expected symlink install.lock rejection, got \(lockRes)")
        }
        try FileManager.default.removeItem(at: lockPath)

        // NEW-09: Gatekeeper kill (exit 137 / SIGKILL) during `daemon install` MUST rollback prior binaries + re-bootstrap!
        let oldCli = Data("old-v22-cli".utf8)
        let cliDest = localBin.appendingPathComponent("mcp-pulse")
        try oldCli.write(to: cliDest)
        let plistPath = launchAgents.appendingPathComponent("\(HelperInstaller.launchdLabel).plist")
        try Data("<plist/>".utf8).write(to: plistPath)

        let gkRollbackBox = CommandLogBox()
        let gkRollbackEnv = HelperInstallerEnvironment(
            bundleURL: bundleURL,
            homeDirectory: homeDir,
            healthCheckTimeoutSeconds: 0.2,
            bootoutTimeoutSeconds: 0.1,
            pollIntervalNanoseconds: 10_000_000,
            locale: .en,
            runCommand: { exe, args in
                await gkRollbackBox.record("\(exe) \(args.joined(separator: " "))")
                if exe == "/bin/launchctl" && args.first == "print" {
                    return HelperCommandResult(exitCode: 113)
                }
                if exe.hasSuffix("/mcp-pulse") && args == ["daemon", "install"] {
                    return HelperCommandResult(exitCode: 137, terminatedBySignal: SIGKILL)
                }
                return HelperCommandResult(exitCode: 0)
            },
            probeSocket: { _ in true },
            verifyCodeSignature: { _, _ in }
        )
        let gkRes = await HelperInstaller(environment: gkRollbackEnv).installHelpers(allowDowngrade: true)
        XCTAssertEqual(gkRes, .blockedByGatekeeper(command: HelperInstaller.gatekeeperFixCommand))
        XCTAssertEqual(try Data(contentsOf: cliDest), oldCli, "Gatekeeper kill MUST restore prior binary")
        let gkCmds = await gkRollbackBox.commands
        XCTAssertTrue(gkCmds.contains { $0.contains("launchctl bootstrap") }, "Gatekeeper rollback MUST rebootstrap LaunchAgent")

        // NEW-09: Post-install health check failure (socket never wakes) MUST also rollback prior binary + rebootstrap!
        let healthFailBox = CommandLogBox()
        let healthFailEnv = HelperInstallerEnvironment(
            bundleURL: bundleURL,
            homeDirectory: homeDir,
            healthCheckTimeoutSeconds: 0.15,
            bootoutTimeoutSeconds: 0.1,
            pollIntervalNanoseconds: 20_000_000,
            locale: .en,
            runCommand: { exe, args in
                await healthFailBox.record("\(exe) \(args.joined(separator: " "))")
                if exe == "/bin/launchctl" && args.first == "print" {
                    return HelperCommandResult(exitCode: 113)
                }
                return HelperCommandResult(exitCode: 0, stdout: "mcp-pulse 2.3.0")
            },
            probeSocket: { _ in false },
            verifyCodeSignature: { _, _ in }
        )
        let healthFailRes = await HelperInstaller(environment: healthFailEnv).installHelpers(allowDowngrade: true)
        XCTAssertEqual(healthFailRes, .blockedByGatekeeper(command: HelperInstaller.gatekeeperFixCommand))
        XCTAssertEqual(try Data(contentsOf: cliDest), oldCli, "Failed health check MUST restore prior binary")
        let healthCmds = await healthFailBox.commands
        XCTAssertTrue(healthCmds.contains { $0.contains("launchctl bootstrap") }, "Failed health check rollback MUST rebootstrap LaunchAgent")

        // NEW-H4: uninstallHelpers uses `pgrep -u <uid> -x` and checks hashed fallback tmp dir cleanly.
        let uninstBox = CommandLogBox()
        let uninstEnv = HelperInstallerEnvironment(
            bundleURL: bundleURL,
            homeDirectory: homeDir,
            uid: 505,
            healthCheckTimeoutSeconds: 0.2,
            bootoutTimeoutSeconds: 0.1,
            pollIntervalNanoseconds: 10_000_000,
            runCommand: { exe, args in
                await uninstBox.record("\(exe) \(args.joined(separator: " "))")
                if exe == "/bin/launchctl" && args.first == "print" {
                    return HelperCommandResult(exitCode: 113)
                }
                return HelperCommandResult(exitCode: 1)
            },
            verifyCodeSignature: { _, _ in }
        )
        let uninstRes = await HelperInstaller(environment: uninstEnv).uninstallHelpers {}
        XCTAssertEqual(uninstRes, .uninstalled)
        let uninstCmds = await uninstBox.commands
        XCTAssertTrue(uninstCmds.contains { $0 == "/usr/bin/pgrep -u 505 -x mcp-pulsed" })

        // `liveProbeSocketWithVerifier` MUST reject peers failing DaemonPeerVerifier BEFORE sending status RPC!
        let probeSockPath = "/tmp/mcppulse-v23-probe-\(getpid()).sock"
        Darwin.unlink(probeSockPath)
        defer { Darwin.unlink(probeSockPath) }
        let probeServer = V23MockServer(socketPath: probeSockPath)
        try probeServer.start()
        defer { probeServer.stop() }

        let rejected = await HelperInstallerEnvironment.liveProbeSocketWithVerifier(
            probeSockPath,
            peerVerifier: { _ in
                throw SocketClientError.peerVerificationFailed("untrusted test peer")
            }
        )
        XCTAssertFalse(rejected, "liveProbeSocket must fail closed when peer verification throws")
        let accepted = await HelperInstallerEnvironment.liveProbeSocketWithVerifier(
            probeSockPath,
            peerVerifier: { _ in }
        )
        XCTAssertTrue(accepted, "liveProbeSocket should succeed when peer verification passes and status returns ok")
    }

    // MARK: - 5. AppTerminator (`NEW-H7` & `G0-H8`)

    @MainActor
    func testAppTerminatorNewH7BundleIdAndStartAbstimeVerification() {
        var terminatedPids: [pid_t] = []
        let inspect: AppTerminator.ProcessInspector = { pid in
            InspectedRunningApp(
                pid: pid,
                bundleId: "com.example.App",
                bundleExtension: "app",
                isRegularActivation: true,
                startAbstime: 77_000
            )
        }
        let terminate: AppTerminator.ProcessTerminator = { pid in
            terminatedPids.append(pid)
            return true
        }

        // Empty bundle ID rejected
        XCTAssertFalse(AppTerminator.gracefulQuit(bundleId: "", pid: 400, expectedStartAbstime: 77_000, inspect: inspect, terminate: terminate))
        // Mismatched bundle ID rejected
        XCTAssertFalse(AppTerminator.gracefulQuit(bundleId: "com.other.App", pid: 400, expectedStartAbstime: 77_000, inspect: inspect, terminate: terminate))
        // Mismatched startAbstime (PID reuse!) rejected
        XCTAssertFalse(AppTerminator.gracefulQuit(bundleId: "com.example.App", pid: 400, expectedStartAbstime: 88_000, inspect: inspect, terminate: terminate))
        XCTAssertTrue(terminatedPids.isEmpty)

        // Exact (bundleId, pid, startAbstime) terminates cleanly
        XCTAssertTrue(AppTerminator.gracefulQuit(bundleId: "com.example.App", pid: 400, expectedStartAbstime: 77_000, inspect: inspect, terminate: terminate))
        XCTAssertEqual(terminatedPids, [400])
    }

    func testG0H8GuiRestartAllowlistRejectsClaudeCodeAndUnsafeBundles() throws {
        // claude_code CLI MUST NEVER quit Claude Desktop!
        XCTAssertFalse(
            AppTerminator.isRestartAllowed(
                clientSlug: "claude_code",
                restartActionKind: "quit_and_relaunch",
                targetBundleId: "com.anthropic.claudefordesktop"
            )
        )
        XCTAssertFalse(
            AppTerminator.isRestartAllowed(
                clientSlug: "codex",
                restartActionKind: "quit_and_relaunch",
                targetBundleId: "com.openai.codex"
            )
        )
        XCTAssertTrue(
            AppTerminator.isRestartAllowed(
                clientSlug: "claude_desktop",
                restartActionKind: "quit_and_relaunch",
                targetBundleId: "com.anthropic.claudefordesktop"
            )
        )

        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("mcppulse-apps-\(UUID().uuidString)", isDirectory: true)
        let fakeHome = tmp.appendingPathComponent("Users/example", isDirectory: true)
        let userApps = fakeHome.appendingPathComponent("Applications", isDirectory: true)
        let outsideApp = tmp.appendingPathComponent("Outside.app", isDirectory: true)
        let validApp = userApps.appendingPathComponent("Cursor.app", isDirectory: true)

        try FileManager.default.createDirectory(at: userApps, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: outsideApp.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: validApp.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let plistDict: [String: Any] = ["CFBundleIdentifier": "com.todesktop.230313mzl4w4u92"]
        let plistData = try PropertySerializationHelper.plistData(plistDict)
        try plistData.write(to: validApp.appendingPathComponent("Contents/Info.plist"))
        try plistData.write(to: outsideApp.appendingPathComponent("Contents/Info.plist"))

        let symlinkInApps = userApps.appendingPathComponent("Symlink.app")
        try FileManager.default.createSymbolicLink(at: symlinkInApps, withDestinationURL: outsideApp)

        // Symlink inside ~/Applications escaping to Outside.app MUST fail!
        XCTAssertThrowsError(
            try AppTerminator.validatedRestartApp(
                bundleId: "com.todesktop.230313mzl4w4u92",
                homeDirectory: fakeHome.path,
                bundleLocator: { _ in symlinkInApps },
                signatureVerifier: { _, _ in }
            )
        )

        // Unallowed bundle ID MUST fail!
        XCTAssertThrowsError(
            try AppTerminator.validatedRestartApp(
                bundleId: "com.evil.rogue",
                homeDirectory: fakeHome.path,
                bundleLocator: { _ in validApp },
                signatureVerifier: { _, _ in }
            )
        )

        // Real unsigned fake .app MUST fail live code signature check!
        XCTAssertThrowsError(
            try AppTerminator.validatedRestartApp(
                bundleId: "com.todesktop.230313mzl4w4u92",
                homeDirectory: fakeHome.path,
                bundleLocator: { _ in validApp }
            )
        )

        // Valid allowlisted bundle passing signature verifier succeeds.
        let resolved = try AppTerminator.validatedRestartApp(
            bundleId: "com.todesktop.230313mzl4w4u92",
            homeDirectory: fakeHome.path,
            bundleLocator: { _ in validApp },
            signatureVerifier: { _, _ in }
        )
        XCTAssertEqual(resolved.path, validApp.resolvingSymlinksInPath().standardizedFileURL.path)
    }

    // MARK: - 6. AppCoordinator (`F-14`, `F-13`, `F-18`)

    func testIntentIdempotencyTrackerTerminalErrorEvictionVsTransientRetention() {
        var tracker = IntentIdempotencyTracker()
        let casAction = "wrap:cursor:srv"
        let k1 = tracker.key(forAction: casAction)
        XCTAssertEqual(tracker.existingKey(forAction: casAction), k1)

        // Transient error preserves key for safe idempotent retry
        XCTAssertFalse(tracker.settleIfTerminal(actionId: casAction, error: ApiError(code: .errBusy, message: "busy")))
        XCTAssertEqual(tracker.key(forAction: casAction), k1)

        // Terminal errors evict key immediately so subsequent attempt gets a fresh UUID
        for terminalCode in [
            ErrorCode.errCasMismatch,
            .errConfigConflict,
            .errPlanMismatch,
            .errKillSwitchActive,
            .errForbiddenProtectedTarget,
        ] {
            let key = tracker.key(forAction: "act-\(terminalCode.rawValue)")
            XCTAssertTrue(
                tracker.settleIfTerminal(
                    actionId: "act-\(terminalCode.rawValue)",
                    error: ApiError(code: terminalCode, message: "terminal")
                )
            )
            let nextKey = tracker.key(forAction: "act-\(terminalCode.rawValue)")
            XCTAssertNotEqual(nextKey, key)
        }
    }

    @MainActor
    func testAppCoordinatorConcurrentActionsReconcileCleanPlanUndoAndTabSearchPersistence() async throws {
        let sockPath = "/tmp/mcppulse-v23-coord-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let commandLog = V23MockServer(socketPath: sockPath)
        try commandLog.start()
        defer { commandLog.stop() }

        let suite = "dev.mcppulse.tests.v23.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )
        coord.start()
        defer { coord.stop() }

        for _ in 0..<40 {
            if coord.isConnected && coord.snapshot != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(coord.isConnected)

        // 1. Hoisted SettingsEditorState survives view open/close & tab switches, and resets cleanly on partial failure!
        coord.openDashboard()
        let vm = try XCTUnwrap(coord.dashboardViewModel)
        vm.mcpSearchText = "context"
        vm.appSearchText = "xcode"
        XCTAssertEqual(vm.mcpSearchText, "context")
        XCTAssertEqual(vm.appSearchText, "xcode")

        // Persist Tab 1 filters in UserDefaults
        vm.mcpGroupingMode = .byDuplicateGroup
        vm.mcpStatusFilter = .direct
        vm.mcpClientFilter = "cursor"
        coord.closeDashboard()
        coord.openDashboard()
        let reopenedVm = try XCTUnwrap(coord.dashboardViewModel)
        XCTAssertEqual(reopenedVm.mcpGroupingMode, .byDuplicateGroup)
        XCTAssertEqual(reopenedVm.mcpStatusFilter, .direct)
        XCTAssertEqual(reopenedVm.mcpClientFilter, "cursor")

        // Hoisted draft survives tab changes + partial save failure resyncs cleanly
        coord.settingsEditor.draft.lazyIdleMinutes = 35
        coord.settingsEditor.draft.openCodeAutoSleepEnabled = true
        coord.settingsEditor.draft.openCodeIdleMinutes = 40
        coord.saveSettingsDraft(coord.settingsEditor.draft, from: coord.settingsEditor.committed, recommendedSaved: true)

        for _ in 0..<40 {
            if coord.lastErrorMessage != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        // openCodeAutoSleep fails in mock -> snapshot refreshed & draft resynced (no stale recommended saved checkmark!)
        XCTAssertFalse(coord.settingsEditor.showRecommendedSavedNotice)
        XCTAssertEqual(coord.settingsEditor.draft.lazyIdleMinutes, 10)

        // 2. Concurrent overlapping actions keep `isBusyAction == true` until ALL complete (`F-14`).
        coord.toggleMcp(client: "cursor", server: "slow-a", enabled: true)
        coord.toggleMcp(client: "cursor", server: "slow-b", enabled: true)
        XCTAssertTrue(coord.isBusyAction)
        for _ in 0..<40 {
            if !coord.isBusyAction { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertFalse(coord.isBusyAction)

        // 3. 2-step clean (`dry_run: true` -> `apply: true, plan_hash: ...`).
        coord.cleanTrashNow()
        for _ in 0..<40 {
            let cmds = await commandLog.recordedTypes
            if cmds.contains("clean:apply=true:plan=plan-sha-23") { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        let cleanCmds = await commandLog.recordedTypes
        XCTAssertTrue(cleanCmds.contains("clean:dry=true"))
        XCTAssertTrue(cleanCmds.contains("clean:apply=true:plan=plan-sha-23"))

        // 4. CAS undoAuditConfig sends `undo_audit_entry` with `tx_id` + `expected_sha256`.
        let undoRecord = AuditRecordDto(
            txId: "tx-cas-1",
            timestampUnixMs: 1730000000000,
            caller: "ui",
            action: "wrap_mcp",
            target: "cursor/srv",
            client: "cursor",
            server: "srv",
            freedMb: 0,
            dryRun: false,
            undoable: true,
            summary: "Wrapped srv",
            callerKind: "ui",
            canUndo: true,
            undoTargetSha256: "expected-sha-abc"
        )
        coord.undoAuditConfig(undoRecord)
        for _ in 0..<40 {
            let cmds = await commandLog.recordedTypes
            if cmds.contains("undo:tx-cas-1:expected-sha-abc") { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        let undoCmds = await commandLog.recordedTypes
        XCTAssertTrue(undoCmds.contains("undo:tx-cas-1:expected-sha-abc"))

        // 5. ERR_IDEMPOTENCY_RECONCILE_REQUIRED surfaces prompt and confirms reconcileLegacyIdempotency!
        coord.resolveReviewItem(instanceKey: "cursor::reconcile-me", approve: true, expectedConfigHmac: "hmac-r")
        for _ in 0..<40 {
            if coord.pendingReconcilePrompt != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(coord.pendingReconcilePrompt?.opHint, "resolve_review_item")

        coord.confirmReconcileLegacyIdempotency()
        for _ in 0..<40 {
            if coord.pendingReconcilePrompt == nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNil(coord.pendingReconcilePrompt)
        let finalCmds = await commandLog.recordedTypes
        XCTAssertTrue(finalCmds.contains { $0.hasPrefix("reconcile:") })
    }

    // MARK: - 7. UI Helpers & L10n EN/VI Parity Check (`F-15`, `F-19`)

    func testWrapAllSafeDedupedCountAndTimelineCountdownHelper() {
        let e1 = McpEntryDto(
            name: "ctx",
            client: "cursor",
            descriptionVi: "",
            status: .active,
            configuredEnabled: true,
            projectScoped: false,
            selfPhysFootprintMb: 10,
            treeUpperBoundMb: 10,
            protected: false,
            canToggle: true,
            canKill: true,
            proxyState: .direct,
            canWrap: true,
            isRemote: false,
            logicalId: "shared-log-1"
        )
        let e2 = McpEntryDto(
            name: "ctx",
            client: "vscode",
            descriptionVi: "",
            status: .active,
            configuredEnabled: true,
            projectScoped: false,
            selfPhysFootprintMb: 10,
            treeUpperBoundMb: 10,
            protected: false,
            canToggle: true,
            canKill: true,
            proxyState: .direct,
            canWrap: true,
            isRemote: false,
            logicalId: "shared-log-1"
        )
        XCTAssertEqual(WrapAllSafeHelper.eligibleCount(in: [e1, e2]), 2)
        XCTAssertEqual(WrapAllSafeHelper.dedupedEligibleCount(in: [e1, e2]), 1)

        let now = Date(timeIntervalSince1970: 1_000)
        XCTAssertEqual(IdleCountdownHelper.remainingSeconds(deadlineUnixMs: 1_125_000, now: now), 125)
        XCTAssertEqual(IdleCountdownHelper.remainingSeconds(deadlineUnixMs: 900_000, now: now), 0)
        XCTAssertNil(IdleCountdownHelper.remainingSeconds(deadlineUnixMs: nil, now: now))
    }

    @MainActor
    func testL10nEnViParityAndZeroVietnameseLeakInEnglish() {
        let en = L10n(.en)
        let vi = L10n(.vi)

        let errorCodes: [ErrorCode] = [
            .errKillSwitchActive,
            .errPlanMismatch,
            .errBinaryChanged,
            .errConfigDrift,
            .errStubClientMismatch,
            .errIdempotencyReconcileRequired,
            .errTxReconcileRequired,
            .errUnsupportedCommand,
            .errUnsupportedWrap,
        ]
        for code in errorCodes {
            let enText = en.errorMessage(for: code, fallback: "detail")
            let viText = vi.errorMessage(for: code, fallback: "detail")
            XCTAssertFalse(enText.isEmpty)
            XCTAssertFalse(viText.isEmpty)
            XCTAssertFalse(containsVietnameseDiacritics(enText), "Vietnamese leaked into EN for \(code): \(enText)")
        }

        let enSamples: [String] = [
            en.friendlyError(FrameError.unexpectedEOF),
            en.friendlyError(HelperInstallerError.checksumMismatch(binary: "cli", expected: "a", actual: "b")),
            en.friendlyError(HelperInstallerError.unsafeSymlink("/tmp/x")),
            en.friendlyError(AppTerminatorError.cliHostCannotRestartGui("claude_code")),
            en.friendlyError(SocketClientError.handshakeRejected(major: 1, minor: 0, message: "old")),
            en.systemGroupLabel("macos_system"),
            en.callerKindBadge("ui", fallbackCaller: "ui-client"),
            en.callerKindBadge("auto_wrap", fallbackCaller: ""),
            en.blockedReasonLabel("remote_transport_no_wrap"),
            en.reviewReasonLabel("non_tier1_env"),
            en.binaryHealthBadge("changed"),
            en.correlationBadge("exact"),
            en.restartActionButtonLabel("cli_reload_hint", client: "claude_code"),
            en.idleCountdownLabel(remainingSeconds: 65),
            en.quarantineTitle,
            en.reconcileModalTitle,
            en.autoWrapSectionTitle,
            en.pathSnapshotSectionTitle,
            en.reviewQueueSectionTitle,
        ]

        for sample in enSamples {
            XCTAssertFalse(sample.isEmpty)
            XCTAssertFalse(containsVietnameseDiacritics(sample), "Vietnamese leaked into EN sample: \(sample)")
        }
        XCTAssertEqual(en.callerKindBadge("ui", fallbackCaller: "ui-client"), "UI")
        XCTAssertEqual(vi.callerKindBadge("ui", fallbackCaller: "ui-client"), "Giao diện")
    }

    private func containsVietnameseDiacritics(_ text: String) -> Bool {
        let vietnameseChars = CharacterSet(
            charactersIn: "àáảãạăằắẳẵặâầấẩẫậèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵđÀÁẢÃẠĂẰẮẲẴẶÂẦẤẨẪẬÈÉẺẼẸÊỀẾỂỄỆÌÍỈĨỊÒÓỎÕỌÔỒỐỔỖỘƠỜỚỞỠỢÙÚỦŨỤƯỪỨỬỮỰỲÝỶỸỴĐ"
        )
        return text.unicodeScalars.contains { vietnameseChars.contains($0) }
    }
}

// MARK: - Test Support Actors & Property List Helper

private enum PropertySerializationHelper {
    static func plistData(_ dict: [String: Any]) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
    }
}

private actor EventRecorderBox {
    var events: [DaemonEvent] = []
    private var subGen: Int = 0
    func record(_ event: DaemonEvent) { events.append(event) }
    func bumpSubscriptionGeneration() -> Int {
        subGen += 1
        return subGen
    }
}

private actor HandshakeRecorderBox {
    var lastReply: HandshakeReply?
    func record(_ reply: HandshakeReply) { lastReply = reply }
}

private actor CommandLogBox {
    var commands: [String] = []
    func record(_ cmd: String) { commands.append(cmd) }
}

private final class V23MockServer: @unchecked Sendable {
    let socketPath: String
    private var listenFd: Int32 = -1
    private var acceptTask: Task<Void, Never>?
    private let logBox = CommandLogBox()

    var recordedTypes: [String] {
        get async { await logBox.commands }
    }

    init(socketPath: String) {
        self.socketPath = socketPath
    }

    func start() throws {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw SocketClientError.connectionFailed(errno, "socket failed")
        }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, b) in bytes.enumerated() {
                raw[idx] = b
            }
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0, Darwin.listen(fd, 8) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw SocketClientError.connectionFailed(err, "bind/listen failed")
        }
        self.listenFd = fd

        self.acceptTask = Task.detached { [logBox] in
            for _ in 0..<12 {
                let connFd = Darwin.accept(fd, nil, nil)
                if connFd < 0 { break }
                Task.detached {
                    var noSigPipe: Int32 = 1
                    _ = Darwin.setsockopt(connFd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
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
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"daemon_major":2,"daemon_minor":3,"daemon_version":"2.3.0","capabilities":["handshake_v1"]}}}"#
                        case .getSnapshot:
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"seq":20,"timestamp_unix_ms":1730000000000,"system_memory":{"total_bytes":17179869184,"used_bytes":8589934592,"wired_bytes":0,"compressed_bytes":0,"active_bytes":0,"inactive_bytes":0,"free_bytes":8589934592,"swap_total_bytes":0,"swap_used_bytes":0,"pressure":"normal"},"mcps":[],"apps":[],"profiles":[],"auto_reap_settings":{"auto_clean_orphans":false,"auto_idle_enabled":false,"idle_minutes":15,"protected_apps":[]},"daemon_pid":42,"daemon_self_mb":10,"foreground_state_unknown":false,"lazy_idle_minutes":10,"opencode_auto_sleep":{"enabled":false,"dry_run":true,"idle_minutes":15}}}}
                            """
                        case .getAudit:
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":[]}}"#
                        case .updateLazyProxyConfig:
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}"#
                        case .updateOpenCodeAutoSleep:
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"error":{"code":"ERR_CONFIG_CONFLICT","message":"mock failure"}}}"#
                        case .setMcp:
                            try? await Task.sleep(nanoseconds: 120_000_000)
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}"#
                        case .clean(_, _, let dryRun, let apply, let planHash):
                            if dryRun {
                                await logBox.record("clean:dry=true")
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"dry_run":true,"pids":[999],"freed_mb":48,"count":1,"accepted_jobs":[],"plan_hash":"plan-sha-23"}}}"#
                            } else {
                                await logBox.record("clean:apply=\(apply):plan=\(planHash ?? "nil")")
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"dry_run":false,"pids":[999],"freed_mb":48,"count":1,"accepted_jobs":["job-1"],"plan_hash":"plan-sha-23"}}}"#
                            }
                        case .undoAuditEntry(let txId, let sha, _):
                            await logBox.record("undo:\(txId):\(sha ?? "nil")")
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"undone":true}}}"#
                        case .resolveReviewItem(let instanceKey, _, _, _):
                            if instanceKey == "cursor::reconcile-me" {
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"error":{"code":"ERR_IDEMPOTENCY_RECONCILE_REQUIRED","message":"legacy key needs reconcile","reconcile_summary":{"op_hint":"resolve_review_item","target_hint":"cursor:reconcile-me","key":"legacy-key-1"}}}}"#
                            } else {
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"resolved":true}}}"#
                            }
                        case .reconcileLegacyIdempotency(let key, _):
                            await logBox.record("reconcile:\(key)")
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"reconciled":true,"key":"\#(key)"}}}"#
                        case .subscribeEvents:
                            try? await Task.sleep(nanoseconds: 2_000_000_000)
                            return
                        default:
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}"#
                        }

                        if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                            _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                        }
                    }
                }
            }
        }
    }

    func stop() {
        acceptTask?.cancel()
        if listenFd >= 0 {
            Darwin.close(listenFd)
            listenFd = -1
        }
    }
}
