import Darwin
import Foundation
import XCTest
@testable import MCPPulse

final class V2_4Tests: XCTestCase {

    // MARK: - 1. Safe PortUrlBuilder Tests

    func testPortUrlBuilderExactLoopbackAndWildcardMappingsAndRejections() throws {
        // Exact mappings from SPEC_V2_4.md §5.2
        XCTAssertEqual(PortUrlBuilder.url(forBindAddr: "0.0.0.0", port: 3000)?.absoluteString, "http://127.0.0.1:3000")
        XCTAssertEqual(PortUrlBuilder.url(forBindAddr: "::", port: 5173)?.absoluteString, "http://[::1]:5173")
        XCTAssertEqual(PortUrlBuilder.url(forBindAddr: "0:0:0:0:0:0:0:0", port: 5173)?.absoluteString, "http://[::1]:5173")
        XCTAssertEqual(PortUrlBuilder.url(forBindAddr: "127.0.0.1", port: 8080)?.absoluteString, "http://127.0.0.1:8080")
        XCTAssertEqual(PortUrlBuilder.url(forBindAddr: "127.0.0.2", port: 8080)?.absoluteString, "http://127.0.0.2:8080")
        XCTAssertEqual(PortUrlBuilder.url(forBindAddr: "127.254.10.5", port: 9222)?.absoluteString, "http://127.254.10.5:9222")
        XCTAssertEqual(PortUrlBuilder.url(forBindAddr: "::1", port: 3000)?.absoluteString, "http://[::1]:3000")
        XCTAssertEqual(PortUrlBuilder.url(forBindAddr: "0:0:0:0:0:0:0:1", port: 3000)?.absoluteString, "http://[::1]:3000")

        // Never map :: to 127.0.0.1
        XCTAssertEqual(PortUrlBuilder.url(forBindAddr: "::", port: 3000)?.host, "::1")

        // Specific non-loopback LAN / link-local / public IPs -> nil (button hidden!)
        for lanIp in [
            "192.168.1.25",
            "10.0.0.1",
            "172.16.0.4",
            "169.254.10.1",
            "8.8.8.8",
            "fe80::1",
            "2001:db8::1",
            "::ffff:192.168.1.10",
            "::ffff:127.0.0.1",
        ] {
            XCTAssertNil(PortUrlBuilder.url(forBindAddr: lanIp, port: 3000), "Expected nil for LAN/non-loopback IP \(lanIp)")
        }

        // Malformed / URL injection / hostname / invalid port -> nil
        for invalid in [
            "",
            "localhost",
            "example.com",
            "127.0.0.1/admin",
            "127.0.0.1?token=abc",
            "127.0.0.1#frag",
            "user@127.0.0.1",
            "user:pass@127.0.0.1",
            "127.0.0.1:9000",
            "[::1]",
            "::1%lo0",
            "0.0.0.0 ",
            " 127.0.0.1",
            "0177.0.0.1",
            "javascript:alert(1)",
            "http://127.0.0.1",
        ] {
            XCTAssertNil(PortUrlBuilder.url(forBindAddr: invalid, port: 3000), "Expected nil for invalid bind_addr \(invalid)")
        }

        XCTAssertNil(PortUrlBuilder.url(forBindAddr: "127.0.0.1", port: 0))
        XCTAssertNil(PortUrlBuilder.url(forBindAddr: "127.0.0.1", rawPort: 0))
        XCTAssertNil(PortUrlBuilder.url(forBindAddr: "127.0.0.1", rawPort: -1))
        XCTAssertNil(PortUrlBuilder.url(forBindAddr: "127.0.0.1", rawPort: 65536))
    }

    func testPortUrlBuilderPropertySweepOverLoopbackRange() throws {
        for secondOctet in [0, 1, 42, 255] {
            for fourthOctet in [1, 2, 128, 254] {
                let ip = "127.\(secondOctet).3.\(fourthOctet)"
                let url = try XCTUnwrap(PortUrlBuilder.url(forBindAddr: ip, port: 4321))
                XCTAssertEqual(url.scheme, "http")
                XCTAssertEqual(url.host, ip)
                XCTAssertEqual(url.port, 4321)
                XCTAssertTrue(url.path.isEmpty)
                XCTAssertNil(url.query)
                XCTAssertNil(url.fragment)
                XCTAssertNil(url.user)
                XCTAssertNil(url.password)
            }
        }
    }

    // MARK: - 2. Wire Protocol v2.4 Parity (Rust snake_case & SCREAMING_SNAKE_CASE)

    func testV24ErrorCodesCommandsAndDtosMatchRustWireFormatByteForByte() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        // Protocol version constants
        XCTAssertEqual(SocketClient.supportedClientMajor, 2)
        XCTAssertGreaterThanOrEqual(SocketClient.supportedClientMinor, 4)

        // All 10 new ErrorCode cases + resilient unknown
        let errPairs: [(ErrorCode, String)] = [
            (.errInvalidArgument, #""ERR_INVALID_ARGUMENT""#),
            (.errIdempotencyConflict, #""ERR_IDEMPOTENCY_CONFLICT""#),
            (.errPortSnapshotStale, #""ERR_PORT_SNAPSHOT_STALE""#),
            (.errPortOwnerChanged, #""ERR_PORT_OWNER_CHANGED""#),
            (.errPortMultiOwner, #""ERR_PORT_MULTI_OWNER""#),
            (.errPortProtected, #""ERR_PORT_PROTECTED""#),
            (.errPortNotFound, #""ERR_PORT_NOT_FOUND""#),
            (.errPortPartialScan, #""ERR_PORT_PARTIAL_SCAN""#),
            (.errPortRateLimited, #""ERR_PORT_RATE_LIMITED""#),
            (.errPortBusyRetryable, #""ERR_PORT_BUSY_RETRYABLE""#),
        ]
        for (code, expectedJson) in errPairs {
            let encoded = try encoder.encode(code)
            XCTAssertEqual(String(decoding: encoded, as: UTF8.self), expectedJson)
            let decoded = try decoder.decode(ErrorCode.self, from: encoded)
            XCTAssertEqual(decoded, code)
        }
        XCTAssertEqual(
            try decoder.decode(ErrorCode.self, from: Data(#""ERR_PORT_FUTURE""#.utf8)),
            .unknown("ERR_PORT_FUTURE")
        )

        // Idempotency key validator parity
        XCTAssertTrue(PortIdempotencyKeyValidator.isValid("ui:kill-port_3000.v1"))
        XCTAssertTrue(PortIdempotencyKeyValidator.isValid(String(repeating: "A", count: 128)))
        XCTAssertFalse(PortIdempotencyKeyValidator.isValid(""))
        XCTAssertFalse(PortIdempotencyKeyValidator.isValid(String(repeating: "A", count: 129)))
        XCTAssertFalse(PortIdempotencyKeyValidator.isValid("bad key"))
        XCTAssertFalse(PortIdempotencyKeyValidator.isValid("bad/key"))

        // Commands round-trip + mutation flags
        let listCmd = Command.listDevPorts(refresh: true, includeAll: false)
        let prepCmd = Command.prepareKillPort(
            snapshotId: "snap-1",
            port: 3000,
            targetOwners: [PortOwnerRef(pid: 4242, startAbstime: 999_001)],
            immediateKill: true,
            dryRun: false,
            replayProbeOnly: false,
            expectRiskDigest: "0123456789abcdef"
        )
        let killCmd = Command.killPort(planId: "plan-abc", confirmNonce: "nonce-xyz")

        XCTAssertFalse(listCmd.isMutation)
        XCTAssertFalse(prepCmd.isMutation)
        XCTAssertTrue(killCmd.isMutation)

        for (cmd, expectedType) in [(listCmd, "list_dev_ports"), (prepCmd, "prepare_kill_port"), (killCmd, "kill_port")] {
            let data = try encoder.encode(cmd)
            let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(obj["type"] as? String, expectedType)
            let decoded = try decoder.decode(Command.self, from: data)
            XCTAssertEqual(decoded, cmd)
        }

        // Verify RequestEnvelope.idempotency_key is the single authoritative key
        let env = RequestEnvelope(
            requestId: UUID(uuidString: "550e8400-e29b-41d4-a716-446655440000")!,
            idempotencyKey: "idem-123",
            command: killCmd
        )
        let envObj = try XCTUnwrap(JSONSerialization.jsonObject(with: try encoder.encode(env)) as? [String: Any])
        XCTAssertEqual(envObj["idempotency_key"] as? String, "idem-123")
        let envCmdObj = try XCTUnwrap(envObj["command"] as? [String: Any])
        XCTAssertNil(envCmdObj["idempotency_key"])
        XCTAssertEqual(envCmdObj["plan_id"] as? String, "plan-abc")
        XCTAssertEqual(envCmdObj["confirm_nonce"] as? String, "nonce-xyz")

        // Severity ordering parity
        XCTAssertLessThan(ProtectionTierDto.unprotected, .protectedOverrideableByUi)
        XCTAssertLessThan(ProtectionTierDto.protectedOverrideableByUi, .absoluteHardDeny)
        XCTAssertLessThan(ProtectionCompletenessDto.complete, .collateralUnknown)
        XCTAssertLessThan(ProtectionCompletenessDto.collateralUnknown, .identityOrRegistryUnknown)
        XCTAssertLessThan(SupervisorTierDto.normal, .orphanDevCandidate)
        XCTAssertLessThan(SupervisorTierDto.orphanDevCandidate, .suspectedSupervisor)
        XCTAssertLessThan(SupervisorTierDto.suspectedSupervisor, .confirmedSupervisor)

        // All 29 RuntimeHintDto variants + resilient unknown
        let allHints = [
            "node", "bun", "deno", "python", "ruby", "java", "go", "php",
            "vite", "next", "nuxt", "webpack", "esbuild", "tsx",
            "uvicorn", "gunicorn", "django", "flask", "fastapi", "rails",
            "cargo", "spring", "postgres", "mysql", "redis", "mongo",
            "docker", "chrome", "unknown",
        ]
        for raw in allHints {
            let decoded = try decoder.decode(RuntimeHintDto.self, from: Data(#""\#(raw)""#.utf8))
            XCTAssertEqual(decoded.rawValue, raw)
        }
        XCTAssertEqual(
            try decoder.decode(RuntimeHintDto.self, from: Data(#""future_runtime""#.utf8)),
            .other("future_runtime")
        )

        // ListDevPortsResponse Rust JSON decode
        let listJson = """
        {
          "snapshot_id": "snap-v24",
          "scanned_at_unix_ms": 1700000000000,
          "expires_at_unix_ms": 1700000060000,
          "verification_scope": "same_uid_processes",
          "verification_completeness": "same_uid_partial",
          "partial_reasons": ["same_uid_eperm", "fd_cap_exceeded", "listener_cap_exceeded", "scan_timeout", "process_exited_during_scan"],
          "other_uid_pids_skipped": 280,
          "groups": [{
            "port": 3000,
            "sockets": [{
              "bind_addr": "127.0.0.1",
              "family": "ipv4",
              "exposure": "loopback",
              "owners": [{
                "pid": 1001,
                "start_abstime": 55555,
                "ppid": 1,
                "parent_in_same_port_group": 1000,
                "exe_basename": "node",
                "rss_mb": 120,
                "uptime_secs": 45,
                "runtime_hint": "vite",
                "protection": "unprotected",
                "protection_completeness": "complete",
                "supervisor_tier": "orphan_dev_candidate",
                "supervisor_hint_code": "orphan_or_background_process",
                "collateral_ports_count": 17,
                "other_listening_ports": [4001, 4002],
                "other_listening_ports_truncated": true
              }]
            }],
            "total_rss_mb": 120,
            "any_lan_exposed": false,
            "is_known_dev_port_hint": true
          }]
        }
        """
        let listResp = try decoder.decode(ListDevPortsResponse.self, from: Data(listJson.utf8))
        XCTAssertEqual(listResp.snapshotId, "snap-v24")
        XCTAssertEqual(listResp.verificationCompleteness, .sameUidPartial)
        XCTAssertEqual(listResp.partialReasons.count, 5)
        XCTAssertEqual(listResp.otherUidPidsSkipped, 280)
        XCTAssertEqual(listResp.groups.first?.sockets.first?.owners.first?.parentInSamePortGroup, 1000)
        XCTAssertEqual(listResp.groups.first?.sockets.first?.owners.first?.collateralPortsCount, 17)
        XCTAssertEqual(listResp.groups.first?.sockets.first?.owners.first?.otherListeningPortsTruncated, true)

        // All 5 PrepareKillPortResponse tagged variants ("kind")
        let planJson = """
        {
          "plan_id": "plan-123",
          "confirm_nonce": "nonce-456",
          "port": 3000,
          "immediate_kill": true,
          "verified_owners": [{
            "pid": 1001,
            "start_abstime": 55555,
            "exe_basename": "node",
            "runtime_hint": "next",
            "rss_mb": 120,
            "target_endpoints": [{"bind_addr": "127.0.0.1", "family": "ipv4", "exposure": "loopback"}],
            "protection": "protected_overrideable_by_ui",
            "protection_reason_code": "browser_or_debug_port",
            "protection_completeness": "collateral_unknown",
            "supervisor_tier": "normal",
            "collateral_ports_count": 17,
            "other_listening_ports": [4001, 9222],
            "other_listening_ports_truncated": true,
            "protected_collateral_ports": [9222]
          }],
          "aggregate_protection": "protected_overrideable_by_ui",
          "protection_completeness": "collateral_unknown",
          "subset_leaves_remaining_owners": true,
          "risk_digest": "deadbeefcafebabe",
          "warning_code": "subset_leaves_remaining_owners",
          "target_rss_mb": 120,
          "expires_at_unix_ms": 1700000030000
        }
        """
        let killRespJson = """
        {
          "port": 3000,
          "outcome": "partially_freed",
          "verification_scope": "same_uid_processes",
          "verification_completeness": "same_uid_complete",
          "partial_reasons": [],
          "other_uid_pids_skipped": 200,
          "respawn_suspected": true,
          "per_owner_results": [
            {"pid": 1001, "start_abstime": 55555, "exe_basename": "node", "result": "signaled_kill"},
            {"pid": 1002, "start_abstime": 55556, "exe_basename": "node", "result": "socket_closed_before_kill"}
          ],
          "target_rss_mb": 120,
          "remaining_sockets": [],
          "persistence_warning": "idempotency_commit_failed_reconcile_required",
          "audit_warning": "audit_append_failed"
        }
        """

        let notFoundPrep = try decoder.decode(PrepareKillPortResponse.self, from: Data(#"{"kind":"not_found_proceed"}"#.utf8))
        XCTAssertEqual(notFoundPrep, .notFoundProceed)

        let previewPrep = try decoder.decode(PrepareKillPortResponse.self, from: Data(#"{"kind":"preview","plan":\#(planJson)}"#.utf8))
        guard case .preview(let previewPlan) = previewPrep else {
            return XCTFail("Expected .preview")
        }
        XCTAssertTrue(previewPlan.subsetLeavesRemainingOwners)
        XCTAssertEqual(previewPlan.verifiedOwners.first?.protectedCollateralPorts, [9222])

        let preparedPrep = try decoder.decode(PrepareKillPortResponse.self, from: Data(#"{"kind":"prepared","plan":\#(planJson)}"#.utf8))
        guard case .prepared = preparedPrep else {
            return XCTFail("Expected .prepared")
        }

        let replayedPrep = try decoder.decode(PrepareKillPortResponse.self, from: Data(#"{"kind":"replayed","response":\#(killRespJson)}"#.utf8))
        guard case .replayed(let replayedKill) = replayedPrep else {
            return XCTFail("Expected .replayed")
        }
        XCTAssertEqual(replayedKill.outcome, .partiallyFreed)
        XCTAssertTrue(replayedKill.respawnSuspected)
        XCTAssertEqual(replayedKill.persistenceWarning, "idempotency_commit_failed_reconcile_required")
        XCTAssertEqual(replayedKill.auditWarning, "audit_append_failed")

        let replayedErrPrep = try decoder.decode(
            PrepareKillPortResponse.self,
            from: Data(#"{"kind":"replayed_error","error":{"code":"ERR_PORT_OWNER_CHANGED","message":"owner drifted"}}"#.utf8)
        )
        guard case .replayedError(let errDto) = replayedErrPrep else {
            return XCTFail("Expected .replayedError")
        }
        XCTAssertEqual(errDto.code, .errPortOwnerChanged)

        // All KillPortOutcomeDto & OwnerSignalResultDto variants
        for rawOutcome in [
            "freed_observed",
            "still_listening_same_owner",
            "inherited_socket_owner",
            "partially_freed",
            "new_owner_listening",
            "unverified_partial",
        ] {
            let decoded = try decoder.decode(KillPortOutcomeDto.self, from: Data(#""\#(rawOutcome)""#.utf8))
            XCTAssertEqual(decoded.rawValue, rawOutcome)
        }
        for rawSig in [
            "signaled_term",
            "signaled_kill",
            "already_exited",
            "permission_denied",
            "skipped_after_abort",
            "socket_closed_before_kill",
            "unknown_before_kill",
            "identity_changed_before_kill",
        ] {
            let decoded = try decoder.decode(OwnerSignalResultDto.self, from: Data(#""\#(rawSig)""#.utf8))
            XCTAssertEqual(decoded.rawValue, rawSig)
        }
    }

    // MARK: - 3. PortKillModalState Invariants (Expiry, Hard-Block, Override, Toggle, Key Retention)

    func testPortKillModalStateExpiryProtectionImmediateKillAndKeyRetention() {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let expiresSoonMs: UInt64 = 1_700_000_030_000
        let ownerRef = PortOwnerRef(pid: 4242, startAbstime: 777)

        func makePlan(
            protection: ProtectionTierDto = .unprotected,
            completeness: ProtectionCompletenessDto = .complete,
            immediateKill: Bool = false,
            confirmNonce: String? = nil,
            subset: Bool = false,
            expiresMs: UInt64? = expiresSoonMs
        ) -> KillPortPlanDto {
            KillPortPlanDto(
                planId: "plan-1",
                confirmNonce: confirmNonce,
                port: 3000,
                immediateKill: immediateKill,
                verifiedOwners: [
                    VerifiedPortOwnerDto(
                        pid: 4242,
                        startAbstime: 777,
                        exeBasename: "node",
                        runtimeHint: .node,
                        rssMb: 64,
                        targetEndpoints: [PortEndpointDto(bindAddr: "127.0.0.1", family: .ipv4, exposure: .loopback)],
                        protection: protection,
                        protectionCompleteness: completeness,
                        supervisorTier: .normal
                    )
                ],
                aggregateProtection: protection,
                protectionCompleteness: completeness,
                subsetLeavesRemainingOwners: subset,
                riskDigest: "0123456789abcdef",
                targetRssMb: 64,
                expiresAtUnixMs: expiresMs
            )
        }

        // 1. Unprotected + Complete -> confirms without phrase before expiry, locks on expiry
        var state = PortKillModalState(
            snapshotId: "snap-1",
            port: 3000,
            targetOwners: [ownerRef],
            immediateKill: false,
            plan: makePlan(),
            idempotencyKey: "key-initial"
        )
        XCTAssertTrue(state.canConfirm(at: now, expectedPhrase: "CONFIRM"))
        XCTAssertFalse(state.isExpired(at: now))

        let expiredTime = Date(timeIntervalSince1970: 1_700_000_031)
        XCTAssertTrue(state.isExpired(at: expiredTime))
        XCTAssertFalse(state.canConfirm(at: expiredTime, expectedPhrase: "CONFIRM"), "Expired frozen plan MUST disable confirm")

        // 2. Toggling immediateKill invalidates frozen plan until explicit re-prepare
        state.immediateKill = true
        XCTAssertTrue(state.needsRePrepareForImmediateKillChange)
        XCTAssertFalse(state.canConfirm(at: now, expectedPhrase: "CONFIRM"))
        state.immediateKill = false
        XCTAssertFalse(state.needsRePrepareForImmediateKillChange)
        XCTAssertTrue(state.canConfirm(at: now, expectedPhrase: "CONFIRM"))

        // 3. identityOrRegistryUnknown & absoluteHardDeny ALWAYS block (NO override!)
        for blockedPlan in [
            makePlan(protection: .absoluteHardDeny, completeness: .complete, confirmNonce: "nonce-1"),
            makePlan(protection: .unprotected, completeness: .identityOrRegistryUnknown, confirmNonce: "nonce-1"),
        ] {
            var blocked = PortKillModalState(
                snapshotId: "snap-1",
                port: 3000,
                targetOwners: [ownerRef],
                immediateKill: false,
                plan: blockedPlan,
                idempotencyKey: "key-blocked",
                typedConfirmation: "CONFIRM"
            )
            XCTAssertTrue(blocked.isHardBlocked)
            XCTAssertFalse(blocked.canConfirm(at: now, expectedPhrase: "CONFIRM"))
            blocked.typedConfirmation = "CONFIRM"
            XCTAssertFalse(blocked.canConfirm(at: now, expectedPhrase: "CONFIRM"))
        }

        // 4. protectedOverrideableByUi & collateralUnknown require phrase + confirmNonce
        for overridePlan in [
            makePlan(protection: .protectedOverrideableByUi, completeness: .complete, confirmNonce: "nonce-ok"),
            makePlan(protection: .unprotected, completeness: .collateralUnknown, confirmNonce: "nonce-ok"),
        ] {
            var overrideState = PortKillModalState(
                snapshotId: "snap-1",
                port: 3000,
                targetOwners: [ownerRef],
                immediateKill: false,
                plan: overridePlan,
                idempotencyKey: "key-ovr"
            )
            XCTAssertTrue(overrideState.requiresTypedConfirmation)
            XCTAssertFalse(overrideState.canConfirm(at: now, expectedPhrase: "CONFIRM"))
            overrideState.typedConfirmation = "CONFIRM"
            XCTAssertTrue(overrideState.canConfirm(at: now, expectedPhrase: "CONFIRM"))
        }

        // 5. Missing confirmNonce blocks protected/collateralUnknown even with typed phrase
        let noNonceProtected = PortKillModalState(
            snapshotId: "snap-1",
            port: 3000,
            targetOwners: [ownerRef],
            immediateKill: false,
            plan: makePlan(protection: .protectedOverrideableByUi, completeness: .complete, confirmNonce: nil),
            idempotencyKey: "key-nononce",
            typedConfirmation: "CONFIRM"
        )
        XCTAssertFalse(noNonceProtected.canConfirm(at: now, expectedPhrase: "CONFIRM"))

        // 6. Transient retryable errors retain exact same idempotencyKey; uncertain errors record submission; Re-Review rotates key
        let submittedSample = UncertainPortKillSubmission(
            idempotencyKey: "key-retain-me",
            port: 3000,
            targetOwners: [ownerRef],
            immediateKill: false
        )
        var retryState = PortKillModalState(
            snapshotId: "snap-1",
            port: 3000,
            targetOwners: [ownerRef],
            immediateKill: false,
            plan: makePlan(subset: true),
            idempotencyKey: "key-retain-me"
        )
        XCTAssertTrue(retryState.plan.subsetLeavesRemainingOwners)
        retryState.applyKillError(
            ApiError(code: .errPortBusyRetryable, message: "busy"),
            friendlyMessage: "busy",
            submitted: submittedSample
        )
        XCTAssertEqual(retryState.idempotencyKey, "key-retain-me")
        XCTAssertEqual(retryState.retryableErrorCode, .errPortBusyRetryable)
        XCTAssertEqual(retryState.uncertainSubmission, submittedSample)
        XCTAssertFalse(retryState.requiresReReview)
        XCTAssertTrue(retryState.canConfirm(at: now, expectedPhrase: "CONFIRM"))

        retryState.applyKillError(
            ApiError(code: .errTxInProgress, message: "in progress"),
            friendlyMessage: "in progress",
            submitted: submittedSample
        )
        XCTAssertEqual(retryState.idempotencyKey, "key-retain-me")
        XCTAssertEqual(retryState.retryableErrorCode, .errTxInProgress)
        XCTAssertEqual(retryState.uncertainSubmission, submittedSample)

        retryState.applyKillError(
            FrameError.unexpectedEOF,
            friendlyMessage: "eof",
            submitted: submittedSample
        )
        XCTAssertEqual(retryState.idempotencyKey, "key-retain-me")
        XCTAssertEqual(retryState.uncertainSubmission, submittedSample)
        XCTAssertFalse(retryState.canConfirm(at: expiredTime, expectedPhrase: "CONFIRM"))

        retryState.applyKillError(
            ApiError(code: .errTxReconcileRequired, message: "reconcile"),
            friendlyMessage: "reconcile",
            submitted: submittedSample
        )
        XCTAssertTrue(retryState.requiresReReview)
        XCTAssertEqual(retryState.uncertainSubmission, submittedSample)

        retryState.applyKillError(
            ApiError(code: .errPortOwnerChanged, message: "changed"),
            friendlyMessage: "changed",
            submitted: submittedSample
        )
        XCTAssertTrue(retryState.requiresReReview)
        XCTAssertNil(retryState.uncertainSubmission)
        XCTAssertFalse(retryState.canConfirm(at: now, expectedPhrase: "CONFIRM"))

        retryState.uncertainSubmission = submittedSample
        retryState.applyReReviewedPlan(makePlan(), snapshotId: "snap-2", newIdempotencyKey: "key-rotated")
        XCTAssertEqual(retryState.idempotencyKey, "key-rotated")
        XCTAssertEqual(retryState.snapshotId, "snap-2")
        XCTAssertFalse(retryState.requiresReReview)
        XCTAssertNil(retryState.uncertainSubmission)
        XCTAssertTrue(retryState.canConfirm(at: now, expectedPhrase: "CONFIRM"))
    }

    // MARK: - 4. PortsFilterHelper Tests

    func testPortsFilterHelperDeduplicatesDualStackAndFiltersSearch() {
        let singleOwner = DevPortOwnerDto(
            pid: 500,
            startAbstime: 1000,
            ppid: 1,
            exeBasename: "node",
            hostAppName: "Vite Dev",
            rssMb: 80,
            uptimeSecs: 120,
            runtimeHint: .vite,
            protection: .unprotected,
            protectionCompleteness: .complete,
            supervisorTier: .normal
        )
        let dualStackGroup = DevPortGroupDto(
            port: 5173,
            sockets: [
                DevPortSocketDto(bindAddr: "127.0.0.1", family: .ipv4, exposure: .loopback, owners: [singleOwner]),
                DevPortSocketDto(bindAddr: "::1", family: .ipv6, exposure: .loopback, owners: [singleOwner]),
            ],
            totalRssMb: 80,
            anyLanExposed: false,
            isKnownDevPortHint: true
        )
        XCTAssertEqual(PortsFilterHelper.distinctOwners(in: dualStackGroup).count, 1)
        XCTAssertFalse(PortsFilterHelper.canStopAllOwners(in: dualStackGroup))

        let firstNodeOwner = DevPortOwnerDto(
            pid: 500,
            startAbstime: 1000,
            ppid: 1,
            exeBasename: "node",
            hostAppName: "Express API",
            rssMb: 80,
            uptimeSecs: 120,
            runtimeHint: .node,
            protection: .unprotected,
            protectionCompleteness: .complete,
            supervisorTier: .normal
        )
        let secondOwner = DevPortOwnerDto(
            pid: 501,
            startAbstime: 1001,
            ppid: 1,
            exeBasename: "node",
            rssMb: 50,
            uptimeSecs: 60,
            runtimeHint: .node,
            protection: .unprotected,
            protectionCompleteness: .complete,
            supervisorTier: .normal
        )
        let multiOwnerGroup = DevPortGroupDto(
            port: 3000,
            sockets: [
                DevPortSocketDto(bindAddr: "0.0.0.0", family: .ipv4, exposure: .allInterfaces, owners: [firstNodeOwner, secondOwner]),
            ],
            totalRssMb: 130,
            anyLanExposed: true,
            isKnownDevPortHint: true
        )
        XCTAssertEqual(PortsFilterHelper.distinctOwners(in: multiOwnerGroup).count, 2)
        XCTAssertTrue(PortsFilterHelper.canStopAllOwners(in: multiOwnerGroup))

        let deniedOwner = DevPortOwnerDto(
            pid: 502,
            startAbstime: 1002,
            ppid: 1,
            exeBasename: "mcp-pulsed",
            rssMb: 12,
            uptimeSecs: 300,
            runtimeHint: .cargo,
            protection: .absoluteHardDeny,
            protectionCompleteness: .complete,
            supervisorTier: .normal
        )
        let mixedHardDenyGroup = DevPortGroupDto(
            port: 9000,
            sockets: [
                DevPortSocketDto(bindAddr: "127.0.0.1", family: .ipv4, exposure: .loopback, owners: [singleOwner, deniedOwner]),
            ],
            totalRssMb: 92,
            anyLanExposed: false,
            isKnownDevPortHint: false
        )
        XCTAssertFalse(PortsFilterHelper.canStopAllOwners(in: mixedHardDenyGroup))

        XCTAssertEqual(PortsFilterHelper.filterGroups([dualStackGroup, multiOwnerGroup], searchText: ":5173").map(\.port), [5173])
        XCTAssertEqual(PortsFilterHelper.filterGroups([dualStackGroup, multiOwnerGroup], searchText: "0.0.0.0").map(\.port), [3000])
        XCTAssertEqual(PortsFilterHelper.filterGroups([dualStackGroup, multiOwnerGroup], searchText: "vite").map(\.port), [5173])
    }

    // MARK: - 5. SocketClient & AppCoordinator v2.3 Compat, Stable uiSessionId, Zero Polling & Retry Flow

    @MainActor
    func testV23DaemonCompatibilityNoticeAndStableUiSessionIdAcrossReconnects() async throws {
        let sockPath = "/tmp/mcppulse-v24-compat-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let mock = V24MockServer(socketPath: sockPath, daemonMinor: 3, daemonVersion: "2.3.0")
        try mock.start()
        defer { mock.stop() }

        let suite = "dev.mcppulse.tests.v24compat.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )
        let initialSessionId = coord.uiSessionId
        coord.start()
        defer { coord.stop() }

        for _ in 0..<40 {
            if coord.isConnected && coord.handshakeReply != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(coord.isConnected)
        XCTAssertEqual(coord.negotiatedDaemonMinor, 3)
        XCTAssertFalse(coord.supportsDevPorts)
        XCTAssertNotNil(coord.handshakeCompatibilityNotice)

        // Switching to Ports tab on v2.3 daemon MUST NOT send `list_dev_ports`
        coord.openPortsTab()
        coord.openDashboard()
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertEqual(coord.dashboardViewModel?.selectedTab, .ports)
        let types = await mock.recordedCommands
        XCTAssertFalse(types.contains("list_dev_ports"))
        XCTAssertNil(coord.devPortsSnapshot)
        XCTAssertNil(coord.devPortsError)
        XCTAssertEqual(coord.uiSessionId, initialSessionId)

        // Simulate SocketClient stop/start reconnect -> uiSessionId stays identical!
        let sockClient = SocketClient(socketPath: sockPath, peerVerifier: { _ in })
        let clientSession = sockClient.uiSessionId
        await sockClient.start()
        for _ in 0..<40 {
            if await sockClient.negotiatedDaemonMinor == 3 { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        let supportsOnV23 = await sockClient.supportsDevPorts
        XCTAssertFalse(supportsOnV23)
        await sockClient.stop()
        await sockClient.start()
        for _ in 0..<40 {
            if await sockClient.negotiatedDaemonMinor == 3 { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(sockClient.uiSessionId, clientSession)
        await sockClient.stop()
    }

    @MainActor
    func testZeroBackgroundPollingAndFrozenKillRetryAndReReviewFlow() async throws {
        let sockPath = "/tmp/mcppulse-v24-flow-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let mock = V24MockServer(socketPath: sockPath, daemonMinor: 4, daemonVersion: "2.4.0")
        try mock.start()
        defer { mock.stop() }

        let suite = "dev.mcppulse.tests.v24flow.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        @MainActor final class FlagBox {
            var value = true
        }
        let activeBox = FlagBox()
        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            portsAutoRefreshIntervalNanoseconds: 10_000_000_000,
            isAppActiveForPortsPolling: { activeBox.value },
            peerVerifier: { _ in }
        )
        coord.start()
        defer { coord.stop() }

        for _ in 0..<40 {
            if coord.isConnected && coord.supportsDevPorts { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(coord.supportsDevPorts)
        XCTAssertEqual(coord.negotiatedDaemonMinor, 4)

        // Open Dashboard on default .mcp tab -> ZERO list_dev_ports scans!
        coord.openDashboard()
        try await Task.sleep(nanoseconds: 100_000_000)
        var cmds = await mock.recordedCommands
        XCTAssertFalse(cmds.contains("list_dev_ports"))
        XCTAssertFalse(coord.isPortsAutoRefreshActive)

        // Switch to .ports tab -> triggers ListDevPorts and starts >=10s auto-refresh timer
        coord.selectDashboardTab(.ports)
        for _ in 0..<40 {
            if coord.devPortsSnapshot != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(coord.devPortsSnapshot?.snapshotId, "snap-1")
        XCTAssertEqual(coord.cachedDevPortsCount, 1)
        XCTAssertTrue(coord.isPortsAutoRefreshActive)

        // App becomes inactive -> auto-refresh cancels immediately
        activeBox.value = false
        coord.updatePortsAutoRefreshLoop()
        XCTAssertFalse(coord.isPortsAutoRefreshActive)
        activeBox.value = true
        coord.updatePortsAutoRefreshLoop()
        XCTAssertTrue(coord.isPortsAutoRefreshActive)

        // Switching back to .mcp cancels auto-refresh immediately
        coord.selectDashboardTab(.mcp)
        XCTAssertFalse(coord.isPortsAutoRefreshActive)

        // Switch back to .ports and prepare kill modal
        coord.selectDashboardTab(.ports)
        for _ in 0..<40 {
            if coord.isPortsAutoRefreshActive { break }
            try await Task.sleep(nanoseconds: 20_000_000)
        }

        let target = PortOwnerRef(pid: 4242, startAbstime: 777)
        coord.preparePortKillModal(snapshotId: "snap-1", port: 3000, targetOwners: [target], immediateKill: false)
        for _ in 0..<40 {
            if coord.portKillModal != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        let initialKey = try XCTUnwrap(coord.portKillModal?.idempotencyKey)
        XCTAssertTrue(PortIdempotencyKeyValidator.isValid(initialKey))

        // First KillPort returns ERR_PORT_BUSY_RETRYABLE -> key MUST remain identical!
        await mock.setFailNextKillWithBusy(true)
        coord.executePortKill()
        for _ in 0..<40 {
            if coord.portKillModal?.retryableErrorCode == .errPortBusyRetryable { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(coord.portKillModal?.idempotencyKey, initialKey)
        XCTAssertFalse(coord.portKillModal?.requiresReReview ?? true)

        // Explicit Re-Review rotates to a new idempotencyKey!
        coord.reReviewPortKillModal()
        for _ in 0..<40 {
            if let currentKey = coord.portKillModal?.idempotencyKey, currentKey != initialKey, !(coord.portKillModal?.isPreparing ?? true) {
                break
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        let rotatedKey = try XCTUnwrap(coord.portKillModal?.idempotencyKey)
        XCTAssertNotEqual(rotatedKey, initialKey)

        // Now execute kill -> succeeds and surfaces warnings + outcome toast
        coord.executePortKill()
        for _ in 0..<40 {
            if coord.portKillModal == nil && coord.lastPortKillOutcome != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNil(coord.portKillModal)
        XCTAssertEqual(coord.lastPortKillOutcome?.outcome, .newOwnerListening)
        XCTAssertTrue(coord.lastPortKillOutcome?.respawnSuspected ?? false)
        XCTAssertEqual(coord.lastPortKillOutcome?.persistenceWarning, "idempotency_commit_failed_reconcile_required")
        XCTAssertNotNil(coord.warningNotice)
        XCTAssertTrue(coord.warningNotice?.contains("idempotency_commit_failed_reconcile_required") ?? false)

        let killKeys = await mock.recordedKillIdempotencyKeys
        XCTAssertEqual(killKeys, [initialKey, rotatedKey])

        // Close dashboard -> auto-refresh cancels immediately
        coord.closeDashboard()
        XCTAssertFalse(coord.isPortsAutoRefreshActive)
        cmds = await mock.recordedCommands
        XCTAssertTrue(cmds.contains("prepare_kill_port"))
        XCTAssertTrue(cmds.contains("kill_port"))
    }

    @MainActor
    func testPreparePortKillModalIgnoresOverlappingInitialClicksAndResetsOnError() async throws {
        let sockPath = "/tmp/mcppulse-v24-cr1-open-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let mock = V24MockServer(socketPath: sockPath, daemonMinor: 4, daemonVersion: "2.4.0")
        try mock.start()
        defer { mock.stop() }

        let suite = "dev.mcppulse.tests.v24cr1open.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            portsAutoRefreshIntervalNanoseconds: 12_000_000_000,
            isAppActiveForPortsPolling: { true },
            peerVerifier: { _ in }
        )
        coord.start()
        defer { coord.stop() }

        for _ in 0..<40 {
            if coord.isConnected && coord.supportsDevPorts { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(coord.supportsDevPorts)

        coord.openDashboard()
        coord.selectDashboardTab(.ports)
        for _ in 0..<40 {
            if coord.devPortsSnapshot != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }

        let owner1 = PortOwnerRef(pid: 4242, startAbstime: 777)
        let owner2 = PortOwnerRef(pid: 5151, startAbstime: 888)

        await mock.armPause(.prepare)
        await mock.setNextPreparePlanId("plan-first")

        // Two rapid Stop clicks before the first RPC even hits the wire
        coord.preparePortKillModal(snapshotId: "snap-1", port: 3000, targetOwners: [owner1], immediateKill: false)
        coord.preparePortKillModal(snapshotId: "snap-1", port: 3001, targetOwners: [owner2], immediateKill: true)

        // Third Stop click while first prepare RPC is still in-flight
        try await mock.waitUntilPaused(.prepare)

        coord.preparePortKillModal(snapshotId: "snap-1", port: 3002, targetOwners: [owner2], immediateKill: true)
        await mock.resume(.prepare)

        for _ in 0..<40 {
            if coord.portKillModal != nil { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }

        let cmds = await mock.recordedCommands
        XCTAssertEqual(cmds.filter { $0 == "prepare_kill_port" }.count, 1)
        XCTAssertEqual(coord.portKillModal?.port, 3000)
        XCTAssertEqual(coord.portKillModal?.targetOwners, [owner1])
        XCTAssertEqual(coord.portKillModal?.plan.planId, "plan-first")

        // Verify isOpeningPortKillModal resets cleanly on error so a later open succeeds
        coord.dismissPortKillModal()
        await mock.setNextPrepareError(code: "ERR_PORT_OWNER_CHANGED", message: "owner drifted")
        coord.preparePortKillModal(snapshotId: "snap-1", port: 3001, targetOwners: [owner2], immediateKill: false)
        for _ in 0..<40 {
            if coord.lastErrorMessage != nil { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertNil(coord.portKillModal)

        await mock.setNextPreparePlanId("plan-recovered")
        coord.preparePortKillModal(snapshotId: "snap-1", port: 3001, targetOwners: [owner2], immediateKill: false)
        for _ in 0..<40 {
            if coord.portKillModal != nil { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertEqual(coord.portKillModal?.port, 3001)
        XCTAssertEqual(coord.portKillModal?.plan.planId, "plan-recovered")
    }

    @MainActor
    func testStaleRePrepareCompletionDoesNotMutateReplacementModalOnSuccessOrFailure() async throws {
        let sockPath = "/tmp/mcppulse-v24-cr1-reprep-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let mock = V24MockServer(socketPath: sockPath, daemonMinor: 4, daemonVersion: "2.4.0")
        try mock.start()
        defer { mock.stop() }

        let suite = "dev.mcppulse.tests.v24cr1reprep.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            portsAutoRefreshIntervalNanoseconds: 12_000_000_000,
            isAppActiveForPortsPolling: { true },
            peerVerifier: { _ in }
        )
        coord.start()
        defer { coord.stop() }

        for _ in 0..<40 {
            if coord.isConnected && coord.supportsDevPorts { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(coord.supportsDevPorts)

        coord.openDashboard()
        coord.selectDashboardTab(.ports)
        for _ in 0..<40 {
            if coord.devPortsSnapshot != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }

        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        func makePlan(planId: String, port: UInt16, immediateKill: Bool = false) -> KillPortPlanDto {
            KillPortPlanDto(
                planId: planId,
                confirmNonce: nil,
                port: port,
                immediateKill: immediateKill,
                verifiedOwners: [
                    VerifiedPortOwnerDto(
                        pid: 4242,
                        startAbstime: 777,
                        exeBasename: "node",
                        runtimeHint: .node,
                        rssMb: 64,
                        targetEndpoints: [PortEndpointDto(bindAddr: "127.0.0.1", family: .ipv4, exposure: .loopback)],
                        protection: .unprotected,
                        protectionCompleteness: .complete,
                        supervisorTier: .normal
                    )
                ],
                aggregateProtection: .unprotected,
                protectionCompleteness: .complete,
                subsetLeavesRemainingOwners: false,
                riskDigest: "0123456789abcdef",
                targetRssMb: 64,
                expiresAtUnixMs: nowMs + 30_000
            )
        }

        let ownerA = PortOwnerRef(pid: 4242, startAbstime: 777)
        let ownerB = PortOwnerRef(pid: 5151, startAbstime: 888)
        let ownerC = PortOwnerRef(pid: 6262, startAbstime: 999)

        // 1. Stale reReviewPortKillModal success after modal replacement
        coord.portKillModal = PortKillModalState(
            snapshotId: "snap-1",
            port: 3000,
            targetOwners: [ownerA],
            immediateKill: false,
            plan: makePlan(planId: "plan-A", port: 3000),
            idempotencyKey: "key-A"
        )
        await mock.armPause(.prepare)
        await mock.setNextPreparePlanId("plan-stale-A")
        coord.reReviewPortKillModal()
        try await mock.waitUntilPaused(.prepare)

        let modalB = PortKillModalState(
            snapshotId: "snap-1",
            port: 4000,
            targetOwners: [ownerB],
            immediateKill: false,
            plan: makePlan(planId: "plan-B", port: 4000),
            idempotencyKey: "key-B",
            isPreparing: true,
            errorMessage: nil
        )
        coord.portKillModal = modalB
        await mock.resume(.prepare)
        // Allow MainActor continuation to settle after SocketClient returns
        try await Task.sleep(nanoseconds: 100_000_000)

        XCTAssertEqual(coord.portKillModal?.id, modalB.id)
        XCTAssertEqual(coord.portKillModal?.port, 4000)
        XCTAssertEqual(coord.portKillModal?.plan.planId, "plan-B")
        XCTAssertEqual(coord.portKillModal?.idempotencyKey, "key-B")
        XCTAssertEqual(coord.portKillModal?.isPreparing, true)
        XCTAssertNil(coord.portKillModal?.errorMessage)

        // 2. Stale rePreparePortKillModalForImmediateKillChange failure after modal replacement
        coord.portKillModal = PortKillModalState(
            snapshotId: "snap-1",
            port: 3000,
            targetOwners: [ownerA],
            immediateKill: true,
            plan: makePlan(planId: "plan-A2", port: 3000, immediateKill: false),
            idempotencyKey: "key-A2"
        )
        await mock.armPause(.prepare)
        await mock.setNextPrepareError(code: "ERR_PORT_OWNER_CHANGED", message: "owner drifted")
        coord.rePreparePortKillModalForImmediateKillChange()
        try await mock.waitUntilPaused(.prepare)

        let modalC = PortKillModalState(
            snapshotId: "snap-1",
            port: 5000,
            targetOwners: [ownerC],
            immediateKill: false,
            plan: makePlan(planId: "plan-C", port: 5000),
            idempotencyKey: "key-C",
            isPreparing: true,
            errorMessage: nil
        )
        coord.portKillModal = modalC
        await mock.resume(.prepare)
        try await Task.sleep(nanoseconds: 100_000_000)

        XCTAssertEqual(coord.portKillModal?.id, modalC.id)
        XCTAssertEqual(coord.portKillModal?.port, 5000)
        XCTAssertEqual(coord.portKillModal?.plan.planId, "plan-C")
        XCTAssertEqual(coord.portKillModal?.idempotencyKey, "key-C")
        XCTAssertEqual(coord.portKillModal?.isPreparing, true)
        XCTAssertNil(coord.portKillModal?.errorMessage)
        XCTAssertEqual(coord.portKillModal?.requiresReReview, false)

        // 3. Same-modal superseded re-prepare: earlier failure does not clobber newer re-prepare
        coord.portKillModal = PortKillModalState(
            snapshotId: "snap-1",
            port: 6000,
            targetOwners: [ownerA],
            immediateKill: false,
            plan: makePlan(planId: "plan-D1", port: 6000),
            idempotencyKey: "key-D1"
        )
        await mock.armPause(.prepare)
        await mock.setNextPrepareError(code: "ERR_PORT_OWNER_CHANGED", message: "stale failure")
        coord.reReviewPortKillModal()
        try await mock.waitUntilPaused(.prepare)

        coord.dashboardViewModel?.portKillModal?.immediateKill = true
        await mock.setNextPreparePlanId("plan-D2")
        coord.rePreparePortKillModalForImmediateKillChange()

        await mock.resume(.prepare)
        for _ in 0..<40 {
            if coord.portKillModal?.plan.planId == "plan-D2" && !(coord.portKillModal?.isPreparing ?? true) {
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        let rotatedKey = try XCTUnwrap(coord.portKillModal?.idempotencyKey)
        XCTAssertNotEqual(rotatedKey, "key-D1")
        XCTAssertEqual(coord.portKillModal?.plan.planId, "plan-D2")
        XCTAssertEqual(coord.portKillModal?.isPreparing, false)
        XCTAssertEqual(coord.portKillModal?.requiresReReview, false)
        XCTAssertNil(coord.portKillModal?.errorMessage)
    }

    @MainActor
    func testExecutePortKillCompletingAfterDismissalOrReplacementPreservesReplacementModal() async throws {
        let sockPath = "/tmp/mcppulse-v24-cr1-exec-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let mock = V24MockServer(socketPath: sockPath, daemonMinor: 4, daemonVersion: "2.4.0")
        try mock.start()
        defer { mock.stop() }

        let suite = "dev.mcppulse.tests.v24cr1exec.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            portsAutoRefreshIntervalNanoseconds: 12_000_000_000,
            isAppActiveForPortsPolling: { true },
            peerVerifier: { _ in }
        )
        coord.start()
        defer { coord.stop() }

        for _ in 0..<40 {
            if coord.isConnected && coord.supportsDevPorts { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(coord.supportsDevPorts)

        coord.openDashboard()
        coord.selectDashboardTab(.ports)
        for _ in 0..<40 {
            if coord.devPortsSnapshot != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }

        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
        func makeModal(port: UInt16, planId: String, key: String) -> PortKillModalState {
            PortKillModalState(
                snapshotId: "snap-1",
                port: port,
                targetOwners: [PortOwnerRef(pid: 4242, startAbstime: 777)],
                immediateKill: false,
                plan: KillPortPlanDto(
                    planId: planId,
                    confirmNonce: nil,
                    port: port,
                    immediateKill: false,
                    verifiedOwners: [
                        VerifiedPortOwnerDto(
                            pid: 4242,
                            startAbstime: 777,
                            exeBasename: "node",
                            runtimeHint: .node,
                            rssMb: 64,
                            targetEndpoints: [PortEndpointDto(bindAddr: "127.0.0.1", family: .ipv4, exposure: .loopback)],
                            protection: .unprotected,
                            protectionCompleteness: .complete,
                            supervisorTier: .normal
                        )
                    ],
                    aggregateProtection: .unprotected,
                    protectionCompleteness: .complete,
                    subsetLeavesRemainingOwners: false,
                    riskDigest: "0123456789abcdef",
                    targetRssMb: 64,
                    expiresAtUnixMs: nowMs + 30_000
                ),
                idempotencyKey: key
            )
        }

        await mock.setKillSuccessOutcomeFreed(true)

        // 1. Success after dismissal still records bannerNotice and lastPortKillOutcome
        coord.portKillModal = makeModal(port: 3000, planId: "plan-A1", key: "key-A1")
        await mock.armPause(.kill)
        coord.executePortKill()
        try await mock.waitUntilPaused(.kill)

        coord.dismissPortKillModal()
        XCTAssertNil(coord.portKillModal)
        await mock.resume(.kill)
        for _ in 0..<40 {
            if coord.lastPortKillOutcome != nil && coord.bannerNotice != nil { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertNil(coord.portKillModal)
        XCTAssertEqual(coord.lastPortKillOutcome?.outcome, .freedObserved)
        XCTAssertNotNil(coord.bannerNotice)

        // 2. Success after modal replacement does NOT close replacement modal, yet records outcome
        coord.lastPortKillOutcome = nil
        coord.bannerNotice = nil
        coord.portKillModal = makeModal(port: 3000, planId: "plan-A2", key: "key-A2")
        await mock.armPause(.kill)
        coord.executePortKill()
        try await mock.waitUntilPaused(.kill)

        let replacementSuccess = makeModal(port: 4000, planId: "plan-B", key: "key-B")
        coord.portKillModal = replacementSuccess
        await mock.resume(.kill)
        for _ in 0..<40 {
            if coord.lastPortKillOutcome != nil && coord.bannerNotice != nil { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertEqual(coord.portKillModal?.id, replacementSuccess.id)
        XCTAssertEqual(coord.portKillModal?.port, 4000)
        XCTAssertEqual(coord.lastPortKillOutcome?.outcome, .freedObserved)
        XCTAssertNotNil(coord.bannerNotice)

        // 3. Failure after modal replacement does NOT mutate replacement modal, yet sets lastErrorMessage
        coord.lastErrorMessage = nil
        coord.bannerNotice = nil
        coord.portKillModal = makeModal(port: 3000, planId: "plan-A3", key: "key-A3")
        await mock.setFailNextKillWithBusy(true)
        await mock.armPause(.kill)
        coord.executePortKill()
        try await mock.waitUntilPaused(.kill)

        let replacementFailure = makeModal(port: 5000, planId: "plan-C", key: "key-C")
        coord.portKillModal = replacementFailure
        await mock.resume(.kill)
        for _ in 0..<40 {
            if coord.lastErrorMessage != nil { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertEqual(coord.portKillModal?.id, replacementFailure.id)
        XCTAssertNil(coord.portKillModal?.errorMessage)
        XCTAssertNil(coord.portKillModal?.retryableErrorCode)
        XCTAssertEqual(coord.portKillModal?.requiresReReview, false)
        XCTAssertNotNil(coord.lastErrorMessage)
    }

    @MainActor
    func testDetachedOrReplacedDashboardBeforeReReviewScanDoesNotPublishSnapshot() async throws {
        let sockPath = "/tmp/mcppulse-v24-cr1-detach-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let mock = V24MockServer(socketPath: sockPath, daemonMinor: 4, daemonVersion: "2.4.0")
        try mock.start()
        defer { mock.stop() }

        let suite = "dev.mcppulse.tests.v24cr1detach.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            portsAutoRefreshIntervalNanoseconds: 12_000_000_000,
            isAppActiveForPortsPolling: { true },
            peerVerifier: { _ in }
        )
        coord.start()
        defer { coord.stop() }

        for _ in 0..<40 {
            if coord.isConnected && coord.supportsDevPorts { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(coord.supportsDevPorts)

        // Part A: Initial re-review scan when cached snapshot is missing
        coord.openDashboard()
        coord.selectDashboardTab(.ports)
        for _ in 0..<40 {
            if coord.devPortsSnapshot != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(coord.cachedDevPortsCount, 1)

        let target = PortOwnerRef(pid: 4242, startAbstime: 777)
        coord.preparePortKillModal(snapshotId: "snap-1", port: 3000, targetOwners: [target], immediateKill: false)
        for _ in 0..<40 {
            if coord.portKillModal != nil { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }

        coord.dashboardViewModel?.devPortsSnapshot = nil
        await mock.armPause(.listPorts)
        await mock.setNextListDevPortsOverride(snapshotId: "snap-stale-vm1", groupCount: 2)
        coord.reReviewPortKillModal()
        try await mock.waitUntilPaused(.listPorts)

        coord.closeDashboard()
        coord.openDashboard()
        XCTAssertNotNil(coord.dashboardViewModel)
        XCTAssertNil(coord.dashboardViewModel?.devPortsSnapshot)

        await mock.resume(.listPorts)
        try await Task.sleep(nanoseconds: 100_000_000)

        XCTAssertNil(coord.dashboardViewModel?.devPortsSnapshot)
        XCTAssertNil(coord.devPortsSnapshot)
        XCTAssertEqual(coord.cachedDevPortsCount, 1)
        XCTAssertNil(coord.dashboardViewModel?.portKillModal)
        XCTAssertNil(coord.lastErrorMessage)
        let cmdsAfterPartA = await mock.recordedCommands
        XCTAssertEqual(cmdsAfterPartA.filter { $0 == "prepare_kill_port" }.count, 1)

        // Part B: Retry scan after ERR_PORT_SNAPSHOT_STALE on prepare_kill_port
        coord.selectDashboardTab(.ports)
        for _ in 0..<40 {
            if coord.devPortsSnapshot != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        let vm2SnapId = try XCTUnwrap(coord.devPortsSnapshot?.snapshotId)
        coord.preparePortKillModal(snapshotId: vm2SnapId, port: 3000, targetOwners: [target], immediateKill: false)
        for _ in 0..<40 {
            if coord.portKillModal != nil { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }

        await mock.setNextPrepareError(code: "ERR_PORT_SNAPSHOT_STALE", message: "stale")
        await mock.armPause(.listPorts)
        await mock.setNextListDevPortsOverride(snapshotId: "snap-stale-retry", groupCount: 3)
        coord.reReviewPortKillModal()
        try await mock.waitUntilPaused(.listPorts)

        let vm2 = try XCTUnwrap(coord.dashboardViewModel)
        coord.closeDashboard()
        coord.openDashboard()
        let vm3 = try XCTUnwrap(coord.dashboardViewModel)
        XCTAssertFalse(vm2 === vm3)
        XCTAssertNil(coord.dashboardViewModel?.devPortsSnapshot)

        await mock.resume(.listPorts)
        try await Task.sleep(nanoseconds: 100_000_000)

        XCTAssertNil(coord.dashboardViewModel?.devPortsSnapshot)
        XCTAssertNil(coord.devPortsSnapshot)
        XCTAssertEqual(coord.cachedDevPortsCount, 1)
        XCTAssertNil(coord.dashboardViewModel?.portKillModal)
        XCTAssertNil(coord.lastErrorMessage)
    }

    @MainActor
    func testUncertainPortKillRecoveryViaReplayProbeAfterPlanExpiry() async throws {
        let sockPath = "/tmp/mcppulse-v24-r2-replay-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let mock = V24MockServer(socketPath: sockPath, daemonMinor: 4, daemonVersion: "2.4.0")
        try mock.start()
        defer { mock.stop() }

        let suite = "dev.mcppulse.tests.v24r2replay.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            portsAutoRefreshIntervalNanoseconds: 12_000_000_000,
            isAppActiveForPortsPolling: { true },
            peerVerifier: { _ in }
        )
        coord.start()
        defer { coord.stop() }

        for _ in 0..<40 {
            if coord.isConnected && coord.supportsDevPorts { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(coord.supportsDevPorts)

        coord.openDashboard()
        coord.selectDashboardTab(.ports)
        for _ in 0..<40 {
            if coord.devPortsSnapshot != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }

        let target = PortOwnerRef(pid: 4242, startAbstime: 777)

        func waitConnected() async throws {
            for _ in 0..<60 {
                if coord.isConnected { return }
                try await Task.sleep(nanoseconds: 25_000_000)
            }
            XCTFail("Coordinator did not reconnect in time")
        }

        func expireOpenPlan() throws {
            let existing = try XCTUnwrap(coord.portKillModal?.plan)
            coord.dashboardViewModel?.portKillModal?.plan = KillPortPlanDto(
                planId: existing.planId,
                confirmNonce: existing.confirmNonce,
                port: existing.port,
                immediateKill: existing.immediateKill,
                verifiedOwners: existing.verifiedOwners,
                aggregateProtection: existing.aggregateProtection,
                protectionCompleteness: existing.protectionCompleteness,
                subsetLeavesRemainingOwners: existing.subsetLeavesRemainingOwners,
                riskDigest: existing.riskDigest,
                warningCode: existing.warningCode,
                supervisorHintCode: existing.supervisorHintCode,
                targetRssMb: existing.targetRssMb,
                expiresAtUnixMs: 1_000
            )
        }

        // Case A: EOF after kill_port -> plan expires + immediateKill toggled -> Re-Review probes replay_probe_only=true
        // with ORIGINAL key & immediateKill=false -> daemon returns .replayed(freed_observed) -> recovers outcome!
        await mock.setNextPreparePlanId("plan-eof-A")
        coord.preparePortKillModal(snapshotId: "snap-1", port: 3000, targetOwners: [target], immediateKill: false)
        for _ in 0..<40 {
            if coord.portKillModal?.plan.planId == "plan-eof-A" { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        let keyA = try XCTUnwrap(coord.portKillModal?.idempotencyKey)

        await mock.setDropConnectionOnNextKill(true)
        coord.executePortKill()
        for _ in 0..<60 {
            if coord.portKillModal?.uncertainSubmission != nil && coord.portKillModal?.isSubmitting == false {
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertEqual(
            coord.portKillModal?.uncertainSubmission,
            UncertainPortKillSubmission(
                idempotencyKey: keyA,
                port: 3000,
                targetOwners: [target],
                immediateKill: false
            )
        )
        XCTAssertEqual(coord.portKillModal?.idempotencyKey, keyA)

        try expireOpenPlan()
        XCTAssertFalse(coord.portKillModal?.canConfirm(at: Date(), expectedPhrase: coord.l10n.killConfirmPhrase) ?? true)
        coord.executePortKill()
        let killCountBeforeProbeA = await mock.recordedCommands.filter { $0 == "kill_port" }.count
        XCTAssertEqual(killCountBeforeProbeA, 1, "Expired modal MUST NOT execute kill_port")

        // User toggles immediateKill before clicking Re-Review; probe must still use ORIGINAL immediateKill=false.
        coord.dashboardViewModel?.portKillModal?.immediateKill = true
        try await waitConnected()

        let replayedOkPayload = """
        {"kind":"replayed","response":{"port":3000,"outcome":"freed_observed","verification_scope":"same_uid_processes","verification_completeness":"same_uid_complete","partial_reasons":[],"other_uid_pids_skipped":120,"respawn_suspected":false,"per_owner_results":[{"pid":4242,"start_abstime":777,"exe_basename":"node","result":"signaled_term"}],"target_rss_mb":64,"remaining_sockets":[]}}
        """
        await mock.setNextReplayProbeResponsePayload(replayedOkPayload)
        coord.reReviewPortKillModal()

        for _ in 0..<60 {
            if coord.portKillModal == nil && coord.lastPortKillOutcome != nil { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }

        XCTAssertNil(coord.portKillModal)
        XCTAssertEqual(coord.lastPortKillOutcome?.outcome, .freedObserved)
        XCTAssertNotNil(coord.bannerNotice)

        let prepReqsAfterA = await mock.recordedPrepareRequests
        XCTAssertEqual(prepReqsAfterA.count, 2)
        XCTAssertEqual(prepReqsAfterA[1].replayProbeOnly, true)
        XCTAssertNil(prepReqsAfterA[1].snapshotId)
        XCTAssertEqual(prepReqsAfterA[1].port, 3000)
        XCTAssertEqual(prepReqsAfterA[1].targetOwners, [target])
        XCTAssertEqual(prepReqsAfterA[1].immediateKill, false)
        XCTAssertEqual(prepReqsAfterA[1].idempotencyKey, keyA)
        let killCountAfterProbeA = await mock.recordedCommands.filter { $0 == "kill_port" }.count
        XCTAssertEqual(killCountAfterProbeA, 1, "Recovered replay MUST NOT dispatch a second kill_port")

        // Case B: Replay probe hits ERR_TX_RECONCILE_REQUIRED -> keeps uncertainSubmission intact;
        // subsequent Re-Review receives .notFoundProceed -> clears uncertainSubmission & prepares fresh plan with NEW rotated key!
        coord.lastPortKillOutcome = nil
        coord.bannerNotice = nil
        let snapB = coord.devPortsSnapshot?.snapshotId ?? "snap-1"
        await mock.setNextPreparePlanId("plan-eof-B1")
        coord.preparePortKillModal(snapshotId: snapB, port: 3000, targetOwners: [target], immediateKill: false)
        for _ in 0..<40 {
            if coord.portKillModal?.plan.planId == "plan-eof-B1" { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        let keyB = try XCTUnwrap(coord.portKillModal?.idempotencyKey)

        await mock.setDropConnectionOnNextKill(true)
        coord.executePortKill()
        for _ in 0..<60 {
            if coord.portKillModal?.uncertainSubmission != nil && coord.portKillModal?.isSubmitting == false {
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        try expireOpenPlan()
        coord.dashboardViewModel?.portKillModal?.immediateKill = true
        try await waitConnected()

        // B.1: Probe itself fails with ERR_TX_RECONCILE_REQUIRED -> MUST preserve uncertainSubmission & keyB
        await mock.setNextPrepareError(code: "ERR_TX_RECONCILE_REQUIRED", message: "reconcile needed")
        coord.rePreparePortKillModalForImmediateKillChange()
        for _ in 0..<60 {
            if coord.portKillModal?.isPreparing == false && coord.portKillModal?.errorMessage != nil {
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertEqual(coord.portKillModal?.idempotencyKey, keyB)
        XCTAssertEqual(coord.portKillModal?.requiresReReview, true)
        XCTAssertEqual(
            coord.portKillModal?.uncertainSubmission,
            UncertainPortKillSubmission(
                idempotencyKey: keyB,
                port: 3000,
                targetOwners: [target],
                immediateKill: false
            )
        )

        // B.2: Next Re-Review probes with keyB & original immediateKill=false -> mock returns .notFoundProceed
        // -> clears uncertainSubmission and prepares fresh plan with NEW rotated key & desired immediateKill=true!
        await mock.setNextPreparePlanId("plan-fresh-B2")
        coord.reReviewPortKillModal()
        for _ in 0..<60 {
            if coord.portKillModal?.plan.planId == "plan-fresh-B2" && coord.portKillModal?.isPreparing == false {
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        let rotatedKeyB = try XCTUnwrap(coord.portKillModal?.idempotencyKey)
        XCTAssertNotEqual(rotatedKeyB, keyB)
        XCTAssertNil(coord.portKillModal?.uncertainSubmission)
        XCTAssertEqual(coord.portKillModal?.plan.immediateKill, true)
        XCTAssertEqual(coord.portKillModal?.requiresReReview, false)

        let prepReqsAfterB = await mock.recordedPrepareRequests
        // [0] open A, [1] probe A, [2] open B1, [3] probe B.1 (err), [4] probe B.2 (notFoundProceed), [5] fresh prepare B2
        XCTAssertEqual(prepReqsAfterB.count, 6)
        XCTAssertEqual(prepReqsAfterB[4].replayProbeOnly, true)
        XCTAssertEqual(prepReqsAfterB[4].idempotencyKey, keyB)
        XCTAssertEqual(prepReqsAfterB[4].immediateKill, false)
        XCTAssertEqual(prepReqsAfterB[5].replayProbeOnly, false)
        XCTAssertEqual(prepReqsAfterB[5].idempotencyKey, rotatedKeyB)
        XCTAssertEqual(prepReqsAfterB[5].immediateKill, true)

        // Case C: Replay probe returns .replayedError -> clears uncertainSubmission and displays recorded error
        await mock.setDropConnectionOnNextKill(true)
        coord.executePortKill()
        for _ in 0..<60 {
            if coord.portKillModal?.uncertainSubmission != nil && coord.portKillModal?.isSubmitting == false {
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        try expireOpenPlan()
        try await waitConnected()

        await mock.setNextReplayProbeResponsePayload(
            #"{"kind":"replayed_error","error":{"code":"ERR_PORT_OWNER_CHANGED","message":"owner drifted"}}"#
        )
        coord.reReviewPortKillModal()
        for _ in 0..<60 {
            if coord.portKillModal?.isPreparing == false && coord.portKillModal?.errorMessage != nil {
                break
            }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertNil(coord.portKillModal?.uncertainSubmission)
        XCTAssertEqual(coord.portKillModal?.requiresReReview, true)
        XCTAssertNotNil(coord.portKillModal?.errorMessage)
    }

    @MainActor
    func testWaitUntilPausedTimesOutWithExpectedGateName() async throws {
        let sockPath = "/tmp/mcppulse-v24-r2-wait-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let mock = V24MockServer(socketPath: sockPath, daemonMinor: 4, daemonVersion: "2.4.0")
        try mock.start()
        defer { mock.stop() }

        await mock.armPause(.kill)
        let startedAt = Date()
        do {
            try await mock.waitUntilPaused(.kill, timeoutSeconds: 0.15)
            XCTFail("Expected waitUntilPaused(.kill) to time out when no RPC arrives")
        } catch {
            let elapsed = Date().timeIntervalSince(startedAt)
            XCTAssertLessThan(elapsed, 2.0)
            let description = String(describing: error)
            XCTAssertTrue(
                description.contains("kill"),
                "Expected timeout error to name expected gate kind 'kill', got: \(description)"
            )
        }
    }

    // MARK: - 6. 100% EN/VI L10n Parity & Zero Vietnamese Leak in EN

    @MainActor
    func testV24L10nEnViParityAndAccessibilityLabels() {
        let en = L10n(.en)
        let vi = L10n(.vi)

        let v24ErrorCodes: [ErrorCode] = [
            .errInvalidArgument,
            .errIdempotencyConflict,
            .errPortSnapshotStale,
            .errPortOwnerChanged,
            .errPortMultiOwner,
            .errPortProtected,
            .errPortNotFound,
            .errPortPartialScan,
            .errPortRateLimited,
            .errPortBusyRetryable,
        ]
        for code in v24ErrorCodes {
            let enText = en.errorMessage(for: code, fallback: "detail")
            let viText = vi.errorMessage(for: code, fallback: "detail")
            XCTAssertFalse(enText.isEmpty)
            XCTAssertFalse(viText.isEmpty)
            XCTAssertNotEqual(enText, viText)
            XCTAssertFalse(containsVietnameseDiacritics(enText), "Vietnamese leaked into EN for \(code): \(enText)")
        }

        let ownerChrome = VerifiedPortOwnerDto(
            pid: 777,
            startAbstime: 999,
            exeBasename: "Google Chrome",
            bundleId: "com.google.Chrome",
            hostAppName: "Google Chrome",
            runtimeHint: .chrome,
            rssMb: 512,
            targetEndpoints: [PortEndpointDto(bindAddr: "127.0.0.1", family: .ipv4, exposure: .loopback)],
            protection: .protectedOverrideableByUi,
            protectionReasonCode: "browser_or_debug_port",
            protectionCompleteness: .collateralUnknown,
            supervisorTier: .normal,
            collateralPortsCount: 17,
            otherListeningPorts: [9222, 9223],
            otherListeningPortsTruncated: true,
            protectedCollateralPorts: [9222]
        )

        let outcomeSample = KillPortResponse(
            port: 3000,
            outcome: .newOwnerListening,
            verificationCompleteness: .sameUidPartial,
            partialReasons: [.scanTimeout],
            otherUidPidsSkipped: 100,
            respawnSuspected: true,
            targetRssMb: 120,
            persistenceWarning: "persist_warn",
            auditWarning: "audit_warn"
        )

        let enSamples: [String] = [
            en.tabTitle(.ports),
            en.menuDevPortsLink,
            en.menuDevPortsCachedCount(3),
            en.a11yMenuDevPortsLink(cachedCount: 3),
            en.portsRequiresDaemonV24Title,
            en.portsRequiresDaemonV24Body(daemonVersion: "2.3.0"),
            en.portsUpgradeHelperCTA,
            en.portsSearchPlaceholder,
            en.portsFilterDevDebug,
            en.portsFilterAllListening,
            en.portsRefreshButton,
            en.portsScopeCaption(otherUidSkipped: 280),
            en.portsPartialScanBanner(reasons: [.sameUidEperm, .fdCapExceeded, .listenerCapExceeded, .scanTimeout, .processExitedDuringScan]),
            en.portExposureBadge(.loopback),
            en.portExposureBadge(.allInterfaces),
            en.portExposureBadge(.specificInterface),
            en.portsOpenInBrowserButton,
            en.a11yOpenInBrowser(urlString: "http://127.0.0.1:3000", port: 3000),
            en.a11yStopPortOwner(exe: "node", pid: 10, port: 3000),
            en.a11yStopAllPortOwners(count: 2, port: 3000),
            en.portKillSheetTitle(port: 3000),
            en.portKillPlanExpiredBanner,
            en.portKillReReviewButton,
            en.portKillImmediateWarning,
            en.portKillHardBlockedBanner,
            en.portKillCollateralUnknownBanner,
            en.portKillSubsetWarningBanner(port: 3000),
            en.portKillCollateralHeader(totalCount: 17),
            en.portKillProtectedCollateralAlert([9222]),
            en.portKillTruncationNotice(shown: 16, total: 17),
            en.portKillConsequenceNotice(for: ownerChrome, warningCode: nil) ?? "",
            en.portKillConfirmButton(count: 2, port: 3000),
            en.a11yPortKillConfirmButton(count: 2, port: 3000),
            en.portKillOutcomeBannerText(outcomeSample),
        ]

        let viSamples: [String] = [
            vi.tabTitle(.ports),
            vi.menuDevPortsLink,
            vi.menuDevPortsCachedCount(3),
            vi.a11yMenuDevPortsLink(cachedCount: 3),
            vi.portsRequiresDaemonV24Title,
            vi.portsRequiresDaemonV24Body(daemonVersion: "2.3.0"),
            vi.portsUpgradeHelperCTA,
            vi.portsSearchPlaceholder,
            vi.portsFilterDevDebug,
            vi.portsFilterAllListening,
            vi.portsRefreshButton,
            vi.portsScopeCaption(otherUidSkipped: 280),
            vi.portsPartialScanBanner(reasons: [.sameUidEperm, .fdCapExceeded, .listenerCapExceeded, .scanTimeout, .processExitedDuringScan]),
            vi.portExposureBadge(.loopback),
            vi.portExposureBadge(.allInterfaces),
            vi.portExposureBadge(.specificInterface),
            vi.portsOpenInBrowserButton,
            vi.a11yOpenInBrowser(urlString: "http://127.0.0.1:3000", port: 3000),
            vi.a11yStopPortOwner(exe: "node", pid: 10, port: 3000),
            vi.a11yStopAllPortOwners(count: 2, port: 3000),
            vi.portKillSheetTitle(port: 3000),
            vi.portKillPlanExpiredBanner,
            vi.portKillReReviewButton,
            vi.portKillImmediateWarning,
            vi.portKillHardBlockedBanner,
            vi.portKillCollateralUnknownBanner,
            vi.portKillSubsetWarningBanner(port: 3000),
            vi.portKillCollateralHeader(totalCount: 17),
            vi.portKillProtectedCollateralAlert([9222]),
            vi.portKillTruncationNotice(shown: 16, total: 17),
            vi.portKillConsequenceNotice(for: ownerChrome, warningCode: nil) ?? "",
            vi.portKillConfirmButton(count: 2, port: 3000),
            vi.a11yPortKillConfirmButton(count: 2, port: 3000),
            vi.portKillOutcomeBannerText(outcomeSample),
        ]

        for sample in enSamples {
            XCTAssertFalse(sample.isEmpty)
            XCTAssertFalse(containsVietnameseDiacritics(sample), "Vietnamese leaked into EN sample: \(sample)")
        }
        for sample in viSamples {
            XCTAssertFalse(sample.isEmpty)
        }
        XCTAssertEqual(en.tabTitle(.ports), "Ports")
        XCTAssertEqual(vi.tabTitle(.ports), "Cổng Dev")
        XCTAssertEqual(en.portKillConfirmButton(count: 1, port: 3000), "Kill 1 process on :3000")
        XCTAssertEqual(en.portKillConfirmButton(count: 2, port: 3000), "Kill 2 processes on :3000")
    }

    private func containsVietnameseDiacritics(_ text: String) -> Bool {
        let vietnameseChars = CharacterSet(
            charactersIn: "àáảãạăằắẳẵặâầấẩẫậèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵđÀÁẢÃẠĂẰẮẲẴẶÂẦẤẨẪẬÈÉẺẼẸÊỀẾỂỄỆÌÍỈĨỊÒÓỎÕỌÔỒỐỔỖỘƠỜỚỞỠỢÙÚỦŨỤƯỪỨỬỮỰỲÝỶỸỴĐ"
        )
        return text.unicodeScalars.contains { vietnameseChars.contains($0) }
    }
}

// MARK: - V2.4 Mock Server

private enum V24MockGateKind: String, Hashable, Sendable {
    case listPorts
    case prepare
    case kill
}

private struct V24MockWaitTimeoutError: Error, LocalizedError, CustomStringConvertible, Sendable {
    let kind: V24MockGateKind
    let timeoutSeconds: Double

    var description: String {
        "Timed out after \(timeoutSeconds)s waiting for mock RPC gate '\(kind.rawValue)'"
    }

    var errorDescription: String? { description }
}

private struct V24RecordedPrepareRequest: Sendable, Equatable {
    let snapshotId: String?
    let port: UInt16
    let targetOwners: [PortOwnerRef]
    let immediateKill: Bool
    let dryRun: Bool
    let replayProbeOnly: Bool
    let expectRiskDigest: String?
    let idempotencyKey: String?
}

private actor V24MockState {
    struct Waiter {
        let token: UUID
        let continuation: CheckedContinuation<Void, Error>
    }

    struct Gate {
        var armed = false
        var isPaused = false
        var resumeContinuation: CheckedContinuation<Void, Never>?
        var waiter: Waiter?
    }

    var commands: [String] = []
    var killKeys: [String] = []
    var prepareRequests: [V24RecordedPrepareRequest] = []
    var failNextKillWithBusy = false
    var dropConnectionOnNextKill = false
    var killSuccessOutcomeFreed = false
    var nextPreparePlanId: String?
    var nextPrepareError: (code: String, message: String)?
    var nextReplayProbeResponsePayload: String?
    var nextListDevPortsOverride: (snapshotId: String, groupCount: Int)?
    var snapCounter = 0
    private var gates: [V24MockGateKind: Gate] = [:]

    func recordCommand(_ name: String) {
        commands.append(name)
    }

    func recordKillKey(_ key: String) {
        killKeys.append(key)
    }

    func recordPrepareRequest(_ req: V24RecordedPrepareRequest) {
        prepareRequests.append(req)
    }

    func setFailNextKillWithBusy(_ value: Bool) {
        failNextKillWithBusy = value
    }

    func setDropConnectionOnNextKill(_ value: Bool) {
        dropConnectionOnNextKill = value
    }

    func setKillSuccessOutcomeFreed(_ value: Bool) {
        killSuccessOutcomeFreed = value
    }

    func setNextPreparePlanId(_ value: String?) {
        nextPreparePlanId = value
    }

    func setNextPrepareError(code: String, message: String) {
        nextPrepareError = (code, message)
    }

    func setNextReplayProbeResponsePayload(_ value: String?) {
        nextReplayProbeResponsePayload = value
    }

    func setNextListDevPortsOverride(snapshotId: String, groupCount: Int) {
        nextListDevPortsOverride = (snapshotId, groupCount)
    }

    func consumeNextPreparePlanId() -> String {
        let val = nextPreparePlanId ?? "plan-live-1"
        nextPreparePlanId = nil
        return val
    }

    func consumeNextPrepareError() -> (code: String, message: String)? {
        let err = nextPrepareError
        nextPrepareError = nil
        return err
    }

    func consumeNextReplayProbeResponsePayload() -> String? {
        let val = nextReplayProbeResponsePayload
        nextReplayProbeResponsePayload = nil
        return val
    }

    func consumeNextListDevPortsOverride() -> (snapshotId: String, groupCount: Int)? {
        let val = nextListDevPortsOverride
        nextListDevPortsOverride = nil
        return val
    }

    func consumeBusyFail() -> Bool {
        let cur = failNextKillWithBusy
        failNextKillWithBusy = false
        return cur
    }

    func consumeDropConnectionOnNextKill() -> Bool {
        let cur = dropConnectionOnNextKill
        dropConnectionOnNextKill = false
        return cur
    }

    func nextSnapId() -> String {
        snapCounter += 1
        return "snap-\(snapCounter)"
    }

    func armPause(_ kind: V24MockGateKind) {
        var gate = gates[kind] ?? Gate()
        gate.armed = true
        gate.isPaused = false
        gates[kind] = gate
    }

    func pauseIfArmed(_ kind: V24MockGateKind) async {
        guard var gate = gates[kind], gate.armed else { return }
        gate.armed = false
        gate.isPaused = true
        let waiter = gate.waiter
        gate.waiter = nil
        gates[kind] = gate
        waiter?.continuation.resume()
        await withCheckedContinuation { continuation in
            var current = gates[kind] ?? Gate()
            current.resumeContinuation = continuation
            gates[kind] = current
        }
    }

    func waitUntilPaused(_ kind: V24MockGateKind, timeoutSeconds: Double = 5.0) async throws {
        if gates[kind]?.isPaused == true { return }
        guard timeoutSeconds > 0 else {
            throw V24MockWaitTimeoutError(kind: kind, timeoutSeconds: timeoutSeconds)
        }
        let token = UUID()
        let clampedSeconds = min(timeoutSeconds, 3600.0)
        let timeoutNs = UInt64(clampedSeconds * 1_000_000_000)
        let timeoutTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: timeoutNs)
            guard !Task.isCancelled else { return }
            await self?.expireWaiter(kind: kind, token: token, timeoutSeconds: timeoutSeconds)
        }
        defer { timeoutTask.cancel() }
        try await withCheckedThrowingContinuation { continuation in
            if gates[kind]?.isPaused == true {
                continuation.resume()
                return
            }
            var gate = gates[kind] ?? Gate()
            if let previous = gate.waiter {
                previous.continuation.resume(throwing: CancellationError())
            }
            gate.waiter = Waiter(token: token, continuation: continuation)
            gates[kind] = gate
        }
    }

    private func expireWaiter(kind: V24MockGateKind, token: UUID, timeoutSeconds: Double) {
        guard var gate = gates[kind], let waiter = gate.waiter, waiter.token == token else {
            return
        }
        gate.waiter = nil
        gates[kind] = gate
        waiter.continuation.resume(
            throwing: V24MockWaitTimeoutError(kind: kind, timeoutSeconds: timeoutSeconds)
        )
    }

    func resume(_ kind: V24MockGateKind) {
        guard var gate = gates[kind] else { return }
        gate.isPaused = false
        let cont = gate.resumeContinuation
        gate.resumeContinuation = nil
        gates[kind] = gate
        cont?.resume()
    }

    func resumeAll() {
        for kind in Array(gates.keys) {
            guard var gate = gates[kind] else { continue }
            gate.armed = false
            gate.isPaused = false
            let resumeCont = gate.resumeContinuation
            let waiter = gate.waiter
            gate.resumeContinuation = nil
            gate.waiter = nil
            gates[kind] = gate
            resumeCont?.resume()
            waiter?.continuation.resume(throwing: CancellationError())
        }
    }
}

private final class V24MockServer: @unchecked Sendable {
    let socketPath: String
    let daemonMinor: Int
    let daemonVersion: String
    private var listenFd: Int32 = -1
    private var acceptTask: Task<Void, Never>?
    private let state = V24MockState()

    var recordedCommands: [String] {
        get async { await state.commands }
    }

    var recordedKillIdempotencyKeys: [String] {
        get async { await state.killKeys }
    }

    var recordedPrepareRequests: [V24RecordedPrepareRequest] {
        get async { await state.prepareRequests }
    }

    func setFailNextKillWithBusy(_ value: Bool) async {
        await state.setFailNextKillWithBusy(value)
    }

    func setDropConnectionOnNextKill(_ value: Bool) async {
        await state.setDropConnectionOnNextKill(value)
    }

    func setKillSuccessOutcomeFreed(_ value: Bool) async {
        await state.setKillSuccessOutcomeFreed(value)
    }

    func setNextPreparePlanId(_ value: String?) async {
        await state.setNextPreparePlanId(value)
    }

    func setNextPrepareError(code: String, message: String) async {
        await state.setNextPrepareError(code: code, message: message)
    }

    func setNextReplayProbeResponsePayload(_ value: String?) async {
        await state.setNextReplayProbeResponsePayload(value)
    }

    func setNextListDevPortsOverride(snapshotId: String, groupCount: Int) async {
        await state.setNextListDevPortsOverride(snapshotId: snapshotId, groupCount: groupCount)
    }

    func armPause(_ kind: V24MockGateKind) async {
        await state.armPause(kind)
    }

    func waitUntilPaused(_ kind: V24MockGateKind, timeoutSeconds: Double = 5.0) async throws {
        try await state.waitUntilPaused(kind, timeoutSeconds: timeoutSeconds)
    }

    func resume(_ kind: V24MockGateKind) async {
        await state.resume(kind)
    }

    init(socketPath: String, daemonMinor: Int, daemonVersion: String) {
        self.socketPath = socketPath
        self.daemonMinor = daemonMinor
        self.daemonVersion = daemonVersion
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

        let minor = self.daemonMinor
        let version = self.daemonVersion
        let box = self.state

        self.acceptTask = Task.detached {
            for _ in 0..<32 {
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
                        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
                        let respJson: String

                        switch req.command {
                        case .handshake:
                            await box.recordCommand("handshake")
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"daemon_major":2,"daemon_minor":\#(minor),"daemon_version":"\#(version)","capabilities":[]}}}"#
                        case .getSnapshot:
                            await box.recordCommand("get_snapshot")
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"seq":1,"timestamp_unix_ms":\(nowMs),"system_memory":{"total_bytes":17179869184,"used_bytes":8589934592,"wired_bytes":0,"compressed_bytes":0,"active_bytes":0,"inactive_bytes":0,"free_bytes":8589934592,"swap_total_bytes":0,"swap_used_bytes":0,"pressure":"normal"},"mcps":[],"apps":[],"profiles":[],"auto_reap_settings":{"auto_clean_orphans":false,"auto_idle_enabled":false,"idle_minutes":15,"protected_apps":[]},"daemon_pid":42,"daemon_self_mb":10,"foreground_state_unknown":false,"daemon_version":"\(version)"}}}
                            """
                        case .getAudit:
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":[]}}"#
                        case .listDevPorts:
                            await box.recordCommand("list_dev_ports")
                            await box.pauseIfArmed(.listPorts)
                            let override = await box.consumeNextListDevPortsOverride()
                            let snapId = if let override { override.snapshotId } else { await box.nextSnapId() }
                            let groupCount = override?.groupCount ?? 1
                            let groupsJson = (0..<groupCount).map { idx in
                                """
                                {"port":\(3000 + idx),"sockets":[{"bind_addr":"127.0.0.1","family":"ipv4","exposure":"loopback","owners":[{"pid":\(4242 + idx),"start_abstime":\(777 + idx),"ppid":1,"exe_basename":"node","rss_mb":64,"uptime_secs":30,"runtime_hint":"node","protection":"unprotected","protection_completeness":"complete","supervisor_tier":"normal","collateral_ports_count":0,"other_listening_ports":[],"other_listening_ports_truncated":false}]}],"total_rss_mb":64,"any_lan_exposed":false,"is_known_dev_port_hint":true}
                                """
                            }.joined(separator: ",")
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"snapshot_id":"\(snapId)","scanned_at_unix_ms":\(nowMs),"expires_at_unix_ms":\(nowMs + 60_000),"verification_scope":"same_uid_processes","verification_completeness":"same_uid_complete","partial_reasons":[],"other_uid_pids_skipped":120,"groups":[\(groupsJson)]}}}
                            """
                        case .prepareKillPort(let snapshotId, let port, let targetOwners, let immediateKill, let dryRun, let replayProbeOnly, let expectRiskDigest):
                            await box.recordCommand("prepare_kill_port")
                            await box.recordPrepareRequest(
                                V24RecordedPrepareRequest(
                                    snapshotId: snapshotId,
                                    port: port,
                                    targetOwners: targetOwners,
                                    immediateKill: immediateKill,
                                    dryRun: dryRun,
                                    replayProbeOnly: replayProbeOnly,
                                    expectRiskDigest: expectRiskDigest,
                                    idempotencyKey: req.idempotencyKey
                                )
                            )
                            await box.pauseIfArmed(.prepare)
                            if let prepErr = await box.consumeNextPrepareError() {
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"error":{"code":"\#(prepErr.code)","message":"\#(prepErr.message)"}}}"#
                            } else if replayProbeOnly {
                                if let customPayload = await box.consumeNextReplayProbeResponsePayload() {
                                    respJson = #"{"request_id":"\#(reqId)","replayed":true,"payload":{"ok":\#(customPayload)}}"#
                                } else {
                                    respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"kind":"not_found_proceed"}}}"#
                                }
                            } else {
                                let planId = await box.consumeNextPreparePlanId()
                                let owners = targetOwners.isEmpty ? [PortOwnerRef(pid: 4242, startAbstime: 777)] : targetOwners
                                let ownersJson = owners.map { owner in
                                    """
                                    {"pid":\(owner.pid),"start_abstime":\(owner.startAbstime),"exe_basename":"node","runtime_hint":"node","rss_mb":64,"target_endpoints":[{"bind_addr":"127.0.0.1","family":"ipv4","exposure":"loopback"}],"protection":"unprotected","protection_completeness":"complete","supervisor_tier":"normal","collateral_ports_count":0,"other_listening_ports":[],"other_listening_ports_truncated":false,"protected_collateral_ports":[]}
                                    """
                                }.joined(separator: ",")
                                respJson = """
                                {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"kind":"prepared","plan":{"plan_id":"\(planId)","port":\(port),"immediate_kill":\(immediateKill),"verified_owners":[\(ownersJson)],"aggregate_protection":"unprotected","protection_completeness":"complete","subset_leaves_remaining_owners":false,"risk_digest":"0123456789abcdef","target_rss_mb":64,"expires_at_unix_ms":\(nowMs + 30_000)}}}}
                                """
                            }
                        case .killPort:
                            await box.recordCommand("kill_port")
                            if let key = req.idempotencyKey {
                                await box.recordKillKey(key)
                            }
                            await box.pauseIfArmed(.kill)
                            if await box.consumeDropConnectionOnNextKill() {
                                return
                            }
                            if await box.consumeBusyFail() {
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"error":{"code":"ERR_PORT_BUSY_RETRYABLE","message":"worker busy"}}}"#
                            } else if await box.killSuccessOutcomeFreed {
                                respJson = """
                                {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"port":3000,"outcome":"freed_observed","verification_scope":"same_uid_processes","verification_completeness":"same_uid_complete","partial_reasons":[],"other_uid_pids_skipped":120,"respawn_suspected":false,"per_owner_results":[{"pid":4242,"start_abstime":777,"exe_basename":"node","result":"signaled_term"}],"target_rss_mb":64,"remaining_sockets":[]}}}
                                """
                            } else {
                                respJson = """
                                {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"port":3000,"outcome":"new_owner_listening","verification_scope":"same_uid_processes","verification_completeness":"same_uid_complete","partial_reasons":[],"other_uid_pids_skipped":120,"respawn_suspected":true,"per_owner_results":[{"pid":4242,"start_abstime":777,"exe_basename":"node","result":"signaled_term"}],"target_rss_mb":64,"remaining_sockets":[],"persistence_warning":"idempotency_commit_failed_reconcile_required"}}}
                                """
                            }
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
        let box = state
        Task { await box.resumeAll() }
        if listenFd >= 0 {
            Darwin.close(listenFd)
            listenFd = -1
        }
    }
}
