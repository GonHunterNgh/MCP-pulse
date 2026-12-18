import Darwin
import Foundation
import XCTest
@testable import MCPPulse

final class V2_2Tests: XCTestCase {

    // MARK: - 1. v2.2 Command JSON Encoding Parity (crates/ipc/src/protocol.rs)

    func testV22CommandsJsonEncodingMatchesRustSerdeSnakeCaseTagVerbatim() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        let commands: [(Command, String, Bool)] = [
            (.saveCurrentProfile(name: "coding", description: "Minimal coding", overwrite: false), "save_current_profile", true),
            (.deleteProfile(name: "coding"), "delete_profile", true),
            (.wrapAllSafe(dryRun: true, targets: nil), "wrap_all_safe", false),
            (.wrapAllSafe(dryRun: false, targets: [["cursor", "context7"]]), "wrap_all_safe", true),
            (
                .syncServerToClients(
                    sourceClient: "antigravity",
                    sourceServer: "context7",
                    targetClients: ["cursor", "windsurf"],
                    conflictPolicy: "skip",
                    allowStatefulSync: false,
                    dryRun: true
                ),
                "sync_server_to_clients",
                false
            ),
            (
                .syncServerToClients(
                    sourceClient: "antigravity",
                    sourceServer: "playwright",
                    targetClients: ["cursor"],
                    conflictPolicy: "alias",
                    allowStatefulSync: true,
                    dryRun: false
                ),
                "sync_server_to_clients",
                true
            ),
            (
                .unsyncServer(
                    sourceServerId: "antigravity__context7",
                    targetClient: "cursor",
                    targetServerName: "context7-shared",
                    dryRun: false
                ),
                "unsync_server",
                true
            ),
            (.unsyncServer(sourceServerId: "s", targetClient: "cursor", targetServerName: "x", dryRun: true), "unsync_server", false),
            (.breakServerLock(serverId: "antigravity__playwright"), "break_server_lock", true),
            (.unwrapMcp(client: "cursor", server: "context7", dryRun: false, cascadeLinks: true), "unwrap_mcp", true),
            (.unwrapMcp(client: "cursor", server: "context7", dryRun: true, cascadeLinks: false), "unwrap_mcp", false),
        ]

        for (command, expectedType, expectedMutation) in commands {
            XCTAssertEqual(command.isMutation, expectedMutation, "isMutation mismatch for \(expectedType)")
            let data = try encoder.encode(command)
            let obj = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
            XCTAssertEqual(obj["type"] as? String, expectedType)
            XCTAssertEqual(try decoder.decode(Command.self, from: data), command)
        }

        // Verify exact snake_case field names per variant
        let saveJson = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(Command.saveCurrentProfile(name: "dev", description: "My setup", overwrite: true))
            ) as? [String: Any]
        )
        XCTAssertEqual(saveJson["type"] as? String, "save_current_profile")
        XCTAssertEqual(saveJson["name"] as? String, "dev")
        XCTAssertEqual(saveJson["description"] as? String, "My setup")
        XCTAssertEqual(saveJson["overwrite"] as? Bool, true)

        let wrapSafeJson = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(Command.wrapAllSafe(dryRun: false, targets: [["cursor", "context7"], ["codex", "git"]]))
            ) as? [String: Any]
        )
        XCTAssertEqual(wrapSafeJson["type"] as? String, "wrap_all_safe")
        XCTAssertEqual(wrapSafeJson["dry_run"] as? Bool, false)
        XCTAssertEqual(wrapSafeJson["targets"] as? [[String]], [["cursor", "context7"], ["codex", "git"]])

        let wrapSafeNilTargets = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(Command.wrapAllSafe(dryRun: true, targets: nil))
            ) as? [String: Any]
        )
        XCTAssertNil(wrapSafeNilTargets["targets"])
        XCTAssertEqual(wrapSafeNilTargets["dry_run"] as? Bool, true)

        let syncJson = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(
                    Command.syncServerToClients(
                        sourceClient: "antigravity",
                        sourceServer: "playwright",
                        targetClients: ["cursor", "claude_code"],
                        conflictPolicy: "alias",
                        allowStatefulSync: true,
                        dryRun: false
                    )
                )
            ) as? [String: Any]
        )
        XCTAssertEqual(syncJson["type"] as? String, "sync_server_to_clients")
        XCTAssertEqual(syncJson["source_client"] as? String, "antigravity")
        XCTAssertEqual(syncJson["source_server"] as? String, "playwright")
        XCTAssertEqual(syncJson["target_clients"] as? [String], ["cursor", "claude_code"])
        XCTAssertEqual(syncJson["conflict_policy"] as? String, "alias")
        XCTAssertEqual(syncJson["allow_stateful_sync"] as? Bool, true)
        XCTAssertEqual(syncJson["dry_run"] as? Bool, false)

        let unsyncJson = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(
                    Command.unsyncServer(
                        sourceServerId: "antigravity__context7",
                        targetClient: "opencode_jsonc",
                        targetServerName: "context7-shared",
                        dryRun: false
                    )
                )
            ) as? [String: Any]
        )
        XCTAssertEqual(unsyncJson["type"] as? String, "unsync_server")
        XCTAssertEqual(unsyncJson["source_server_id"] as? String, "antigravity__context7")
        XCTAssertEqual(unsyncJson["target_client"] as? String, "opencode_jsonc")
        XCTAssertEqual(unsyncJson["target_server_name"] as? String, "context7-shared")
        XCTAssertEqual(unsyncJson["dry_run"] as? Bool, false)

        let breakJson = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(Command.breakServerLock(serverId: "antigravity__playwright"))
            ) as? [String: Any]
        )
        XCTAssertEqual(breakJson["type"] as? String, "break_server_lock")
        XCTAssertEqual(breakJson["server_id"] as? String, "antigravity__playwright")

        let unwrapJson = try XCTUnwrap(
            try JSONSerialization.jsonObject(
                with: encoder.encode(Command.unwrapMcp(client: "antigravity", server: "context7", dryRun: false, cascadeLinks: true))
            ) as? [String: Any]
        )
        XCTAssertEqual(unwrapJson["type"] as? String, "unwrap_mcp")
        XCTAssertEqual(unwrapJson["cascade_links"] as? Bool, true)

        // Rust JSON omitting defaults must decode cleanly too.
        let rustDefaultsSync = Data(
            #"{"type":"sync_server_to_clients","source_client":"cursor","source_server":"git","target_clients":["windsurf"]}"#.utf8
        )
        XCTAssertEqual(
            try decoder.decode(Command.self, from: rustDefaultsSync),
            .syncServerToClients(
                sourceClient: "cursor",
                sourceServer: "git",
                targetClients: ["windsurf"],
                conflictPolicy: "skip",
                allowStatefulSync: false,
                dryRun: false
            )
        )
    }

    // MARK: - 2. v2.2 DTO Decoding & v2.1 Backwards Compatibility

    func testV22DtosDecodeFromRustJsonAndMaintainV21BackwardsCompatibility() throws {
        let decoder = JSONDecoder()

        // ERR_TX_TIMEOUT & ApiError.conflict
        let timeoutCode = try decoder.decode(ErrorCode.self, from: Data(#""ERR_TX_TIMEOUT""#.utf8))
        XCTAssertEqual(timeoutCode, .errTxTimeout)
        XCTAssertEqual(timeoutCode.rawValue, "ERR_TX_TIMEOUT")

        let apiErrJson = Data(
            """
            {
              "code": "ERR_CONFIG_CONFLICT",
              "message": "Server name already exists in cursor",
              "conflict": {
                "target_client": "cursor",
                "target_server_name": "context7",
                "existing_kind": "user_server"
              }
            }
            """.utf8
        )
        let apiErr = try decoder.decode(ApiError.self, from: apiErrJson)
        XCTAssertEqual(apiErr.code, .errConfigConflict)
        XCTAssertEqual(apiErr.conflict?.targetClient, "cursor")
        XCTAssertEqual(apiErr.conflict?.targetServerName, "context7")
        XCTAssertEqual(apiErr.conflict?.existingKind, "user_server")
        XCTAssertNil(apiErr.conflict?.existingSourceId)

        // Backwards-compatible ApiError without conflict
        let legacyErrJson = Data(#"{"code":"ERR_NOT_FOUND","message":"missing"}"#.utf8)
        let legacyErr = try decoder.decode(ApiError.self, from: legacyErrJson)
        XCTAssertEqual(legacyErr.code, .errNotFound)
        XCTAssertNil(legacyErr.conflict)

        // ApplyProfileResult with Rust Vec<(String, String)> skipped_missing
        let applyJson = Data(
            """
            {
              "profile": "coding",
              "applied_count": 4,
              "dry_run": false,
              "skipped_missing": [["cursor", "removed-mcp"], ["windsurf", "old-tool"]],
              "warnings": ["Hermes skipped for wrap"]
            }
            """.utf8
        )
        let applyRes = try decoder.decode(ApplyProfileResult.self, from: applyJson)
        XCTAssertEqual(applyRes.profile, "coding")
        XCTAssertEqual(applyRes.appliedCount, 4)
        XCTAssertFalse(applyRes.dryRun)
        XCTAssertEqual(applyRes.skippedMissing, [["cursor", "removed-mcp"], ["windsurf", "old-tool"]])
        XCTAssertEqual(applyRes.warnings, ["Hermes skipped for wrap"])

        // WrapAllSafeResult
        let wrapSafeJson = Data(
            """
            {
              "dry_run": false,
              "wrapped": [["cursor", "context7"]],
              "skipped": [["antigravity", "filesystem"]],
              "failed": [
                {
                  "client": "codex",
                  "server_name": "git",
                  "error": "ERR_CONFIG_PARSE: syntax error"
                }
              ],
              "candidates": [
                {
                  "client": "cursor",
                  "server_name": "context7",
                  "safety_class": "stateless",
                  "has_env": true
                }
              ],
              "excluded": [
                {
                  "client": "hermes",
                  "server_name": "browser",
                  "safety_class": "browser",
                  "has_env": false,
                  "excluded_reason": "NO_WRAP_V2"
                }
              ]
            }
            """.utf8
        )
        let wrapSafe = try decoder.decode(WrapAllSafeResult.self, from: wrapSafeJson)
        XCTAssertEqual(wrapSafe.wrapped, [["cursor", "context7"]])
        XCTAssertEqual(wrapSafe.skipped, [["antigravity", "filesystem"]])
        XCTAssertEqual(wrapSafe.failed.count, 1)
        XCTAssertEqual(wrapSafe.failed[0].client, "codex")
        XCTAssertEqual(wrapSafe.failed[0].serverName, "git")
        XCTAssertEqual(wrapSafe.candidates.first?.hasEnv, true)
        XCTAssertEqual(wrapSafe.excluded.first?.excludedReason, "NO_WRAP_V2")

        // SyncServerResult
        let syncResJson = Data(
            """
            {
              "dry_run": false,
              "source_server_id": "antigravity__context7",
              "safety_class": "stateless",
              "synced": [
                {
                  "link_id": "lnk-1",
                  "source_server_id": "antigravity__context7",
                  "target_client": "cursor",
                  "target_server_name": "context7-shared",
                  "created_at": 1700000000
                }
              ],
              "skipped_conflicts": [
                {
                  "target_client": "windsurf",
                  "target_server_name": "context7",
                  "existing_kind": "other_pulse_link",
                  "existing_source_id": "codex__context7"
                }
              ],
              "warnings": ["Sibling opencode.json also defines context7"]
            }
            """.utf8
        )
        let syncRes = try decoder.decode(SyncServerResult.self, from: syncResJson)
        XCTAssertEqual(syncRes.sourceServerId, "antigravity__context7")
        XCTAssertEqual(syncRes.synced.first?.id, "lnk-1")
        XCTAssertEqual(syncRes.synced.first?.targetServerName, "context7-shared")
        XCTAssertEqual(syncRes.skippedConflicts.first?.existingKind, "other_pulse_link")
        XCTAssertEqual(syncRes.skippedConflicts.first?.existingSourceId, "codex__context7")
        XCTAssertEqual(syncRes.warnings, ["Sibling opencode.json also defines context7"])

        // Extended FullSnapshotDto v2.2 fields + v2.1 omitting new fields
        let v22SnapJson = Data(
            """
            {
              "seq": 99,
              "timestamp_unix_ms": 1700000009000,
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
                  "name": "playwright",
                  "client": "antigravity",
                  "description_vi": "Trình duyệt",
                  "description_en": "Browser automation",
                  "status": "ACTIVE",
                  "configured_enabled": true,
                  "project_scoped": false,
                  "self_phys_footprint_mb": 180,
                  "tree_upper_bound_mb": 220,
                  "protected": false,
                  "can_toggle": true,
                  "can_kill": false,
                  "proxy_state": "ACTIVE",
                  "can_wrap": true,
                  "server_id": "antigravity__playwright",
                  "env_refs": ["BROWSER_PROFILE_DIR"],
                  "safety_class": "browser",
                  "synced_links": [
                    {
                      "link_id": "lnk-pw",
                      "source_server_id": "antigravity__playwright",
                      "target_client": "cursor",
                      "target_server_name": "playwright",
                      "created_at": 1700000100
                    }
                  ],
                  "lock_owner": {
                    "owner_host_label": "Cursor",
                    "owner_stub_pid": 4321,
                    "acquired_at_unix_ms": 1700000101000,
                    "last_activity_unix_ms": 1700000102000,
                    "in_flight_calls": 2
                  },
                  "pending_first_launch": true
                },
                {
                  "name": "legacy-v21",
                  "client": "codex",
                  "status": "STOPPED",
                  "configured_enabled": true,
                  "project_scoped": false,
                  "self_phys_footprint_mb": 0,
                  "tree_upper_bound_mb": 0,
                  "protected": false,
                  "can_toggle": true,
                  "can_kill": false
                }
              ],
              "apps": [],
              "profiles": [
                {
                  "name": "memory_saver",
                  "display_name_vi": "Tiết kiệm RAM",
                  "description_vi": "Tắt MCP nặng",
                  "display_name_en": "Memory Saver",
                  "description_en": "Disable heavy browser MCPs",
                  "builtin": true,
                  "active": false
                },
                {
                  "name": "work-snapshot",
                  "display_name_vi": "work-snapshot",
                  "description_vi": "Snapshot",
                  "display_name_en": "work-snapshot",
                  "description_en": "Snapshot",
                  "builtin": false,
                  "active": true,
                  "created_at_unix": 1700000500,
                  "entry_count": 6,
                  "is_user_snapshot": true
                }
              ],
              "auto_reap_settings": {
                "auto_clean_orphans": false,
                "auto_idle_enabled": false,
                "idle_minutes": 15,
                "protected_apps": []
              },
              "shared_pool": [
                {
                  "server_id": "antigravity__playwright",
                  "server_name": "playwright",
                  "share_mode": "SHARED_GLOBAL",
                  "state": "ACTIVE",
                  "safety_class": "browser",
                  "lock_owner": {
                    "owner_host_label": "Cursor",
                    "owner_stub_pid": 4321,
                    "acquired_at_unix_ms": 1700000101000,
                    "last_activity_unix_ms": 1700000102000
                  }
                }
              ],
              "daemon_pid": 99,
              "daemon_self_mb": 12,
              "foreground_state_unknown": false
            }
            """.utf8
        )

        let snap = try decoder.decode(FullSnapshotDto.self, from: v22SnapJson)
        XCTAssertEqual(snap.mcps[0].envRefs, ["BROWSER_PROFILE_DIR"])
        XCTAssertEqual(snap.mcps[0].safetyClass, "browser")
        XCTAssertEqual(snap.mcps[0].syncedLinks.count, 1)
        XCTAssertEqual(snap.mcps[0].lockOwner?.ownerHostLabel, "Cursor")
        XCTAssertEqual(snap.mcps[0].lockOwner?.ownerStubPid, 4321)
        XCTAssertEqual(snap.mcps[0].lockOwner?.inFlightCalls, 2)
        XCTAssertTrue(snap.mcps[0].pendingFirstLaunch)

        // v2.1 entry omitting all v2.2 fields
        XCTAssertEqual(snap.mcps[1].envRefs, [])
        XCTAssertEqual(snap.mcps[1].safetyClass, "")
        XCTAssertEqual(snap.mcps[1].syncedLinks, [])
        XCTAssertNil(snap.mcps[1].lockOwner)
        XCTAssertFalse(snap.mcps[1].pendingFirstLaunch)

        // SharedPoolEntryDto lock_owner defaults in_flight_calls to 0
        XCTAssertEqual(snap.sharedPool[0].safetyClass, "browser")
        XCTAssertEqual(snap.sharedPool[0].lockOwner?.ownerStubPid, 4321)
        XCTAssertEqual(snap.sharedPool[0].lockOwner?.inFlightCalls, 0)

        // ProfileDto v2.1 defaults vs v2.2 user snapshot
        XCTAssertNil(snap.profiles[0].createdAtUnix)
        XCTAssertEqual(snap.profiles[0].entryCount, 0)
        XCTAssertFalse(snap.profiles[0].isUserSnapshot)
        XCTAssertEqual(snap.profiles[1].createdAtUnix, 1700000500)
        XCTAssertEqual(snap.profiles[1].entryCount, 6)
        XCTAssertTrue(snap.profiles[1].isUserSnapshot)
    }

    // MARK: - 3. Tab 1 Status & Client Filter Logic

    func testTab1StatusAndClientFilterStateDefaultsAndAccuracy() {
        let runningDirect = makeMcp(name: "fs", client: "cursor", status: .active, proxyState: .direct, canWrap: true)
        let sleepingWrapped = makeMcp(name: "ctx", client: "antigravity", status: .stopped, proxyState: .sleeping, canWrap: true)
        let activeWrapped = makeMcp(name: "pw", client: "opencode_jsonc", status: .stopped, proxyState: .active, canWrap: true)
        let stoppedDirect = makeMcp(name: "old", client: "codex", status: .stopped, proxyState: .direct, canWrap: true)

        // Default to .running when running count > 0, else .all
        XCTAssertEqual(McpFilterState.defaultStatusFilter(for: [runningDirect, sleepingWrapped]), .running)
        XCTAssertEqual(McpFilterState.defaultStatusFilter(for: [activeWrapped, stoppedDirect]), .running)
        XCTAssertEqual(McpFilterState.defaultStatusFilter(for: [sleepingWrapped, stoppedDirect]), .all)
        XCTAssertEqual(McpFilterState.defaultStatusFilter(for: []), .all)

        let all = [runningDirect, sleepingWrapped, activeWrapped, stoppedDirect]
        XCTAssertEqual(McpFilterState.count(for: .running, in: all), 2)
        XCTAssertEqual(McpFilterState.count(for: .startOnDemand, in: all), 2)
        XCTAssertEqual(McpFilterState.count(for: .direct, in: all), 2)
        XCTAssertEqual(McpFilterState.count(for: .all, in: all), 4)

        // Dynamic client pills only include clients present in snapshot
        XCTAssertEqual(
            McpFilterState.availableClients(in: all),
            ["antigravity", "codex", "cursor", "opencode_jsonc"]
        )

        // Filtering accuracy across status + client + search
        var state = McpFilterState(statusFilter: .startOnDemand, clientFilter: "antigravity", searchText: "")
        XCTAssertEqual(state.filterMcps(all).map(\.name), ["ctx"])

        state = McpFilterState(statusFilter: .direct, clientFilter: nil, searchText: "codex")
        XCTAssertEqual(state.filterMcps(all).map(\.name), ["old"])

        // Stale client filter falls back to All Apps safely
        state = McpFilterState(statusFilter: .all, clientFilter: "windsurf", searchText: "")
        XCTAssertNil(state.effectiveClientFilter(in: all))
        XCTAssertEqual(state.filterMcps(all).count, 4)
    }

    // MARK: - 4. Aggregate Restart Banner Mode & Dynamic Shrinking (3 -> 2 -> 1 -> hidden)

    func testAggregateRestartBannerShrinksDynamically3To2To1ToHidden() {
        let cursor = PendingClientRestartDto(client: "cursor", clientDisplayName: "Cursor", serverCount: 2, hostWasRunning: true, hostStillRunning: true, bannerDismissed: false)
        let windsurf = PendingClientRestartDto(client: "windsurf", clientDisplayName: "Windsurf", serverCount: 1, hostWasRunning: true, hostStillRunning: true, bannerDismissed: false)
        let codex = PendingClientRestartDto(client: "codex", clientDisplayName: "Codex", serverCount: 1, hostWasRunning: true, hostStillRunning: true, bannerDismissed: false)

        // 3 pending -> aggregate(3)
        let s3 = RestartBannerSummary(pendingRestarts: [cursor, windsurf, codex])
        XCTAssertEqual(s3.mode, .aggregate(count: 3, items: [cursor, windsurf, codex]))

        // 1 restarted / dismissed -> aggregate(2)
        let cursorDismissed = PendingClientRestartDto(client: "cursor", clientDisplayName: "Cursor", serverCount: 2, hostWasRunning: true, hostStillRunning: false, bannerDismissed: true)
        let s2 = RestartBannerSummary(pendingRestarts: [cursorDismissed, windsurf, codex])
        XCTAssertEqual(s2.mode, .aggregate(count: 2, items: [windsurf, codex]))

        // 2nd restarted -> single(1)
        let s1 = RestartBannerSummary(pendingRestarts: [cursorDismissed, codex])
        XCTAssertEqual(s1.mode, .single(codex))

        // All dismissed / restarted -> hidden
        let codexDismissed = PendingClientRestartDto(client: "codex", clientDisplayName: "Codex", serverCount: 1, hostWasRunning: true, hostStillRunning: false, bannerDismissed: true)
        let s0 = RestartBannerSummary(pendingRestarts: [cursorDismissed, codexDismissed])
        XCTAssertEqual(s0.mode, .hidden)
    }

    // MARK: - 5. WrapAllSafe Partial Failure State & Retry Targets

    @MainActor
    func testWrapAllSafePartialFailureExtractsRetryTargetsAndNeverClaimsSuccess() async throws {
        let partial = WrapAllSafeResult(
            dryRun: false,
            wrapped: [["cursor", "context7"]],
            skipped: [["antigravity", "fs"]],
            failed: [
                WrapAllSafeFailureDto(client: "codex", serverName: "git", error: "parse error"),
                WrapAllSafeFailureDto(client: "windsurf", serverName: "db", error: "locked"),
            ]
        )
        XCTAssertTrue(WrapAllSafeHelper.isPartialFailure(partial))
        XCTAssertEqual(WrapAllSafeHelper.retryTargets(from: partial), [["codex", "git"], ["windsurf", "db"]])

        let eligible = makeMcp(name: "ctx", client: "cursor", status: .stopped, proxyState: .direct, canWrap: true)
        let hermes = makeMcp(name: "br", client: "hermes", status: .stopped, proxyState: .direct, canWrap: true)
        let remote = makeMcp(name: "rem", client: "cursor", status: .stopped, proxyState: .direct, canWrap: true, isRemote: true)
        let wrapped = makeMcp(name: "wr", client: "cursor", status: .stopped, proxyState: .sleeping, canWrap: true)
        XCTAssertEqual(WrapAllSafeHelper.eligibleCount(in: [eligible, hermes, remote, wrapped]), 1)

        // Mock socket check ensuring AppCoordinator NEVER sets bannerNotice on partial failure
        let sockPath = "/tmp/mcppulse-v22-wrapall-\(getpid()).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let server = try MockV22SocketServer(socketPath: sockPath) { req in
            switch req.command {
            case .wrapAllSafe(_, let targets):
                if targets == nil {
                    return .ok(#"{"dry_run":false,"wrapped":[["cursor","ctx"]],"skipped":[],"failed":[{"client":"codex","server_name":"git","error":"ERR_CAS_MISMATCH"}]}"#)
                } else {
                    return .ok(#"{"dry_run":false,"wrapped":[["codex","git"]],"skipped":[],"failed":[]}"#)
                }
            default:
                return nil
            }
        }
        defer { server.stop() }

        let coord = try await makeConnectedCoordinator(socketPath: sockPath)
        defer { coord.stop() }

        let res1 = try await coord.executeWrapAllSafe(targets: nil)
        XCTAssertEqual(res1.failed.count, 1)
        XCTAssertNil(coord.bannerNotice, "Partial failure MUST NEVER display global success notice")
        XCTAssertNotNil(coord.lastErrorMessage)

        let retryTargets = WrapAllSafeHelper.retryTargets(from: res1)
        let res2 = try await coord.executeWrapAllSafe(targets: retryTargets)
        XCTAssertTrue(res2.failed.isEmpty)
        XCTAssertNil(coord.lastErrorMessage)
        XCTAssertNotNil(coord.bannerNotice)
    }

    // MARK: - 6. Sync Conflict / Alias Handling, Cascade Unwrap & Uninstall Guard

    func testSyncTargetsExcludeSourceAndHermesAndConflictAliasNaming() {
        let targetsExcludingCursor = SyncClientTarget.availableTargets(excluding: "cursor")
        XCTAssertEqual(targetsExcludingCursor.count, 12)
        XCTAssertFalse(targetsExcludingCursor.contains { $0.slug == "cursor" })
        XCTAssertFalse(targetsExcludingCursor.contains { $0.slug == "hermes" })

        XCTAssertEqual(SyncClientTarget.availableTargets(excluding: "opencode").count, 11)
        XCTAssertEqual(SyncClientTarget.proxyClientFlag(for: "opencode_jsonc"), "opencode")
        XCTAssertEqual(SyncClientTarget.proxyClientFlag(for: "claude_desktop"), "claude_desktop")
        XCTAssertEqual(SyncClientTarget.suggestedAlias(for: "context7"), "context7-shared")
    }

    @MainActor
    func testAppCoordinatorSyncConflictCascadeUnwrapProfilesAndProxyCommandHelper() async throws {
        // Test isProxyBinaryInstalled & proxyCommandString with temp executable file
        let tempHome = URL(fileURLWithPath: "/tmp/mcppulse-v22-home-\(UUID().uuidString)", isDirectory: true)
        let localBin = tempHome.appendingPathComponent(".local/bin", isDirectory: true)
        try FileManager.default.createDirectory(at: localBin, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempHome) }

        let installerEnv = HelperInstallerEnvironment(homeDirectory: tempHome)
        let suite = "dev.mcppulse.tests.v22coord.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let sockPath = "/tmp/mcppulse-v22-coord-\(getpid()).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let server = try MockV22SocketServer(socketPath: sockPath) { req in
            switch req.command {
            case .syncServerToClients(_, _, _, let policy, _, _):
                if policy == "skip" {
                    return .error(#"{"code":"ERR_CONFIG_CONFLICT","message":"Existing server in cursor","conflict":{"target_client":"cursor","target_server_name":"context7","existing_kind":"user_server"}}"#)
                }
                return .ok(#"{"dry_run":false,"source_server_id":"antigravity__context7","safety_class":"stateless","synced":[{"link_id":"lnk-1","source_server_id":"antigravity__context7","target_client":"cursor","target_server_name":"context7-shared","created_at":1700000000}]}"#)
            case .unwrapMcp(_, _, _, let cascadeLinks):
                if !cascadeLinks {
                    return .error(#"{"code":"ERR_CONFIG_CONFLICT","message":"Server has synced links in cursor","conflict":{"target_client":"cursor","target_server_name":"context7","existing_kind":"other_pulse_link","existing_source_id":"antigravity__context7"}}"#)
                }
                return .ok(#"{"unwrapped":true}"#)
            case .applyProfile(let name, _):
                if name == "memory_saver" {
                    return .ok(#"{"profile":"memory_saver","applied_count":0,"dry_run":false}"#)
                }
                return .ok(#"{"profile":"work","applied_count":2,"dry_run":false,"skipped_missing":[["cursor","gone-mcp"]],"warnings":["Hermes toggle only"]}"#)
            case .saveCurrentProfile(_, _, let overwrite):
                if !overwrite {
                    return .error(#"{"code":"ERR_CONFIG_CONFLICT","message":"Duplicate profile name"}"#)
                }
                return .ok(#"{"saved":true}"#)
            case .deleteProfile:
                return .ok(#"{"deleted":true}"#)
            case .breakServerLock:
                return .ok(#"{"ok":true}"#)
            default:
                return nil
            }
        }
        defer { server.stop() }

        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            helperInstaller: HelperInstaller(environment: installerEnv),
            peerVerifier: { _ in }
        )
        XCTAssertFalse(coord.isProxyBinaryInstalled)

        let proxyURL = localBin.appendingPathComponent("mcp-pulse")
        try Data("#!/bin/sh\n".utf8).write(to: proxyURL)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: proxyURL.path)
        XCTAssertTrue(coord.isProxyBinaryInstalled)
        XCTAssertEqual(
            coord.proxyCommandString(serverId: "antigravity__context7", clientFlag: "cursor"),
            "\(proxyURL.path) proxy --server-id antigravity__context7 --client cursor"
        )

        coord.start()
        defer { coord.stop() }
        for _ in 0..<40 {
            if coord.snapshot != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNotNil(coord.snapshot)

        // Conflict capture on sync skip, then alias success
        do {
            _ = try await coord.syncServerToClients(
                sourceClient: "antigravity",
                sourceServer: "context7",
                targetClients: ["cursor"],
                conflictPolicy: "skip"
            )
            XCTFail("Expected ERR_CONFIG_CONFLICT")
        } catch let apiErr as ApiError {
            XCTAssertEqual(apiErr.code, .errConfigConflict)
            XCTAssertEqual(coord.lastSyncConflict?.targetClient, "cursor")
            XCTAssertEqual(coord.lastSyncConflict?.existingKind, "user_server")
        }

        let aliasRes = try await coord.syncServerToClients(
            sourceClient: "antigravity",
            sourceServer: "context7",
            targetClients: ["cursor"],
            conflictPolicy: "alias"
        )
        XCTAssertEqual(aliasRes.synced.first?.targetServerName, "context7-shared")

        // Unwrap without cascade -> sets pendingCascadeUnwrap; with cascade -> clears it
        coord.unwrapMcp(client: "antigravity", server: "context7", dryRun: false, cascadeLinks: false)
        for _ in 0..<40 {
            if coord.pendingCascadeUnwrap != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(coord.pendingCascadeUnwrap?.linkedClients, ["cursor"])

        coord.unwrapMcp(client: "antigravity", server: "context7", dryRun: false, cascadeLinks: true)
        for _ in 0..<40 {
            if coord.pendingCascadeUnwrap == nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNil(coord.pendingCascadeUnwrap)

        // ApplyProfile memory_saver 0 changes
        coord.applyProfile(name: "memory_saver")
        for _ in 0..<40 {
            if coord.lastApplyProfileResult?.profile == "memory_saver" { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(coord.bannerNotice, "No heavy browser MCPs detected (0 changes)")

        // ApplyProfile with skipped_missing sets warningNotice
        coord.applyProfile(name: "work")
        for _ in 0..<40 {
            if coord.lastApplyProfileResult?.profile == "work" { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNotNil(coord.warningNotice)
        XCTAssertEqual(coord.lastApplyProfileResult?.skippedMissing, [["cursor", "gone-mcp"]])

        // SaveCurrentProfile duplicate conflict then overwrite
        do {
            try await coord.saveCurrentProfile(name: "work", description: "desc", overwrite: false)
            XCTFail("Expected ERR_CONFIG_CONFLICT")
        } catch let apiErr as ApiError {
            XCTAssertEqual(apiErr.code, .errConfigConflict)
        }
        try await coord.saveCurrentProfile(name: "work", description: "desc", overwrite: true)
        XCTAssertTrue(coord.bannerNotice?.contains("work") == true)

        // Unsync, BreakServerLock, DeleteProfile
        coord.unsyncServer(sourceServerId: "antigravity__context7", targetClient: "cursor", targetServerName: "context7-shared")
        for _ in 0..<40 {
            if coord.bannerNotice?.contains("context7-shared") == true { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(coord.bannerNotice?.contains("context7-shared") == true)

        coord.breakServerLock(serverId: "antigravity__playwright")
        for _ in 0..<40 {
            if coord.bannerNotice?.contains("antigravity__playwright") == true { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(coord.bannerNotice?.contains("antigravity__playwright") == true)

        coord.deleteProfile(name: "work")
        for _ in 0..<40 {
            if coord.bannerNotice?.contains("Deleted profile") == true { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertTrue(coord.bannerNotice?.contains("Deleted profile") == true)
    }

    func testUninstallGuardValidatesRemainingWrappedRemainingLinksAndErrors() throws {
        // v2.2 clean response passes
        XCTAssertNoThrow(
            try HelperInstaller.validateUnwrapAllResponse(
                .object(["remaining_wrapped": .uint(0), "remaining_links": .uint(0), "errors": .uint(0)])
            )
        )

        // Older v2.1 daemon omitting remaining_links passes cleanly
        XCTAssertNoThrow(
            try HelperInstaller.validateUnwrapAllResponse(
                .object(["remaining_wrapped": .uint(0), "errors": .array([])])
            )
        )

        // remaining_links > 0 blocks uninstall
        XCTAssertThrowsError(
            try HelperInstaller.validateUnwrapAllResponse(
                .object(["remaining_wrapped": .uint(0), "remaining_links": .uint(2), "errors": .uint(0)])
            )
        ) { err in
            XCTAssertEqual(err as? HelperInstallerError, .remainingSyncedLinks(2))
        }

        // remaining_wrapped > 0 blocks uninstall
        XCTAssertThrowsError(
            try HelperInstaller.validateUnwrapAllResponse(
                .object(["remaining_wrapped": .uint(1), "remaining_links": .uint(0), "errors": .uint(0)])
            )
        ) { err in
            XCTAssertEqual(err as? HelperInstallerError, .remainingWrappedServers(1))
        }

        // errors > 0 (integer or non-empty array) blocks uninstall
        XCTAssertThrowsError(
            try HelperInstaller.validateUnwrapAllResponse(
                .object(["remaining_wrapped": .uint(0), "remaining_links": .uint(0), "errors": .uint(1)])
            )
        ) { err in
            guard case HelperInstallerError.unwrapErrors = err else {
                return XCTFail("Expected unwrapErrors")
            }
        }
    }

    func testProfileDisplayHelperSeparatesBuiltinsFromUserSnapshotsAndProtectsBuiltins() {
        let memorySaver = ProfileDto(name: "memory_saver", builtin: true, active: false)
        let allEnabled = ProfileDto(name: "all_enabled", builtin: true, active: true)
        let userSnap = ProfileDto(name: "my-setup", builtin: false, active: false, createdAtUnix: 1700000000, entryCount: 4, isUserSnapshot: true)

        let split = ProfileDisplayHelper.splitProfiles([memorySaver, userSnap, allEnabled])
        XCTAssertEqual(split.builtins.map(\.name), ["memory_saver", "all_enabled"])
        XCTAssertEqual(split.userSnapshots.map(\.name), ["my-setup"])

        XCTAssertFalse(ProfileDisplayHelper.canDelete(memorySaver))
        XCTAssertFalse(ProfileDisplayHelper.canDelete(allEnabled))
        XCTAssertTrue(ProfileDisplayHelper.canDelete(userSnap))
    }

    // MARK: - 7. L10n EN/VI Completeness for v2.2

    @MainActor
    func testL10nV22CompletenessIncludingErrTxTimeout() {
        for lang in [L10n(.en), L10n(.vi)] {
            XCTAssertFalse(lang.errorMessage(for: .errTxTimeout, fallback: "").isEmpty)
            XCTAssertFalse(lang.mcpFilterRunning.isEmpty)
            XCTAssertFalse(lang.mcpFilterStartOnDemand.isEmpty)
            XCTAssertFalse(lang.mcpFilterDirect.isEmpty)
            XCTAssertFalse(lang.mcpFilterAll.isEmpty)
            XCTAssertFalse(lang.mcpClientFilterAllApps.isEmpty)
            XCTAssertFalse(lang.mcpWrapAllSafeButton(count: 3).isEmpty)
            XCTAssertFalse(lang.wrapAllSafeModalTitle.isEmpty)
            XCTAssertFalse(lang.wrapAllSafeCounts(toWrap: 2, alreadyWrapped: 1, excluded: 1).isEmpty)
            XCTAssertFalse(lang.safetyClassLabel("browser").isEmpty)
            XCTAssertFalse(lang.safetyClassLabel("stateful").isEmpty)
            XCTAssertFalse(lang.safetyClassLabel("stateless").isEmpty)
            XCTAssertFalse(lang.wrapAllSafeConfirmCheckbox.isEmpty)
            XCTAssertFalse(lang.wrapAllSafeRetryFailedOnly.isEmpty)
            XCTAssertFalse(lang.mcpAggregateRestartBanner(count: 3).isEmpty)
            XCTAssertFalse(lang.mcpPendingFirstLaunchPill.isEmpty)
            XCTAssertFalse(lang.mcpShareToAppsButton.isEmpty)
            XCTAssertFalse(lang.mcpCopyProxyCommandButton.isEmpty)
            XCTAssertFalse(lang.mcpInstallHelperFirstTooltip.isEmpty)
            XCTAssertFalse(lang.mcpCopiedProxyCommand.isEmpty)
            XCTAssertFalse(lang.mcpReleaseLockSleepNowButton.isEmpty)
            XCTAssertFalse(lang.mcpLockedByLabel(host: "Cursor", pid: 42).isEmpty)
            XCTAssertFalse(lang.shareHermesUnsupportedNote.isEmpty)
            XCTAssertFalse(lang.shareStatefulWarningBody(safetyClass: "browser").isEmpty)
            XCTAssertFalse(lang.shareConflictUseAliasButton(alias: "ctx-shared").isEmpty)
            XCTAssertFalse(lang.unwrapCascadeDialogMessage(server: "ctx", clients: ["cursor"]).isEmpty)
            XCTAssertFalse(lang.settingsSaveCurrentProfileButton.isEmpty)
            XCTAssertFalse(lang.saveProfileOverwritePrompt(name: "dev").isEmpty)
            XCTAssertFalse(lang.profileMemorySaverNoChanges.isEmpty)
        }

        XCTAssertEqual(
            L10n(.en).errorMessage(for: .errTxTimeout, fallback: ""),
            "Config transaction timed out after 30s and was safely rolled back."
        )
        XCTAssertEqual(
            L10n(.en).mcpAggregateRestartBanner(count: 3),
            "Restart 3 apps to activate Start on Demand"
        )
        XCTAssertEqual(
            L10n(.en).profileMemorySaverNoChanges,
            "No heavy browser MCPs detected (0 changes)"
        )
    }

    // MARK: - Helpers

    private func makeMcp(
        name: String,
        client: String,
        status: McpStatusDto,
        proxyState: ProxyInstanceStateDto,
        canWrap: Bool,
        isRemote: Bool = false
    ) -> McpEntryDto {
        McpEntryDto(
            name: name,
            client: client,
            status: status,
            configuredEnabled: true,
            projectScoped: false,
            selfPhysFootprintMb: 0,
            treeUpperBoundMb: 0,
            protected: false,
            canToggle: true,
            canKill: false,
            proxyState: proxyState,
            canWrap: canWrap,
            isRemote: isRemote
        )
    }

    @MainActor
    private func makeConnectedCoordinator(socketPath: String) async throws -> AppCoordinator {
        let suite = "dev.mcppulse.tests.v22.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        let coord = AppCoordinator(
            socketPath: socketPath,
            userDefaults: defaults,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )
        coord.start()
        for _ in 0..<40 {
            if coord.snapshot != nil { break }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertNotNil(coord.snapshot)
        return coord
    }
}

// MARK: - Minimal Thread-Safe Mock Socket Server for V2_2Tests

private enum MockReply {
    case ok(String)
    case error(String)
}

private final class MockV22SocketServer: @unchecked Sendable {
    private let listenFd: Int32
    private var acceptTask: Task<Void, Never>?

    init(socketPath: String, handler: @escaping @Sendable (RequestEnvelope) -> MockReply?) throws {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw SocketClientError.connectionFailed(errno, "socket failed")
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, b) in pathBytes.enumerated() {
                raw[idx] = b
            }
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRes == 0, Darwin.listen(fd, 8) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw SocketClientError.connectionFailed(err, "bind/listen failed")
        }
        self.listenFd = fd

        self.acceptTask = Task.detached {
            for _ in 0..<6 {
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

                        if let custom = handler(req) {
                            switch custom {
                            case .ok(let okJson):
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":\#(okJson)}}"#
                            case .error(let errJson):
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"error":\#(errJson)}}"#
                            }
                        } else {
                            switch req.command {
                            case .handshake:
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"daemon_major":2,"daemon_minor":3,"daemon_version":"2.3.0","capabilities":[]}}}"#
                            case .getSnapshot:
                                respJson = """
                                {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"seq":1,"timestamp_unix_ms":1700000000000,"system_memory":{"total_bytes":25769803776,"used_bytes":12884901888,"wired_bytes":0,"compressed_bytes":0,"active_bytes":0,"inactive_bytes":0,"free_bytes":12884901888,"swap_total_bytes":0,"swap_used_bytes":0,"pressure":"normal"},"mcps":[],"apps":[],"profiles":[],"auto_reap_settings":{"auto_clean_orphans":false,"auto_idle_enabled":false,"idle_minutes":15,"protected_apps":[]},"daemon_pid":42,"daemon_self_mb":10,"foreground_state_unknown":false}}}
                                """
                            case .getAudit:
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":[]}}"#
                            case .foregroundHeartbeat:
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}"#
                            case .subscribeEvents:
                                try? await Task.sleep(nanoseconds: 2_000_000_000)
                                return
                            default:
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}"#
                            }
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
        Darwin.close(listenFd)
    }
}
