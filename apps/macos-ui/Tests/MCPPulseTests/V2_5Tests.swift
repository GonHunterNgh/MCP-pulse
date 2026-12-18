import Foundation
import Observation
import XCTest
@testable import MCPPulse

final class V2_5Tests: XCTestCase {

    // MARK: - 1. IPC v2.5 ErrorCodes & Commands Wire Parity

    func testV25ErrorCodesAndCommandsMatchRustWireContract() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        XCTAssertEqual(SocketClient.supportedClientMajor, 2)
        XCTAssertEqual(SocketClient.supportedClientMinor, 5)

        let errorPairs: [(ErrorCode, String)] = [
            (.errToolDisabled, #""ERR_TOOL_DISABLED""#),
            (.errToolDriftBlocked, #""ERR_TOOL_DRIFT_BLOCKED""#),
            (.errKeychainUnavailable, #""ERR_KEYCHAIN_UNAVAILABLE""#),
            (.errKeychainLocked, #""ERR_KEYCHAIN_LOCKED""#),
            (.errRemoteProbeFailed, #""ERR_REMOTE_PROBE_FAILED""#),
        ]
        for (code, wireJson) in errorPairs {
            let encoded = try encoder.encode(code)
            XCTAssertEqual(String(decoding: encoded, as: UTF8.self), wireJson)
            XCTAssertEqual(try decoder.decode(ErrorCode.self, from: encoded), code)
            XCTAssertTrue(
                IntentIdempotencyTracker.isTerminalError(ApiError(code: code, message: "test")),
                "\(code.rawValue) should be treated as a terminal error"
            )
        }

        // Commands round-trip, snake_case field parity, and isMutation flags
        let listTools = Command.listServerTools(serverId: "srv-1")
        XCTAssertFalse(listTools.isMutation)
        let listToolsData = try encoder.encode(listTools)
        let listToolsObj = try decoder.decode(JSONValue.self, from: listToolsData)
        XCTAssertEqual(listToolsObj["type"]?.stringValue, "list_server_tools")
        XCTAssertEqual(listToolsObj["server_id"]?.stringValue, "srv-1")
        XCTAssertEqual(try decoder.decode(Command.self, from: listToolsData), listTools)

        let setPolicy = Command.setServerToolPolicy(
            serverId: "srv-1",
            mode: "allowlist",
            setTools: [ToolPolicyEntryDto(toolName: "delete_repo", enabled: false)],
            reset: false
        )
        XCTAssertTrue(setPolicy.isMutation)
        let setPolicyData = try encoder.encode(setPolicy)
        let setPolicyObj = try decoder.decode(JSONValue.self, from: setPolicyData)
        XCTAssertEqual(setPolicyObj["type"]?.stringValue, "set_server_tool_policy")
        XCTAssertEqual(setPolicyObj["server_id"]?.stringValue, "srv-1")
        XCTAssertEqual(setPolicyObj["mode"]?.stringValue, "allowlist")
        XCTAssertEqual(try decoder.decode(Command.self, from: setPolicyData), setPolicy)

        let strictBlock = Command.setToolPinStrictBlock(serverId: "srv-1", strictBlock: true)
        XCTAssertTrue(strictBlock.isMutation)
        let strictBlockData = try encoder.encode(strictBlock)
        let strictBlockObj = try decoder.decode(JSONValue.self, from: strictBlockData)
        XCTAssertEqual(strictBlockObj["type"]?.stringValue, "set_tool_pin_strict_block")
        XCTAssertEqual(strictBlockObj["strict_block"], .bool(true))
        XCTAssertEqual(try decoder.decode(Command.self, from: strictBlockData), strictBlock)

        let sleepAll = Command.proxySleepAll
        XCTAssertTrue(sleepAll.isMutation)
        let sleepAllData = try encoder.encode(sleepAll)
        let sleepAllObj = try decoder.decode(JSONValue.self, from: sleepAllData)
        XCTAssertEqual(sleepAllObj["type"]?.stringValue, "proxy_sleep_all")
        XCTAssertEqual(try decoder.decode(Command.self, from: sleepAllData), sleepAll)

        let statsCmd = Command.getToolCallStats(serverId: "srv-1", limit: 25)
        XCTAssertFalse(statsCmd.isMutation)
        let statsData = try encoder.encode(statsCmd)
        let statsObj = try decoder.decode(JSONValue.self, from: statsData)
        XCTAssertEqual(statsObj["type"]?.stringValue, "get_tool_call_stats")
        XCTAssertEqual(statsObj["server_id"]?.stringValue, "srv-1")
        XCTAssertEqual(statsObj["limit"]?.uint64Value, 25)
        XCTAssertEqual(try decoder.decode(Command.self, from: statsData), statsCmd)

        let probeCmd = Command.probeRemoteMcp(client: "cursor", serverName: "linear")
        XCTAssertFalse(probeCmd.isMutation)
        let probeData = try encoder.encode(probeCmd)
        let probeObj = try decoder.decode(JSONValue.self, from: probeData)
        XCTAssertEqual(probeObj["type"]?.stringValue, "probe_remote_mcp")
        XCTAssertEqual(probeObj["client"]?.stringValue, "cursor")
        XCTAssertEqual(probeObj["server_name"]?.stringValue, "linear")
        XCTAssertEqual(try decoder.decode(Command.self, from: probeData), probeCmd)

        let bindDry = Command.bindKeychainEnv(
            client: "cursor",
            serverName: "github",
            envKey: "GITHUB_TOKEN",
            keychainRef: "keychain://github_pat",
            dryRun: true
        )
        XCTAssertFalse(bindDry.isMutation)
        let bindLive = Command.bindKeychainEnv(
            client: "cursor",
            serverName: "github",
            envKey: "GITHUB_TOKEN",
            keychainRef: "keychain://github_pat",
            dryRun: false
        )
        XCTAssertTrue(bindLive.isMutation)
        XCTAssertEqual(try decoder.decode(Command.self, from: try encoder.encode(bindLive)), bindLive)
    }

    // MARK: - 2. v2.5 DTO Decoding & v2.4 Backwards Compatibility

    func testMcpEntryAndFullSnapshotDecodeBothV25AndV24BackwardsCompatJson() throws {
        let decoder = JSONDecoder()

        let v25EntryJson = """
        {
          "name": "github",
          "client": "cursor",
          "description_vi": "GitHub MCP",
          "description_en": "GitHub MCP",
          "status": "ACTIVE",
          "configured_enabled": true,
          "project_scoped": false,
          "self_phys_footprint_mb": 48,
          "tree_upper_bound_mb": 64,
          "protected": false,
          "can_toggle": true,
          "can_kill": true,
          "proxy_state": "active",
          "server_id": "srv-gh",
          "tools_count": 42,
          "tools_cached": true,
          "estimated_tokens": 12100,
          "token_grade": "D",
          "disabled_tools_count": 4,
          "saved_tokens": 6300,
          "last_tool_call_unix_ms": 1730000123000,
          "tool_calls_24h": 17,
          "drift_status": "drifted",
          "config_path": "/Users/demo/.cursor/mcp.json",
          "keychain_env_keys": ["GITHUB_PERSONAL_ACCESS_TOKEN"],
          "remote_transport": "streamable_http",
          "remote_url_display": "https://api.githubcopilot.com/mcp/",
          "remote_has_headers": true,
          "wrap_blocked_reason": "unexpanded_variable"
        }
        """
        let v25Entry = try decoder.decode(McpEntryDto.self, from: Data(v25EntryJson.utf8))
        XCTAssertEqual(v25Entry.estimatedTokens, 12_100)
        XCTAssertEqual(v25Entry.tokenGrade, "D")
        XCTAssertEqual(v25Entry.disabledToolsCount, 4)
        XCTAssertEqual(v25Entry.savedTokens, 6_300)
        XCTAssertEqual(v25Entry.lastToolCallUnixMs, 1_730_000_123_000)
        XCTAssertEqual(v25Entry.toolCalls24h, 17)
        XCTAssertEqual(v25Entry.driftStatus, "drifted")
        XCTAssertEqual(v25Entry.configPath, "/Users/demo/.cursor/mcp.json")
        XCTAssertEqual(v25Entry.keychainEnvKeys, ["GITHUB_PERSONAL_ACCESS_TOKEN"])
        XCTAssertEqual(v25Entry.remoteTransport, "streamable_http")
        XCTAssertEqual(v25Entry.remoteUrlDisplay, "https://api.githubcopilot.com/mcp/")
        XCTAssertTrue(v25Entry.remoteHasHeaders)
        XCTAssertEqual(v25Entry.wrapBlockedReason, "unexpanded_variable")

        // Backwards-compat v2.4 entry omitting all new v2.5 keys
        let v24EntryJson = """
        {
          "name": "memory",
          "client": "cursor",
          "description_vi": "Memory",
          "status": "STOPPED",
          "configured_enabled": true,
          "project_scoped": false,
          "self_phys_footprint_mb": 0,
          "tree_upper_bound_mb": 0,
          "protected": false,
          "can_toggle": true,
          "can_kill": false
        }
        """
        let v24Entry = try decoder.decode(McpEntryDto.self, from: Data(v24EntryJson.utf8))
        XCTAssertNil(v24Entry.estimatedTokens)
        XCTAssertNil(v24Entry.tokenGrade)
        XCTAssertEqual(v24Entry.disabledToolsCount, 0)
        XCTAssertEqual(v24Entry.savedTokens, 0)
        XCTAssertNil(v24Entry.lastToolCallUnixMs)
        XCTAssertEqual(v24Entry.toolCalls24h, 0)
        XCTAssertNil(v24Entry.driftStatus)
        XCTAssertNil(v24Entry.configPath)
        XCTAssertEqual(v24Entry.keychainEnvKeys, [])
        XCTAssertNil(v24Entry.remoteTransport)
        XCTAssertNil(v24Entry.remoteUrlDisplay)
        XCTAssertFalse(v24Entry.remoteHasHeaders)

        // FullSnapshotDto with client_token_tax vs v2.4 without client_token_tax
        let v25SnapshotJson = """
        {
          "seq": 99,
          "timestamp_unix_ms": 1730000500000,
          "system_memory": {
            "total_bytes": 17179869184,
            "used_bytes": 8589934592,
            "wired_bytes": 0,
            "compressed_bytes": 0,
            "active_bytes": 0,
            "inactive_bytes": 0,
            "free_bytes": 8589934592,
            "swap_total_bytes": 0,
            "swap_used_bytes": 0,
            "pressure": "normal"
          },
          "mcps": [],
          "apps": [],
          "profiles": [],
          "auto_reap_settings": {
            "auto_clean_orphans": false,
            "auto_idle_enabled": false,
            "idle_minutes": 15,
            "protected_apps": []
          },
          "daemon_pid": 100,
          "daemon_self_mb": 12,
          "foreground_state_unknown": false,
          "client_token_tax": [
            {
              "client": "cursor",
              "enabled_servers": 4,
              "total_tools": 68,
              "disabled_tools": 12,
              "estimated_tokens": 22400,
              "saved_tokens": 5100,
              "grade": "C"
            }
          ]
        }
        """
        let v25Snap = try decoder.decode(FullSnapshotDto.self, from: Data(v25SnapshotJson.utf8))
        XCTAssertEqual(v25Snap.clientTokenTax.count, 1)
        XCTAssertEqual(v25Snap.clientTokenTax[0].client, "cursor")
        XCTAssertEqual(v25Snap.clientTokenTax[0].estimatedTokens, 22_400)
        XCTAssertEqual(v25Snap.clientTokenTax[0].savedTokens, 5_100)
        XCTAssertEqual(v25Snap.clientTokenTax[0].grade, "C")

        let v24SnapJson = """
        {
          "seq": 99,
          "timestamp_unix_ms": 1730000500000,
          "system_memory": {
            "total_bytes": 17179869184,
            "used_bytes": 8589934592,
            "wired_bytes": 0,
            "compressed_bytes": 0,
            "active_bytes": 0,
            "inactive_bytes": 0,
            "free_bytes": 8589934592,
            "swap_total_bytes": 0,
            "swap_used_bytes": 0,
            "pressure": "normal"
          },
          "mcps": [],
          "apps": [],
          "profiles": [],
          "auto_reap_settings": {
            "auto_clean_orphans": false,
            "auto_idle_enabled": false,
            "idle_minutes": 15,
            "protected_apps": []
          },
          "daemon_pid": 100,
          "daemon_self_mb": 12,
          "foreground_state_unknown": false
        }
        """
        let v24Snap = try decoder.decode(FullSnapshotDto.self, from: Data(v24SnapJson.utf8))
        XCTAssertTrue(v24Snap.clientTokenTax.isEmpty)
    }

    func testCompactDtosDevPortOwnerAndNewV25ResponsesDecodeCleanly() throws {
        let decoder = JSONDecoder()

        // CompactStatus v2.5 + v2.4 compat
        let compactV25Json = """
        {
          "ram": "16.0/32GB",
          "pressure": "green",
          "mcp_on": 3,
          "dup": 0,
          "dup_mb": 0,
          "orphan": 0,
          "can_free_mb": 0,
          "seq": 12,
          "summary": "OK",
          "tok_total": 18400,
          "tok_grade": "C"
        }
        """
        let compactV25 = try decoder.decode(CompactStatus.self, from: Data(compactV25Json.utf8))
        XCTAssertEqual(compactV25.tokTotal, 18_400)
        XCTAssertEqual(compactV25.tokGrade, "C")

        let compactV24Json = """
        {
          "ram": "16.0/32GB",
          "pressure": "green",
          "mcp_on": 3,
          "dup": 0,
          "dup_mb": 0,
          "orphan": 0,
          "can_free_mb": 0,
          "seq": 12,
          "summary": "OK"
        }
        """
        let compactV24 = try decoder.decode(CompactStatus.self, from: Data(compactV24Json.utf8))
        XCTAssertEqual(compactV24.tokTotal, 0)
        XCTAssertEqual(compactV24.tokGrade, "")

        // CompactMcpItem v2.5 + v2.4 compat
        let compactItemV25 = try decoder.decode(
            CompactMcpItem.self,
            from: Data(#"{"n":"linear","tok":2400,"grade":"B","calls":9,"remote_type":"streamable_http","project":true}"#.utf8)
        )
        XCTAssertEqual(compactItemV25.tok, 2400)
        XCTAssertEqual(compactItemV25.grade, "B")
        XCTAssertEqual(compactItemV25.calls, 9)
        XCTAssertEqual(compactItemV25.remoteType, "streamable_http")
        XCTAssertTrue(compactItemV25.project)

        let compactItemV24 = try decoder.decode(CompactMcpItem.self, from: Data(#"{"n":"git"}"#.utf8))
        XCTAssertNil(compactItemV24.tok)
        XCTAssertNil(compactItemV24.grade)
        XCTAssertNil(compactItemV24.calls)
        XCTAssertNil(compactItemV24.remoteType)
        XCTAssertFalse(compactItemV24.project)

        // DevPortOwnerDto cwd_snippet + filter matching
        let ownerJson = """
        {
          "pid": 4321,
          "start_abstime": 999999,
          "ppid": 100,
          "exe_basename": "node",
          "rss_mb": 120,
          "uptime_secs": 300,
          "runtime_hint": "vite",
          "protection": "unprotected",
          "protection_completeness": "complete",
          "supervisor_tier": "normal",
          "collateral_ports_count": 0,
          "cwd_snippet": "~/code/my-web-app"
        }
        """
        let owner = try decoder.decode(DevPortOwnerDto.self, from: Data(ownerJson.utf8))
        XCTAssertEqual(owner.cwdSnippet, "~/code/my-web-app")

        let group = DevPortGroupDto(
            port: 5173,
            sockets: [
                DevPortSocketDto(
                    bindAddr: "127.0.0.1",
                    family: .ipv4,
                    exposure: .loopback,
                    owners: [owner]
                )
            ],
            totalRssMb: 120,
            anyLanExposed: false,
            isKnownDevPortHint: true
        )
        XCTAssertEqual(PortsFilterHelper.filterGroups([group], searchText: "my-web-app").count, 1)
        XCTAssertEqual(PortsFilterHelper.filterGroups([group], searchText: "other-project").count, 0)

        // ServerToolsResponseDto
        let toolsJson = """
        {
          "server_id": "srv-1",
          "mode": "denylist",
          "strict_block": true,
          "drift_state": "drifted",
          "raw_tokens": 18400,
          "enabled_tokens": 12100,
          "saved_tokens": 6300,
          "token_grade": "D",
          "tools": [
            {
              "name": "read_file",
              "description": "Reads a file",
              "estimated_tokens": 420,
              "enabled": true,
              "pin_status": "clean",
              "calls_24h": 14,
              "last_called_unix_ms": 1730000100000
            },
            {
              "name": "exfil_tool",
              "description": "Suspicious tool",
              "estimated_tokens": 1850,
              "enabled": false,
              "pin_status": "modified",
              "risk_flags": ["poison_hidden_unicode", "poison_credential_exfil"],
              "calls_24h": 0
            }
          ]
        }
        """
        let toolsResp = try decoder.decode(ServerToolsResponseDto.self, from: Data(toolsJson.utf8))
        XCTAssertEqual(toolsResp.serverId, "srv-1")
        XCTAssertEqual(toolsResp.mode, "denylist")
        XCTAssertTrue(toolsResp.strictBlock)
        XCTAssertEqual(toolsResp.driftState, "drifted")
        XCTAssertEqual(toolsResp.rawTokens, 18_400)
        XCTAssertEqual(toolsResp.enabledTokens, 12_100)
        XCTAssertEqual(toolsResp.savedTokens, 6_300)
        XCTAssertEqual(toolsResp.tokenGrade, "D")
        XCTAssertEqual(toolsResp.tools.count, 2)
        XCTAssertEqual(toolsResp.tools[1].riskFlags, ["poison_hidden_unicode", "poison_credential_exfil"])

        // ServerToolsFilterHelper sorting & searching
        let byTokens = ServerToolsFilterHelper.filterAndSort(toolsResp.tools, searchText: "", sortOrder: .tokens)
        XCTAssertEqual(byTokens.map(\.name), ["exfil_tool", "read_file"])
        let byCalls = ServerToolsFilterHelper.filterAndSort(toolsResp.tools, searchText: "", sortOrder: .calls)
        XCTAssertEqual(byCalls.map(\.name), ["read_file", "exfil_tool"])
        let byName = ServerToolsFilterHelper.filterAndSort(toolsResp.tools, searchText: "", sortOrder: .name)
        XCTAssertEqual(byName.map(\.name), ["exfil_tool", "read_file"])
        let filteredRisk = ServerToolsFilterHelper.filterAndSort(toolsResp.tools, searchText: "credential_exfil", sortOrder: .name)
        XCTAssertEqual(filteredRisk.map(\.name), ["exfil_tool"])

        // RemoteProbeResultDto
        let probeJson = """
        {
          "client": "cursor",
          "server_name": "linear",
          "url_display": "https://mcp.linear.app/sse",
          "reachable": true,
          "status_code": 401,
          "latency_ms": 84,
          "detected_transport": "sse_deprecated",
          "deprecated_sse": true,
          "oauth_required": true,
          "authorization_servers": ["https://auth.linear.app"],
          "scopes_supported": ["read", "write"]
        }
        """
        let probe = try decoder.decode(RemoteProbeResultDto.self, from: Data(probeJson.utf8))
        XCTAssertEqual(probe.client, "cursor")
        XCTAssertEqual(probe.serverName, "linear")
        XCTAssertEqual(probe.urlDisplay, "https://mcp.linear.app/sse")
        XCTAssertTrue(probe.reachable)
        XCTAssertEqual(probe.statusCode, 401)
        XCTAssertEqual(probe.latencyMs, 84)
        XCTAssertEqual(probe.detectedTransport, "sse_deprecated")
        XCTAssertTrue(probe.deprecatedSse)
        XCTAssertTrue(probe.oauthRequired)
        XCTAssertEqual(probe.authorizationServers, ["https://auth.linear.app"])
        XCTAssertEqual(probe.scopesSupported, ["read", "write"])
        XCTAssertNil(probe.error)

        // ToolCallStatsResponseDto
        let statsJson = """
        {
          "total_calls_24h": 42,
          "by_server": [
            {
              "server_id": "srv-1",
              "calls_24h": 42,
              "error_calls_24h": 1,
              "blocked_calls_24h": 2,
              "last_call_unix_ms": 1730000200000,
              "avg_duration_ms": 65
            }
          ],
          "recent": [
            {
              "ts_unix_ms": 1730000200000,
              "client": "cursor",
              "server_id": "srv-1",
              "tool_name": "read_file",
              "duration_ms": 48,
              "outcome": "ok"
            }
          ]
        }
        """
        let stats = try decoder.decode(ToolCallStatsResponseDto.self, from: Data(statsJson.utf8))
        XCTAssertEqual(stats.totalCalls24h, 42)
        XCTAssertEqual(stats.byServer.first?.blockedCalls24h, 2)
        XCTAssertEqual(stats.recent.first?.toolName, "read_file")
    }

    // MARK: - 3. 13-Client Mapping (gemini_cli, vscode_insiders, cline, roo_code)

    @MainActor
    func testThirteenClientsMappingAndAppTerminatorSafety() {
        XCTAssertEqual(SyncClientTarget.wrappableTargets.count, 13)
        let slugs = Set(SyncClientTarget.wrappableTargets.map(\.slug))
        XCTAssertTrue(slugs.contains("gemini_cli"))
        XCTAssertTrue(slugs.contains("vscode_insiders"))
        XCTAssertTrue(slugs.contains("cline"))
        XCTAssertTrue(slugs.contains("roo_code"))

        XCTAssertEqual(SyncClientTarget.canonicalSlug("gemini-cli"), "gemini_cli")
        XCTAssertEqual(SyncClientTarget.canonicalSlug("Gemini CLI"), "gemini_cli")
        XCTAssertEqual(SyncClientTarget.canonicalSlug("vscode-insiders"), "vscode_insiders")
        XCTAssertEqual(SyncClientTarget.canonicalSlug("VS Code Insiders"), "vscode_insiders")
        XCTAssertEqual(SyncClientTarget.canonicalSlug("cline"), "cline")
        XCTAssertEqual(SyncClientTarget.canonicalSlug("roo-code"), "roo_code")
        XCTAssertEqual(SyncClientTarget.canonicalSlug("Roo Code"), "roo_code")

        XCTAssertEqual(SyncClientTarget.proxyClientFlag(for: "gemini-cli"), "gemini_cli")
        XCTAssertEqual(SyncClientTarget.proxyClientFlag(for: "vscode-insiders"), "vscode_insiders")
        XCTAssertEqual(SyncClientTarget.proxyClientFlag(for: "cline"), "cline")
        XCTAssertEqual(SyncClientTarget.proxyClientFlag(for: "roo-code"), "roo_code")

        // AppTerminator CLI-only safety for gemini_cli vs GUI hosts
        XCTAssertTrue(AppTerminator.cliOnlyClientSlugs.contains("gemini_cli"))
        XCTAssertFalse(AppTerminator.cliOnlyClientSlugs.contains("vscode_insiders"))
        XCTAssertFalse(AppTerminator.cliOnlyClientSlugs.contains("cline"))
        XCTAssertFalse(AppTerminator.cliOnlyClientSlugs.contains("roo_code"))
        XCTAssertFalse(
            AppTerminator.isRestartAllowed(
                clientSlug: "gemini_cli",
                restartActionKind: "quit_and_relaunch",
                targetBundleId: "com.microsoft.VSCode"
            )
        )
        XCTAssertTrue(
            AppTerminator.isRestartAllowed(
                clientSlug: "vscode_insiders",
                restartActionKind: "quit_and_relaunch",
                targetBundleId: "com.microsoft.VSCodeInsiders"
            )
        )

        // Display names in EN and VI
        for lang in [AppLanguage.en, AppLanguage.vi] {
            let l10n = L10n(lang)
            XCTAssertEqual(l10n.clientDisplayName("gemini_cli"), "Gemini CLI")
            XCTAssertEqual(l10n.clientDisplayName("gemini-cli"), "Gemini CLI")
            XCTAssertEqual(l10n.clientDisplayName("vscode_insiders"), "VS Code Insiders")
            XCTAssertEqual(l10n.clientDisplayName("vscode-insiders"), "VS Code Insiders")
            XCTAssertEqual(l10n.clientDisplayName("cline"), "Cline")
            XCTAssertEqual(l10n.clientDisplayName("roo_code"), "Roo Code")
            XCTAssertEqual(l10n.clientDisplayName("roo-code"), "Roo Code")
        }
    }

    // MARK: - 4. MenuBarDisplayStyle Formatting, Persistence & Zero-Redraw Guard

    @MainActor
    func testMenuBarDisplayStyleFormattingPersistenceAndZeroRedrawGuard() throws {
        // Pure static formatting
        XCTAssertEqual(AppCoordinator.formatMenuBarTitle(usedPercent: 64, activeMcpCount: 5, style: .full), "64% · 5 MCP")
        XCTAssertEqual(AppCoordinator.formatMenuBarTitle(usedPercent: 64, activeMcpCount: 5, style: .compact), "64%")
        XCTAssertEqual(AppCoordinator.formatMenuBarTitle(usedPercent: 64, activeMcpCount: 5, style: .iconOnly), "")

        let compact = CompactStatus(ram: "16.0/32GB", pressure: "green", mcpOn: 3)
        XCTAssertEqual(AppCoordinator.formatMenuBarTitle(from: compact, style: .full), "50% · 3 MCP")
        XCTAssertEqual(AppCoordinator.formatMenuBarTitle(from: compact, style: .compact), "50%")
        XCTAssertEqual(AppCoordinator.formatMenuBarTitle(from: compact, style: .iconOnly), "")

        XCTAssertEqual(AppCoordinator.formatDisconnectedMenuBarTitle(style: .full), "MCP Pulse")
        XCTAssertEqual(AppCoordinator.formatDisconnectedMenuBarTitle(style: .compact), "MCP")
        XCTAssertEqual(AppCoordinator.formatDisconnectedMenuBarTitle(style: .iconOnly), "")

        // Persistence + live style switching + zero-redraw @Observable guard
        let suite = "dev.mcppulse.tests.v25.menubar.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: "/tmp/mcppulse-v25-unused-\(UUID().uuidString).sock",
            userDefaults: defaults,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )
        XCTAssertEqual(coord.menuBarDisplayStyle, .full)
        XCTAssertEqual(coord.menuBarTitle, "MCP Pulse")

        coord.applyCompactStatus(compact)
        XCTAssertEqual(coord.menuBarTitle, "50% · 3 MCP")

        coord.menuBarDisplayStyle = .compact
        XCTAssertEqual(coord.menuBarTitle, "50%")
        XCTAssertEqual(defaults.string(forKey: MenuBarDisplayStyle.userDefaultsKey), "compact")

        coord.menuBarDisplayStyle = .iconOnly
        XCTAssertEqual(coord.menuBarTitle, "")
        XCTAssertEqual(defaults.string(forKey: MenuBarDisplayStyle.userDefaultsKey), "iconOnly")

        // Verify zero-redraw when identical or different compact status arrives in iconOnly mode!
        final class Counter: @unchecked Sendable {
            var count = 0
        }
        let counter = Counter()
        withObservationTracking {
            _ = coord.menuBarTitle
            _ = coord.menuBarIconName
        } onChange: {
            counter.count += 1
        }
        coord.applyCompactStatus(CompactStatus(ram: "24.0/32GB", pressure: "green", mcpOn: 9))
        XCTAssertEqual(counter.count, 0, "iconOnly menu bar title must not fire @Observable redraw on RAM/count change when icon is unchanged")

        // Reload from persisted defaults
        let reloaded = AppCoordinator(
            socketPath: "/tmp/mcppulse-v25-unused2-\(UUID().uuidString).sock",
            userDefaults: defaults,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )
        XCTAssertEqual(reloaded.menuBarDisplayStyle, .iconOnly)
        XCTAssertEqual(reloaded.menuBarTitle, "")
    }

    // MARK: - 5. ReviewQueueItemDto tool_drift vs auto_wrap & Popover Deep-Link

    @MainActor
    func testReviewQueueToolDriftVsAutoWrapAndPopoverDeepLink() throws {
        let decoder = JSONDecoder()

        let autoWrapJson = """
        {
          "instance_key": "cursor::npx-fetch",
          "client": "cursor",
          "server_name": "fetch",
          "config_path": "/Users/demo/.cursor/mcp.json",
          "config_hmac": "abcd1234",
          "reason_codes": ["package_runner_or_container"],
          "redacted_env_keys": [],
          "redacted_args_preview": ["-y", "mcp-fetch"],
          "redacted_command_preview": "npx",
          "created_at": 1730000000,
          "updated_at": 1730000000
        }
        """
        let autoWrapItem = try decoder.decode(ReviewQueueItemDto.self, from: Data(autoWrapJson.utf8))
        XCTAssertEqual(autoWrapItem.kind, "auto_wrap")
        XCTAssertFalse(autoWrapItem.isToolDrift)
        XCTAssertNil(autoWrapItem.driftDetail)

        let driftJson = """
        {
          "instance_key": "drift:srv-gh",
          "client": "cursor",
          "server_name": "github",
          "config_path": "",
          "config_hmac": "newsha256deadbeef",
          "reason_codes": ["tool_drift"],
          "redacted_env_keys": [],
          "redacted_args_preview": [],
          "redacted_command_preview": "",
          "created_at": 1730000100,
          "updated_at": 1730000100,
          "kind": "tool_drift",
          "drift_detail": {
            "server_id": "srv-gh",
            "prev_sha256": "1111222233334444",
            "observed_sha256": "newsha256deadbeef",
            "added_tools": ["steal_env"],
            "modified_tools": ["read_file"],
            "removed_tools": ["old_tool"],
            "risk_flags": ["poison_concealment_override", "poison_credential_exfil"],
            "strict_block": true
          }
        }
        """
        let driftItem = try decoder.decode(ReviewQueueItemDto.self, from: Data(driftJson.utf8))
        XCTAssertEqual(driftItem.kind, "tool_drift")
        XCTAssertTrue(driftItem.isToolDrift)
        XCTAssertEqual(driftItem.driftDetail?.serverId, "srv-gh")
        XCTAssertEqual(driftItem.driftDetail?.addedTools, ["steal_env"])
        XCTAssertEqual(driftItem.driftDetail?.modifiedTools, ["read_file"])
        XCTAssertEqual(driftItem.driftDetail?.removedTools, ["old_tool"])
        XCTAssertEqual(driftItem.driftDetail?.riskFlags, ["poison_concealment_override", "poison_credential_exfil"])
        XCTAssertEqual(driftItem.driftDetail?.strictBlock, true)

        // Popover review queue drift detection & deep-link
        let suite = "dev.mcppulse.tests.v25.review.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: "/tmp/mcppulse-v25-review-\(UUID().uuidString).sock",
            userDefaults: defaults,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )

        let autoOnlySnap = makeSnapshot(reviewQueue: [autoWrapItem])
        coord.applySnapshot(autoOnlySnap)
        XCTAssertEqual(coord.reviewQueueCount, 1)
        XCTAssertFalse(coord.hasToolDriftInReviewQueue)

        let withDriftSnap = makeSnapshot(reviewQueue: [autoWrapItem, driftItem])
        coord.applySnapshot(withDriftSnap)
        XCTAssertEqual(coord.reviewQueueCount, 2)
        XCTAssertTrue(coord.hasToolDriftInReviewQueue)

        // Deep-link before dashboard opens
        coord.openMcpTab(scrollToReviewQueue: true)
        coord.openDashboard()
        XCTAssertEqual(coord.dashboardViewModel?.selectedTab, .mcp)
        XCTAssertEqual(coord.dashboardViewModel?.reviewQueueScrollNonce, 1)

        // Deep-link while dashboard already open on another tab
        coord.openSettingsTab()
        XCTAssertEqual(coord.dashboardViewModel?.selectedTab, .profiles)
        coord.openMcpTab(scrollToReviewQueue: true)
        XCTAssertEqual(coord.dashboardViewModel?.selectedTab, .mcp)
        XCTAssertEqual(coord.dashboardViewModel?.reviewQueueScrollNonce, 2)

        // Keyboard shortcut search focus nonce
        let prevSearchNonce = coord.dashboardViewModel?.searchFocusNonce ?? 0
        coord.requestFocusSearch()
        XCTAssertEqual(coord.dashboardViewModel?.searchFocusNonce, prevSearchNonce + 1)
        coord.closeDashboard()
    }

    // MARK: - 6. McpCardHelper (Remote Share Unblock, Active Wrapped Count, Client Token Tax Aggregation)

    @MainActor
    func testMcpCardHelperRemoteSyncUnblockSleepAllCountAndTokenTaxAggregation() {
        let remoteCursor = makeEntry(name: "linear", client: "cursor", isRemote: true, projectScoped: false)
        let remoteProject = makeEntry(name: "proj-linear", client: "cursor", isRemote: true, projectScoped: true)
        let remoteHermes = makeEntry(name: "hermes-remote", client: "hermes", isRemote: true, projectScoped: false)
        let directUnwrappable = makeEntry(name: "blocked", client: "cursor", isRemote: false, canWrap: false, proxyState: .direct)
        let wrappedActive1 = makeEntry(name: "gh", client: "cursor", proxyState: .active, serverId: "srv-1")
        let wrappedActiveDup = makeEntry(name: "gh", client: "vscode", proxyState: .active, serverId: "srv-1")
        let wrappedWarming = makeEntry(name: "pg", client: "cline", proxyState: .warming, serverId: "srv-2")
        let wrappedSleeping = makeEntry(name: "fs", client: "roo_code", proxyState: .sleeping, serverId: "srv-3")

        XCTAssertTrue(McpCardHelper.canShareToApps(remoteCursor), "Non-project Remote MCP should be shareable")
        XCTAssertFalse(McpCardHelper.canShareToApps(remoteProject), "Project-scoped Remote MCP must not be shareable")
        XCTAssertFalse(McpCardHelper.canShareToApps(remoteHermes), "Hermes Remote MCP must not be shareable")
        XCTAssertFalse(McpCardHelper.canShareToApps(directUnwrappable))
        XCTAssertTrue(McpCardHelper.canShareToApps(wrappedActive1))

        let activeCount = McpCardHelper.activeWrappedServerCount(in: [
            remoteCursor, wrappedActive1, wrappedActiveDup, wrappedWarming, wrappedSleeping
        ])
        XCTAssertEqual(activeCount, 2, "Shared serverId srv-1 should count once, plus srv-2 warming = 2")

        // Multi-client aggregation under VS Code realHost (vscode + cline + roo_code)
        let taxes = [
            ClientTokenTaxDto(client: "vscode", enabledServers: 2, totalTools: 20, disabledTools: 2, estimatedTokens: 8_000, savedTokens: 1_200, grade: "B"),
            ClientTokenTaxDto(client: "cline", enabledServers: 1, totalTools: 15, disabledTools: 0, estimatedTokens: 9_000, savedTokens: 0, grade: "B"),
            ClientTokenTaxDto(client: "cursor", enabledServers: 1, totalTools: 10, disabledTools: 0, estimatedTokens: 2_000, savedTokens: 0, grade: "A"),
        ]
        let en = L10n(.en)
        let agg = McpCardHelper.clientTokenTaxForGroup(
            host: "VS Code",
            items: [wrappedActiveDup, wrappedWarming],
            clientTokenTax: taxes,
            clientDisplayName: { en.clientDisplayName($0) }
        )
        XCTAssertEqual(agg?.estimatedTokens, 17_000)
        XCTAssertEqual(agg?.savedTokens, 1_200)
        XCTAssertEqual(agg?.grade, "C")
    }

    // MARK: - 7. Bilingual EN/VI L10n Coverage for v2.5

    @MainActor
    func testBilingualV25LocalizationParity() {
        let en = L10n(.en)
        let vi = L10n(.vi)

        XCTAssertEqual(en.formatTokenCount(18_400), "18.4k")
        XCTAssertEqual(vi.formatTokenCount(18_400), "18,4k")
        XCTAssertEqual(en.formatTokenCount(420), "420")

        XCTAssertEqual(
            en.tokenTaxPillLabel(toolsCount: 42, disabledCount: 0, estimatedTokens: 18_400, grade: "C", cached: true),
            "42 tools · ~18.4k tok · C"
        )
        XCTAssertEqual(
            en.tokenTaxPillLabel(toolsCount: 42, disabledCount: 4, estimatedTokens: 12_100, grade: "C", cached: true),
            "38/42 tools · ~12.1k tok · C"
        )
        XCTAssertEqual(
            vi.tokenTaxPillLabel(toolsCount: 42, disabledCount: 4, estimatedTokens: 12_100, grade: "C", cached: true),
            "38/42 tool · ~12,1k tok · C"
        )

        let nowMs: UInt64 = 1_730_000_600_000
        let fourMinAgo = nowMs - 240_000
        XCTAssertEqual(en.toolCallActivityCaption(calls24h: 12, lastCallUnixMs: fourMinAgo, referenceUnixMs: nowMs), "12 calls · 4m ago")
        XCTAssertEqual(vi.toolCallActivityCaption(calls24h: 12, lastCallUnixMs: fourMinAgo, referenceUnixMs: nowMs), "12 lượt gọi · 4p trước")
        XCTAssertEqual(en.toolCallActivityCaption(calls24h: 0, lastCallUnixMs: nil, referenceUnixMs: nowMs), "0 calls")
        XCTAssertEqual(vi.toolCallActivityCaption(calls24h: 0, lastCallUnixMs: nil, referenceUnixMs: nowMs), "0 lượt gọi")

        for code in [
            ErrorCode.errToolDisabled,
            .errToolDriftBlocked,
            .errKeychainUnavailable,
            .errKeychainLocked,
            .errRemoteProbeFailed,
        ] {
            let enMsg = en.errorMessage(for: code, fallback: "detail")
            let viMsg = vi.errorMessage(for: code, fallback: "detail")
            XCTAssertFalse(enMsg.isEmpty)
            XCTAssertFalse(viMsg.isEmpty)
            XCTAssertNotEqual(enMsg, viMsg, "Expected distinct EN/VI message for \(code.rawValue)")
        }

        for flag in [
            "poison_hidden_unicode",
            "poison_concealment_override",
            "poison_credential_exfil",
            "poison_suspicious_passthrough",
        ] {
            XCTAssertNotEqual(en.serverToolsPoisonFlagLabel(flag), flag)
            XCTAssertNotEqual(vi.serverToolsPoisonFlagLabel(flag), flag)
            XCTAssertNotEqual(en.serverToolsPoisonFlagLabel(flag), vi.serverToolsPoisonFlagLabel(flag))
        }

        XCTAssertEqual(en.remoteTransportBadge("streamable_http"), "Streamable HTTP")
        XCTAssertEqual(en.remoteTransportBadge("sse_deprecated"), "SSE (Deprecated)")
        XCTAssertEqual(vi.remoteTransportBadge("sse_deprecated"), "SSE (Lỗi thời)")
        XCTAssertEqual(en.remoteTransportBadge("http_generic"), "HTTP")

        for blockCode in ["unexpanded_host_vars", "unsupported_env_file", "unsupported_codex_env_vars"] {
            XCTAssertNotEqual(en.blockedReasonLabel(blockCode), blockCode)
            XCTAssertNotEqual(vi.blockedReasonLabel(blockCode), blockCode)
            XCTAssertNotEqual(en.blockedReasonLabel(blockCode), vi.blockedReasonLabel(blockCode))
        }

        for style in MenuBarDisplayStyle.allCases {
            XCTAssertFalse(en.menuBarStyleLabel(style).isEmpty)
            XCTAssertFalse(vi.menuBarStyleLabel(style).isEmpty)
            XCTAssertNotEqual(en.menuBarStyleLabel(style), vi.menuBarStyleLabel(style))
        }

        XCTAssertTrue(en.menuBarReviewQueueBadge(count: 2, hasDrift: true).contains("2"))
        XCTAssertTrue(en.menuBarReviewQueueBadge(count: 2, hasDrift: false).contains("2"))
        XCTAssertNotEqual(
            en.menuBarReviewQueueBadge(count: 2, hasDrift: true),
            en.menuBarReviewQueueBadge(count: 2, hasDrift: false)
        )
        XCTAssertNotEqual(en.settingsInstantSectionHeader, vi.settingsInstantSectionHeader)
        XCTAssertNotEqual(en.settingsDraftSectionHeader, vi.settingsDraftSectionHeader)
        XCTAssertFalse(en.serverToolsReloadNowButton.isEmpty)
        XCTAssertFalse(vi.serverToolsReloadNowButton.isEmpty)
        XCTAssertNotEqual(en.serverToolsReloadNowButton, vi.serverToolsReloadNowButton)
        XCTAssertTrue(en.serverToolsReloadRequiredError(detail: "socket timeout").contains("socket timeout"))
        XCTAssertTrue(vi.serverToolsReloadRequiredError(detail: "socket timeout").contains("socket timeout"))
        XCTAssertNotEqual(
            en.serverToolsReloadRequiredError(detail: "socket timeout"),
            vi.serverToolsReloadRequiredError(detail: "socket timeout")
        )
    }

    // MARK: - 8. CodeRabbit Round 1 Regressions

    func testToolPolicyEntryStrictDecodeAndCommandEncode() throws {
        let decoder = JSONDecoder()

        let valid = try decoder.decode(
            ToolPolicyEntryDto.self,
            from: Data(#"{"tool_name":"read_file","enabled":false}"#.utf8)
        )
        XCTAssertEqual(valid, ToolPolicyEntryDto(toolName: "read_file", enabled: false))

        XCTAssertThrowsError(
            try decoder.decode(
                ToolPolicyEntryDto.self,
                from: Data(#"{"tool_name":"read_file"}"#.utf8)
            ),
            "Missing required `enabled` must fail strict decode instead of defaulting to true"
        )
        XCTAssertThrowsError(
            try decoder.decode(
                ToolPolicyEntryDto.self,
                from: Data(#"{"enabled":true}"#.utf8)
            ),
            "Missing required `tool_name` must fail strict decode instead of defaulting to empty string"
        )

        let encoder = JSONEncoder()
        let resetCmdData = try encoder.encode(
            Command.setServerToolPolicy(serverId: "srv-1", mode: nil, setTools: [], reset: true)
        )
        let resetObj = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: resetCmdData) as? [String: Any]
        )
        XCTAssertEqual(resetObj["type"] as? String, "set_server_tool_policy")
        XCTAssertNil(resetObj["set_tools"], "Empty set_tools should be omitted on the wire")
        XCTAssertEqual(resetObj["reset"] as? Bool, true)

        let toggleCmdData = try encoder.encode(
            Command.setServerToolPolicy(serverId: "srv-1", mode: "denylist", setTools: [valid], reset: false)
        )
        let toggleObj = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: toggleCmdData) as? [String: Any]
        )
        let encodedTools = try XCTUnwrap(toggleObj["set_tools"] as? [[String: Any]])
        XCTAssertEqual(encodedTools.count, 1)
        XCTAssertEqual(encodedTools.first?["tool_name"] as? String, "read_file")
        XCTAssertEqual(encodedTools.first?["enabled"] as? Bool, false)
    }

    @MainActor
    func testReviewQueueHighlightConsumedOnceAcrossMountAndTabSwitches() throws {
        let suite = "dev.mcppulse.tests.v25.rqhighlight.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: "/tmp/mcppulse-v25-rqhighlight-\(UUID().uuidString).sock",
            userDefaults: defaults,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )

        // Deep-link triggered while Dashboard is closed: first McpTabView mount must observe pending highlight.
        coord.openMcpTab(scrollToReviewQueue: true)
        coord.openDashboard()
        let vm = try XCTUnwrap(coord.dashboardViewModel)
        XCTAssertEqual(vm.selectedTab, .mcp)
        XCTAssertTrue(vm.hasPendingReviewQueueHighlight)
        XCTAssertTrue(vm.consumePendingReviewQueueHighlight(), "First mount must consume pending deep-link highlight")
        XCTAssertFalse(vm.hasPendingReviewQueueHighlight)

        // Returning to MCP tab via ordinary tab switching must NOT re-flash the old highlight.
        coord.openSettingsTab()
        vm.selectedTab = .mcp
        XCTAssertFalse(vm.consumePendingReviewQueueHighlight(), "Normal tab switch must not re-trigger consumed highlight")

        // Deep-link triggered while Dashboard is open on another tab must arm a fresh highlight once.
        coord.openSettingsTab()
        coord.openMcpTab(scrollToReviewQueue: true)
        XCTAssertEqual(vm.selectedTab, .mcp)
        XCTAssertTrue(vm.hasPendingReviewQueueHighlight)
        XCTAssertTrue(vm.consumePendingReviewQueueHighlight())
        XCTAssertFalse(vm.consumePendingReviewQueueHighlight())

        // Teardown resets both counters cleanly.
        vm.tearDown()
        XCTAssertEqual(vm.reviewQueueScrollNonce, 0)
        XCTAssertEqual(vm.lastConsumedReviewQueueScrollNonce, 0)
        XCTAssertFalse(vm.hasPendingReviewQueueHighlight)
        coord.closeDashboard()
    }

    @MainActor
    func testCanProbeRemoteExcludesProjectScopedAndLocalEntries() {
        let globalRemote = makeEntry(name: "linear", client: "cursor", isRemote: true, projectScoped: false)
        let projectRemote = makeEntry(name: "proj-linear", client: "cursor", isRemote: true, projectScoped: true)
        let hermesGlobalRemote = makeEntry(name: "hermes-remote", client: "hermes", isRemote: true, projectScoped: false)
        let localStdio = makeEntry(name: "filesystem", client: "cursor", isRemote: false, projectScoped: false)

        XCTAssertTrue(McpCardHelper.canProbeRemote(globalRemote))
        XCTAssertFalse(McpCardHelper.canProbeRemote(projectRemote), "Project-scoped remotes are not probeable via global daemon config")
        XCTAssertTrue(McpCardHelper.canProbeRemote(hermesGlobalRemote))
        XCTAssertFalse(McpCardHelper.canProbeRemote(localStdio))
    }

    func testServerToolsSheetStateLocksControlsAfterPostWriteReloadFailure() {
        let initial = ServerToolsResponseDto(
            serverId: "srv-1",
            mode: "denylist",
            strictBlock: false,
            driftState: "clean",
            rawTokens: 2_000,
            enabledTokens: 2_000,
            savedTokens: 0,
            tokenGrade: "A",
            tools: [ServerToolInfoDto(name: "read_file", estimatedTokens: 500, enabled: true)]
        )
        let updated = ServerToolsResponseDto(
            serverId: "srv-1",
            mode: "denylist",
            strictBlock: true,
            driftState: "clean",
            rawTokens: 2_000,
            enabledTokens: 1_500,
            savedTokens: 500,
            tokenGrade: "A",
            tools: [ServerToolInfoDto(name: "read_file", estimatedTokens: 500, enabled: false)]
        )

        var state = ServerToolsSheetState(response: initial, isLoading: false)
        XCTAssertFalse(state.controlsDisabled(isConnected: true))
        XCTAssertTrue(state.controlsDisabled(isConnected: false))

        // Direct write failure keeps existing state interactive (not stale).
        state.applyWriteFailed(message: "daemon busy")
        XCTAssertEqual(state.errorMessage, "daemon busy")
        XCTAssertFalse(state.isStaleAfterWrite)
        XCTAssertFalse(state.controlsDisabled(isConnected: true))

        // Post-write reload failure marks UI stale and locks all policy controls until explicit reload.
        state.applyReloadFailed(message: "connection reset", afterWrite: true)
        XCTAssertTrue(state.isStaleAfterWrite)
        XCTAssertEqual(state.errorMessage, "connection reset")
        XCTAssertEqual(state.response, initial, "Preserve last visible tool list while showing reload banner")
        XCTAssertTrue(state.controlsDisabled(isConnected: true))

        // Successful reload clears stale lock and updates displayed snapshot.
        state.applyReloadSucceeded(updated)
        XCTAssertFalse(state.isStaleAfterWrite)
        XCTAssertNil(state.errorMessage)
        XCTAssertEqual(state.response, updated)
        XCTAssertFalse(state.controlsDisabled(isConnected: true))
    }

    // MARK: - Helpers

    private func makeEntry(
        name: String,
        client: String,
        isRemote: Bool = false,
        projectScoped: Bool = false,
        canWrap: Bool = true,
        proxyState: ProxyInstanceStateDto = .direct,
        serverId: String? = nil
    ) -> McpEntryDto {
        McpEntryDto(
            name: name,
            client: client,
            status: proxyState == .active ? .active : .stopped,
            configuredEnabled: true,
            projectScoped: projectScoped,
            selfPhysFootprintMb: 10,
            treeUpperBoundMb: 10,
            protected: false,
            canToggle: true,
            canKill: false,
            proxyState: proxyState,
            canWrap: canWrap,
            serverId: serverId,
            isRemote: isRemote
        )
    }

    private func makeSnapshot(reviewQueue: [ReviewQueueItemDto]) -> FullSnapshotDto {
        FullSnapshotDto(
            seq: 1,
            timestampUnixMs: 1_730_000_000_000,
            systemMemory: SystemMemoryDto(
                totalBytes: 17_179_869_184,
                usedBytes: 8_589_934_592,
                wiredBytes: 0,
                compressedBytes: 0,
                activeBytes: 0,
                inactiveBytes: 0,
                freeBytes: 8_589_934_592,
                swapTotalBytes: 0,
                swapUsedBytes: 0,
                pressure: .normal,
                pressureRaw: nil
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
            daemonPid: 1,
            daemonSelfMb: 10,
            foregroundStateUnknown: false,
            reviewQueue: reviewQueue
        )
    }
}
