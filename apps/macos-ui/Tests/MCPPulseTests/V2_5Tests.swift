import Darwin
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

        // Disconnected coordinator must NOT allow Focus Search (⌘F requires connected search tab)
        let prevSearchNonce = coord.dashboardViewModel?.searchFocusNonce ?? 0
        XCTAssertFalse(coord.canFocusSearch)
        coord.requestFocusSearch()
        XCTAssertEqual(coord.dashboardViewModel?.searchFocusNonce, prevSearchNonce)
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
        XCTAssertEqual(activeCount, 1, "Shared serverId srv-1 should count once; warming & sleeping must be excluded")

        // When sharedPool reports in-flight calls on srv-1, Sleep Idle Active excludes busy instances too.
        let busyPool = [
            SharedPoolEntryDto(
                serverId: "srv-1",
                serverName: "gh",
                shareMode: "shared",
                state: .active,
                inFlightCalls: 2
            )
        ]
        XCTAssertEqual(
            McpCardHelper.activeWrappedServerCount(in: [wrappedActive1, wrappedWarming], sharedPool: busyPool),
            0,
            "Active instances with in-flight work and warming servers must not be counted as sleep-eligible"
        )
        let idlePool = [
            SharedPoolEntryDto(
                serverId: "srv-1",
                serverName: "gh",
                shareMode: "shared",
                state: .active,
                inFlightCalls: 0
            )
        ]
        XCTAssertEqual(
            McpCardHelper.activeWrappedServerCount(in: [wrappedActive1, wrappedWarming], sharedPool: idlePool),
            1
        )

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
        XCTAssertTrue(
            en.serverToolsWriteErrorReloadFailed(writeWarning: "broker down", reloadDetail: "eof")
                .contains("broker down")
        )
        XCTAssertTrue(
            en.serverToolsWriteErrorReloadFailed(writeWarning: "broker down", reloadDetail: "eof")
                .contains("eof")
        )
        XCTAssertNotEqual(
            en.serverToolsWriteErrorReloadFailed(writeWarning: "broker down", reloadDetail: "eof"),
            vi.serverToolsWriteErrorReloadFailed(writeWarning: "broker down", reloadDetail: "eof")
        )
        XCTAssertFalse(en.serverToolsRetryBrokerSyncButton.isEmpty)
        XCTAssertFalse(vi.serverToolsRetryBrokerSyncButton.isEmpty)
        XCTAssertNotEqual(en.serverToolsRetryBrokerSyncButton, vi.serverToolsRetryBrokerSyncButton)
        XCTAssertFalse(en.mcpSleepAllIdleButton.isEmpty)
        XCTAssertFalse(vi.mcpSleepAllIdleButton.isEmpty)
        XCTAssertNotEqual(en.mcpSleepAllIdleButton, vi.mcpSleepAllIdleButton)
        XCTAssertFalse(en.mcpSleepAllIdleHelp.isEmpty)
        XCTAssertFalse(vi.mcpSleepAllIdleHelp.isEmpty)
        XCTAssertNotEqual(en.mcpSleepAllIdleHelp, vi.mcpSleepAllIdleHelp)
        XCTAssertTrue(en.noticeReviewSupersededByNewerDrift("github").contains("github"))
        XCTAssertTrue(vi.noticeReviewSupersededByNewerDrift("github").contains("github"))
        XCTAssertNotEqual(
            en.noticeReviewSupersededByNewerDrift("github"),
            vi.noticeReviewSupersededByNewerDrift("github")
        )
        XCTAssertNotEqual(
            en.noticeReviewNotResolved("github"),
            vi.noticeReviewNotResolved("github")
        )
        XCTAssertFalse(en.serverToolsBrokerOfflineSyncPendingWarning.isEmpty)
        XCTAssertFalse(vi.serverToolsBrokerOfflineSyncPendingWarning.isEmpty)
        XCTAssertNotEqual(
            en.serverToolsBrokerOfflineSyncPendingWarning,
            vi.serverToolsBrokerOfflineSyncPendingWarning
        )
        XCTAssertNotEqual(
            en.noticeToolPolicySynced(serverName: "gh"),
            vi.noticeToolPolicySynced(serverName: "gh")
        )
        XCTAssertNotEqual(
            en.noticeToolPinSynced(serverName: "gh"),
            vi.noticeToolPinSynced(serverName: "gh")
        )
        XCTAssertNotEqual(
            en.noticeToolPinSynced(serverName: "gh"),
            en.noticeToolPolicyUpdated(serverName: "gh")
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
        let wrappedWithSid = makeEntry(name: "gh", client: "cursor", proxyState: .active, serverId: "srv-1")
        let wrappedNoSid = makeEntry(name: "gh-nosid", client: "cursor", proxyState: .active, serverId: nil)

        // IPC 2.5 daemon
        XCTAssertTrue(McpCardHelper.canProbeRemote(globalRemote, supportsV25: true))
        XCTAssertFalse(
            McpCardHelper.canProbeRemote(projectRemote, supportsV25: true),
            "Project-scoped remotes are not probeable via global daemon config"
        )
        XCTAssertTrue(McpCardHelper.canProbeRemote(hermesGlobalRemote, supportsV25: true))
        XCTAssertFalse(McpCardHelper.canProbeRemote(localStdio, supportsV25: true))
        XCTAssertTrue(McpCardHelper.canInspectTools(wrappedWithSid, supportsV25: true))
        XCTAssertFalse(McpCardHelper.canInspectTools(wrappedNoSid, supportsV25: true))
        XCTAssertTrue(McpCardHelper.canSleepAll(supportsV25: true))
        XCTAssertTrue(McpCardHelper.canShareToApps(globalRemote, supportsV25: true))

        // IPC 2.4 daemon: all v2.5-only actions MUST be gated off while v2.4 stdio sync stays enabled.
        XCTAssertFalse(McpCardHelper.canProbeRemote(globalRemote, supportsV25: false))
        XCTAssertFalse(McpCardHelper.canProbeRemote(hermesGlobalRemote, supportsV25: false))
        XCTAssertFalse(McpCardHelper.canInspectTools(wrappedWithSid, supportsV25: false))
        XCTAssertFalse(McpCardHelper.canSleepAll(supportsV25: false))
        XCTAssertFalse(McpCardHelper.canShareToApps(globalRemote, supportsV25: false))
        XCTAssertTrue(McpCardHelper.canShareToApps(wrappedWithSid, supportsV25: false))
    }

    @MainActor
    func testV25CoordinatorGatesProbeAndSleepAllOnIPC24Daemon() async throws {
        // 1. Connected to IPC 2.4 daemon -> supportsDevPorts == true, supportsV25 == false,
        //    and probeRemoteMcp / proxySleepAll must NOT dispatch unsupported RPCs.
        let sock24 = "/tmp/mcppulse-v25-gate24-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sock24)
        let mock24 = try V25HandshakeMockServer(socketPath: sock24, daemonMinor: 4, daemonVersion: "2.4.1")
        let suite24 = "dev.mcppulse.tests.v25.gate24.\(UUID().uuidString)"
        let defaults24 = try XCTUnwrap(UserDefaults(suiteName: suite24))
        defer { defaults24.removePersistentDomain(forName: suite24) }

        let coord24 = AppCoordinator(
            socketPath: sock24,
            userDefaults: defaults24,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )
        coord24.openDashboard()
        coord24.start()

        for _ in 0..<80 {
            if coord24.isConnected && coord24.handshakeReply != nil { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertTrue(coord24.isConnected)
        XCTAssertTrue(coord24.supportsDevPorts)
        XCTAssertFalse(coord24.supportsV25)

        coord24.probeRemoteMcp(client: "cursor", serverName: "linear")
        coord24.proxySleepAll()
        try await Task.sleep(nanoseconds: 100_000_000)

        let cmds24 = await mock24.recordedV25Commands()
        XCTAssertTrue(cmds24.isEmpty, "v2.5 commands must not be sent to an IPC 2.4 daemon, saw: \(cmds24)")
        XCTAssertTrue(
            coord24.dashboardViewModel?.remoteProbeResults.isEmpty == true,
            "IPC 2.4 guard must not store a bogus unreachable probe result"
        )

        // Fully tear down IPC 2.4 coordinator + mock before starting IPC 2.5 mock.
        coord24.closeDashboard()
        coord24.stop()
        await mock24.stopAndWait()
        Darwin.unlink(sock24)

        // 2. Connected to IPC 2.5 daemon -> supportsV25 == true.
        let sock25 = "/tmp/mcppulse-v25-gate25-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sock25)
        defer { Darwin.unlink(sock25) }
        let mock25 = try V25HandshakeMockServer(socketPath: sock25, daemonMinor: 5, daemonVersion: "2.5.0")

        let suite25 = "dev.mcppulse.tests.v25.gate25.\(UUID().uuidString)"
        let defaults25 = try XCTUnwrap(UserDefaults(suiteName: suite25))
        defer { defaults25.removePersistentDomain(forName: suite25) }

        let coord25 = AppCoordinator(
            socketPath: sock25,
            userDefaults: defaults25,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )
        coord25.start()

        for _ in 0..<80 {
            if coord25.isConnected && coord25.supportsV25 { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertTrue(coord25.isConnected)
        XCTAssertTrue(coord25.supportsV25)

        coord25.stop()
        await mock25.stopAndWait()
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

        // Direct pre-persistence write failure keeps existing state interactive (not stale).
        state.applyWriteFailed(message: "invalid argument", mayFollowPersistence: false)
        XCTAssertEqual(state.errorMessage, "invalid argument")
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

    @MainActor
    func testServerToolsSheetPerformWriteAndReloadHandlesPostPersistenceAndUncertainErrors() async throws {
        let l10n = L10n(.en)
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
        let persistedAfterBrokerErr = ServerToolsResponseDto(
            serverId: "srv-1",
            mode: "denylist",
            strictBlock: false,
            driftState: "clean",
            rawTokens: 2_000,
            enabledTokens: 1_500,
            savedTokens: 500,
            tokenGrade: "A",
            tools: [ServerToolInfoDto(name: "read_file", estimatedTokens: 500, enabled: false)]
        )
        let brokerErr = ApiError(
            code: .errBrokerUnavailable,
            message: "tool policy saved in state DB, but connected broker did not confirm ReloadToolPolicies: timeout",
            hint: "Change is saved in state.db; retry this command to confirm live broker enforcement."
        )

        // Classification check
        XCTAssertTrue(ServerToolsSheetState.writeErrorMayFollowPersistence(brokerErr))
        XCTAssertTrue(ServerToolsSheetState.writeErrorMayFollowPersistence(FrameError.unexpectedEOF))
        XCTAssertFalse(
            ServerToolsSheetState.writeErrorMayFollowPersistence(
                ApiError(code: .errInvalidArgument, message: "bad mode")
            )
        )
        XCTAssertFalse(
            ServerToolsSheetState.writeErrorMayFollowPersistence(SocketClientError.missingIdempotencyKey)
        )

        // Case 1: ERR_BROKER_UNAVAILABLE (saved in state.db) + reload succeeds ->
        // refreshes controls to persisted state, tracks broker sync separately by channel,
        // Refresh does NOT clear the warning, broker_applied=false does NOT clear the warning,
        // and non-destructive broker sync retry clears ONLY on broker_applied=true!
        let dec = JSONDecoder()
        let respTrue = try dec.decode(ServerToolsResponseDto.self, from: Data(#"{"server_id":"srv-1","broker_applied":true}"#.utf8))
        let respFalse = try dec.decode(ServerToolsResponseDto.self, from: Data(#"{"server_id":"srv-1","broker_applied":false}"#.utf8))
        let respOmitted = try dec.decode(ServerToolsResponseDto.self, from: Data(#"{"server_id":"srv-1"}"#.utf8))
        XCTAssertEqual(respTrue.brokerApplied, true)
        XCTAssertEqual(respFalse.brokerApplied, false)
        XCTAssertNil(respOmitted.brokerApplied)

        // First unconfirmed save (`broker_applied == false`, e.g., broker offline) MUST create
        // a pending broker-sync warning immediately on a fresh sheet state, survive list reloads,
        // and clear ONLY when `broker_applied == true`.
        var firstSaveState = ServerToolsSheetState(response: initial, isLoading: false)
        XCTAssertFalse(firstSaveState.hasUnconfirmedBrokerSync)
        await ServerToolsSheetState.performWriteAndReload(
            intent: .toggleTool(toolName: "read_file", enabled: false),
            getState: { firstSaveState },
            setState: { firstSaveState = $0 },
            l10n: l10n,
            write: { false },
            reload: { persistedAfterBrokerErr }
        )
        XCTAssertTrue(
            firstSaveState.hasUnconfirmedBrokerSync,
            "First unconfirmed save (broker_applied == false) must create a pending broker-sync warning"
        )
        XCTAssertEqual(
            firstSaveState.pendingBrokerSyncByChannel[.toolPolicy]?.warningMessage,
            l10n.serverToolsBrokerOfflineSyncPendingWarning
        )
        firstSaveState.applyReloadSucceeded(persistedAfterBrokerErr)
        XCTAssertTrue(firstSaveState.hasUnconfirmedBrokerSync, "List reload must not clear first-save broker warning")
        await ServerToolsSheetState.performBrokerSyncRetry(
            channel: .toolPolicy,
            getState: { firstSaveState },
            setState: { firstSaveState = $0 },
            l10n: l10n,
            syncBroker: { true },
            reload: { persistedAfterBrokerErr }
        )
        XCTAssertFalse(firstSaveState.hasUnconfirmedBrokerSync)

        // Reload-only `set_tool_pin_strict_block` wire contract
        let enc = JSONEncoder()
        let reloadPinData = try enc.encode(
            Command.setToolPinStrictBlock(serverId: "srv-1", strictBlock: false, reloadOnly: true)
        )
        let reloadPinObj = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: reloadPinData) as? [String: Any]
        )
        XCTAssertEqual(reloadPinObj["type"] as? String, "set_tool_pin_strict_block")
        XCTAssertEqual(reloadPinObj["reload_only"] as? Bool, true)
        let decodedReloadPin = try dec.decode(Command.self, from: reloadPinData)
        XCTAssertEqual(
            decodedReloadPin,
            .setToolPinStrictBlock(serverId: "srv-1", strictBlock: false, reloadOnly: true)
        )
        let normalPinData = try enc.encode(
            Command.setToolPinStrictBlock(serverId: "srv-1", strictBlock: true)
        )
        let normalPinObj = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: normalPinData) as? [String: Any]
        )
        XCTAssertNil(normalPinObj["reload_only"], "Default reloadOnly=false should be omitted for backwards compatibility")

        var state1 = ServerToolsSheetState(response: initial, isLoading: false)
        var reloadCount1 = 0
        await ServerToolsSheetState.performWriteAndReload(
            intent: .resetPolicy,
            getState: { state1 },
            setState: { state1 = $0 },
            l10n: l10n,
            write: { throw brokerErr },
            reload: {
                reloadCount1 += 1
                return persistedAfterBrokerErr
            }
        )
        XCTAssertEqual(reloadCount1, 1)
        XCTAssertFalse(state1.isMutating)
        XCTAssertFalse(state1.isStaleAfterWrite)
        XCTAssertFalse(state1.controlsDisabled(isConnected: true))
        XCTAssertEqual(state1.response, persistedAfterBrokerErr, "Sheet must reflect saved state.db policy")
        XCTAssertTrue(state1.hasUnconfirmedBrokerSync)
        XCTAssertEqual(state1.pendingBrokerSyncByChannel[.toolPolicy]?.channel, .toolPolicy)
        XCTAssertTrue(
            state1.pendingBrokerSyncByChannel[.toolPolicy]?.warningMessage.contains("saved in state DB") == true
        )

        // Plain Refresh (list read) MUST NOT clear unconfirmed broker sync warning.
        state1.applyReloadSucceeded(persistedAfterBrokerErr)
        XCTAssertTrue(
            state1.hasUnconfirmedBrokerSync,
            "Refreshing list from state.db must NOT clear unconfirmed broker enforcement warning"
        )

        // Retry Broker Sync when broker is offline (`broker_applied == false`) MUST NOT clear warning!
        await ServerToolsSheetState.performBrokerSyncRetry(
            channel: .toolPolicy,
            getState: { state1 },
            setState: { state1 = $0 },
            l10n: l10n,
            syncBroker: { false },
            reload: { persistedAfterBrokerErr }
        )
        XCTAssertNotNil(
            state1.pendingBrokerSyncByChannel[.toolPolicy],
            "Offline broker (broker_applied == false) must NOT clear unconfirmed broker-sync warning"
        )

        // Add `.toolPin` warning on separate channel.
        let strictErr = ApiError(
            code: .errBrokerUnavailable,
            message: "strict-block setting saved in state DB, but connected broker did not confirm ReloadToolPins: timeout"
        )
        await ServerToolsSheetState.performWriteAndReload(
            intent: .updateStrictBlock(enabled: true),
            getState: { state1 },
            setState: { state1 = $0 },
            l10n: l10n,
            write: { throw strictErr },
            reload: { persistedAfterBrokerErr }
        )
        XCTAssertEqual(state1.pendingBrokerSyncs.count, 2)

        // Non-destructive Retry Broker Sync for `.toolPolicy` returning `broker_applied == true`
        // clears ONLY `.toolPolicy` while preserving `.toolPin`.
        await ServerToolsSheetState.performBrokerSyncRetry(
            channel: .toolPolicy,
            getState: { state1 },
            setState: { state1 = $0 },
            l10n: l10n,
            syncBroker: { true },
            reload: { persistedAfterBrokerErr }
        )
        XCTAssertNil(state1.pendingBrokerSyncByChannel[.toolPolicy])
        XCTAssertNotNil(
            state1.pendingBrokerSyncByChannel[.toolPin],
            "Confirming tool policy must not clear an unconfirmed strict-block pin sync"
        )

        // Normal strict-block write returning `broker_applied == false` keeps `.toolPin` warning;
        // returning `broker_applied == true` clears it!
        await ServerToolsSheetState.performWriteAndReload(
            intent: .updateStrictBlock(enabled: false),
            getState: { state1 },
            setState: { state1 = $0 },
            l10n: l10n,
            write: { false },
            reload: { persistedAfterBrokerErr }
        )
        XCTAssertNotNil(state1.pendingBrokerSyncByChannel[.toolPin])

        await ServerToolsSheetState.performBrokerSyncRetry(
            channel: .toolPin,
            getState: { state1 },
            setState: { state1 = $0 },
            l10n: l10n,
            syncBroker: { true },
            reload: { persistedAfterBrokerErr }
        )
        XCTAssertFalse(state1.hasUnconfirmedBrokerSync)

        // Case 2: ERR_BROKER_UNAVAILABLE + follow-up reload ALSO fails ->
        // locks controls (isStaleAfterWrite = true), records `.toolPolicy` warning, and uses write-error-reload-failed wording!
        var state2 = ServerToolsSheetState(response: initial, isLoading: false)
        await ServerToolsSheetState.performWriteAndReload(
            intent: .updatePolicyMode(mode: "allowlist"),
            getState: { state2 },
            setState: { state2 = $0 },
            l10n: l10n,
            write: { throw brokerErr },
            reload: { throw FrameError.unexpectedEOF }
        )
        XCTAssertFalse(state2.isMutating)
        XCTAssertTrue(state2.isStaleAfterWrite)
        XCTAssertTrue(state2.controlsDisabled(isConnected: true), "Old response must NOT remain editable")
        XCTAssertEqual(state2.response, initial)
        XCTAssertEqual(state2.pendingBrokerSyncByChannel[.toolPolicy]?.channel, .toolPolicy)
        XCTAssertTrue(state2.errorMessage?.contains("Reloading current tool state also failed") == true)

        // Clicking Reload Tools clears stale lock while keeping pending broker sync banner intact.
        state2.applyReloadSucceeded(persistedAfterBrokerErr)
        XCTAssertFalse(state2.isStaleAfterWrite)
        XCTAssertNil(state2.errorMessage)
        XCTAssertEqual(state2.pendingBrokerSyncByChannel[.toolPolicy]?.channel, .toolPolicy)

        // Case 3: Uncertain transport EOF during resetPolicy + reload fails ->
        // locks controls, preserves write uncertainty (NEVER says "Policy change was saved"),
        // and does NOT arm a premature confirmed-save broker-sync banner before reconciliation!
        var state3 = ServerToolsSheetState(response: initial, isLoading: false)
        await ServerToolsSheetState.performWriteAndReload(
            intent: .resetPolicy,
            getState: { state3 },
            setState: { state3 = $0 },
            l10n: l10n,
            write: { throw FrameError.unexpectedEOF },
            reload: { throw FrameError.unexpectedEOF }
        )
        XCTAssertTrue(state3.isStaleAfterWrite)
        XCTAssertTrue(state3.controlsDisabled(isConnected: true))
        XCTAssertFalse(state3.hasUnconfirmedBrokerSync, "Uncertain transport error must require reload reconciliation first")
        XCTAssertFalse(
            state3.errorMessage?.contains("Policy change was saved") == true,
            "Uncertain transport write error must NOT claim 'Policy change was saved', got: \(String(describing: state3.errorMessage))"
        )
        XCTAssertTrue(state3.errorMessage?.contains("Reloading current tool state also failed") == true)

        // Case 3b: Write genuinely SUCCEEDS, then post-write reload fails ->
        // uses "Policy change was saved" wording and locks controls until reload!
        var state3b = ServerToolsSheetState(response: initial, isLoading: false)
        await ServerToolsSheetState.performWriteAndReload(
            intent: .toggleTool(toolName: "read_file", enabled: false),
            getState: { state3b },
            setState: { state3b = $0 },
            l10n: l10n,
            write: { true },
            reload: { throw FrameError.unexpectedEOF }
        )
        XCTAssertTrue(state3b.isStaleAfterWrite)
        XCTAssertTrue(state3b.errorMessage?.contains("Policy change was saved") == true)

        // Case 4: Definite pre-persistence terminal error (ERR_INVALID_ARGUMENT) ->
        // skips reload, does not record unconfirmed broker sync, and keeps unchanged controls unlocked.
        var state4 = ServerToolsSheetState(response: initial, isLoading: false)
        var reloadCount4 = 0
        await ServerToolsSheetState.performWriteAndReload(
            intent: .updatePolicyMode(mode: "bogus"),
            getState: { state4 },
            setState: { state4 = $0 },
            l10n: l10n,
            write: { throw ApiError(code: .errInvalidArgument, message: "unknown mode") },
            reload: {
                reloadCount4 += 1
                return persistedAfterBrokerErr
            }
        )
        XCTAssertEqual(reloadCount4, 0)
        XCTAssertFalse(state4.isStaleAfterWrite)
        XCTAssertFalse(state4.hasUnconfirmedBrokerSync)
        XCTAssertFalse(state4.controlsDisabled(isConnected: true))
        XCTAssertEqual(state4.response, initial)
        XCTAssertTrue(state4.errorMessage?.contains("unknown mode") == true)
    }

    // MARK: - 9. CodeRabbit Round 3 & 4 Regressions (Focus Search, Endpoint-Bound Probes, Superseded Drift)

    @MainActor
    func testFocusSearchAvailabilityEnabledOnlyOnConnectedSearchTabs() async throws {
        // 1. IPC 2.5 daemon -> MCP, Apps, Ports enabled; Settings, Audit disabled.
        let sockPath = "/tmp/mcppulse-v25-focus-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        let mock = try V25HandshakeMockServer(socketPath: sockPath, daemonMinor: 5, daemonVersion: "2.5.0")

        let suite = "dev.mcppulse.tests.v25.focus.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            isAppActiveForPortsPolling: { false },
            peerVerifier: { _ in }
        )
        coord.openDashboard()
        XCTAssertFalse(coord.canFocusSearch, "Disconnected dashboard must disable Focus Search")

        coord.start()
        for _ in 0..<80 {
            if coord.isConnected && coord.supportsV25 { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertTrue(coord.isConnected)
        let vm = try XCTUnwrap(coord.dashboardViewModel)

        for tab in [DashboardTab.mcp, .apps, .ports] {
            coord.selectDashboardTab(tab)
            XCTAssertTrue(coord.canFocusSearch, "Connected \(tab.rawValue) tab must enable Focus Search")
            let before = vm.searchFocusNonce
            coord.requestFocusSearch()
            XCTAssertEqual(vm.searchFocusNonce, before + 1)
        }

        for tab in [DashboardTab.profiles, .audit] {
            coord.selectDashboardTab(tab)
            XCTAssertFalse(coord.canFocusSearch, "Tab \(tab.rawValue) has no search field and must disable Focus Search")
            let before = vm.searchFocusNonce
            coord.requestFocusSearch()
            XCTAssertEqual(vm.searchFocusNonce, before, "⌘F must not advance searchFocusNonce on \(tab.rawValue)")
        }

        coord.closeDashboard()
        XCTAssertFalse(coord.canFocusSearch)
        coord.stop()
        await mock.stopAndWait()
        Darwin.unlink(sockPath)

        // 2. IPC 2.3 daemon (`supportsDevPorts == false`) -> MCP & Apps enabled, Ports disabled!
        let sock23 = "/tmp/mcppulse-v23-focus-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sock23)
        defer { Darwin.unlink(sock23) }
        let mock23 = try V25HandshakeMockServer(socketPath: sock23, daemonMinor: 3, daemonVersion: "2.3.0")

        let suite23 = "dev.mcppulse.tests.v23.focus.\(UUID().uuidString)"
        let defaults23 = try XCTUnwrap(UserDefaults(suiteName: suite23))
        defer { defaults23.removePersistentDomain(forName: suite23) }

        let coord23 = AppCoordinator(
            socketPath: sock23,
            userDefaults: defaults23,
            initialLanguage: .en,
            isAppActiveForPortsPolling: { false },
            peerVerifier: { _ in }
        )
        coord23.openDashboard()
        coord23.start()
        for _ in 0..<80 {
            if coord23.isConnected && coord23.handshakeReply != nil { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertTrue(coord23.isConnected)
        XCTAssertFalse(coord23.supportsDevPorts)
        let vm23 = try XCTUnwrap(coord23.dashboardViewModel)

        for tab in [DashboardTab.mcp, .apps] {
            coord23.selectDashboardTab(tab)
            XCTAssertTrue(coord23.canFocusSearch, "IPC 2.3 must keep Focus Search enabled on \(tab.rawValue)")
        }
        coord23.selectDashboardTab(.ports)
        XCTAssertFalse(coord23.canFocusSearch, "IPC 2.3 must disable Focus Search on Ports tab while Ports search is disabled")
        let beforePorts23 = vm23.searchFocusNonce
        coord23.requestFocusSearch()
        XCTAssertEqual(vm23.searchFocusNonce, beforePorts23)

        coord23.closeDashboard()
        coord23.stop()
        await mock23.stopAndWait()
    }

    @MainActor
    func testRemoteProbeResultsBoundToEndpointAndDropStaleInFlightCompletions() async throws {
        // Pure URL canonicalization checks (scheme/host lowercased, numeric/default port normalized,
        // path case & `<redacted>` preserved)
        XCTAssertEqual(
            AppCoordinator.canonicalRemoteUrlForComparison("HTTPS://EXAMPLE.ORG/mcp"),
            "https://example.org/mcp"
        )
        XCTAssertEqual(
            AppCoordinator.canonicalRemoteUrlForComparison("https://EXAMPLE.org:08443/mcp"),
            "https://example.org:8443/mcp"
        )
        XCTAssertEqual(
            AppCoordinator.canonicalRemoteUrlForComparison("https://example.org:0443/mcp"),
            "https://example.org/mcp"
        )
        XCTAssertEqual(
            AppCoordinator.canonicalRemoteUrlForComparison("http://example.org:0080/MCP"),
            "http://example.org/MCP"
        )
        XCTAssertEqual(
            AppCoordinator.canonicalRemoteUrlForComparison("https://[::1]:08443/token/<redacted>/Mcp"),
            "https://[::1]:8443/token/<redacted>/Mcp"
        )
        XCTAssertEqual(
            AppCoordinator.canonicalRemoteUrlForComparison("https://EXAMPLE.org:8443/token/<redacted>/Mcp"),
            "https://example.org:8443/token/<redacted>/Mcp"
        )
        XCTAssertNotEqual(
            AppCoordinator.canonicalRemoteUrlForComparison("https://example.org/MCP"),
            AppCoordinator.canonicalRemoteUrlForComparison("https://example.org/mcp"),
            "Path case must be preserved"
        )
        XCTAssertEqual(
            AppCoordinator.canonicalRemoteUrlForComparison("https://EXAMPLE.org:/mcp"),
            "https://example.org:/mcp",
            "Explicit empty port must preserve trailing colon"
        )
        XCTAssertNotEqual(
            AppCoordinator.canonicalRemoteUrlForComparison("https://example.org:/mcp"),
            AppCoordinator.canonicalRemoteUrlForComparison("https://example.org/mcp"),
            "Empty port must remain distinct from omitted port in probe cache key"
        )
        XCTAssertEqual(
            AppCoordinator.canonicalRemoteUrlForComparison("https://[::1]:/mcp"),
            "https://[::1]:/mcp"
        )

        let sockPath = "/tmp/mcppulse-v25-probe-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }
        let mock = try V25HandshakeMockServer(socketPath: sockPath, daemonMinor: 5, daemonVersion: "2.5.0")

        let suite = "dev.mcppulse.tests.v25.probe.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            isAppActiveForPortsPolling: { false },
            peerVerifier: { _ in }
        )

        do {
            // Bounded deadline check: paused waiter MUST fail cleanly on timeout if no probe arrives.
            await mock.armProbePause()
            do {
                try await mock.waitForProbeRequest(timeoutSeconds: 0.05)
                XCTFail("Expected waitForProbeRequest to time out when no request is sent")
            } catch is V25MockTimeoutError {
                // Expected bounded failure
            }

            coord.openDashboard()
            coord.start()
            for _ in 0..<80 {
                if coord.isConnected && coord.supportsV25 { break }
                try await Task.sleep(nanoseconds: 25_000_000)
            }
            XCTAssertTrue(coord.isConnected)
            let vm = try XCTUnwrap(coord.dashboardViewModel)

            let entryUrlA = makeEntry(
                name: "linear",
                client: "cursor",
                isRemote: true,
                projectScoped: false,
                remoteUrlDisplay: "https://EXAMPLE.org:08443/mcp",
                remoteTransport: "streamable_http"
            )
            let entryUrlB = makeEntry(
                name: "linear",
                client: "cursor",
                isRemote: true,
                projectScoped: false,
                remoteUrlDisplay: "https://b.example/mcp",
                remoteTransport: "streamable_http"
            )
            let projectSameUrlA = makeEntry(
                name: "linear",
                client: "cursor",
                isRemote: true,
                projectScoped: true,
                remoteUrlDisplay: "https://EXAMPLE.org:08443/mcp",
                remoteTransport: "streamable_http"
            )

            // 1. Probe URL A (uppercase host + leading-zero port in snapshot, canonical host:port in daemon reply) -> ACCEPTED!
            coord.applySnapshot(makeSnapshot(reviewQueue: [], mcps: [entryUrlA]))
            await mock.setProbeReply(urlDisplay: "https://example.org:8443/mcp")
            coord.probeRemoteMcp(for: entryUrlA)
            for _ in 0..<80 {
                if vm.trackedTaskCount == 0 && vm.probeResult(for: entryUrlA) != nil { break }
                try await Task.sleep(nanoseconds: 15_000_000)
            }
            XCTAssertEqual(vm.probeResult(for: entryUrlA)?.reachable, true)
            XCTAssertEqual(vm.probeResult(for: entryUrlA)?.urlDisplay, "https://example.org:8443/mcp")
            XCTAssertNil(vm.probeResult(for: entryUrlB), "New URL must never display previous endpoint's probe result")
            XCTAssertNil(vm.probeResult(for: projectSameUrlA), "Project-scoped row must never display global probe result")

            // 2. Config changes from URL A -> URL B: existing cached result for URL A is immediately invalidated.
            coord.applySnapshot(makeSnapshot(reviewQueue: [], mcps: [entryUrlB]))
            XCTAssertTrue(vm.remoteProbeResults.isEmpty, "Changing endpoint URL must prune old cached probe result")
            XCTAssertNil(vm.probeResult(for: entryUrlA))
            XCTAssertNil(vm.probeResult(for: entryUrlB))

            // 3. Deterministic late in-flight probe race with bounded deadline: mock pauses reply until URL flips B -> A -> B,
            //    then releases reply and we wait for tracked probe task to settle before asserting discard!
            await mock.setProbeReply(urlDisplay: "https://b.example/mcp")
            await mock.armProbePause()
            coord.probeRemoteMcp(for: entryUrlB)
            XCTAssertTrue(vm.isProbingRemote(for: entryUrlB))
            try await mock.waitForProbeRequest(timeoutSeconds: 3.0)
            coord.applySnapshot(makeSnapshot(reviewQueue: [], mcps: [entryUrlA]))
            XCTAssertFalse(vm.isProbingRemote(for: entryUrlB))
            coord.applySnapshot(makeSnapshot(reviewQueue: [], mcps: [entryUrlB]))
            await mock.releaseProbeReply()
            for _ in 0..<80 {
                if vm.trackedTaskCount == 0 { break }
                try await Task.sleep(nanoseconds: 15_000_000)
            }
            XCTAssertEqual(vm.trackedTaskCount, 0)
            XCTAssertNil(
                vm.probeResult(for: entryUrlB),
                "Late completion from an invalidated probe must not restore stale result"
            )

            // 4. Deterministic disk-vs-snapshot URL mismatch: daemon probed URL B while card showed URL A -> drop result!
            coord.applySnapshot(makeSnapshot(reviewQueue: [], mcps: [entryUrlA]))
            await mock.setProbeReply(urlDisplay: "https://b.example/mcp")
            await mock.armProbePause()
            coord.probeRemoteMcp(for: entryUrlA)
            try await mock.waitForProbeRequest(timeoutSeconds: 3.0)
            await mock.releaseProbeReply()
            for _ in 0..<80 {
                if vm.trackedTaskCount == 0 { break }
                try await Task.sleep(nanoseconds: 15_000_000)
            }
            XCTAssertEqual(vm.trackedTaskCount, 0)
            XCTAssertNil(
                vm.probeResult(for: entryUrlA),
                "Mismatched probed URL must not be attached to stale card endpoint"
            )

            coord.closeDashboard()
            coord.stop()
            await mock.stopAndWait()
        } catch {
            coord.closeDashboard()
            coord.stop()
            await mock.stopAndWait()
            throw error
        }
    }

    @MainActor
    func testBrokerSyncRetryUsesReloadOnlyFreshKeysRejectsReplayedAckAndPersistsAcrossSheetReopen() async throws {
        let sockPath = "/tmp/mcppulse-v25-sync-\(getpid())-\(Int.random(in: 1...9999)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }
        let mock = try V25HandshakeMockServer(socketPath: sockPath, daemonMinor: 5, daemonVersion: "2.5.0")

        let suite = "dev.mcppulse.tests.v25.sync.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: sockPath,
            userDefaults: defaults,
            initialLanguage: .en,
            isAppActiveForPortsPolling: { false },
            peerVerifier: { _ in }
        )

        do {
            coord.start()
            for _ in 0..<80 {
                if coord.isConnected && coord.supportsV25 { break }
                try await Task.sleep(nanoseconds: 25_000_000)
            }
            XCTAssertTrue(coord.isConnected)

            // 1. Persisting pending broker-sync warnings per channel on coordinator survives sheet close/reopen
            //    AND clearing one channel NEVER erases a concurrent warning on the sibling channel!
            let policyWarning = PendingBrokerSync(
                channel: .toolPolicy,
                warningMessage: "policy saved in state DB, broker offline"
            )
            let pinWarning = PendingBrokerSync(
                channel: .toolPin,
                warningMessage: "strict-block saved in state DB, broker offline"
            )
            coord.setPendingBrokerSync(policyWarning, for: "srv-1", channel: .toolPolicy)
            coord.setPendingBrokerSync(pinWarning, for: "srv-1", channel: .toolPin)
            let reopenedState = ServerToolsSheetState(
                pendingBrokerSyncByChannel: coord.pendingBrokerSyncByChannel(for: "srv-1")
            )
            XCTAssertEqual(reopenedState.pendingBrokerSyncByChannel[.toolPolicy], policyWarning)
            XCTAssertEqual(reopenedState.pendingBrokerSyncByChannel[.toolPin], pinWarning)
            XCTAssertTrue(coord.pendingBrokerSyncByChannel(for: "srv-other").isEmpty)

            // Clearing `.toolPin` leaves `.toolPolicy` intact (per-channel update, never whole-map overwrite).
            coord.setPendingBrokerSync(nil, for: "srv-1", channel: .toolPin)
            XCTAssertEqual(coord.pendingBrokerSyncByChannel(for: "srv-1")[.toolPolicy], policyWarning)
            XCTAssertNil(coord.pendingBrokerSyncByChannel(for: "srv-1")[.toolPin])

            // 2. Replayed ACK (`replayed: true, broker_applied: true`) MUST NOT confirm broker sync!
            await mock.setGovernanceReply(brokerApplied: true, replayed: true)
            let policyReplayed = try await coord.retryServerToolPolicyBrokerSync(
                serverId: "srv-1",
                serverName: "github"
            )
            let pinReplayed = try await coord.retryToolPinBrokerSync(
                serverId: "srv-1",
                serverName: "github"
            )
            XCTAssertFalse(policyReplayed, "Replayed reload ACK must not clear broker-sync warning")
            XCTAssertFalse(pinReplayed, "Replayed pin reload ACK must not clear broker-sync warning")

            // 3. Fresh non-replayed ACK (`replayed: false, broker_applied: true`) confirms sync,
            //    sets accurate sync banner copy (distinct from policy-edit copy), and sends
            //    DISTINCT fresh idempotency keys + `reload_only: true` for pin sync!
            await mock.setGovernanceReply(brokerApplied: true, replayed: false)
            let policyFresh = try await coord.retryServerToolPolicyBrokerSync(
                serverId: "srv-1",
                serverName: "github"
            )
            XCTAssertTrue(policyFresh)
            XCTAssertEqual(coord.bannerNotice, L10n(.en).noticeToolPolicySynced(serverName: "github"))

            let pinFresh = try await coord.retryToolPinBrokerSync(
                serverId: "srv-1",
                serverName: "github"
            )
            XCTAssertTrue(pinFresh)
            XCTAssertEqual(coord.bannerNotice, L10n(.en).noticeToolPinSynced(serverName: "github"))

            let govCalls = await mock.recordedGovernanceCalls()
            XCTAssertEqual(govCalls.count, 4)
            let policyCalls = govCalls.filter { $0.command == "set_server_tool_policy" }
            let pinCalls = govCalls.filter { $0.command == "set_tool_pin_strict_block" }
            XCTAssertEqual(policyCalls.count, 2)
            XCTAssertEqual(pinCalls.count, 2)
            let firstPolicyCall = try XCTUnwrap(policyCalls.first)
            let secondPolicyCall = try XCTUnwrap(policyCalls.dropFirst().first)
            let firstPinCall = try XCTUnwrap(pinCalls.first)
            let secondPinCall = try XCTUnwrap(pinCalls.dropFirst().first)
            XCTAssertNotEqual(
                firstPolicyCall.idempotencyKey,
                secondPolicyCall.idempotencyKey,
                "Each policy broker-sync retry must generate a fresh idempotency key"
            )
            XCTAssertNotEqual(
                firstPinCall.idempotencyKey,
                secondPinCall.idempotencyKey,
                "Each pin broker-sync retry must generate a fresh idempotency key"
            )
            XCTAssertTrue(
                pinCalls.allSatisfy(\.reloadOnly),
                "Pin broker-sync retry must always send reload_only: true"
            )

            // Clearing remaining channel removes server entry cleanly from coordinator map.
            coord.setPendingBrokerSync(nil, for: "srv-1", channel: .toolPolicy)
            XCTAssertTrue(coord.pendingServerToolsBrokerSync.isEmpty)

            coord.stop()
            await mock.stopAndWait()
        } catch {
            coord.stop()
            await mock.stopAndWait()
            throw error
        }
    }

    @MainActor
    func testResolveReviewItemReportsSupersededDriftInsteadOfConfirming() throws {
        let suite = "dev.mcppulse.tests.v25.superseded.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let coord = AppCoordinator(
            socketPath: "/tmp/mcppulse-v25-superseded-\(UUID().uuidString).sock",
            userDefaults: defaults,
            initialLanguage: .en,
            peerVerifier: { _ in }
        )

        // 1. Superseded drift response (`resolved: false`, `superseded_by_newer_drift: true`)
        coord.bannerNotice = "Previous success"
        let supersededPayload: JSONValue = .object([
            "resolved": .bool(false),
            "approved": .bool(true),
            "superseded_by_newer_drift": .bool(true),
            "server": .string("github"),
        ])
        let notice1 = coord.applyReviewResolutionResult(
            supersededPayload,
            instanceKey: "drift:srv-gh",
            approve: true
        )
        XCTAssertNil(notice1, "Superseded resolution must NOT produce a confirmation banner notice")
        XCTAssertNil(coord.bannerNotice, "Stale green banner must be cleared when superseded warning fires")
        XCTAssertEqual(
            coord.warningNotice,
            L10n(.en).noticeReviewSupersededByNewerDrift("github")
        )

        // 2. Unresolved non-superseded response (`resolved: false`)
        let unresolvedPayload: JSONValue = .object([
            "resolved": .bool(false),
            "server": .string("linear"),
        ])
        let notice2 = coord.applyReviewResolutionResult(
            unresolvedPayload,
            instanceKey: "drift:srv-lin",
            approve: false
        )
        XCTAssertNil(notice2)
        XCTAssertEqual(coord.warningNotice, L10n(.en).noticeReviewNotResolved("linear"))

        // 3. Normal resolved approval & rejection preserve confirmation notices and clear warningNotice.
        let resolvedPayload: JSONValue = .object([
            "resolved": .bool(true),
            "approved": .bool(true),
        ])
        let notice3 = coord.applyReviewResolutionResult(
            resolvedPayload,
            instanceKey: "drift:srv-gh",
            approve: true
        )
        XCTAssertEqual(notice3, L10n(.en).noticeReviewApproved("drift:srv-gh"))
        XCTAssertNil(coord.warningNotice)

        let notice4 = coord.applyReviewResolutionResult(
            resolvedPayload,
            instanceKey: "drift:srv-gh",
            approve: false
        )
        XCTAssertEqual(notice4, L10n(.en).noticeReviewRejected("drift:srv-gh"))
    }

    // MARK: - Helpers

    private func makeEntry(
        name: String,
        client: String,
        isRemote: Bool = false,
        projectScoped: Bool = false,
        canWrap: Bool = true,
        proxyState: ProxyInstanceStateDto = .direct,
        serverId: String? = nil,
        remoteUrlDisplay: String? = nil,
        remoteTransport: String? = nil,
        remoteHasHeaders: Bool = false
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
            isRemote: isRemote,
            remoteTransport: remoteTransport,
            remoteUrlDisplay: remoteUrlDisplay,
            remoteHasHeaders: remoteHasHeaders
        )
    }

    private func makeSnapshot(
        reviewQueue: [ReviewQueueItemDto],
        mcps: [McpEntryDto] = []
    ) -> FullSnapshotDto {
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
            mcps: mcps,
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

    func testSharedPoolByServerIdAndSettingsDraftDoNotTrapOnDuplicateKeys() throws {
        let poolEntries: [SharedPoolEntryDto] = [
            SharedPoolEntryDto(
                serverId: "opencode_jsonc__codegraph",
                serverName: "codegraph",
                shareMode: "ISOLATE_PER_CWD",
                state: .sleeping,
                attachedClients: ["opencode"],
                cwd: "/tmp/ws-a",
                physFootprintMb: 0,
                savedMb: 67,
                inFlightCalls: 0,
                lastCallUnixMs: 1_000,
                manifestCached: true,
                toolsCount: 1,
                safetyClass: "stateless"
            ),
            SharedPoolEntryDto(
                serverId: "opencode_jsonc__codegraph",
                serverName: "codegraph",
                shareMode: "ISOLATE_PER_CWD",
                state: .sleeping,
                attachedClients: ["opencode"],
                cwd: "/tmp/ws-b",
                physFootprintMb: 0,
                savedMb: 61,
                inFlightCalls: 0,
                lastCallUnixMs: 2_000,
                manifestCached: true,
                toolsCount: 1,
                safetyClass: "stateless"
            ),
            SharedPoolEntryDto(
                serverId: "opencode_jsonc__codegraph",
                serverName: "codegraph",
                shareMode: "ISOLATE_PER_CWD",
                state: .active,
                attachedClients: ["antigravity"],
                cwd: "/tmp/ws-b",
                pid: 82518,
                physFootprintMb: 60,
                savedMb: 0,
                inFlightCalls: 2,
                lastCallUnixMs: 3_000,
                idleSecondsRemaining: 45,
                manifestCached: true,
                toolsCount: 1,
                safetyClass: "stateless"
            ),
            SharedPoolEntryDto(
                serverId: "antigravity__skill-manager",
                serverName: "skill-manager",
                shareMode: "ISOLATE_PER_CWD",
                state: .sleeping,
                cwd: "/",
                savedMb: 10,
                manifestCached: true,
                toolsCount: 2,
                safetyClass: "stateless"
            ),
        ]

        // Same (serverId, cwd) with different state/pid must have distinct Identifiable IDs.
        XCTAssertNotEqual(poolEntries[1].id, poolEntries[2].id)

        let byServerId = McpCardHelper.sharedPoolByServerId(poolEntries)
        XCTAssertEqual(byServerId.count, 2)
        let aggregated = try XCTUnwrap(byServerId["opencode_jsonc__codegraph"])
        XCTAssertEqual(aggregated.savedMb, 128)
        XCTAssertEqual(aggregated.physFootprintMb, 60)
        XCTAssertEqual(aggregated.inFlightCalls, 2)
        XCTAssertEqual(aggregated.state, .active)
        XCTAssertEqual(aggregated.pid, 82518)
        XCTAssertEqual(aggregated.lastCallUnixMs, 3_000)
        XCTAssertEqual(aggregated.idleSecondsRemaining, 45)
        XCTAssertEqual(Set(aggregated.attachedClients), Set(["opencode", "antigravity"]))
        XCTAssertEqual(byServerId["antigravity__skill-manager"]?.savedMb, 10)

        let snapshotWithDupAutoWrap = FullSnapshotDto(
            seq: 2,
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
            sharedPool: poolEntries,
            autoWrap: AutoWrapSummaryDto(
                clients: [
                    AutoWrapClientPolicyDto(client: "opencode_jsonc", enabled: false),
                    AutoWrapClientPolicyDto(client: "opencode_jsonc", enabled: true),
                ]
            )
        )
        let draft = SettingsDraft(snapshot: snapshotWithDupAutoWrap)
        XCTAssertEqual(draft.autoWrapPolicies["opencode_jsonc"], true)
    }
}

private struct V25MockTimeoutError: Error, Sendable {
    let message: String
}

private struct V25RecordedGovernanceCall: Sendable, Equatable {
    let command: String
    let idempotencyKey: String?
    let reloadOnly: Bool
}

private actor V25MockRecorder {
    var v25Commands: [String] = []
    var governanceCalls: [V25RecordedGovernanceCall] = []
    var probeUrlDisplay: String?
    var governanceBrokerApplied: Bool = true
    var governanceReplayed: Bool = false
    private var pauseNextProbe = false
    private var probeArrived = false
    private var arrivalWaiter: (id: UUID, cont: CheckedContinuation<Void, Error>)?
    private var releaseWaiter: CheckedContinuation<Void, Never>?

    func record(_ name: String) {
        v25Commands.append(name)
    }

    func recordGovernance(command: String, idempotencyKey: String?, reloadOnly: Bool) -> (Bool, Bool) {
        governanceCalls.append(
            V25RecordedGovernanceCall(
                command: command,
                idempotencyKey: idempotencyKey,
                reloadOnly: reloadOnly
            )
        )
        return (governanceBrokerApplied, governanceReplayed)
    }

    func setGovernanceReply(brokerApplied: Bool, replayed: Bool) {
        governanceBrokerApplied = brokerApplied
        governanceReplayed = replayed
    }

    func setProbeReply(urlDisplay: String?) {
        probeUrlDisplay = urlDisplay
    }

    func armProbePause() {
        pauseNextProbe = true
        probeArrived = false
    }

    private func cancelArrivalWaiter(id: UUID, error: Error) {
        if let waiter = arrivalWaiter, waiter.id == id {
            arrivalWaiter = nil
            pauseNextProbe = false
            waiter.cont.resume(throwing: error)
        }
    }

    func waitForProbeRequest(timeoutSeconds: Double = 5.0) async throws {
        if probeArrived {
            probeArrived = false
            return
        }
        let waiterId = UUID()
        let timeoutNs = UInt64(max(0.01, timeoutSeconds) * 1_000_000_000)
        let deadlineTask = Task {
            try? await Task.sleep(nanoseconds: timeoutNs)
            guard !Task.isCancelled else { return }
            self.cancelArrivalWaiter(
                id: waiterId,
                error: V25MockTimeoutError(message: "Timed out waiting for probe_remote_mcp request")
            )
        }
        defer { deadlineTask.cancel() }

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                if self.probeArrived {
                    self.probeArrived = false
                    cont.resume()
                } else {
                    self.arrivalWaiter = (id: waiterId, cont: cont)
                }
            }
        } onCancel: {
            Task {
                await self.cancelArrivalWaiter(id: waiterId, error: CancellationError())
            }
        }
        probeArrived = false
    }

    func releaseProbeReply() {
        pauseNextProbe = false
        if let waiter = arrivalWaiter {
            arrivalWaiter = nil
            waiter.cont.resume(throwing: CancellationError())
        }
        if let waiter = releaseWaiter {
            releaseWaiter = nil
            waiter.resume()
        }
    }

    func handleProbeArrival() async -> String? {
        if pauseNextProbe {
            probeArrived = true
            if let waiter = arrivalWaiter {
                arrivalWaiter = nil
                waiter.cont.resume()
            }
            await withCheckedContinuation { cont in
                if !pauseNextProbe {
                    cont.resume()
                } else {
                    releaseWaiter = cont
                }
            }
        }
        return probeUrlDisplay
    }
}

private final class V25MockLifecycle: @unchecked Sendable {
    private let lock = NSLock()
    private var stopped = false
    private var connFds: Set<Int32> = []
    private var connTasks: [Task<Void, Never>] = []

    var isStopped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    func registerConn(_ fd: Int32) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if stopped { return false }
        connFds.insert(fd)
        return true
    }

    func unregisterConn(_ fd: Int32) {
        lock.lock()
        connFds.remove(fd)
        lock.unlock()
    }

    func addTask(_ task: Task<Void, Never>) {
        lock.lock()
        connTasks.append(task)
        lock.unlock()
    }

    func markStoppedAndSnapshotFds() -> [Int32] {
        lock.lock()
        defer { lock.unlock() }
        stopped = true
        return Array(connFds)
    }

    func drainFinalFdsAndTasks() -> ([Int32], [Task<Void, Never>]) {
        lock.lock()
        defer { lock.unlock() }
        let fds = Array(connFds)
        let tasks = connTasks
        connTasks.removeAll()
        return (fds, tasks)
    }
}

private func pollReadable(fd: Int32, lifecycle: V25MockLifecycle) -> Bool {
    while !lifecycle.isStopped {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let rc = Darwin.poll(&pfd, 1, 25)
        if rc > 0 {
            return (pfd.revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0
        }
        if rc < 0 && errno != EINTR {
            return false
        }
    }
    return false
}

private func readExactWithStop(fd: Int32, count: Int, lifecycle: V25MockLifecycle) -> [UInt8]? {
    var buffer = [UInt8](repeating: 0, count: count)
    var got = 0
    while got < count {
        guard pollReadable(fd: fd, lifecycle: lifecycle) else { return nil }
        let n = buffer.withUnsafeMutableBytes { buf in
            Darwin.recv(fd, buf.baseAddress!.advanced(by: got), count - got, 0)
        }
        if n <= 0 { return nil }
        got += n
    }
    return buffer
}

private final class V25HandshakeMockServer: @unchecked Sendable {
    private var listenFd: Int32 = -1
    private var acceptTask: Task<Void, Never>?
    private let recorder = V25MockRecorder()
    private let lifecycle = V25MockLifecycle()

    func recordedV25Commands() async -> [String] {
        await recorder.v25Commands
    }

    func recordedGovernanceCalls() async -> [V25RecordedGovernanceCall] {
        await recorder.governanceCalls
    }

    func setGovernanceReply(brokerApplied: Bool, replayed: Bool) async {
        await recorder.setGovernanceReply(brokerApplied: brokerApplied, replayed: replayed)
    }

    func setProbeReply(urlDisplay: String?) async {
        await recorder.setProbeReply(urlDisplay: urlDisplay)
    }

    func armProbePause() async {
        await recorder.armProbePause()
    }

    func waitForProbeRequest(timeoutSeconds: Double = 5.0) async throws {
        try await recorder.waitForProbeRequest(timeoutSeconds: timeoutSeconds)
    }

    func releaseProbeReply() async {
        await recorder.releaseProbeReply()
    }

    init(socketPath: String, daemonMinor: Int, daemonVersion: String) throws {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw SocketClientError.connectionFailed(errno, "socket failed")
        }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, b) in pathBytes.enumerated() { raw[idx] = b }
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
        let rec = self.recorder
        let life = self.lifecycle

        self.acceptTask = Task.detached {
            for _ in 0..<32 {
                guard pollReadable(fd: fd, lifecycle: life) else { break }
                let connFd = Darwin.accept(fd, nil, nil)
                if connFd < 0 { break }
                guard life.registerConn(connFd) else {
                    Darwin.close(connFd)
                    break
                }
                let connTask = Task.detached {
                    var noSigPipe: Int32 = 1
                    _ = Darwin.setsockopt(connFd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
                    defer {
                        life.unregisterConn(connFd)
                        Darwin.close(connFd)
                    }

                    while !life.isStopped {
                        guard let header = readExactWithStop(fd: connFd, count: 5, lifecycle: life) else {
                            return
                        }
                        let len = Int(header[1..<5].reduce(0 as UInt32) { ($0 << 8) | UInt32($1) })
                        guard let payload = readExactWithStop(fd: connFd, count: len, lifecycle: life) else {
                            return
                        }
                        guard let req = try? JSONDecoder().decode(RequestEnvelope.self, from: Data(payload)) else {
                            return
                        }
                        let reqId = req.requestId.uuidString.lowercased()
                        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000.0)
                        let respJson: String

                        switch req.command {
                        case .handshake:
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"daemon_major":2,"daemon_minor":\#(daemonMinor),"daemon_version":"\#(daemonVersion)","capabilities":[]}}}"#
                        case .getSnapshot:
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"seq":1,"timestamp_unix_ms":\(nowMs),"system_memory":{"total_bytes":17179869184,"used_bytes":8589934592,"wired_bytes":0,"compressed_bytes":0,"active_bytes":0,"inactive_bytes":0,"free_bytes":8589934592,"swap_total_bytes":0,"swap_used_bytes":0,"pressure":"normal"},"mcps":[],"apps":[],"profiles":[],"auto_reap_settings":{"auto_clean_orphans":false,"auto_idle_enabled":false,"idle_minutes":15,"protected_apps":[]},"daemon_pid":42,"daemon_self_mb":10,"foreground_state_unknown":false,"daemon_version":"\(daemonVersion)"}}}
                            """
                        case .status:
                            respJson = """
                            {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"ram":"8.0/16GB","pressure":"green","mcp_on":0,"dup":0,"dup_mb":0,"orphan":0,"can_free_mb":0,"seq":2,"summary":"ok","sleeping":0,"saved_mb":0,"broker_alive":true}}}
                            """
                        case .getAudit:
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":[]}}"#
                        case .probeRemoteMcp(let client, let serverName):
                            await rec.record("probe_remote_mcp")
                            let probeUrl = await rec.handleProbeArrival()
                            if let probeUrl {
                                respJson = """
                                {"request_id":"\(reqId)","replayed":false,"payload":{"ok":{"client":"\(client)","server_name":"\(serverName)","url_display":"\(probeUrl)","reachable":true,"status_code":200,"latency_ms":12,"detected_transport":"streamable_http","deprecated_sse":false,"oauth_required":false,"authorization_servers":[],"scopes_supported":[]}}}
                                """
                            } else {
                                respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"error":{"code":"ERR_UNSUPPORTED_COMMAND","message":"unsupported"}}}"#
                            }
                        case .setServerToolPolicy(let serverId, _, _, _):
                            let (brokerApplied, replayed) = await rec.recordGovernance(
                                command: "set_server_tool_policy",
                                idempotencyKey: req.idempotencyKey,
                                reloadOnly: false
                            )
                            respJson = """
                            {"request_id":"\(reqId)","replayed":\(replayed ? "true" : "false"),"payload":{"ok":{"server_id":"\(serverId)","mode":"denylist","strict_block":false,"drift_state":"clean","raw_tokens":0,"enabled_tokens":0,"saved_tokens":0,"token_grade":"A","tools":[],"broker_applied":\(brokerApplied ? "true" : "false")}}}
                            """
                        case .setToolPinStrictBlock(let serverId, let strictBlock, let reloadOnly):
                            let (brokerApplied, replayed) = await rec.recordGovernance(
                                command: "set_tool_pin_strict_block",
                                idempotencyKey: req.idempotencyKey,
                                reloadOnly: reloadOnly
                            )
                            respJson = """
                            {"request_id":"\(reqId)","replayed":\(replayed ? "true" : "false"),"payload":{"ok":{"ok":true,"server_id":"\(serverId)","strict_block":\(strictBlock ? "true" : "false"),"drift_state":"clean","broker_applied":\(brokerApplied ? "true" : "false")}}}
                            """
                        case .proxySleepAll:
                            await rec.record("proxy_sleep_all")
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"error":{"code":"ERR_UNSUPPORTED_COMMAND","message":"unsupported"}}}"#
                        case .subscribeEvents:
                            while pollReadable(fd: connFd, lifecycle: life) {
                                var probe: UInt8 = 0
                                if Darwin.recv(connFd, &probe, 1, 0) <= 0 {
                                    break
                                }
                            }
                            return
                        default:
                            respJson = #"{"request_id":"\#(reqId)","replayed":false,"payload":{"ok":{"ok":true}}}"#
                        }

                        if let frame = try? IPCFrameCodec.encodeFrame(Data(respJson.utf8)) {
                            _ = frame.withUnsafeBytes { Darwin.send(connFd, $0.baseAddress, frame.count, 0) }
                        }
                    }
                }
                life.addTask(connTask)
            }
        }
    }

    func stopAndWait() async {
        await recorder.releaseProbeReply()
        let initialFds = lifecycle.markStoppedAndSnapshotFds()
        for cfd in initialFds {
            _ = Darwin.shutdown(cfd, SHUT_RDWR)
        }
        if listenFd >= 0 {
            _ = Darwin.shutdown(listenFd, SHUT_RDWR)
            Darwin.close(listenFd)
            listenFd = -1
        }
        if let acceptTask {
            await acceptTask.value
            self.acceptTask = nil
        }
        let (remainingFds, tasks) = lifecycle.drainFinalFdsAndTasks()
        for cfd in remainingFds {
            _ = Darwin.shutdown(cfd, SHUT_RDWR)
        }
        for task in tasks {
            await task.value
        }
    }
}
