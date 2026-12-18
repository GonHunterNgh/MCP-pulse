use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use toml_edit::{value, Array, DocumentMut, InlineTable, Item, Table};

use crate::config::{
    classify_transport, detect_wrap_block_reason, matches_canonical_proxy_stub,
    matches_canonical_proxy_stub_exact, sanitize_remote_url_display, select_first_nonblank_url,
    wrap_block_reason_message, ClientId, ConfigAdapter, ConfigFormat, ParsedServer,
    RemoteServerSpec, RemoteTransportSubtype, StashedBlock, StubRemovalOutcome, TransportKind,
    WrappedNodePatch,
};
use crate::{CoreError, Result};

#[derive(Debug, Clone, Copy, Default)]
pub struct TomlAdapter;

impl ConfigAdapter for TomlAdapter {
    fn client(&self) -> ClientId {
        ClientId::Codex
    }

    fn validate_syntax(&self, raw: &str) -> Result<()> {
        raw.parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        Ok(())
    }

    fn list_servers(&self, raw: &str) -> Result<Vec<ParsedServer>> {
        let doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        let Some(mcp_servers) = doc.get("mcp_servers").and_then(|i| i.as_table()) else {
            return Ok(Vec::new());
        };

        let mut servers = Vec::new();
        for (name, item) in mcp_servers.iter() {
            let Some(tbl) = item.as_table() else {
                continue;
            };
            let enabled = tbl.get("enabled").and_then(|i| i.as_bool()).unwrap_or(true);
            let command = tbl
                .get("command")
                .and_then(|i| i.as_str())
                .map(|s| s.to_string());
            let args_item = tbl.get("args");
            let args_is_non_array = args_item.is_some_and(|i| !i.is_array());
            let args: Vec<String> = args_item
                .and_then(|i| i.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let url = select_first_nonblank_url(&[
                tbl.get("url").and_then(|i| i.as_str()),
                tbl.get("serverUrl").and_then(|i| i.as_str()),
                tbl.get("httpUrl").and_then(|i| i.as_str()),
            ]);
            let entry_type = tbl.get("type").and_then(|i| i.as_str());
            let transport_field = tbl.get("transport").and_then(|i| i.as_str());
            let classification = classify_transport(
                entry_type,
                transport_field,
                command.as_deref(),
                args_is_non_array,
                tbl.get("url").and_then(|i| i.as_str()),
                tbl.get("serverUrl").and_then(|i| i.as_str()),
                tbl.get("httpUrl").and_then(|i| i.as_str()),
            );
            if classification.kind == TransportKind::InvalidOrEmpty {
                continue;
            }
            let mut env_refs: Vec<String> = tbl
                .get("env")
                .and_then(|i| i.as_table_like())
                .map(|t| t.iter().map(|(k, _)| k.to_string()).collect())
                .unwrap_or_default();
            env_refs.sort();
            let has_env = !env_refs.is_empty();

            let mut wrappable = classification.wrappable;
            let mut warning = classification.warning;
            let mut blocked_reason_code: Option<String> = None;
            let mut wrap_blocked_reason: Option<String> = None;

            if classification.kind == TransportKind::Stdio {
                let env_vals = collect_toml_env_str_values(tbl);
                let has_codex_env_vars = toml_has_codex_env_vars(tbl);
                if let Some(code) = detect_wrap_block_reason(
                    command.as_deref(),
                    &args,
                    &env_vals,
                    false,
                    has_codex_env_vars,
                ) {
                    wrappable = false;
                    blocked_reason_code = Some(code.to_string());
                    wrap_blocked_reason = Some(code.to_string());
                    if warning.is_none() {
                        warning = Some(wrap_block_reason_message(code).to_string());
                    }
                }
            }

            let is_remote = classification.kind == TransportKind::Remote;
            let remote_transport = if is_remote {
                classification.remote_subtype
            } else {
                None
            };
            let remote_url_display = if is_remote {
                url.as_deref()
                    .map(sanitize_remote_url_display)
                    .filter(|s| !s.is_empty())
            } else {
                None
            };
            let remote_has_headers = is_remote
                && (["http_headers", "headers", "env_http_headers"]
                    .iter()
                    .any(|k| {
                        tbl.get(k)
                            .and_then(|i| i.as_table_like())
                            .is_some_and(|t| !t.is_empty())
                    })
                    || tbl
                        .get("bearer_token_env_var")
                        .and_then(|i| i.as_str())
                        .is_some_and(|s| !s.trim().is_empty()));

            servers.push(ParsedServer {
                name: name.to_string(),
                enabled,
                command,
                args,
                url,
                has_env,
                env_refs,
                transport: classification.kind,
                wrappable,
                warning,
                ambiguous: false,
                project_scoped: false,
                blocked_reason_code,
                wrap_blocked_reason,
                remote_transport,
                remote_url_display,
                remote_has_headers,
            });
        }
        Ok(servers)
    }

    fn patch_toggle_flag(&self, raw: &str, server: &str, enabled: bool) -> Result<String> {
        let mut doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        let mcp_servers = doc
            .get_mut("mcp_servers")
            .and_then(|i| i.as_table_mut())
            .ok_or_else(|| CoreError::ServerNotFound {
                client: ClientId::Codex.slug().to_string(),
                server: server.to_string(),
            })?;
        let server_tbl = mcp_servers
            .get_mut(server)
            .and_then(|i| i.as_table_mut())
            .ok_or_else(|| CoreError::ServerNotFound {
                client: ClientId::Codex.slug().to_string(),
                server: server.to_string(),
            })?;

        server_tbl.insert("enabled", value(enabled));
        let out = doc.to_string();
        self.validate_syntax(&out)?;
        Ok(out)
    }

    fn patch_remove_for_stash(&self, raw: &str, server: &str) -> Result<(String, StashedBlock)> {
        let mut doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        let mcp_servers = doc
            .get_mut("mcp_servers")
            .and_then(|i| i.as_table_mut())
            .ok_or_else(|| CoreError::ServerNotFound {
                client: ClientId::Codex.slug().to_string(),
                server: server.to_string(),
            })?;
        let removed_item = mcp_servers
            .remove(server)
            .ok_or_else(|| CoreError::ServerNotFound {
                client: ClientId::Codex.slug().to_string(),
                server: server.to_string(),
            })?;

        let mut mini = DocumentMut::new();
        let mut mcp_tbl = Table::new();
        mcp_tbl.set_implicit(true);
        mcp_tbl.insert(server, removed_item);
        mini.insert("mcp_servers", Item::Table(mcp_tbl));

        let out = doc.to_string();
        self.validate_syntax(&out)?;

        let block = StashedBlock {
            client: ClientId::Codex,
            server_name: server.to_string(),
            format: ConfigFormat::Toml,
            payload: SecretString::from(mini.to_string()),
            stashed_at_epoch_secs: now_epoch_secs(),
        };
        Ok((out, block))
    }

    fn patch_restore_from_stash(
        &self,
        raw: &str,
        server: &str,
        block: &StashedBlock,
    ) -> Result<String> {
        let mut doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;

        let mut mini = block
            .payload
            .expose_secret()
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: format!("invalid TOML stash payload: {e}"),
            })?;
        let restored_item = mini
            .get_mut("mcp_servers")
            .and_then(|i| i.as_table_mut())
            .and_then(|t| t.remove(server))
            .ok_or_else(|| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: format!("stashed TOML missing [mcp_servers.{server}]"),
            })?;

        let mcp_servers = doc
            .entry("mcp_servers")
            .or_insert_with(|| {
                let mut t = Table::new();
                t.set_implicit(true);
                Item::Table(t)
            })
            .as_table_mut()
            .ok_or_else(|| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: "mcp_servers is not a TOML table".to_string(),
            })?;

        if mcp_servers.contains_key(server) {
            return Err(CoreError::ServerAlreadyExists {
                client: ClientId::Codex.slug().to_string(),
                server: server.to_string(),
            });
        }

        mcp_servers.insert(server, restored_item);
        let out = doc.to_string();
        self.validate_syntax(&out)?;
        Ok(out)
    }

    fn patch_replace_server_node(
        &self,
        raw: &str,
        server: &str,
        server_id: &str,
        proxy_bin: &str,
        client_arg: &str,
    ) -> Result<WrappedNodePatch> {
        TomlAdapter::patch_replace_server_node(self, raw, server, server_id, proxy_bin, client_arg)
    }

    fn patch_restore_raw_node(
        &self,
        raw: &str,
        server: &str,
        original_raw_node: &SecretString,
    ) -> Result<String> {
        TomlAdapter::patch_restore_raw_node(self, raw, server, original_raw_node)
    }

    fn extract_server_node_sha256(&self, raw: &str, server: &str) -> Result<Option<String>> {
        TomlAdapter::extract_server_node_sha256(self, raw, server)
    }

    fn inspect_server_entry(
        &self,
        raw: &str,
        server: &str,
    ) -> Result<Option<(Option<String>, Vec<String>)>> {
        let doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        let Some(mcp_servers) = doc.get("mcp_servers").and_then(|i| i.as_table()) else {
            return Ok(None);
        };
        let Some(item) = mcp_servers.get(server) else {
            return Ok(None);
        };
        Ok(Some(extract_toml_entry_cmd_args(item)))
    }

    fn patch_inject_proxy_stub(
        &self,
        raw: &str,
        target_server_name: &str,
        source_server_id: &str,
        proxy_bin: &str,
        client_flag: &str,
    ) -> Result<(String, String)> {
        let mut doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        let mcp_servers = doc
            .entry("mcp_servers")
            .or_insert_with(|| {
                let mut t = Table::new();
                t.set_implicit(true);
                Item::Table(t)
            })
            .as_table_mut()
            .ok_or_else(|| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: "mcp_servers is not a TOML table".to_string(),
            })?;

        if mcp_servers.contains_key(target_server_name) {
            return Err(CoreError::ServerAlreadyExists {
                client: ClientId::Codex.slug().to_string(),
                server: target_server_name.to_string(),
            });
        }

        let mut srv_tbl = Table::new();
        srv_tbl.insert("command", value(proxy_bin));
        let mut arr = Array::new();
        for a in [
            "proxy",
            "--server-id",
            source_server_id,
            "--client",
            client_flag,
        ] {
            arr.push(a);
        }
        srv_tbl.insert("args", Item::Value(toml_edit::Value::Array(arr)));
        mcp_servers.insert(target_server_name, Item::Table(srv_tbl));

        let patched_text = doc.to_string();
        self.validate_syntax(&patched_text)?;
        let injected_sha256 = self
            .extract_server_node_sha256(&patched_text, target_server_name)?
            .ok_or_else(|| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: format!("injected proxy stub '{target_server_name}' missing after patch"),
            })?;
        Ok((patched_text, injected_sha256))
    }

    fn patch_remove_proxy_stub_if_canonical(
        &self,
        raw: &str,
        target_server_name: &str,
        expected_source_server_id: &str,
    ) -> Result<StubRemovalOutcome> {
        self.remove_proxy_stub_impl(raw, target_server_name, expected_source_server_id, None)
    }

    fn patch_remove_proxy_stub_if_canonical_for(
        &self,
        raw: &str,
        target_server_name: &str,
        expected_source_server_id: &str,
        expected_proxy_bin: &str,
        expected_client_flag: &str,
    ) -> Result<StubRemovalOutcome> {
        self.remove_proxy_stub_impl(
            raw,
            target_server_name,
            expected_source_server_id,
            Some((expected_proxy_bin, expected_client_flag)),
        )
    }

    fn extract_remote_server_spec(
        &self,
        raw: &str,
        server_name: &str,
    ) -> Result<Option<RemoteServerSpec>> {
        if raw.trim().is_empty() {
            return Ok(None);
        }
        let doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        let Some(tbl) = doc
            .get("mcp_servers")
            .and_then(|i| i.as_table())
            .and_then(|m| m.get(server_name))
            .and_then(|i| i.as_table())
        else {
            return Ok(None);
        };
        let command = tbl.get("command").and_then(|i| i.as_str());
        let args_is_non_array = tbl.get("args").is_some_and(|i| !i.is_array());
        let raw_url = tbl.get("url").and_then(|i| i.as_str());
        let raw_server_url = tbl.get("serverUrl").and_then(|i| i.as_str());
        let raw_http_url = tbl.get("httpUrl").and_then(|i| i.as_str());
        let classification = classify_transport(
            tbl.get("type").and_then(|i| i.as_str()),
            tbl.get("transport").and_then(|i| i.as_str()),
            command,
            args_is_non_array,
            raw_url,
            raw_server_url,
            raw_http_url,
        );
        if classification.kind != TransportKind::Remote {
            return Ok(None);
        }
        let Some(url) = select_first_nonblank_url(&[raw_url, raw_server_url, raw_http_url]) else {
            return Err(CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: format!("remote server '{server_name}' is missing a url field"),
            });
        };
        let has_bearer_token_env_var = tbl
            .get("bearer_token_env_var")
            .is_some_and(|i| i.as_str().map(|s| !s.trim().is_empty()).unwrap_or(true));
        let has_env_http_headers = tbl
            .get("env_http_headers")
            .is_some_and(|i| i.as_table_like().map(|t| !t.is_empty()).unwrap_or(true));
        if has_bearer_token_env_var || has_env_http_headers {
            let mut directives = Vec::new();
            if has_bearer_token_env_var {
                directives.push("bearer_token_env_var");
            }
            if has_env_http_headers {
                directives.push("env_http_headers");
            }
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Codex.slug().to_string(),
                detail: format!(
                    "remote server '{server_name}' uses Codex environment-backed auth ({}); cross-client remote sync cannot faithfully carry these directives without leaking or dropping authentication — configure static headers or authenticate the target client directly",
                    directives.join(", ")
                ),
            });
        }
        let enabled = tbl.get("enabled").and_then(|i| i.as_bool()).unwrap_or(true);
        let mut hdr_map = serde_json::Map::new();
        if let Some(hdr_tbl) = ["http_headers", "headers"].into_iter().find_map(|key| {
            tbl.get(key)
                .and_then(|i| i.as_table_like())
                .filter(|t| !t.is_empty())
        }) {
            for (k, item) in hdr_tbl.iter() {
                if let Some(s) = item.as_str() {
                    hdr_map.insert(k.to_string(), serde_json::Value::String(s.to_string()));
                } else if let Some(v) = item.as_value() {
                    hdr_map.insert(k.to_string(), serde_json::Value::String(v.to_string()));
                }
            }
        }
        let headers_json = if hdr_map.is_empty() {
            None
        } else {
            Some(SecretString::from(serde_json::to_string(&hdr_map)?))
        };
        Ok(Some(RemoteServerSpec {
            url,
            transport_subtype: classification
                .remote_subtype
                .unwrap_or(RemoteTransportSubtype::HttpGeneric),
            headers_json,
            enabled,
        }))
    }

    fn patch_inject_remote_server(
        &self,
        raw: &str,
        target_server_name: &str,
        spec: &RemoteServerSpec,
    ) -> Result<(String, String)> {
        let trimmed_url = spec.url.trim();
        let lower_url = trimmed_url.to_ascii_lowercase();
        if !(lower_url.starts_with("http://")
            || lower_url.starts_with("https://")
            || lower_url.starts_with("ws://")
            || lower_url.starts_with("wss://"))
        {
            return Err(CoreError::InvalidState(
                "remote server url must use http://, https://, ws://, or wss:// scheme".to_string(),
            ));
        }
        let readback_subtype = crate::config::infer_remote_subtype_from_url(Some(trimmed_url));
        if matches!(
            spec.transport_subtype,
            RemoteTransportSubtype::SseDeprecated | RemoteTransportSubtype::WebSocket
        ) || matches!(
            readback_subtype,
            RemoteTransportSubtype::SseDeprecated | RemoteTransportSubtype::WebSocket
        ) {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Codex.slug().to_string(),
                detail: format!(
                    "Codex TOML remote entries only persist 'url' without an explicit transport field and cannot preserve '{}' transport when readback infers '{}'",
                    spec.transport_subtype.as_str(),
                    readback_subtype.as_str()
                ),
            });
        }

        let mut doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        let mcp_servers = doc
            .entry("mcp_servers")
            .or_insert_with(|| {
                let mut t = Table::new();
                t.set_implicit(true);
                Item::Table(t)
            })
            .as_table_mut()
            .ok_or_else(|| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: "mcp_servers is not a TOML table".to_string(),
            })?;

        if mcp_servers.contains_key(target_server_name) {
            return Err(CoreError::ServerAlreadyExists {
                client: ClientId::Codex.slug().to_string(),
                server: target_server_name.to_string(),
            });
        }

        let mut srv_tbl = Table::new();
        srv_tbl.insert("url", value(trimmed_url));
        if let Some(secret_json) = spec.headers_json.as_ref() {
            let parsed: serde_json::Value = serde_json::from_str(secret_json.expose_secret())
                .map_err(|e| CoreError::ConfigParse {
                    client: ClientId::Codex.slug().to_string(),
                    detail: format!("invalid remote headers_json: {e}"),
                })?;
            let map = parsed.as_object().ok_or_else(|| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: "remote headers_json must be a JSON object".to_string(),
            })?;
            if !map.is_empty() {
                let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                let mut hdr_inline = InlineTable::new();
                for (k, v) in entries {
                    let s = match v {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    hdr_inline.insert(k.as_str(), toml_edit::Value::from(s));
                }
                srv_tbl.insert(
                    "http_headers",
                    Item::Value(toml_edit::Value::InlineTable(hdr_inline)),
                );
            }
        }
        if !spec.enabled {
            srv_tbl.insert("enabled", value(false));
        }
        mcp_servers.insert(target_server_name, Item::Table(srv_tbl));

        let patched_text = doc.to_string();
        self.validate_syntax(&patched_text)?;
        let injected_sha256 = self
            .extract_server_node_sha256(&patched_text, target_server_name)?
            .ok_or_else(|| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: format!(
                    "injected remote server '{target_server_name}' missing after patch"
                ),
            })?;
        Ok((patched_text, injected_sha256))
    }

    fn patch_remove_node_if_sha256(
        &self,
        raw: &str,
        target_server_name: &str,
        expected_node_sha256: &str,
    ) -> Result<StubRemovalOutcome> {
        if raw.trim().is_empty() {
            return Ok(StubRemovalOutcome::NotFound);
        }
        let mut doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        let Some(mcp_servers) = doc.get_mut("mcp_servers").and_then(|i| i.as_table_mut()) else {
            return Ok(StubRemovalOutcome::NotFound);
        };
        if !mcp_servers.contains_key(target_server_name) {
            return Ok(StubRemovalOutcome::NotFound);
        }
        let current_sha = self.extract_server_node_sha256(raw, target_server_name)?;
        if current_sha.as_deref() != Some(expected_node_sha256) {
            return Ok(StubRemovalOutcome::UserModifiedSkipped {
                detail: format!(
                    "target entry '{target_server_name}' in codex was modified and does not match synced node SHA-256"
                ),
            });
        }
        mcp_servers.remove(target_server_name);
        let patched_text = doc.to_string();
        self.validate_syntax(&patched_text)?;
        Ok(StubRemovalOutcome::Removed { patched_text })
    }
}

impl TomlAdapter {
    fn remove_proxy_stub_impl(
        &self,
        raw: &str,
        target_server_name: &str,
        expected_source_server_id: &str,
        exact_bin_and_client: Option<(&str, &str)>,
    ) -> Result<StubRemovalOutcome> {
        let mut doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        let Some(mcp_servers) = doc.get_mut("mcp_servers").and_then(|i| i.as_table_mut()) else {
            return Ok(StubRemovalOutcome::NotFound);
        };
        let Some(item) = mcp_servers.get(target_server_name) else {
            return Ok(StubRemovalOutcome::NotFound);
        };

        let (cmd, args) = extract_toml_entry_cmd_args(item);
        let is_match = match exact_bin_and_client {
            Some((bin, slug)) => matches_canonical_proxy_stub_exact(
                cmd.as_deref(),
                &args,
                bin,
                expected_source_server_id,
                slug,
            ),
            None => matches_canonical_proxy_stub(cmd.as_deref(), &args, expected_source_server_id),
        };
        if !is_match {
            return Ok(StubRemovalOutcome::UserModifiedSkipped {
                detail: format!(
                    "target entry '{target_server_name}' in codex was modified and does not match canonical mcp-pulse proxy stub for '{expected_source_server_id}'"
                ),
            });
        }

        mcp_servers.remove(target_server_name);
        let patched_text = doc.to_string();
        self.validate_syntax(&patched_text)?;
        Ok(StubRemovalOutcome::Removed { patched_text })
    }
}

fn extract_toml_entry_cmd_args(item: &Item) -> (Option<String>, Vec<String>) {
    let Some(tbl) = item.as_table_like() else {
        return (None, Vec::new());
    };
    let command = tbl
        .get("command")
        .and_then(|i| i.as_str())
        .map(str::to_string);
    let args_item = tbl.get("args");
    let args_is_non_array = args_item.is_some_and(|i| !i.is_array());
    let classification = classify_transport(
        tbl.get("type").and_then(|i| i.as_str()),
        tbl.get("transport").and_then(|i| i.as_str()),
        command.as_deref(),
        args_is_non_array,
        tbl.get("url").and_then(|i| i.as_str()),
        tbl.get("serverUrl").and_then(|i| i.as_str()),
        tbl.get("httpUrl").and_then(|i| i.as_str()),
    );
    if classification.kind == TransportKind::Remote {
        return (None, Vec::new());
    }
    let args = args_item
        .and_then(|i| i.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    (command, args)
}

impl TomlAdapter {
    pub fn patch_replace_server_node(
        &self,
        raw: &str,
        server: &str,
        server_id: &str,
        proxy_bin: &str,
        client_arg: &str,
    ) -> Result<WrappedNodePatch> {
        let mut doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        let mcp_servers = doc
            .get_mut("mcp_servers")
            .and_then(|i| i.as_table_mut())
            .ok_or_else(|| CoreError::ServerNotFound {
                client: ClientId::Codex.slug().to_string(),
                server: server.to_string(),
            })?;

        let orig_item =
            mcp_servers
                .get(server)
                .cloned()
                .ok_or_else(|| CoreError::ServerNotFound {
                    client: ClientId::Codex.slug().to_string(),
                    server: server.to_string(),
                })?;
        let orig_tbl = orig_item.as_table().ok_or_else(|| CoreError::ConfigParse {
            client: ClientId::Codex.slug().to_string(),
            detail: format!("server '{server}' is not a TOML table"),
        })?;

        let orig_cmd = orig_tbl
            .get("command")
            .and_then(|i| i.as_str())
            .map(|s| s.to_string());
        let args_is_non_array = orig_tbl.get("args").is_some_and(|i| !i.is_array());
        let classification = classify_transport(
            orig_tbl.get("type").and_then(|i| i.as_str()),
            orig_tbl.get("transport").and_then(|i| i.as_str()),
            orig_cmd.as_deref(),
            args_is_non_array,
            orig_tbl.get("url").and_then(|i| i.as_str()),
            orig_tbl.get("serverUrl").and_then(|i| i.as_str()),
            orig_tbl.get("httpUrl").and_then(|i| i.as_str()),
        );
        if classification.kind == TransportKind::Remote {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Codex.slug().to_string(),
                detail: format!("skipped: remote MCP '{server}' cannot be wrapped"),
            });
        }
        if !classification.wrappable {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Codex.slug().to_string(),
                detail: classification
                    .warning
                    .unwrap_or_else(|| format!("skipped: server '{server}' is not wrappable")),
            });
        }
        let Some(cmd_str) = orig_cmd else {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Codex.slug().to_string(),
                detail: format!("server '{server}' has no local command to wrap"),
            });
        };
        let orig_args: Vec<String> = orig_tbl
            .get("args")
            .and_then(|i| i.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let env_vals = collect_toml_env_str_values(orig_tbl);
        let has_codex_env_vars = toml_has_codex_env_vars(orig_tbl);
        if let Some(code) = detect_wrap_block_reason(
            Some(&cmd_str),
            &orig_args,
            &env_vals,
            false,
            has_codex_env_vars,
        ) {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Codex.slug().to_string(),
                detail: format!("blocked ({code}): {}", wrap_block_reason_message(code)),
            });
        }

        let mut env_map = serde_json::Map::new();
        if let Some(env_tbl) = orig_tbl.get("env").and_then(|i| i.as_table_like()) {
            for (k, item) in env_tbl.iter() {
                if let Some(s) = item.as_str() {
                    env_map.insert(k.to_string(), serde_json::Value::String(s.to_string()));
                } else if let Some(b) = item.as_bool() {
                    env_map.insert(k.to_string(), serde_json::Value::Bool(b));
                } else if let Some(n) = item.as_integer() {
                    env_map.insert(k.to_string(), serde_json::Value::Number(n.into()));
                } else if let Some(v) = item.as_value() {
                    env_map.insert(k.to_string(), serde_json::Value::String(v.to_string()));
                }
            }
        }

        let original_command_json = serde_json::to_string(&cmd_str)?;
        let original_args_json = serde_json::to_string(&orig_args)?;
        let original_env_json = SecretString::from(serde_json::to_string(&env_map)?);
        let original_raw_node = SecretString::from(serialize_toml_server_item(server, orig_item));

        let server_tbl = mcp_servers
            .get_mut(server)
            .and_then(|i| i.as_table_mut())
            .ok_or_else(|| CoreError::ServerNotFound {
                client: ClientId::Codex.slug().to_string(),
                server: server.to_string(),
            })?;

        server_tbl.insert("command", value(proxy_bin));
        let mut arr = Array::new();
        for a in ["proxy", "--server-id", server_id, "--client", client_arg] {
            arr.push(a);
        }
        server_tbl.insert("args", Item::Value(toml_edit::Value::Array(arr)));
        server_tbl.remove("env");

        let patched_text = doc.to_string();
        self.validate_syntax(&patched_text)?;

        let wrapped_node_sha256 = self
            .extract_server_node_sha256(&patched_text, server)?
            .ok_or_else(|| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: format!("wrapped server '{server}' missing after patch"),
            })?;

        Ok(WrappedNodePatch {
            patched_text,
            original_raw_node,
            original_command_json,
            original_args_json,
            original_env_json,
            wrapped_node_sha256,
        })
    }

    pub fn patch_restore_raw_node(
        &self,
        raw: &str,
        server: &str,
        original_raw_node: &SecretString,
    ) -> Result<String> {
        let mut doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        let mut mini = original_raw_node
            .expose_secret()
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: format!("invalid stored TOML raw node: {e}"),
            })?;
        let mut restored_item = mini
            .get_mut("mcp_servers")
            .and_then(|i| i.as_table_mut())
            .and_then(|t| t.remove(server))
            .ok_or_else(|| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: format!("stored TOML missing [mcp_servers.{server}]"),
            })?;

        let mcp_servers = doc
            .entry("mcp_servers")
            .or_insert_with(|| {
                let mut t = Table::new();
                t.set_implicit(true);
                Item::Table(t)
            })
            .as_table_mut()
            .ok_or_else(|| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: "mcp_servers is not a TOML table".to_string(),
            })?;

        if let Some((existing_key, existing_item)) = mcp_servers.get_key_value(server) {
            let existing_key = existing_key.clone();
            let existing_pos = existing_item.as_table().and_then(|t| t.position());
            let existing_decor = existing_item.as_table().map(|t| t.decor().clone());

            if let Some(rtbl) = restored_item.as_table_mut() {
                clear_subtable_positions(rtbl);
                rtbl.set_position(existing_pos);
                if let Some(dec) = existing_decor {
                    *rtbl.decor_mut() = dec;
                }
            }
            mcp_servers.insert_formatted(&existing_key, restored_item);
        } else {
            if let Some(rtbl) = restored_item.as_table_mut() {
                rtbl.set_position(None);
                clear_subtable_positions(rtbl);
            }
            mcp_servers.insert(server, restored_item);
        }

        let out = doc.to_string();
        self.validate_syntax(&out)?;
        Ok(out)
    }

    pub fn extract_server_node_sha256(&self, raw: &str, server: &str) -> Result<Option<String>> {
        let doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: ClientId::Codex.slug().to_string(),
                detail: e.to_string(),
            })?;
        let Some(item) = doc
            .get("mcp_servers")
            .and_then(|i| i.as_table())
            .and_then(|t| t.get(server))
            .cloned()
        else {
            return Ok(None);
        };
        let serialized = serialize_toml_server_item(server, item);
        Ok(Some(hex::encode(Sha256::digest(serialized.as_bytes()))))
    }
}

fn collect_toml_env_str_values(tbl: &Table) -> Vec<&str> {
    let mut out = Vec::new();
    if let Some(env_tbl) = tbl.get("env").and_then(|i| i.as_table_like()) {
        for (_, item) in env_tbl.iter() {
            if let Some(s) = item.as_str() {
                out.push(s);
            }
        }
    }
    out
}

fn toml_has_codex_env_vars(tbl: &Table) -> bool {
    match tbl.get("env_vars") {
        Some(item) => item.as_array().map(|arr| !arr.is_empty()).unwrap_or(true),
        None => false,
    }
}

fn serialize_toml_server_item(server: &str, item: Item) -> String {
    let mut mini = DocumentMut::new();
    let mut mcp_tbl = Table::new();
    mcp_tbl.set_implicit(true);
    mcp_tbl.insert(server, item);
    mini.insert("mcp_servers", Item::Table(mcp_tbl));
    mini.to_string()
}

fn clear_subtable_positions(tbl: &mut Table) {
    for (_, item) in tbl.iter_mut() {
        if let Some(sub) = item.as_table_mut() {
            sub.set_position(None);
            clear_subtable_positions(sub);
        }
    }
}

/// Returns `true` iff a stored TOML server node (`[mcp_servers.<name>]` mini-document or
/// server table) contains at least one `"keychain://..."` value under its `env` table.
pub(crate) fn toml_node_has_keychain_env_ref(raw_node: &str) -> bool {
    let Ok(doc) = raw_node.parse::<DocumentMut>() else {
        return false;
    };
    if let Some(mcp_servers) = doc.get("mcp_servers").and_then(|i| i.as_table()) {
        for (_, item) in mcp_servers.iter() {
            if let Some(tbl) = item.as_table() {
                if collect_toml_env_str_values(tbl)
                    .into_iter()
                    .any(|v| v.trim().starts_with("keychain://"))
                {
                    return true;
                }
            }
        }
    }
    if let Some(env_tbl) = doc.get("env").and_then(|i| i.as_table_like()) {
        for (_, item) in env_tbl.iter() {
            if item
                .as_str()
                .is_some_and(|s| s.trim().starts_with("keychain://"))
            {
                return true;
            }
        }
    }
    false
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
