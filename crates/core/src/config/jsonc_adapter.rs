use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use jsonc_parser::common::Ranged;
use jsonc_parser::cst::{CstInputValue, CstObject, CstObjectProp, CstRootNode};
use jsonc_parser::{parse_to_ast, CollectOptions, ParseOptions};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{
    classify_json_server_object, detect_wrap_block_reason, matches_canonical_proxy_stub,
    matches_canonical_proxy_stub_exact, sanitize_remote_url_display, select_first_nonblank_url,
    wrap_block_reason_message, ClientId, ConfigAdapter, ConfigFormat, ParsedServer,
    RemoteServerSpec, RemoteTransportSubtype, StashedBlock, StubRemovalOutcome, TransportKind,
    WrappedNodePatch,
};
use crate::{CoreError, Result};

#[derive(Debug, Clone)]
pub struct JsoncAdapter {
    client: ClientId,
}

#[derive(Serialize, Deserialize)]
struct StashJsonPayload {
    index: usize,
    value: serde_json::Value,
}

impl JsoncAdapter {
    pub fn new(client: ClientId) -> Self {
        Self { client }
    }

    fn is_opencode(&self) -> bool {
        matches!(
            self.client,
            ClientId::OpenCodeJsonc | ClientId::OpenCodeJson
        )
    }

    fn uses_disabled_flag(&self) -> bool {
        matches!(self.client, ClientId::Cline | ClientId::RooCode)
    }

    fn container_path(&self) -> &'static [&'static str] {
        match self.client {
            ClientId::Antigravity
            | ClientId::ClaudeDesktop
            | ClientId::ClaudeCode
            | ClientId::Cursor
            | ClientId::Windsurf
            | ClientId::GeminiCli
            | ClientId::Cline
            | ClientId::RooCode => &["mcpServers"],
            ClientId::VsCode | ClientId::VsCodeInsiders => &["servers"],
            ClientId::OpenCodeJson | ClientId::OpenCodeJsonc => &["mcp"],
            ClientId::Codex | ClientId::Hermes => &[],
        }
    }

    fn is_strict_json(&self) -> bool {
        self.client.format() == ConfigFormat::Json
    }

    fn parse_root(&self, raw: &str) -> Result<CstRootNode> {
        let root = CstRootNode::parse(raw, &ParseOptions::default()).map_err(|e| {
            let byte_pos = e.range().start.min(raw.len());
            let line = raw[..byte_pos].bytes().filter(|&b| b == b'\n').count() + 1;
            CoreError::ConfigParse {
                client: self.client.slug().to_string(),
                detail: format!("line {line}: {e}"),
            }
        })?;
        if self.is_strict_json() {
            let v: serde_json::Value =
                serde_json::from_str(raw).map_err(|e| CoreError::ConfigParse {
                    client: self.client.slug().to_string(),
                    detail: format!("line {}: {e}", e.line()),
                })?;
            if !v.is_object() {
                return Err(CoreError::ConfigParse {
                    client: self.client.slug().to_string(),
                    detail: "line 1: root value must be a JSON object".to_string(),
                });
            }
        } else if root.value().is_some() && root.object_value().is_none() {
            return Err(CoreError::ConfigParse {
                client: self.client.slug().to_string(),
                detail: "line 1: root value must be a JSONC object".to_string(),
            });
        }
        Ok(root)
    }

    fn find_container(&self, root: &CstRootNode) -> Option<CstObject> {
        let mut obj = root.object_value()?;
        for &seg in self.container_path() {
            obj = obj.object_value(seg)?;
        }
        Some(obj)
    }

    fn find_or_create_container(&self, root: &CstRootNode) -> Result<CstObject> {
        if root.value().is_some() && root.object_value().is_none() {
            return Err(CoreError::ConfigParse {
                client: self.client.slug().to_string(),
                detail: "root value must be a JSON object".to_string(),
            });
        }
        let mut obj = root.object_value_or_set();
        for &seg in self.container_path() {
            if let Some(existing) = obj.get(seg) {
                obj = existing
                    .object_value()
                    .ok_or_else(|| CoreError::ConfigParse {
                        client: self.client.slug().to_string(),
                        detail: format!("container '{seg}' must be a JSON object"),
                    })?;
            } else {
                obj = obj.object_value_or_set(seg);
            }
        }
        Ok(obj)
    }

    fn find_server_prop_and_container(
        &self,
        root: &CstRootNode,
        server: &str,
    ) -> Result<Option<(CstObject, CstObjectProp)>> {
        if !self.is_opencode() {
            let Some(container) = self.find_container(root) else {
                return Ok(None);
            };
            let Some(prop) = container.get(server) else {
                return Ok(None);
            };
            return Ok(Some((container, prop)));
        }

        let Some(root_obj) = root.object_value() else {
            return Ok(None);
        };
        let Some(mcp_obj) = root_obj.object_value("mcp") else {
            return Ok(None);
        };

        let direct_prop = mcp_obj
            .get(server)
            .filter(|p| !(server == "servers" && is_opencode_servers_subcontainer_prop(p)));
        let nested_container = mcp_obj
            .get("servers")
            .filter(is_opencode_servers_subcontainer_prop)
            .and_then(|p| p.object_value());
        let nested_prop = nested_container.as_ref().and_then(|c| c.get(server));

        match (direct_prop, nested_container, nested_prop) {
            (Some(_), _, Some(_)) => Err(CoreError::ConfigConflict {
                detail: format!(
                    "ambiguous OpenCode server '{server}': defined in both mcp.{server} and mcp.servers.{server}"
                ),
            }),
            (None, Some(nc), Some(np)) => Ok(Some((nc, np))),
            (Some(dp), _, None) => Ok(Some((mcp_obj, dp))),
            (None, _, None) | (None, None, Some(_)) => Ok(None),
        }
    }

    fn find_or_create_insert_container(&self, root: &CstRootNode) -> Result<CstObject> {
        if !self.is_opencode() {
            return self.find_or_create_container(root);
        }
        if root.value().is_some() && root.object_value().is_none() {
            return Err(CoreError::ConfigParse {
                client: self.client.slug().to_string(),
                detail: "root value must be a JSON object".to_string(),
            });
        }
        let root_obj = root.object_value_or_set();
        let mcp_obj = if let Some(existing_mcp) = root_obj.get("mcp") {
            existing_mcp
                .object_value()
                .ok_or_else(|| CoreError::ConfigParse {
                    client: self.client.slug().to_string(),
                    detail: "container 'mcp' must be a JSON object".to_string(),
                })?
        } else {
            root_obj.object_value_or_set("mcp")
        };
        if let Some(servers_prop) = mcp_obj
            .get("servers")
            .filter(is_opencode_servers_subcontainer_prop)
        {
            if let Some(servers_obj) = servers_prop.object_value() {
                return Ok(servers_obj);
            }
        }
        // Official OpenCode schema places server entries directly under `mcp.<name>`.
        Ok(mcp_obj)
    }

    fn ast_server_value_range(&self, raw: &str, server: &str) -> Result<Option<(usize, usize)>> {
        let parsed = parse_to_ast(raw, &CollectOptions::default(), &ParseOptions::default())
            .map_err(|e| CoreError::ConfigParse {
                client: self.client.slug().to_string(),
                detail: e.to_string(),
            })?;
        let Some(mut obj) = parsed.value.as_ref().and_then(|v| v.as_object()) else {
            return Ok(None);
        };
        if !self.is_opencode() {
            for &seg in self.container_path() {
                let Some(next) = obj.get_object(seg) else {
                    return Ok(None);
                };
                obj = next;
            }
            return Ok(obj.get(server).map(|prop| {
                let r = prop.value.range();
                (r.start, r.end)
            }));
        }

        let Some(mcp_obj) = obj.get_object("mcp") else {
            return Ok(None);
        };
        let direct_range = mcp_obj.get(server).and_then(|prop| {
            if server == "servers" && is_ast_servers_subcontainer(prop) {
                None
            } else {
                let r = prop.value.range();
                Some((r.start, r.end))
            }
        });
        let nested_range = mcp_obj
            .get("servers")
            .filter(|prop| is_ast_servers_subcontainer(prop))
            .and_then(|prop| prop.value.as_object())
            .and_then(|s| s.get(server))
            .map(|prop| {
                let r = prop.value.range();
                (r.start, r.end)
            });

        match (direct_range, nested_range) {
            (Some(_), Some(_)) => Err(CoreError::ConfigConflict {
                detail: format!(
                    "ambiguous OpenCode server '{server}': defined in both mcp.{server} and mcp.servers.{server}"
                ),
            }),
            (None, Some(r)) | (Some(r), None) => Ok(Some(r)),
            (None, None) => Ok(None),
        }
    }

    pub fn patch_replace_server_node(
        &self,
        raw: &str,
        server: &str,
        server_id: &str,
        proxy_bin: &str,
        client_arg: &str,
    ) -> Result<WrappedNodePatch> {
        let root = self.parse_root(raw)?;
        let (_, prop) = self
            .find_server_prop_and_container(&root, server)?
            .ok_or_else(|| CoreError::ServerNotFound {
                client: self.client.slug().to_string(),
                server: server.to_string(),
            })?;
        let val_json = prop
            .to_serde_value()
            .ok_or_else(|| CoreError::ConfigParse {
                client: self.client.slug().to_string(),
                detail: format!("could not extract value for server '{server}'"),
            })?;
        let val_obj = val_json.as_object().ok_or_else(|| CoreError::ConfigParse {
            client: self.client.slug().to_string(),
            detail: format!("server '{server}' is not an object"),
        })?;

        let classification = classify_json_server_object(val_obj);
        if classification.kind == TransportKind::Remote {
            return Err(CoreError::UnsupportedOperation {
                client: self.client.slug().to_string(),
                detail: format!("skipped: remote MCP '{server}' cannot be wrapped"),
            });
        }
        if !classification.wrappable {
            return Err(CoreError::UnsupportedOperation {
                client: self.client.slug().to_string(),
                detail: classification
                    .warning
                    .unwrap_or_else(|| format!("skipped: server '{server}' is not wrappable")),
            });
        }

        let (orig_cmd, orig_args) = parse_command_and_args(val_obj);
        let Some(cmd_str) = orig_cmd else {
            return Err(CoreError::UnsupportedOperation {
                client: self.client.slug().to_string(),
                detail: format!("server '{server}' has no local command to wrap"),
            });
        };

        let env_vals = collect_json_env_str_values(val_obj);
        let has_env_file = json_has_env_file(val_obj);
        if let Some(code) =
            detect_wrap_block_reason(Some(&cmd_str), &orig_args, &env_vals, has_env_file, false)
        {
            return Err(CoreError::UnsupportedOperation {
                client: self.client.slug().to_string(),
                detail: format!("blocked ({code}): {}", wrap_block_reason_message(code)),
            });
        }

        let env_field = select_jsonc_env_field_name(
            self.client,
            server,
            val_obj.contains_key("env"),
            val_obj.contains_key("environment"),
        )?;
        let orig_env_val = match val_obj.get(env_field) {
            Some(v) if v.is_object() => v.clone(),
            Some(_) => {
                return Err(CoreError::ConfigParse {
                    client: self.client.slug().to_string(),
                    detail: format!("server '{server}' '{env_field}' field must be an object"),
                });
            }
            None => serde_json::Value::Object(serde_json::Map::new()),
        };
        let original_command_json = serde_json::to_string(&cmd_str)?;
        let original_args_json = serde_json::to_string(&orig_args)?;
        let original_env_json = SecretString::from(serde_json::to_string(&orig_env_val)?);

        let (orig_start, orig_end) =
            self.ast_server_value_range(raw, server)?
                .ok_or_else(|| CoreError::ServerNotFound {
                    client: self.client.slug().to_string(),
                    server: server.to_string(),
                })?;
        let original_raw_node = SecretString::from(raw[orig_start..orig_end].to_string());

        let server_obj = prop.object_value().ok_or_else(|| CoreError::ConfigParse {
            client: self.client.slug().to_string(),
            detail: format!("server '{server}' is not an object"),
        })?;

        let proxy_args: Vec<String> = vec![
            "proxy".to_string(),
            "--server-id".to_string(),
            server_id.to_string(),
            "--client".to_string(),
            client_arg.to_string(),
        ];

        if self.is_opencode() {
            let mut full_cmd = Vec::with_capacity(1 + proxy_args.len());
            full_cmd.push(CstInputValue::String(proxy_bin.to_string()));
            full_cmd.extend(proxy_args.into_iter().map(CstInputValue::String));
            if let Some(cmd_prop) = server_obj.get("command") {
                cmd_prop.set_value(CstInputValue::Array(full_cmd));
            } else {
                server_obj.append("command", CstInputValue::Array(full_cmd));
            }
            if let Some(args_prop) = server_obj.get("args") {
                args_prop.remove();
            }
        } else {
            if let Some(cmd_prop) = server_obj.get("command") {
                cmd_prop.set_value(CstInputValue::String(proxy_bin.to_string()));
            } else {
                server_obj.append("command", CstInputValue::String(proxy_bin.to_string()));
            }
            let args_cst =
                CstInputValue::Array(proxy_args.into_iter().map(CstInputValue::String).collect());
            if let Some(args_prop) = server_obj.get("args") {
                args_prop.set_value(args_cst);
            } else {
                server_obj.append("args", args_cst);
            }
        }

        if let Some(env_prop) = server_obj.get("env") {
            env_prop.remove();
        }
        if let Some(env_prop) = server_obj.get("environment") {
            env_prop.remove();
        }

        let patched_text = root.to_string();
        self.validate_syntax(&patched_text)?;

        let wrapped_node_sha256 = self
            .extract_server_node_sha256(&patched_text, server)?
            .ok_or_else(|| CoreError::ConfigParse {
                client: self.client.slug().to_string(),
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
        let _ = self.parse_root(raw)?;
        let out = if let Some((start, end)) = self.ast_server_value_range(raw, server)? {
            let mut spliced = String::with_capacity(
                raw.len() - (end - start) + original_raw_node.expose_secret().len(),
            );
            spliced.push_str(&raw[..start]);
            spliced.push_str(original_raw_node.expose_secret());
            spliced.push_str(&raw[end..]);
            spliced
        } else {
            // Fallback if user deleted the wrapped entry manually before unwrapping.
            let node_root =
                CstRootNode::parse(original_raw_node.expose_secret(), &ParseOptions::default())
                    .map_err(|e| CoreError::ConfigParse {
                        client: self.client.slug().to_string(),
                        detail: format!("invalid stored original_raw_node: {e}"),
                    })?;
            let serde_val = node_root
                .to_serde_value()
                .ok_or_else(|| CoreError::ConfigParse {
                    client: self.client.slug().to_string(),
                    detail: "stored original_raw_node has no JSON value".to_string(),
                })?;
            let root = self.parse_root(raw)?;
            let container = self.find_or_create_insert_container(&root)?;
            container.append(server, serde_to_cst_input(&serde_val));
            root.to_string()
        };

        self.validate_syntax(&out)?;
        Ok(out)
    }

    pub fn extract_server_node_sha256(&self, raw: &str, server: &str) -> Result<Option<String>> {
        Ok(self
            .ast_server_value_range(raw, server)?
            .map(|(s, e)| hex::encode(Sha256::digest(&raw.as_bytes()[s..e]))))
    }

    fn remove_proxy_stub_impl(
        &self,
        raw: &str,
        target_server_name: &str,
        expected_source_server_id: &str,
        exact_bin_and_client: Option<(&str, &str)>,
    ) -> Result<StubRemovalOutcome> {
        if raw.trim().is_empty() {
            return Ok(StubRemovalOutcome::NotFound);
        }
        let root = self.parse_root(raw)?;
        let Some((_, prop)) = self.find_server_prop_and_container(&root, target_server_name)?
        else {
            return Ok(StubRemovalOutcome::NotFound);
        };

        let (cmd, args) = extract_json_entry_cmd_args(&prop);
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
                    "target entry '{target_server_name}' in {} was modified and does not match canonical mcp-pulse proxy stub for '{expected_source_server_id}'",
                    self.client.slug()
                ),
            });
        }

        prop.remove();
        let patched_text = root.to_string();
        self.validate_syntax(&patched_text)?;
        Ok(StubRemovalOutcome::Removed { patched_text })
    }
}

impl ConfigAdapter for JsoncAdapter {
    fn client(&self) -> ClientId {
        self.client
    }

    fn validate_syntax(&self, raw: &str) -> Result<()> {
        let root = self.parse_root(raw)?;
        if root.object_value().is_none() {
            return Err(CoreError::ConfigParse {
                client: self.client.slug().to_string(),
                detail: "root value must be a JSON object".to_string(),
            });
        }
        Ok(())
    }

    fn list_servers(&self, raw: &str) -> Result<Vec<ParsedServer>> {
        let root = self.parse_root(raw)?;
        if !self.is_opencode() {
            let Some(container) = self.find_container(&root) else {
                return Ok(Vec::new());
            };
            let mut servers = Vec::new();
            for prop in container.properties() {
                if let Some(parsed) = parse_jsonc_server_prop(&prop, self.client) {
                    servers.push(parsed);
                }
            }
            return Ok(servers);
        }

        // OpenCode dual-schema (`F-06`): inspect BOTH `mcp.<name>` and `mcp.servers.<name>`.
        let Some(root_obj) = root.object_value() else {
            return Ok(Vec::new());
        };
        let Some(mcp_obj) = root_obj.object_value("mcp") else {
            return Ok(Vec::new());
        };

        let mut direct_map: HashMap<String, ParsedServer> = HashMap::new();
        let mut nested_map: HashMap<String, ParsedServer> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        let mut seen_order: HashSet<String> = HashSet::new();

        for prop in mcp_obj.properties() {
            let Some(name) = prop.decoded_name() else {
                continue;
            };
            if name == "servers" && is_opencode_servers_subcontainer_prop(&prop) {
                if let Some(servers_obj) = prop.object_value() {
                    for sprop in servers_obj.properties() {
                        if let Some(parsed) = parse_jsonc_server_prop(&sprop, self.client) {
                            if seen_order.insert(parsed.name.clone()) {
                                order.push(parsed.name.clone());
                            }
                            nested_map.insert(parsed.name.clone(), parsed);
                        }
                    }
                }
                continue;
            }
            if let Some(parsed) = parse_jsonc_server_prop(&prop, self.client) {
                if seen_order.insert(parsed.name.clone()) {
                    order.push(parsed.name.clone());
                }
                direct_map.insert(parsed.name.clone(), parsed);
            }
        }

        let mut servers = Vec::with_capacity(order.len());
        for name in order {
            match (direct_map.remove(&name), nested_map.remove(&name)) {
                (Some(mut d), Some(_n)) => {
                    d.ambiguous = true;
                    d.wrappable = false;
                    d.blocked_reason_code = Some("ambiguous_opencode_schema".to_string());
                    d.wrap_blocked_reason = Some("ambiguous_opencode_schema".to_string());
                    d.warning = Some(format!(
                        "ambiguous OpenCode entry: '{name}' is defined in both mcp.{name} and mcp.servers.{name}"
                    ));
                    servers.push(d);
                }
                (Some(d), None) => servers.push(d),
                (None, Some(n)) => servers.push(n),
                (None, None) => {}
            }
        }
        Ok(servers)
    }

    fn patch_toggle_flag(&self, raw: &str, server: &str, enabled: bool) -> Result<String> {
        let root = self.parse_root(raw)?;
        let (_, server_prop) = self
            .find_server_prop_and_container(&root, server)?
            .ok_or_else(|| CoreError::ServerNotFound {
                client: self.client.slug().to_string(),
                server: server.to_string(),
            })?;
        let server_obj = server_prop
            .object_value()
            .ok_or_else(|| CoreError::ConfigParse {
                client: self.client.slug().to_string(),
                detail: format!("server '{server}' is not an object"),
            })?;

        let enabled_prop = server_obj.get("enabled");
        let disabled_prop = server_obj.get("disabled");

        if self.uses_disabled_flag() {
            match (enabled_prop, disabled_prop) {
                (Some(ep), Some(dp)) => {
                    ep.remove();
                    set_bool_prop(&dp, !enabled);
                }
                (Some(ep), None) => {
                    ep.remove();
                    server_obj.append("disabled", CstInputValue::Bool(!enabled));
                }
                (None, Some(dp)) => {
                    set_bool_prop(&dp, !enabled);
                }
                (None, None) => {
                    server_obj.append("disabled", CstInputValue::Bool(!enabled));
                }
            }
        } else {
            match (enabled_prop, disabled_prop) {
                (Some(ep), Some(dp)) => {
                    dp.remove();
                    set_bool_prop(&ep, enabled);
                }
                (Some(ep), None) => {
                    set_bool_prop(&ep, enabled);
                }
                (None, Some(dp)) => {
                    set_bool_prop(&dp, !enabled);
                }
                (None, None) => {
                    server_obj.append("enabled", CstInputValue::Bool(enabled));
                }
            }
        }

        let out = root.to_string();
        self.validate_syntax(&out)?;
        Ok(out)
    }

    fn patch_remove_for_stash(&self, raw: &str, server: &str) -> Result<(String, StashedBlock)> {
        let root = self.parse_root(raw)?;
        let (_, prop) = self
            .find_server_prop_and_container(&root, server)?
            .ok_or_else(|| CoreError::ServerNotFound {
                client: self.client.slug().to_string(),
                server: server.to_string(),
            })?;

        let index = prop.property_index();
        let value = prop
            .to_serde_value()
            .ok_or_else(|| CoreError::ConfigParse {
                client: self.client.slug().to_string(),
                detail: format!("could not extract value for server '{server}'"),
            })?;

        let payload_json = serde_json::to_string(&StashJsonPayload { index, value })?;
        prop.remove();

        let out = root.to_string();
        self.validate_syntax(&out)?;

        let block = StashedBlock {
            client: self.client,
            server_name: server.to_string(),
            format: self.client.format(),
            payload: SecretString::from(payload_json),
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
        let root = self.parse_root(raw)?;
        let payload: StashJsonPayload = serde_json::from_str(block.payload.expose_secret())
            .map_err(|e| CoreError::ConfigParse {
                client: self.client.slug().to_string(),
                detail: format!("invalid JSON stash payload: {e}"),
            })?;

        if self
            .find_server_prop_and_container(&root, server)?
            .is_some()
        {
            return Err(CoreError::ServerAlreadyExists {
                client: self.client.slug().to_string(),
                server: server.to_string(),
            });
        }
        let container = self.find_or_create_insert_container(&root)?;

        let cst_val = serde_to_cst_input(&payload.value);
        let len = container.properties().len();
        let idx = payload.index.min(len);
        container.insert(idx, server, cst_val);

        let out = root.to_string();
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
        JsoncAdapter::patch_replace_server_node(self, raw, server, server_id, proxy_bin, client_arg)
    }

    fn patch_restore_raw_node(
        &self,
        raw: &str,
        server: &str,
        original_raw_node: &SecretString,
    ) -> Result<String> {
        JsoncAdapter::patch_restore_raw_node(self, raw, server, original_raw_node)
    }

    fn extract_server_node_sha256(&self, raw: &str, server: &str) -> Result<Option<String>> {
        JsoncAdapter::extract_server_node_sha256(self, raw, server)
    }

    fn inspect_server_entry(
        &self,
        raw: &str,
        server: &str,
    ) -> Result<Option<(Option<String>, Vec<String>)>> {
        if raw.trim().is_empty() {
            return Ok(None);
        }
        let root = self.parse_root(raw)?;
        let Some((_, prop)) = self.find_server_prop_and_container(&root, server)? else {
            return Ok(None);
        };
        Ok(Some(extract_json_entry_cmd_args(&prop)))
    }

    fn patch_inject_proxy_stub(
        &self,
        raw: &str,
        target_server_name: &str,
        source_server_id: &str,
        proxy_bin: &str,
        client_flag: &str,
    ) -> Result<(String, String)> {
        let effective_raw = if raw.trim().is_empty() { "{}\n" } else { raw };
        let root = self.parse_root(effective_raw)?;
        if self
            .find_server_prop_and_container(&root, target_server_name)?
            .is_some()
        {
            return Err(CoreError::ServerAlreadyExists {
                client: self.client.slug().to_string(),
                server: target_server_name.to_string(),
            });
        }
        let container = self.find_or_create_insert_container(&root)?;

        let proxy_args = [
            "proxy",
            "--server-id",
            source_server_id,
            "--client",
            client_flag,
        ];
        let stub_val = if self.is_opencode() {
            let mut full_cmd = Vec::with_capacity(1 + proxy_args.len());
            full_cmd.push(CstInputValue::String(proxy_bin.to_string()));
            full_cmd.extend(
                proxy_args
                    .iter()
                    .map(|s| CstInputValue::String((*s).into())),
            );
            CstInputValue::Object(vec![
                ("type".to_string(), CstInputValue::String("local".into())),
                ("command".to_string(), CstInputValue::Array(full_cmd)),
                ("enabled".to_string(), CstInputValue::Bool(true)),
            ])
        } else {
            CstInputValue::Object(vec![
                (
                    "command".to_string(),
                    CstInputValue::String(proxy_bin.to_string()),
                ),
                (
                    "args".to_string(),
                    CstInputValue::Array(
                        proxy_args
                            .iter()
                            .map(|s| CstInputValue::String((*s).into()))
                            .collect(),
                    ),
                ),
            ])
        };

        container.append(target_server_name, stub_val);
        let patched_text = root.to_string();
        self.validate_syntax(&patched_text)?;
        let injected_sha256 = self
            .extract_server_node_sha256(&patched_text, target_server_name)?
            .ok_or_else(|| CoreError::ConfigParse {
                client: self.client.slug().to_string(),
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
        let root = self.parse_root(raw)?;
        let Some((_, prop)) = self.find_server_prop_and_container(&root, server_name)? else {
            return Ok(None);
        };
        let Some(val) = prop.to_serde_value() else {
            return Ok(None);
        };
        let Some(obj) = val.as_object() else {
            return Ok(None);
        };
        let classification = classify_json_server_object(obj);
        if classification.kind != TransportKind::Remote {
            return Ok(None);
        }
        let Some(url) = select_first_nonblank_url(&[
            obj.get("url").and_then(|v| v.as_str()),
            obj.get("serverUrl").and_then(|v| v.as_str()),
            obj.get("httpUrl").and_then(|v| v.as_str()),
        ]) else {
            return Err(CoreError::ConfigParse {
                client: self.client.slug().to_string(),
                detail: format!("remote server '{server_name}' is missing a url field"),
            });
        };
        let enabled_val = obj.get("enabled").and_then(|v| v.as_bool());
        let disabled_val = obj.get("disabled").and_then(|v| v.as_bool());
        let enabled = match (enabled_val, disabled_val) {
            (Some(e), Some(d)) => e && !d,
            (Some(e), None) => e,
            (None, Some(d)) => !d,
            (None, None) => true,
        };
        if obj
            .get("env_http_headers")
            .is_some_and(|v| v.as_object().map(|m| !m.is_empty()).unwrap_or(!v.is_null()))
        {
            return Err(CoreError::UnsupportedOperation {
                client: self.client.slug().to_string(),
                detail: format!(
                    "remote server '{server_name}' uses env_http_headers which cannot be translated safely across clients without dropping authentication"
                ),
            });
        }
        let headers_json = ["headers", "http_headers"]
            .into_iter()
            .find_map(|key| {
                obj.get(key)
                    .and_then(|v| v.as_object())
                    .filter(|m| !m.is_empty())
            })
            .map(|m| serde_json::to_string(m).map(SecretString::from))
            .transpose()?;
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
        if self.client == ClientId::ClaudeDesktop {
            return Err(CoreError::UnsupportedOperation {
                client: self.client.slug().to_string(),
                detail: "Claude Desktop local config is stdio-only; remote MCP servers are not supported in claude_desktop_config.json".to_string(),
            });
        }
        if matches!(self.client, ClientId::Codex | ClientId::Hermes) {
            return Err(CoreError::UnsupportedOperation {
                client: self.client.slug().to_string(),
                detail: "client does not use JSONC adapter for remote sync".to_string(),
            });
        }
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

        let headers_cst: Option<CstInputValue> = match spec.headers_json.as_ref() {
            Some(secret_json) => {
                let parsed: serde_json::Value = serde_json::from_str(secret_json.expose_secret())
                    .map_err(|e| CoreError::ConfigParse {
                    client: self.client.slug().to_string(),
                    detail: format!("invalid remote headers_json: {e}"),
                })?;
                let map = parsed.as_object().ok_or_else(|| CoreError::ConfigParse {
                    client: self.client.slug().to_string(),
                    detail: "remote headers_json must be a JSON object".to_string(),
                })?;
                if map.is_empty() {
                    None
                } else {
                    let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
                    entries.sort_by(|a, b| a.0.cmp(b.0));
                    Some(CstInputValue::Object(
                        entries
                            .into_iter()
                            .map(|(k, v)| (k.clone(), serde_to_cst_input(v)))
                            .collect(),
                    ))
                }
            }
            None => None,
        };

        let effective_raw = if raw.trim().is_empty() { "{}\n" } else { raw };
        let root = self.parse_root(effective_raw)?;
        if self
            .find_server_prop_and_container(&root, target_server_name)?
            .is_some()
        {
            return Err(CoreError::ServerAlreadyExists {
                client: self.client.slug().to_string(),
                server: target_server_name.to_string(),
            });
        }
        let container = self.find_or_create_insert_container(&root)?;

        let mut fields: Vec<(String, CstInputValue)> = Vec::new();
        match self.client {
            ClientId::GeminiCli => {
                let url_key = match spec.transport_subtype {
                    RemoteTransportSubtype::SseDeprecated | RemoteTransportSubtype::WebSocket => {
                        "url"
                    }
                    RemoteTransportSubtype::StreamableHttp
                    | RemoteTransportSubtype::HttpGeneric => "httpUrl",
                };
                fields.push((
                    url_key.to_string(),
                    CstInputValue::String(trimmed_url.to_string()),
                ));
                if let Some(hdrs) = headers_cst {
                    fields.push(("headers".to_string(), hdrs));
                }
            }
            ClientId::OpenCodeJsonc | ClientId::OpenCodeJson => {
                fields.push((
                    "type".to_string(),
                    CstInputValue::String("remote".to_string()),
                ));
                fields.push((
                    "url".to_string(),
                    CstInputValue::String(trimmed_url.to_string()),
                ));
                if let Some(hdrs) = headers_cst {
                    fields.push(("headers".to_string(), hdrs));
                }
                fields.push(("enabled".to_string(), CstInputValue::Bool(spec.enabled)));
            }
            ClientId::Antigravity | ClientId::Windsurf => {
                let readback_subtype =
                    crate::config::infer_remote_subtype_from_url(Some(trimmed_url));
                if spec.transport_subtype == RemoteTransportSubtype::StreamableHttp
                    && readback_subtype != RemoteTransportSubtype::HttpGeneric
                {
                    return Err(CoreError::UnsupportedOperation {
                        client: self.client.slug().to_string(),
                        detail: format!(
                            "{} remote entries only persist 'serverUrl' without an explicit transport field and cannot preserve 'streamable_http' transport when readback infers '{}'",
                            self.client.slug(),
                            readback_subtype.as_str()
                        ),
                    });
                }
                fields.push((
                    "serverUrl".to_string(),
                    CstInputValue::String(trimmed_url.to_string()),
                ));
                if let Some(hdrs) = headers_cst {
                    fields.push(("headers".to_string(), hdrs));
                }
            }
            ClientId::VsCode
            | ClientId::VsCodeInsiders
            | ClientId::Cursor
            | ClientId::ClaudeCode
            | ClientId::Cline
            | ClientId::RooCode => {
                let streamable = match self.client {
                    ClientId::Cline => "streamableHttp",
                    ClientId::RooCode => "streamable-http",
                    _ => "http",
                };
                let target_type = match spec.transport_subtype {
                    RemoteTransportSubtype::SseDeprecated => "sse",
                    RemoteTransportSubtype::WebSocket => "websocket",
                    RemoteTransportSubtype::StreamableHttp
                    | RemoteTransportSubtype::HttpGeneric => streamable,
                };
                fields.push((
                    "type".to_string(),
                    CstInputValue::String(target_type.to_string()),
                ));
                fields.push((
                    "url".to_string(),
                    CstInputValue::String(trimmed_url.to_string()),
                ));
                if let Some(hdrs) = headers_cst {
                    fields.push(("headers".to_string(), hdrs));
                }
                if self.uses_disabled_flag() {
                    fields.push(("disabled".to_string(), CstInputValue::Bool(!spec.enabled)));
                }
            }
            ClientId::ClaudeDesktop | ClientId::Codex | ClientId::Hermes => unreachable!(),
        }

        container.append(target_server_name, CstInputValue::Object(fields));
        let patched_text = root.to_string();
        self.validate_syntax(&patched_text)?;
        let injected_sha256 = self
            .extract_server_node_sha256(&patched_text, target_server_name)?
            .ok_or_else(|| CoreError::ConfigParse {
                client: self.client.slug().to_string(),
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
        let root = self.parse_root(raw)?;
        let Some((_, prop)) = self.find_server_prop_and_container(&root, target_server_name)?
        else {
            return Ok(StubRemovalOutcome::NotFound);
        };
        let current_sha = self.extract_server_node_sha256(raw, target_server_name)?;
        if current_sha.as_deref() != Some(expected_node_sha256) {
            return Ok(StubRemovalOutcome::UserModifiedSkipped {
                detail: format!(
                    "target entry '{target_server_name}' in {} was modified and does not match synced node SHA-256",
                    self.client.slug()
                ),
            });
        }
        prop.remove();
        let patched_text = root.to_string();
        self.validate_syntax(&patched_text)?;
        Ok(StubRemovalOutcome::Removed { patched_text })
    }
}

/// Replaces the `value` inside a JSON `StashJsonPayload` while keeping its original `index`.
pub(crate) fn replace_json_stash_payload_raw_node(
    existing_payload_json: &str,
    original_raw_node: &str,
) -> Result<String> {
    let mut payload: StashJsonPayload =
        serde_json::from_str(existing_payload_json).map_err(|e| CoreError::ConfigParse {
            client: "stash".to_string(),
            detail: format!("invalid JSON stash payload: {e}"),
        })?;
    let node_root =
        CstRootNode::parse(original_raw_node, &ParseOptions::default()).map_err(|e| {
            CoreError::ConfigParse {
                client: "stash".to_string(),
                detail: format!("invalid stored original_raw_node: {e}"),
            }
        })?;
    let val = node_root
        .to_serde_value()
        .ok_or_else(|| CoreError::ConfigParse {
            client: "stash".to_string(),
            detail: "stored original_raw_node has no JSON value".to_string(),
        })?;
    payload.value = val;
    Ok(serde_json::to_string(&payload)?)
}

fn json_object_has_direct_server_fields(obj: &serde_json::Map<String, serde_json::Value>) -> bool {
    let has_cmd = obj
        .get("command")
        .is_some_and(|v| v.is_string() || v.is_array());
    let has_url_or_type = ["url", "serverUrl", "httpUrl", "type"]
        .iter()
        .any(|k| obj.get(*k).is_some_and(|v| v.is_string()));
    has_cmd || has_url_or_type
}

fn is_opencode_servers_subcontainer_prop(prop: &CstObjectProp) -> bool {
    let Some(val) = prop.to_serde_value() else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    // Shape-aware discriminator: only treat `mcp.servers` as a direct server entry when
    // its entry fields have scalar/array shapes (not nested server objects such as a server named `"type"`).
    !json_object_has_direct_server_fields(obj)
}

fn is_ast_servers_subcontainer(prop: &jsonc_parser::ast::ObjectProp<'_>) -> bool {
    let Some(obj) = prop.value.as_object() else {
        return false;
    };
    let has_cmd = obj
        .get("command")
        .is_some_and(|p| p.value.as_string_lit().is_some() || p.value.as_array().is_some());
    let has_url_or_type = ["url", "serverUrl", "httpUrl", "type"].iter().any(|k| {
        obj.get(k)
            .is_some_and(|p| p.value.as_string_lit().is_some())
    });
    !(has_cmd || has_url_or_type)
}

fn parse_jsonc_server_prop(prop: &CstObjectProp, client: ClientId) -> Option<ParsedServer> {
    let name = prop.decoded_name()?;
    let val = prop.to_serde_value()?;
    let obj = val.as_object()?;

    let classification = classify_json_server_object(obj);
    if classification.kind == TransportKind::InvalidOrEmpty {
        return None;
    }

    let enabled_val = obj.get("enabled").and_then(|v| v.as_bool());
    let disabled_val = obj.get("disabled").and_then(|v| v.as_bool());
    let enabled = match (enabled_val, disabled_val) {
        (Some(e), Some(d)) => e && !d,
        (Some(e), None) => e,
        (None, Some(d)) => !d,
        (None, None) => true,
    };

    let (command, mut args) = parse_command_and_args(obj);
    if args.is_empty() {
        if let Some(arr) = obj.get("args").and_then(|v| v.as_array()) {
            args = arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect();
        }
    }

    let url = select_first_nonblank_url(&[
        obj.get("url").and_then(|v| v.as_str()),
        obj.get("serverUrl").and_then(|v| v.as_str()),
        obj.get("httpUrl").and_then(|v| v.as_str()),
    ]);

    let has_env_key = obj.contains_key("env");
    let has_environment_key = obj.contains_key("environment");
    let selected_env_field =
        select_jsonc_env_field_name(client, &name, has_env_key, has_environment_key);

    let mut env_refs: Vec<String> = match selected_env_field {
        Ok(field) => obj
            .get(field)
            .and_then(|v| v.as_object())
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default(),
        Err(_) => {
            let mut merged = HashSet::new();
            for k in ["env", "environment"] {
                if let Some(m) = obj.get(k).and_then(|v| v.as_object()) {
                    merged.extend(m.keys().cloned());
                }
            }
            merged.into_iter().collect()
        }
    };
    env_refs.sort();
    let has_env = !env_refs.is_empty();

    let mut wrappable = classification.wrappable;
    let mut warning = classification.warning;
    let mut blocked_reason_code: Option<String> = None;
    let mut wrap_blocked_reason: Option<String> = None;

    if classification.kind == TransportKind::Stdio {
        let env_vals = collect_json_env_str_values(obj);
        let has_env_file = json_has_env_file(obj);
        if let Some(code) =
            detect_wrap_block_reason(command.as_deref(), &args, &env_vals, has_env_file, false)
        {
            wrappable = false;
            blocked_reason_code = Some(code.to_string());
            wrap_blocked_reason = Some(code.to_string());
            if warning.is_none() {
                warning = Some(wrap_block_reason_message(code).to_string());
            }
        } else {
            match selected_env_field {
                Err(_) => {
                    wrappable = false;
                    blocked_reason_code = Some("ambiguous_env_fields".to_string());
                    wrap_blocked_reason = Some("ambiguous_env_fields".to_string());
                    if warning.is_none() {
                        warning =
                            Some(wrap_block_reason_message("ambiguous_env_fields").to_string());
                    }
                }
                Ok(field) if obj.get(field).is_some_and(|v| !v.is_object()) => {
                    wrappable = false;
                    blocked_reason_code = Some("invalid_env_field".to_string());
                    wrap_blocked_reason = Some("invalid_env_field".to_string());
                    if warning.is_none() {
                        warning = Some(wrap_block_reason_message("invalid_env_field").to_string());
                    }
                }
                Ok(_) => {}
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
        && ["headers", "http_headers", "env_http_headers"]
            .iter()
            .any(|k| {
                obj.get(*k)
                    .and_then(|v| v.as_object())
                    .is_some_and(|m| !m.is_empty())
            });

    Some(ParsedServer {
        name,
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
    })
}

fn collect_json_env_str_values(obj: &serde_json::Map<String, serde_json::Value>) -> Vec<&str> {
    let mut out = Vec::new();
    for key in ["env", "environment"] {
        if let Some(map) = obj.get(key).and_then(|v| v.as_object()) {
            for val in map.values() {
                if let Some(s) = val.as_str() {
                    out.push(s);
                }
            }
        }
    }
    out
}

fn json_has_env_file(obj: &serde_json::Map<String, serde_json::Value>) -> bool {
    match obj.get("envFile") {
        Some(serde_json::Value::String(s)) => !s.trim().is_empty(),
        Some(serde_json::Value::Array(arr)) => !arr.is_empty(),
        Some(serde_json::Value::Null) | None => false,
        Some(_) => true,
    }
}

fn extract_json_entry_cmd_args(prop: &CstObjectProp) -> (Option<String>, Vec<String>) {
    let Some(val) = prop.to_serde_value() else {
        return (None, Vec::new());
    };
    let Some(obj) = val.as_object() else {
        return (None, Vec::new());
    };
    if classify_json_server_object(obj).kind == TransportKind::Remote {
        return (None, Vec::new());
    }
    parse_command_and_args(obj)
}

fn set_bool_prop(prop: &CstObjectProp, val: bool) {
    if let Some(bl) = prop.value().and_then(|v| v.as_boolean_lit()) {
        bl.set_value(val);
    } else {
        prop.set_value(CstInputValue::Bool(val));
    }
}

fn parse_command_and_args(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> (Option<String>, Vec<String>) {
    match obj.get("command") {
        Some(serde_json::Value::String(s)) => {
            let args = obj
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            (Some(s.clone()), args)
        }
        Some(serde_json::Value::Array(arr)) => {
            let mut items = arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string()));
            let cmd = items.next();
            let args: Vec<String> = items.collect();
            (cmd, args)
        }
        _ => (None, Vec::new()),
    }
}

fn serde_to_cst_input(v: &serde_json::Value) -> CstInputValue {
    match v {
        serde_json::Value::Null => CstInputValue::Null,
        serde_json::Value::Bool(b) => CstInputValue::Bool(*b),
        serde_json::Value::Number(n) => CstInputValue::Number(n.to_string()),
        serde_json::Value::String(s) => CstInputValue::String(s.clone()),
        serde_json::Value::Array(arr) => {
            CstInputValue::Array(arr.iter().map(serde_to_cst_input).collect())
        }
        serde_json::Value::Object(map) => CstInputValue::Object(
            map.iter()
                .map(|(k, val)| (k.clone(), serde_to_cst_input(val)))
                .collect(),
        ),
    }
}

/// Unified environment-field selection rule shared by wrap extraction, stored-node editing,
/// and full-file JSONC editing. Preserves entries using only `env` or only `environment`
/// (defaulting to `environment` for OpenCode and `env` for other clients when neither exists),
/// and rejects ambiguous entries defining both fields before any mutation or wrap succeeds.
fn select_jsonc_env_field_name(
    client: ClientId,
    server_name: &str,
    has_env: bool,
    has_environment: bool,
) -> Result<&'static str> {
    if has_env && has_environment {
        return Err(CoreError::ConfigConflict {
            detail: format!(
                "server '{server_name}' in {} defines both 'env' and 'environment'; remove one so environment bindings are unambiguous",
                client.slug()
            ),
        });
    }
    if has_environment {
        Ok("environment")
    } else if has_env {
        Ok("env")
    } else if matches!(client, ClientId::OpenCodeJsonc | ClientId::OpenCodeJson) {
        Ok("environment")
    } else {
        Ok("env")
    }
}

/// Patches a stored single-server JSON/JSONC `original_raw_node` object in place, setting
/// `env.<env_key>` (or `environment.<env_key>` for OpenCode) to `env_value` while preserving
/// inline comments and formatting. Rejects malformed, non-object, or dual-env nodes instead of
/// silently keeping stale content.
pub fn patch_jsonc_raw_server_node_env_key(
    client: ClientId,
    raw_node: &str,
    env_key: &str,
    env_value: &str,
) -> Result<String> {
    let root = CstRootNode::parse(raw_node, &ParseOptions::default()).map_err(|e| {
        CoreError::ConfigParse {
            client: client.slug().to_string(),
            detail: format!("invalid stored JSONC server node: {e}"),
        }
    })?;
    let server_obj = root.object_value().ok_or_else(|| CoreError::ConfigParse {
        client: client.slug().to_string(),
        detail: "stored server node must be a JSONC object".to_string(),
    })?;

    let env_field = select_jsonc_env_field_name(
        client,
        "<stored-node>",
        server_obj.get("env").is_some(),
        server_obj.get("environment").is_some(),
    )?;

    let env_obj = if let Some(existing_env) = server_obj.get(env_field) {
        existing_env
            .object_value()
            .ok_or_else(|| CoreError::ConfigParse {
                client: client.slug().to_string(),
                detail: format!("stored server node '{env_field}' field must be an object"),
            })?
    } else {
        server_obj.object_value_or_set(env_field)
    };

    if let Some(existing_key) = env_obj.get(env_key) {
        existing_key.set_value(CstInputValue::String(env_value.to_string()));
    } else {
        env_obj.append(env_key, CstInputValue::String(env_value.to_string()));
    }

    let patched = root.to_string();
    CstRootNode::parse(&patched, &ParseOptions::default()).map_err(|e| CoreError::ConfigParse {
        client: client.slug().to_string(),
        detail: format!("patched JSONC server node failed syntax verification: {e}"),
    })?;
    Ok(patched)
}

/// Patches an unwrapped server's `env.<env_key>` (or `environment.<env_key>` for OpenCode)
/// directly inside a full JSON/JSONC client config file using CST edits, preserving all inline
/// comments and formatting across the entire file.
pub fn patch_jsonc_file_server_env_key_preserving_comments(
    client: ClientId,
    raw_file: &str,
    server_name: &str,
    env_key: &str,
    env_value: &str,
) -> Result<String> {
    let adapter = JsoncAdapter::new(client);
    let root = adapter.parse_root(raw_file)?;
    let (_, server_prop) = adapter
        .find_server_prop_and_container(&root, server_name)?
        .ok_or_else(|| CoreError::ServerNotFound {
            client: client.slug().to_string(),
            server: server_name.to_string(),
        })?;
    let server_obj = server_prop
        .object_value()
        .ok_or_else(|| CoreError::ConfigParse {
            client: client.slug().to_string(),
            detail: format!("server '{server_name}' must be a JSON object"),
        })?;

    let env_field = select_jsonc_env_field_name(
        client,
        server_name,
        server_obj.get("env").is_some(),
        server_obj.get("environment").is_some(),
    )?;

    let env_obj = if let Some(existing_env) = server_obj.get(env_field) {
        existing_env
            .object_value()
            .ok_or_else(|| CoreError::ConfigParse {
                client: client.slug().to_string(),
                detail: format!("server '{server_name}' '{env_field}' field must be an object"),
            })?
    } else {
        server_obj.object_value_or_set(env_field)
    };

    if let Some(existing_key) = env_obj.get(env_key) {
        existing_key.set_value(CstInputValue::String(env_value.to_string()));
    } else {
        env_obj.append(env_key, CstInputValue::String(env_value.to_string()));
    }

    let patched = root.to_string();
    adapter.validate_syntax(&patched)?;
    Ok(patched)
}

/// Returns `true` iff a JSON/JSONC server node object contains at least one `"keychain://..."`
/// value inside its `"env"` or `"environment"` map (comment-safe via CST parsing).
pub(crate) fn jsonc_node_has_keychain_env_ref(raw_node: &str) -> bool {
    let Ok(root) = CstRootNode::parse(raw_node, &ParseOptions::default()) else {
        return false;
    };
    let Some(val) = root.to_serde_value() else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    collect_json_env_str_values(obj)
        .into_iter()
        .any(|v| v.trim().starts_with("keychain://"))
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
