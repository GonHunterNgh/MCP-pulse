use std::time::{SystemTime, UNIX_EPOCH};

use jsonc_parser::common::Ranged;
use jsonc_parser::cst::{CstInputValue, CstObject, CstObjectProp, CstRootNode};
use jsonc_parser::{parse_to_ast, CollectOptions, ParseOptions};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{
    classify_json_server_object, matches_canonical_proxy_stub, ClientId, ConfigAdapter,
    ConfigFormat, ParsedServer, StashedBlock, StubRemovalOutcome, TransportKind, WrappedNodePatch,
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

    fn container_path(&self) -> &'static [&'static str] {
        match self.client {
            ClientId::Antigravity
            | ClientId::ClaudeDesktop
            | ClientId::ClaudeCode
            | ClientId::Cursor
            | ClientId::Windsurf => &["mcpServers"],
            ClientId::VsCode => &["servers"],
            ClientId::OpenCodeJson => &["mcp"],
            ClientId::OpenCodeJsonc => &["mcp", "servers"],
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

    fn find_or_create_container(&self, root: &CstRootNode) -> CstObject {
        let mut obj = root.object_value_or_set();
        for &seg in self.container_path() {
            obj = obj.object_value_or_set(seg);
        }
        obj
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
        for &seg in self.container_path() {
            let Some(next) = obj.get_object(seg) else {
                return Ok(None);
            };
            obj = next;
        }
        Ok(obj.get(server).map(|prop| {
            let r = prop.value.range();
            (r.start, r.end)
        }))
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
        let container = self
            .find_container(&root)
            .ok_or_else(|| CoreError::ServerNotFound {
                client: self.client.slug().to_string(),
                server: server.to_string(),
            })?;
        let prop = container
            .get(server)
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

        let orig_env_val = val_obj
            .get("env")
            .or_else(|| val_obj.get("environment"))
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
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

        if matches!(
            self.client,
            ClientId::OpenCodeJsonc | ClientId::OpenCodeJson
        ) {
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
            let container = self.find_or_create_container(&root);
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
        let Some(container) = self.find_container(&root) else {
            return Ok(Vec::new());
        };

        let mut servers = Vec::new();
        for prop in container.properties() {
            let Some(name) = prop.decoded_name() else {
                continue;
            };
            let Some(val) = prop.to_serde_value() else {
                continue;
            };
            let Some(obj) = val.as_object() else {
                continue;
            };

            let classification = classify_json_server_object(obj);
            if classification.kind == TransportKind::InvalidOrEmpty {
                continue;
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

            let url = obj
                .get("url")
                .or_else(|| obj.get("serverUrl"))
                .or_else(|| obj.get("httpUrl"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            let mut env_refs: Vec<String> = obj
                .get("env")
                .or_else(|| obj.get("environment"))
                .and_then(|v| v.as_object())
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            env_refs.sort();
            let has_env = !env_refs.is_empty();

            servers.push(ParsedServer {
                name,
                enabled,
                command,
                args,
                url,
                has_env,
                env_refs,
                transport: classification.kind,
                wrappable: classification.wrappable,
                warning: classification.warning,
            });
        }

        Ok(servers)
    }

    fn patch_toggle_flag(&self, raw: &str, server: &str, enabled: bool) -> Result<String> {
        let root = self.parse_root(raw)?;
        let container = self
            .find_container(&root)
            .ok_or_else(|| CoreError::ServerNotFound {
                client: self.client.slug().to_string(),
                server: server.to_string(),
            })?;
        let server_prop = container
            .get(server)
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

        let out = root.to_string();
        self.validate_syntax(&out)?;
        Ok(out)
    }

    fn patch_remove_for_stash(&self, raw: &str, server: &str) -> Result<(String, StashedBlock)> {
        let root = self.parse_root(raw)?;
        let container = self
            .find_container(&root)
            .ok_or_else(|| CoreError::ServerNotFound {
                client: self.client.slug().to_string(),
                server: server.to_string(),
            })?;
        let prop = container
            .get(server)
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

        let container = self.find_or_create_container(&root);
        if container.get(server).is_some() {
            return Err(CoreError::ServerAlreadyExists {
                client: self.client.slug().to_string(),
                server: server.to_string(),
            });
        }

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
        let Some(container) = self.find_container(&root) else {
            return Ok(None);
        };
        let Some(prop) = container.get(server) else {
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
        let container = self.find_or_create_container(&root);
        if container.get(target_server_name).is_some() {
            return Err(CoreError::ServerAlreadyExists {
                client: self.client.slug().to_string(),
                server: target_server_name.to_string(),
            });
        }

        let proxy_args = [
            "proxy",
            "--server-id",
            source_server_id,
            "--client",
            client_flag,
        ];
        let stub_val = if matches!(
            self.client,
            ClientId::OpenCodeJsonc | ClientId::OpenCodeJson
        ) {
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
        if raw.trim().is_empty() {
            return Ok(StubRemovalOutcome::NotFound);
        }
        let root = self.parse_root(raw)?;
        let Some(container) = self.find_container(&root) else {
            return Ok(StubRemovalOutcome::NotFound);
        };
        let Some(prop) = container.get(target_server_name) else {
            return Ok(StubRemovalOutcome::NotFound);
        };

        let (cmd, args) = extract_json_entry_cmd_args(&prop);
        if !matches_canonical_proxy_stub(cmd.as_deref(), &args, expected_source_server_id) {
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

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
