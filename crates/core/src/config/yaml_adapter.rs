use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::{ExposeSecret, SecretString};
use serde_yaml_ng::Value;

use crate::config::{
    classify_transport, sanitize_remote_url_display, ClientId, ConfigAdapter, ConfigFormat,
    ParsedServer, StashedBlock, StubRemovalOutcome, TransportKind, WrappedNodePatch,
};
use crate::{CoreError, Result};

#[derive(Debug, Clone, Copy, Default)]
pub struct YamlAdapter;

impl ConfigAdapter for YamlAdapter {
    fn client(&self) -> ClientId {
        ClientId::Hermes
    }

    fn validate_syntax(&self, raw: &str) -> Result<()> {
        let val: Value = serde_yaml_ng::from_str(raw).map_err(|e| CoreError::ConfigParse {
            client: ClientId::Hermes.slug().to_string(),
            detail: e.to_string(),
        })?;
        match val {
            Value::Mapping(_) | Value::Null => Ok(()),
            _ => Err(CoreError::ConfigParse {
                client: ClientId::Hermes.slug().to_string(),
                detail: "root YAML document must be a mapping".to_string(),
            }),
        }
    }

    fn list_servers(&self, raw: &str) -> Result<Vec<ParsedServer>> {
        let val: Value = serde_yaml_ng::from_str(raw).map_err(|e| CoreError::ConfigParse {
            client: ClientId::Hermes.slug().to_string(),
            detail: e.to_string(),
        })?;
        let Some(root_map) = val.as_mapping() else {
            return Ok(Vec::new());
        };
        let Some(servers_map) = root_map
            .get(Value::String("mcp_servers".to_string()))
            .and_then(|v| v.as_mapping())
        else {
            return Ok(Vec::new());
        };

        let mut servers = Vec::new();
        for (k, v) in servers_map {
            let Some(name) = k.as_str() else {
                continue;
            };
            let Some(srv_map) = v.as_mapping() else {
                continue;
            };
            let enabled = srv_map
                .get(Value::String("enabled".to_string()))
                .and_then(|b| b.as_bool())
                .unwrap_or(true);
            let command = srv_map
                .get(Value::String("command".to_string()))
                .and_then(|s| s.as_str())
                .map(|s| s.to_string());
            let args_val = srv_map.get(Value::String("args".to_string()));
            let args_is_non_array = args_val.is_some_and(|v| !v.is_null() && !v.is_sequence());
            let args = args_val
                .and_then(|a| a.as_sequence())
                .map(|seq| {
                    seq.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let raw_url = srv_map
                .get(Value::String("url".to_string()))
                .and_then(|s| s.as_str());
            let raw_server_url = srv_map
                .get(Value::String("serverUrl".to_string()))
                .and_then(|s| s.as_str());
            let raw_http_url = srv_map
                .get(Value::String("httpUrl".to_string()))
                .and_then(|s| s.as_str());
            let url = raw_url
                .or(raw_server_url)
                .or(raw_http_url)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let entry_type = srv_map
                .get(Value::String("type".to_string()))
                .and_then(|s| s.as_str());
            let transport_field = srv_map
                .get(Value::String("transport".to_string()))
                .and_then(|s| s.as_str());
            let classification = classify_transport(
                entry_type,
                transport_field,
                command.as_deref(),
                args_is_non_array,
                raw_url,
                raw_server_url,
                raw_http_url,
            );
            if classification.kind == TransportKind::InvalidOrEmpty {
                continue;
            }
            let mut env_refs: Vec<String> = srv_map
                .get(Value::String("env".to_string()))
                .and_then(|e| e.as_mapping())
                .map(|m| {
                    m.keys()
                        .filter_map(|k| k.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            env_refs.sort();
            let has_env = !env_refs.is_empty();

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
                && ["headers", "http_headers"].iter().any(|k| {
                    srv_map
                        .get(Value::String((*k).to_string()))
                        .and_then(|v| v.as_mapping())
                        .is_some_and(|m| !m.is_empty())
                });

            servers.push(ParsedServer {
                name: name.to_string(),
                enabled,
                command,
                args,
                url,
                has_env,
                env_refs,
                transport: classification.kind,
                wrappable: classification.wrappable,
                warning: classification.warning,
                ambiguous: false,
                project_scoped: false,
                blocked_reason_code: None,
                wrap_blocked_reason: None,
                remote_transport,
                remote_url_display,
                remote_has_headers,
            });
        }
        Ok(servers)
    }

    fn patch_toggle_flag(&self, raw: &str, server: &str, enabled: bool) -> Result<String> {
        self.validate_syntax(raw)?;
        let line_ending = if raw.contains("\r\n") { "\r\n" } else { "\n" };
        let had_trailing_nl = raw.ends_with('\n');
        let mut lines: Vec<String> = raw
            .lines()
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
            .collect();

        let span =
            find_yaml_server_span(&lines, server).ok_or_else(|| CoreError::ServerNotFound {
                client: ClientId::Hermes.slug().to_string(),
                server: server.to_string(),
            })?;

        let bool_str = if enabled { "true" } else { "false" };

        if let Some(enabled_line_idx) = span.enabled_line_idx {
            lines[enabled_line_idx] = replace_yaml_bool_in_line(&lines[enabled_line_idx], bool_str)
                .ok_or_else(|| CoreError::ConfigParse {
                    client: ClientId::Hermes.slug().to_string(),
                    detail: format!("unable to in-place edit 'enabled' line for server '{server}'"),
                })?;
        } else {
            let child_indent = span
                .child_indent
                .clone()
                .unwrap_or_else(|| format!("{}  ", " ".repeat(span.server_indent)));
            let insert_pos = span.header_line_idx + 1;
            lines.insert(insert_pos, format!("{child_indent}enabled: {bool_str}"));
        }

        let mut out = lines.join(line_ending);
        if had_trailing_nl && !out.is_empty() {
            out.push_str(line_ending);
        }

        self.validate_syntax(&out)?;
        let verified = self
            .list_servers(&out)?
            .into_iter()
            .find(|s| s.name == server)
            .is_some_and(|s| s.enabled == enabled);
        if !verified {
            return Err(CoreError::ConfigParse {
                client: ClientId::Hermes.slug().to_string(),
                detail: format!("post-write YAML validation failed for server '{server}'"),
            });
        }
        Ok(out)
    }

    fn patch_remove_for_stash(&self, raw: &str, server: &str) -> Result<(String, StashedBlock)> {
        self.validate_syntax(raw)?;
        let line_ending = if raw.contains("\r\n") { "\r\n" } else { "\n" };
        let had_trailing_nl = raw.ends_with('\n');
        let mut lines: Vec<String> = raw
            .lines()
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
            .collect();

        let span =
            find_yaml_server_span(&lines, server).ok_or_else(|| CoreError::ServerNotFound {
                client: ClientId::Hermes.slug().to_string(),
                server: server.to_string(),
            })?;

        let block_lines = &lines[span.header_line_idx..span.end_line_idx];
        if block_uses_anchor_or_alias(block_lines) {
            return Err(CoreError::UnsupportedOperation {
                client: ClientId::Hermes.slug().to_string(),
                detail: format!(
                    "refusing block removal on YAML server '{server}' containing anchor or alias"
                ),
            });
        }

        let removed_block = format!("{}{}", block_lines.join(line_ending), line_ending);
        lines.drain(span.header_line_idx..span.end_line_idx);

        let mut out = lines.join(line_ending);
        if had_trailing_nl && !out.is_empty() {
            out.push_str(line_ending);
        }
        self.validate_syntax(&out)?;

        let block = StashedBlock {
            client: ClientId::Hermes,
            server_name: server.to_string(),
            format: ConfigFormat::Yaml,
            payload: SecretString::from(removed_block),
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
        self.validate_syntax(raw)?;
        if self.list_servers(raw)?.iter().any(|s| s.name == server) {
            return Err(CoreError::ServerAlreadyExists {
                client: ClientId::Hermes.slug().to_string(),
                server: server.to_string(),
            });
        }

        let line_ending = if raw.contains("\r\n") { "\r\n" } else { "\n" };
        let had_trailing_nl = raw.ends_with('\n');
        let mut lines: Vec<String> = raw
            .lines()
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
            .collect();

        let block_lines: Vec<String> = block
            .payload
            .expose_secret()
            .lines()
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
            .collect();

        if let Some(mcp_hdr) = find_mcp_servers_header(&lines) {
            let insert_pos = find_block_end(&lines, mcp_hdr);
            for (i, bl) in block_lines.into_iter().enumerate() {
                lines.insert(insert_pos + i, bl);
            }
        } else {
            lines.push("mcp_servers:".to_string());
            lines.extend(block_lines);
        }

        let mut out = lines.join(line_ending);
        if had_trailing_nl && !out.is_empty() {
            out.push_str(line_ending);
        }
        self.validate_syntax(&out)?;
        Ok(out)
    }

    fn patch_replace_server_node(
        &self,
        _raw: &str,
        _server: &str,
        _server_id: &str,
        _proxy_bin: &str,
        _client_arg: &str,
    ) -> Result<WrappedNodePatch> {
        Err(CoreError::UnsupportedOperation {
            client: ClientId::Hermes.slug().to_string(),
            detail: "Hermes YAML is NO_WRAP_V2".to_string(),
        })
    }

    fn patch_restore_raw_node(
        &self,
        _raw: &str,
        _server: &str,
        _original_raw_node: &SecretString,
    ) -> Result<String> {
        Err(CoreError::UnsupportedOperation {
            client: ClientId::Hermes.slug().to_string(),
            detail: "Hermes YAML is NO_WRAP_V2".to_string(),
        })
    }

    fn extract_server_node_sha256(&self, _raw: &str, _server: &str) -> Result<Option<String>> {
        Err(CoreError::UnsupportedOperation {
            client: ClientId::Hermes.slug().to_string(),
            detail: "Hermes YAML is NO_WRAP_V2".to_string(),
        })
    }

    fn patch_inject_proxy_stub(
        &self,
        _raw: &str,
        _target_server_name: &str,
        _source_server_id: &str,
        _proxy_bin: &str,
        _client_flag: &str,
    ) -> Result<(String, String)> {
        Err(CoreError::UnsupportedOperation {
            client: ClientId::Hermes.slug().to_string(),
            detail: "Hermes YAML is NO_SYNC_V2".to_string(),
        })
    }

    fn patch_remove_proxy_stub_if_canonical(
        &self,
        _raw: &str,
        _target_server_name: &str,
        _expected_source_server_id: &str,
    ) -> Result<StubRemovalOutcome> {
        Err(CoreError::UnsupportedOperation {
            client: ClientId::Hermes.slug().to_string(),
            detail: "Hermes YAML is NO_SYNC_V2".to_string(),
        })
    }
}

struct YamlServerSpan {
    header_line_idx: usize,
    end_line_idx: usize,
    server_indent: usize,
    child_indent: Option<String>,
    enabled_line_idx: Option<usize>,
}

fn find_mcp_servers_header(lines: &[String]) -> Option<usize> {
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = strip_comment_outside_quotes(line).trim_end();
        if trimmed.is_empty() {
            continue;
        }
        if leading_spaces(line) == 0
            && (trimmed == "mcp_servers:" || trimmed.starts_with("mcp_servers:"))
        {
            return Some(idx);
        }
    }
    None
}

fn find_yaml_server_span(lines: &[String], server: &str) -> Option<YamlServerSpan> {
    let mcp_idx = find_mcp_servers_header(lines)?;
    let mcp_end = find_block_end(lines, mcp_idx);

    let mut srv_indent: Option<usize> = None;
    let mut header_line_idx: Option<usize> = None;

    let mut i = mcp_idx + 1;
    while i < mcp_end {
        let line = &lines[i];
        let code = strip_comment_outside_quotes(line);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        let expected_indent = *srv_indent.get_or_insert(indent);
        if indent == expected_indent {
            if let Some((key, _)) = split_yaml_key_val(trimmed) {
                if unquote_yaml_key(key) == server {
                    header_line_idx = Some(i);
                    break;
                }
            }
        }
        i += 1;
    }

    let hdr = header_line_idx?;
    let server_indent = srv_indent?;
    let end_line_idx = find_block_end(lines, hdr);

    let mut child_indent: Option<String> = None;
    let mut child_indent_len: Option<usize> = None;
    let mut enabled_line_idx: Option<usize> = None;

    for (idx, line) in lines.iter().enumerate().take(end_line_idx).skip(hdr + 1) {
        let code = strip_comment_outside_quotes(line);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= server_indent {
            break;
        }
        if child_indent_len.is_none() {
            child_indent_len = Some(indent);
            child_indent = Some(" ".repeat(indent));
        }
        if Some(indent) == child_indent_len {
            if let Some((key, _)) = split_yaml_key_val(trimmed) {
                if unquote_yaml_key(key) == "enabled" {
                    enabled_line_idx = Some(idx);
                    break;
                }
            }
        }
    }

    Some(YamlServerSpan {
        header_line_idx: hdr,
        end_line_idx,
        server_indent,
        child_indent,
        enabled_line_idx,
    })
}

fn find_block_end(lines: &[String], header_idx: usize) -> usize {
    let base_indent = leading_spaces(&lines[header_idx]);
    let mut i = header_idx + 1;
    let mut last_non_empty = header_idx + 1;
    while i < lines.len() {
        let code = strip_comment_outside_quotes(&lines[i]);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        if leading_spaces(&lines[i]) <= base_indent {
            break;
        }
        last_non_empty = i + 1;
        i += 1;
    }
    last_non_empty
}

fn replace_yaml_bool_in_line(line: &str, new_bool: &str) -> Option<String> {
    let colon_pos = line.find(':')?;
    let (before_colon, after_colon) = line.split_at(colon_pos + 1);

    // Split optional inline `# comment` outside quotes.
    let mut comment_start = None;
    let mut in_sq = false;
    let mut in_dq = false;
    for (idx, ch) in after_colon.char_indices() {
        match ch {
            '\'' if !in_dq => in_sq = !in_sq,
            '"' if !in_sq => in_dq = !in_dq,
            '#' if !in_sq && !in_dq => {
                comment_start = Some(idx);
                break;
            }
            _ => {}
        }
    }

    let (val_slice, comment_slice) = match comment_start {
        Some(pos) => after_colon.split_at(pos),
        None => (after_colon, ""),
    };

    let lead_ws_len = val_slice.len() - val_slice.trim_start().len();
    let trail_ws_len = val_slice.len() - val_slice.trim_end().len();
    let lead_ws = &val_slice[..lead_ws_len];
    let trail_ws = if lead_ws_len + trail_ws_len <= val_slice.len() {
        &val_slice[val_slice.len() - trail_ws_len..]
    } else {
        ""
    };

    Some(format!(
        "{before_colon}{lead_ws}{new_bool}{trail_ws}{comment_slice}"
    ))
}

fn block_uses_anchor_or_alias(block_lines: &[String]) -> bool {
    for line in block_lines {
        let code = strip_comment_outside_quotes(line);
        let mut in_sq = false;
        let mut in_dq = false;
        let bytes = code.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\'' if !in_dq => in_sq = !in_sq,
                b'"' if !in_sq => in_dq = !in_dq,
                b'&' | b'*' if !in_sq && !in_dq => {
                    let prev_ok = i == 0
                        || bytes[i - 1].is_ascii_whitespace()
                        || matches!(bytes[i - 1], b':' | b'[' | b',');
                    let next_ok = i + 1 < bytes.len()
                        && (bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] == b'_');
                    if prev_ok && next_ok {
                        return true;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    false
}

fn strip_comment_outside_quotes(line: &str) -> &str {
    let mut in_sq = false;
    let mut in_dq = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_dq => in_sq = !in_sq,
            '"' if !in_sq => in_dq = !in_dq,
            '#' if !in_sq && !in_dq => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_yaml_key_val(trimmed: &str) -> Option<(&str, &str)> {
    let mut in_sq = false;
    let mut in_dq = false;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '\'' if !in_dq => in_sq = !in_sq,
            '"' if !in_sq => in_dq = !in_dq,
            ':' if !in_sq && !in_dq => {
                let after = &trimmed[idx + 1..];
                if after.is_empty() || after.starts_with(char::is_whitespace) {
                    return Some((trimmed[..idx].trim(), after.trim()));
                }
            }
            _ => {}
        }
    }
    None
}

fn unquote_yaml_key(key: &str) -> &str {
    let k = key.trim();
    if k.len() >= 2
        && ((k.starts_with('"') && k.ends_with('"')) || (k.starts_with('\'') && k.ends_with('\'')))
    {
        return &k[1..k.len() - 1];
    }
    k
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
