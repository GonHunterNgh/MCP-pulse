use std::io::{self, Write};

use serde_json::Value;

/// Deterministic token-cost breakdown for a server's cached MCP manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestTokenBreakdown {
    pub raw_tokens: u32,
    pub enabled_tokens: u32,
    pub saved_tokens: u32,
    pub server_grade: &'static str,
    pub per_tool_tokens: Vec<(String, u32)>,
}

struct ByteCounter(u64);

impl Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn compact_json_bytes(value: &Value) -> u64 {
    let mut counter = ByteCounter(0);
    if serde_json::to_writer(&mut counter, value).is_ok() {
        counter.0
    } else {
        0
    }
}

fn schema_bytes_to_tokens(bytes: u64, overhead: u64) -> u32 {
    // Integer ceil(bytes / 3.6) = (bytes * 10 + 35) / 36, saturating on overflow.
    let body = bytes.saturating_mul(10).saturating_add(35) / 36;
    u32::try_from(overhead.saturating_add(body)).unwrap_or(u32::MAX)
}

/// Estimates token cost of a single MCP tool definition:
/// `16 + (compact_json_bytes(tool) * 10 + 35) / 36`.
pub fn estimate_tool_tokens(tool: &Value) -> u32 {
    schema_bytes_to_tokens(compact_json_bytes(tool), 16)
}

/// Estimates token cost of a single MCP prompt definition:
/// `8 + (compact_json_bytes(prompt) * 10 + 35) / 36`.
pub fn estimate_prompt_tokens(prompt: &Value) -> u32 {
    schema_bytes_to_tokens(compact_json_bytes(prompt), 8)
}

/// Estimates token cost of a single MCP resource definition:
/// `6 + (compact_json_bytes(resource) * 10 + 35) / 36`.
pub fn estimate_resource_tokens(resource: &Value) -> u32 {
    schema_bytes_to_tokens(compact_json_bytes(resource), 6)
}

/// Estimates token cost of optional server `instructions` text: `(bytes + 3) / 4`.
pub fn estimate_instructions_tokens(instructions: Option<&str>) -> u32 {
    let Some(text) = instructions else {
        return 0;
    };
    let bytes = text.len() as u64;
    let tokens = bytes.saturating_add(3) / 4;
    u32::try_from(tokens).unwrap_or(u32::MAX)
}

/// Grades a single server's token tax (`A <= 1_000`, `B <= 3_000`, `C <= 7_500`, `D <= 15_000`, `F > 15_000`).
pub fn grade_server_tokens(tokens: u32) -> &'static str {
    match tokens {
        0..=1_000 => "A",
        1_001..=3_000 => "B",
        3_001..=7_500 => "C",
        7_501..=15_000 => "D",
        _ => "F",
    }
}

/// Grades a client's aggregate token tax across its enabled servers
/// (`A <= 5_000`, `B <= 15_000`, `C <= 30_000`, `D <= 50_000`, `F > 50_000`).
pub fn grade_client_tokens(tokens: u32) -> &'static str {
    match tokens {
        0..=5_000 => "A",
        5_001..=15_000 => "B",
        15_001..=30_000 => "C",
        30_001..=50_000 => "D",
        _ => "F",
    }
}

/// Computes deterministic token tax across tools (both raw and policy-filtered via `enabled_mask`),
/// `instructions`, `prompts`, and `resources`.
pub fn estimate_manifest_tokens(
    tools: &[Value],
    enabled_mask: Option<&[bool]>,
    instructions: Option<&str>,
    prompts: &[Value],
    resources: &[Value],
) -> ManifestTokenBreakdown {
    let mut overhead_tokens: u32 = estimate_instructions_tokens(instructions);
    for prompt in prompts {
        overhead_tokens = overhead_tokens.saturating_add(estimate_prompt_tokens(prompt));
    }
    for resource in resources {
        overhead_tokens = overhead_tokens.saturating_add(estimate_resource_tokens(resource));
    }

    let mut raw_tool_tokens: u32 = 0;
    let mut enabled_tool_tokens: u32 = 0;
    let mut per_tool_tokens = Vec::with_capacity(tools.len());

    for (idx, tool) in tools.iter().enumerate() {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let cost = estimate_tool_tokens(tool);
        raw_tool_tokens = raw_tool_tokens.saturating_add(cost);
        let is_enabled = enabled_mask
            .and_then(|mask| mask.get(idx).copied())
            .unwrap_or(true);
        if is_enabled {
            enabled_tool_tokens = enabled_tool_tokens.saturating_add(cost);
        }
        per_tool_tokens.push((name, cost));
    }

    let raw_tokens = raw_tool_tokens.saturating_add(overhead_tokens);
    let enabled_tokens = enabled_tool_tokens.saturating_add(overhead_tokens);
    let saved_tokens = raw_tokens.saturating_sub(enabled_tokens);
    let server_grade = grade_server_tokens(enabled_tokens);

    ManifestTokenBreakdown {
        raw_tokens,
        enabled_tokens,
        saved_tokens,
        server_grade,
        per_tool_tokens,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_estimate_tool_tokens_matches_spec_formula() {
        let tool = json!({
            "name": "read_file",
            "description": "Read a file from workspace",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" }
                },
                "required": ["path"]
            }
        });
        let compact_len = serde_json::to_string(&tool).unwrap().len() as u64;
        let expected = (16 + (compact_len * 10).div_ceil(36)) as u32;
        assert_eq!(estimate_tool_tokens(&tool), expected);

        // Minimal empty object `{}` = 2 bytes -> 16 + (20 + 35) / 36 = 17
        assert_eq!(estimate_tool_tokens(&json!({})), 17);
    }

    #[test]
    fn test_estimate_prompt_resource_and_instructions_formulas() {
        let prompt = json!({"name": "summarize", "description": "Summarize document"});
        let p_bytes = serde_json::to_string(&prompt).unwrap().len() as u64;
        assert_eq!(
            estimate_prompt_tokens(&prompt),
            (8 + (p_bytes * 10).div_ceil(36)) as u32
        );

        let resource = json!({"uri": "file:///README.md", "name": "readme"});
        let r_bytes = serde_json::to_string(&resource).unwrap().len() as u64;
        assert_eq!(
            estimate_resource_tokens(&resource),
            (6 + (r_bytes * 10).div_ceil(36)) as u32
        );

        assert_eq!(estimate_instructions_tokens(None), 0);
        assert_eq!(estimate_instructions_tokens(Some("")), 0);
        assert_eq!(estimate_instructions_tokens(Some("a")), 1);
        assert_eq!(estimate_instructions_tokens(Some("abcd")), 1);
        assert_eq!(estimate_instructions_tokens(Some("abcde")), 2);
        assert_eq!(estimate_instructions_tokens(Some("abcdefgh")), 2);
    }

    #[test]
    fn test_grade_boundaries_server_and_client() {
        // Server thresholds: A<=1000, B<=3000, C<=7500, D<=15000, F>15000
        assert_eq!(grade_server_tokens(0), "A");
        assert_eq!(grade_server_tokens(1_000), "A");
        assert_eq!(grade_server_tokens(1_001), "B");
        assert_eq!(grade_server_tokens(3_000), "B");
        assert_eq!(grade_server_tokens(3_001), "C");
        assert_eq!(grade_server_tokens(7_500), "C");
        assert_eq!(grade_server_tokens(7_501), "D");
        assert_eq!(grade_server_tokens(15_000), "D");
        assert_eq!(grade_server_tokens(15_001), "F");

        // Client thresholds: A<=5000, B<=15000, C<=30000, D<=50000, F>50000
        assert_eq!(grade_client_tokens(0), "A");
        assert_eq!(grade_client_tokens(5_000), "A");
        assert_eq!(grade_client_tokens(5_001), "B");
        assert_eq!(grade_client_tokens(15_000), "B");
        assert_eq!(grade_client_tokens(15_001), "C");
        assert_eq!(grade_client_tokens(30_000), "C");
        assert_eq!(grade_client_tokens(30_001), "D");
        assert_eq!(grade_client_tokens(50_000), "D");
        assert_eq!(grade_client_tokens(50_001), "F");
    }

    #[test]
    fn test_estimate_manifest_tokens_with_mask_and_overhead() {
        let small = json!({"name": "ping", "description": "Health check"});
        let huge_desc = "x".repeat(4_000);
        let heavy = json!({"name": "heavy_tool", "description": huge_desc});
        let prompt = json!({"name": "p1"});
        let resource = json!({"uri": "mem://a"});

        let tools = vec![small.clone(), heavy.clone()];
        let full = estimate_manifest_tokens(
            &tools,
            None,
            Some("Always prefer concise queries."),
            std::slice::from_ref(&prompt),
            std::slice::from_ref(&resource),
        );
        let filtered = estimate_manifest_tokens(
            &tools,
            Some(&[true, false]),
            Some("Always prefer concise queries."),
            std::slice::from_ref(&prompt),
            std::slice::from_ref(&resource),
        );

        let heavy_cost = estimate_tool_tokens(&heavy);
        assert_eq!(full.raw_tokens, full.enabled_tokens);
        assert_eq!(full.saved_tokens, 0);
        assert_eq!(full.server_grade, "B"); // > 1000 tokens due to heavy tool
        assert_eq!(filtered.raw_tokens, full.raw_tokens);
        assert_eq!(filtered.saved_tokens, heavy_cost);
        assert_eq!(
            filtered.enabled_tokens + filtered.saved_tokens,
            filtered.raw_tokens
        );
        assert_eq!(filtered.server_grade, "A"); // disabling heavy tool drops grade back to A
        assert_eq!(
            filtered.per_tool_tokens,
            vec![
                ("ping".to_string(), estimate_tool_tokens(&small)),
                ("heavy_tool".to_string(), heavy_cost),
            ]
        );
    }

    #[test]
    fn test_estimate_manifest_tokens_empty_and_short_mask() {
        let empty = estimate_manifest_tokens(&[], None, None, &[], &[]);
        assert_eq!(empty.raw_tokens, 0);
        assert_eq!(empty.enabled_tokens, 0);
        assert_eq!(empty.saved_tokens, 0);
        assert_eq!(empty.server_grade, "A");
        assert!(empty.per_tool_tokens.is_empty());

        // Short mask defaults remaining tools to enabled without panicking.
        let tools = vec![json!({"name": "a"}), json!({"name": "b"})];
        let res = estimate_manifest_tokens(&tools, Some(&[false]), None, &[], &[]);
        assert_eq!(res.saved_tokens, estimate_tool_tokens(&tools[0]));
        assert_eq!(res.enabled_tokens, estimate_tool_tokens(&tools[1]));
    }
}
