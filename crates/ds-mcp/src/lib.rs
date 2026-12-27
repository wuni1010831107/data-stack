//! Model Context Protocol server for the data-stack platform.
//!
//! Implements the JSON-RPC 2.0 surface MCP clients expect: `initialize`,
//! `tools/list`, `tools/call`, `ping`. Transport-agnostic — the caller feeds
//! request strings in and writes the returned strings out, so the same handler
//! serves stdio (ds-cli `mcp`) and HTTP (`POST /mcp`).

pub mod tools;

use serde_json::{json, Value};

use crate::tools::{tool_definitions, ToolContext};
use ds_service::DataStack;

/// JSON-RPC protocol version advertised during `initialize`.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// Handles one JSON-RPC request at a time.
pub struct McpServer {
    stack: DataStack,
    /// Workspace used when a tool call omits `workspace`.
    default_workspace: Option<String>,
    /// Identity recorded in audit logs when the call has no `caller`.
    default_caller: String,
}

impl McpServer {
    pub fn new(stack: DataStack) -> Self {
        McpServer {
            stack,
            default_workspace: None,
            default_caller: "mcp-client".to_string(),
        }
    }

    pub fn with_default_workspace(mut self, workspace: impl Into<String>) -> Self {
        self.default_workspace = Some(workspace.into());
        self
    }

    pub fn with_default_caller(mut self, caller: impl Into<String>) -> Self {
        self.default_caller = caller.into();
        self
    }

    pub fn stack(&self) -> &DataStack {
        &self.stack
    }

    /// Handle a raw JSON-RPC request and return the response, or `None` for
    /// notifications (messages without an `id`).
    pub fn handle(&self, request: &str) -> Option<String> {
        let parsed: Value = match serde_json::from_str(request) {
            Ok(v) => v,
            Err(e) => {
                return Some(
                    json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("parse error: {e}") }
                    })
                    .to_string(),
                )
            }
        };

        // Batch requests are not supported by MCP for tools; respond per message.
        if let Value::Array(items) = parsed {
            let responses: Vec<Value> = items
                .iter()
                .filter_map(|item| self.handle_value(item.clone()))
                .collect();
            if responses.is_empty() {
                return None;
            }
            return Some(Value::Array(responses).to_string());
        }

        self.handle_value(parsed).map(|v| v.to_string())
    }

    fn handle_value(&self, request: Value) -> Option<Value> {
        let id = request.get("id").cloned();
        let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = request.get("params").cloned().unwrap_or(json!({}));

        // Notifications carry no id and expect no response.
        let response = match method {
            "initialize" => {
                let client_version = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or(PROTOCOL_VERSION)
                    .to_string();
                json!({
                    "protocolVersion": client_version,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "data-stack", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": "数据平台 MCP server：多工作区数据实例、库表元数据、受控查询、语义指标与数据分类分级。"
                })
            }
            "notifications/initialized" | "initialized" => return None,
            "ping" => json!({}),
            "tools/list" => json!({ "tools": tool_definitions() }),
            "tools/call" => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                return Some(self.call_tool(id, name, args));
            }
            "resources/list" => json!({ "resources": [] }),
            "prompts/list" => json!({ "prompts": [] }),
            other => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "error": { "code": -32601, "message": format!("method not found: {other}") }
                }))
            }
        };

        Some(json!({ "jsonrpc": "2.0", "id": id.unwrap_or(Value::Null), "result": response }))
    }

    fn call_tool(&self, id: Option<Value>, name: &str, args: Value) -> Value {
        let started = std::time::Instant::now();
        let ctx = ToolContext {
            stack: &self.stack,
            default_workspace: self.default_workspace.as_deref(),
            default_caller: &self.default_caller,
        };

        let outcome = tools::dispatch(&ctx, name, &args);
        let duration = started.elapsed().as_millis() as i64;

        match outcome {
            Ok(value) => {
                // Audit the call in the workspace that was touched, if known.
                let ws = args
                    .get("workspace")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or_else(|| self.default_workspace.clone());
                if let Some(ws) = ws {
                    let _ = self.stack.store.insert_mcp_log(
                        &ws,
                        name,
                        &self.default_caller,
                        true,
                        duration,
                        None,
                    );
                }
                json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": {
                        "content": [{ "type": "text", "text": value.to_string() }],
                        "structuredContent": value,
                        "isError": false
                    }
                })
            }
            Err(e) => {
                let ws = args
                    .get("workspace")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or_else(|| self.default_workspace.clone());
                if let Some(ws) = ws {
                    let _ = self.stack.store.insert_mcp_log(
                        &ws,
                        name,
                        &self.default_caller,
                        false,
                        duration,
                        Some(&e.to_string()),
                    );
                }
                json!({
                    "jsonrpc": "2.0",
                    "id": id.unwrap_or(Value::Null),
                    "result": {
                        "content": [{ "type": "text", "text": format!("{}: {}", e.code(), e) }],
                        "structuredContent": { "error": { "code": e.code(), "message": e.to_string() } },
                        "isError": true
                    }
                })
            }
        }
    }
}

/// Serve MCP over stdio: read one JSON-RPC message per line, write one response.
pub fn serve_stdio(server: &McpServer) -> std::io::Result<()> {
    use std::io::{BufRead, Write};
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(response) = server.handle(trimmed) {
            writeln!(stdout, "{response}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}
