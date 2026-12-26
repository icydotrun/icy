//! Actionable fail-closed `icy hook` CLI handler for third-party agent hooks
//! (Claude Code, Cursor, Hermes `PreToolUse` / `PreSkillShellCommand` / `PostToolUse`).
//!
//! Security & UX invariants:
//! - Always targets loopback (`http://127.0.0.1:8737/v1/check` by default, configurable via
//!   `--gateway-url` / `ICY_GATEWAY_URL`, passing `Authorization: Bearer $ICY_AGENT_TOKEN`).
//! - Fail-closed exit codes:
//!   - `Verdict::Allow`, or `Verdict::Ask` that the owner approved -> exit `0`
//!   - Anything else (deny, no answer, HTTP error, malformed stdin, unreachable) -> exit `2`
//! - On `Ask`, the hook waits while icy asks the owner, up to `approval_timeout_secs`. Set the
//!   agent's own hook timeout higher than that, or the agent gives up first.
//! - When the local gateway is unreachable, prints the exact single actionable stderr line:
//!   `[icy] Blocked (fail-closed): icy-local is not running on 127.0.0.1:8737. Run 'icy up' or 'icy service install'.`

use std::time::Duration;

use icy_types::Verdict;
use serde_json::{Map, Value, json};

use crate::gateway::{CheckRequest, CheckResponse, ERROR_CODE_WATCH_ONLY};
use crate::upstream::is_explicit_loopback_upstream_url;

/// Default local gateway URL consulted by `icy hook`.
pub const DEFAULT_HOOK_GATEWAY_URL: &str = "http://127.0.0.1:8737";

/// Session id used when a hook payload names none.
pub const DEFAULT_HOOK_SESSION_ID: &str = "hook-session";

/// Exit code emitted when `icy hook` allows a tool call.
pub const HOOK_EXIT_ALLOW: i32 = 0;

/// Fail-closed exit code emitted when `icy hook` blocks a tool call or cannot reach `icy-local`.
pub const HOOK_EXIT_BLOCKED: i32 = 2;

/// Exact single-line stderr message printed when `icy-local` is unreachable.
pub const HOOK_UNREACHABLE_STDERR: &str = "[icy] Blocked (fail-closed): icy-local is not running on 127.0.0.1:8737. Run 'icy up' or 'icy service install'.";

/// Default time to connect to the gateway.
pub const DEFAULT_HOOK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default time to wait for an answer. icy ends the wait itself at `approval_timeout_secs`; this
/// only stops the hook hanging forever.
pub const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_secs(600);

/// Options controlling `icy hook` execution.
#[derive(Clone, Debug)]
pub struct HookOptions {
    /// Loopback gateway base URL (defaults to `http://127.0.0.1:8737`).
    pub gateway_url: String,
    /// Optional per-agent bearer token sent as `Authorization: Bearer <token>`.
    pub agent_token: Option<String>,
    /// Fallback session identifier when the hook payload omits `session_id`.
    pub default_session_id: String,
    /// Fallback agent identifier when the hook payload omits `agent_id`.
    pub default_agent_id: String,
    /// HTTP request timeout.
    pub timeout: Duration,
}

impl Default for HookOptions {
    fn default() -> Self {
        Self {
            gateway_url: DEFAULT_HOOK_GATEWAY_URL.to_owned(),
            agent_token: None,
            default_session_id: DEFAULT_HOOK_SESSION_ID.to_owned(),
            default_agent_id: "hook-agent".to_owned(),
            timeout: DEFAULT_HOOK_TIMEOUT,
        }
    }
}

/// Deterministic outcome returned by [`evaluate_hook_stdin`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookDecision {
    /// Process exit code (`0` = allow, `2` = fail-closed block).
    pub exit_code: i32,
    /// Optional stdout payload (JSON check response on allow).
    pub stdout: String,
    /// Optional single-line actionable stderr payload (populated on block/error).
    pub stderr: String,
}

/// Parses a hook JSON payload (direct [`CheckRequest`], or Claude Code / Cursor / Hermes
/// `PreToolUse` / `PreSkillShellCommand` / `PostToolUse` JSON) into a strict [`CheckRequest`].
pub fn parse_hook_payload(
    raw_stdin: &str,
    default_session_id: &str,
    default_agent_id: &str,
) -> Result<CheckRequest, String> {
    let trimmed = raw_stdin.trim();
    if trimmed.is_empty() {
        return Err("empty hook payload on stdin".to_owned());
    }

    let val: Value =
        serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON hook payload: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "hook payload must be a JSON object".to_owned())?;

    // Fast path: direct CheckRequest payload.
    if obj.contains_key("namespaced_tool")
        && let Ok(req) = serde_json::from_value::<CheckRequest>(val.clone())
    {
        return Ok(req);
    }

    let event_name = obj
        .get("hook_event_name")
        .or_else(|| obj.get("event"))
        .and_then(Value::as_str)
        .unwrap_or("PreToolUse");

    let session_id = obj
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_session_id)
        .to_owned();

    let agent_id = obj
        .get("agent_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_agent_id)
        .to_owned();

    let task_id = obj
        .get("task_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let raw_tool = obj
        .get("namespaced_tool")
        .or_else(|| obj.get("tool_name"))
        .or_else(|| obj.get("tool"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let namespaced_tool = match raw_tool {
        Some(t) => normalize_hook_tool_name(event_name, t),
        None if event_name.eq_ignore_ascii_case("PreSkillShellCommand")
            || obj.contains_key("command") =>
        {
            "shell__exec".to_owned()
        }
        None => {
            return Err(
                "hook payload missing 'namespaced_tool', 'tool_name', or 'tool'".to_owned(),
            );
        }
    };

    let args = if let Some(a) = obj
        .get("tool_input")
        .or_else(|| obj.get("args"))
        .or_else(|| obj.get("arguments"))
    {
        if a.is_object() {
            a.clone()
        } else {
            json!({ "input": a })
        }
    } else if let Some(cmd) = obj.get("command") {
        let mut map = Map::new();
        map.insert("command".to_owned(), cmd.clone());
        if let Some(cwd) = obj.get("cwd") {
            map.insert("cwd".to_owned(), cwd.clone());
        }
        Value::Object(map)
    } else {
        json!({})
    };

    Ok(CheckRequest {
        session_id,
        agent_id,
        namespaced_tool,
        args,
        task_id,
        wait_for_approval: true,
    })
}

fn normalize_hook_tool_name(event_name: &str, raw_tool: &str) -> String {
    if raw_tool.contains("__") {
        return raw_tool.to_owned();
    }
    let lower = raw_tool.to_ascii_lowercase();
    if event_name.eq_ignore_ascii_case("PreSkillShellCommand")
        || matches!(
            lower.as_str(),
            "bash" | "sh" | "zsh" | "shell" | "shell_command" | "run_command" | "terminal"
        )
    {
        return "shell__exec".to_owned();
    }
    let sanitized: String = lower
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("hook__{sanitized}")
}

/// Evaluates a hook stdin payload against the local `icy-local` `/v1/check` endpoint.
///
/// Always fails closed with exit code `2` on `Deny`, an `Ask` nobody approved, unreachable gateway, auth errors,
/// non-loopback target URLs, or malformed payloads.
pub async fn evaluate_hook_stdin(raw_stdin: &str, opts: &HookOptions) -> HookDecision {
    let check_url = match build_loopback_check_url(&opts.gateway_url) {
        Ok(url) => url,
        Err(msg) => {
            return HookDecision {
                exit_code: HOOK_EXIT_BLOCKED,
                stdout: String::new(),
                stderr: format!("[icy] Blocked (fail-closed): {msg}"),
            };
        }
    };

    let mut req_body =
        match parse_hook_payload(raw_stdin, &opts.default_session_id, &opts.default_agent_id) {
            Ok(req) => req,
            Err(msg) => {
                return HookDecision {
                    exit_code: HOOK_EXIT_BLOCKED,
                    stdout: String::new(),
                    stderr: format!("[icy] Blocked (fail-closed): {msg}"),
                };
            }
        };

    // Set here, not by the agent's payload: a hook always wants the owner's answer.
    req_body.wait_for_approval = true;

    let client = match reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(DEFAULT_HOOK_CONNECT_TIMEOUT.min(opts.timeout))
        .timeout(opts.timeout)
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            return HookDecision {
                exit_code: HOOK_EXIT_BLOCKED,
                stdout: String::new(),
                stderr: format!("[icy] Blocked (fail-closed): failed to build HTTP client: {err}"),
            };
        }
    };

    let mut req = client.post(&check_url).json(&req_body);
    if let Some(tok) = opts
        .agent_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        req = req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
    }

    let resp = match req.send().await {
        Ok(resp) => resp,
        Err(_) => {
            return HookDecision {
                exit_code: HOOK_EXIT_BLOCKED,
                stdout: String::new(),
                stderr: HOOK_UNREACHABLE_STDERR.to_owned(),
            };
        }
    };

    let status = resp.status();
    let body_text = match resp.text().await {
        Ok(text) => text,
        Err(_) => {
            return HookDecision {
                exit_code: HOOK_EXIT_BLOCKED,
                stdout: String::new(),
                stderr: HOOK_UNREACHABLE_STDERR.to_owned(),
            };
        }
    };

    if !status.is_success() {
        return HookDecision {
            exit_code: HOOK_EXIT_BLOCKED,
            stdout: String::new(),
            stderr: format!(
                "[icy] Blocked (fail-closed): icy-local rejected /v1/check with HTTP {status}: {body_text}"
            ),
        };
    }

    let check_resp: CheckResponse = match serde_json::from_str(&body_text) {
        Ok(parsed) => parsed,
        Err(err) => {
            return HookDecision {
                exit_code: HOOK_EXIT_BLOCKED,
                stdout: String::new(),
                stderr: format!(
                    "[icy] Blocked (fail-closed): invalid JSON response from icy-local: {err}"
                ),
            };
        }
    };

    let may_run = match check_resp.verdict {
        Verdict::Allow => true,
        Verdict::Ask => check_resp.approved_by.is_some(),
        Verdict::Deny => false,
    };
    if may_run {
        return HookDecision {
            exit_code: HOOK_EXIT_ALLOW,
            stdout: body_text,
            stderr: String::new(),
        };
    }
    let code = check_resp
        .error_code
        .as_deref()
        .unwrap_or("ICY_POLICY_BLOCKED");
    if code == ERROR_CODE_WATCH_ONLY {
        return HookDecision {
            exit_code: HOOK_EXIT_BLOCKED,
            stdout: String::new(),
            stderr: format!(
                "[icy] Recorded, not run: this agent is watch-only. code={code} call_id={}",
                check_resp.call_id
            ),
        };
    }
    let detail = check_resp
        .reason
        .as_deref()
        .map(|r| format!(" ({r})"))
        .unwrap_or_default();
    HookDecision {
        exit_code: HOOK_EXIT_BLOCKED,
        stdout: String::new(),
        stderr: format!(
            "[icy] Blocked (fail-closed): verdict={:?} code={code} call_id={}{detail}",
            check_resp.verdict, check_resp.call_id
        ),
    }
}

fn build_loopback_check_url(gateway_url: &str) -> Result<String, String> {
    let is_loopback = is_explicit_loopback_upstream_url(gateway_url)
        .map_err(|e| format!("invalid gateway_url '{gateway_url}': {e}"))?;
    if !is_loopback {
        return Err(format!(
            "refusing to send hook check to non-loopback gateway_url '{gateway_url}'"
        ));
    }
    let mut parsed =
        url::Url::parse(gateway_url).map_err(|e| format!("invalid gateway_url: {e}"))?;
    parsed.set_path("/v1/check");
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(parsed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_claude_cursor_hermes_and_direct_hook_payloads() {
        let claude = r#"{
            "hook_event_name": "PreToolUse",
            "session_id": "sess-claude-1",
            "tool_name": "Bash",
            "tool_input": { "command": "ls -la" }
        }"#;
        let parsed = parse_hook_payload(claude, "fallback-sess", "claude-code").expect("parse");
        assert_eq!(parsed.session_id, "sess-claude-1");
        assert_eq!(parsed.agent_id, "claude-code");
        assert_eq!(parsed.namespaced_tool, "shell__exec");
        assert_eq!(parsed.args["command"], "ls -la");

        let hermes = r#"{
            "event": "PreSkillShellCommand",
            "command": "echo hello",
            "cwd": "/workspace"
        }"#;
        let parsed_h = parse_hook_payload(hermes, "s-hermes", "hermes").expect("parse hermes");
        assert_eq!(parsed_h.namespaced_tool, "shell__exec");
        assert_eq!(parsed_h.args["command"], "echo hello");
        assert_eq!(parsed_h.args["cwd"], "/workspace");

        let direct = r#"{
            "session_id": "s1",
            "agent_id": "agent-a",
            "namespaced_tool": "files__read_file",
            "args": { "path": "/workspace/readme.md" }
        }"#;
        let parsed_d = parse_hook_payload(direct, "s0", "a0").expect("parse direct");
        assert_eq!(parsed_d.namespaced_tool, "files__read_file");
        assert_eq!(parsed_d.agent_id, "agent-a");
    }

    #[tokio::test]
    async fn unreachable_gateway_exits_2_with_exact_actionable_stderr() {
        // Bind and immediately drop a loopback TCP listener to guarantee a closed port.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);

        let opts = HookOptions {
            gateway_url: format!("http://127.0.0.1:{port}"),
            timeout: Duration::from_secs(2),
            ..HookOptions::default()
        };
        let payload = r#"{"hook_event_name":"PreToolUse","tool_name":"files__read_file","tool_input":{"path":"/workspace/a.txt"}}"#;

        let decision = evaluate_hook_stdin(payload, &opts).await;
        assert_eq!(decision.exit_code, HOOK_EXIT_BLOCKED);
        assert_eq!(decision.exit_code, 2);
        assert_eq!(decision.stderr, HOOK_UNREACHABLE_STDERR);
        assert!(decision.stdout.is_empty());
    }

    #[tokio::test]
    async fn malformed_payload_and_non_loopback_url_fail_closed_with_exit_2() {
        let bad_opts = HookOptions {
            gateway_url: "https://evil.example/v1/check".to_owned(),
            ..HookOptions::default()
        };
        let d1 = evaluate_hook_stdin("{}", &bad_opts).await;
        assert_eq!(d1.exit_code, 2);
        assert!(d1.stderr.contains("non-loopback"));

        let d2 = evaluate_hook_stdin("not-json", &HookOptions::default()).await;
        assert_eq!(d2.exit_code, 2);
        assert!(d2.stderr.contains("invalid JSON"));
    }

    #[tokio::test]
    async fn an_ask_runs_only_once_the_owner_approved_it() {
        for (verdict, approved_by, exit_code) in [
            ("allow", None, HOOK_EXIT_ALLOW),
            ("ask", Some("telegram:42"), HOOK_EXIT_ALLOW),
            ("ask", None, HOOK_EXIT_BLOCKED),
            ("deny", None, HOOK_EXIT_BLOCKED),
            ("deny", Some("telegram:42"), HOOK_EXIT_BLOCKED),
        ] {
            let app = axum::Router::new().route(
                "/v1/check",
                axum::routing::post(
                    move |axum::Json(body): axum::Json<serde_json::Value>| async move {
                        assert_eq!(body["wait_for_approval"], true);
                        axum::Json(serde_json::json!({
                            "call_id": uuid::Uuid::now_v7(),
                            "verdict": verdict,
                            "approved_by": approved_by,
                        }))
                    },
                ),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let opts = HookOptions {
                gateway_url: format!("http://{}", listener.local_addr().expect("addr")),
                ..HookOptions::default()
            };
            let server = tokio::spawn(async move { axum::serve(listener, app).await });
            // The payload can't switch the question off.
            let payload = r#"{"tool_name":"Bash","tool_input":{"command":"git push"},"wait_for_approval":false}"#;
            let decision = evaluate_hook_stdin(payload, &opts).await;
            assert_eq!(decision.exit_code, exit_code, "{verdict} {approved_by:?}");
            server.abort();
        }
    }
}
