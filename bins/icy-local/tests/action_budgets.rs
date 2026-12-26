#![forbid(unsafe_code)]

//! Action Budgets & Loop Brakes, payment claims and FREEZE, driven through the real gateway
//! against an inert local mock upstream.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use icy_canon::validate_jsonrpc_frame;
use icy_config::compile_and_verify;
use icy_local::{
    DeciderContext, DeciderOutcome, DeviceKeyPair, FreezeLatch, FreezeSource, Gateway,
    GatewayOptions, GatewayRuntimeHandle, LocalResult, SemanticDecider, ServerConfig,
    ToolCallInput, ToolCallOutcome, Verdict, serve_on_listener,
};
use icy_pdp::PdpDecision;
use icy_store_sqlite::SqliteStore;
use icy_types::{CanonicalCall, FreezeScope};
use serde_json::{Value, json};
use tokio::net::TcpListener;

async fn upstream(State(calls): State<Arc<AtomicUsize>>, Json(req): Json<Value>) -> Json<Value> {
    let id = req["id"].clone();
    let schema = json!({ "type": "object", "properties": {
        "rows": { "type": "integer" }, "url": { "type": "string", "format": "uri" }
    }, "additionalProperties": false });
    let pay = json!({ "type": "object", "properties": {
        "amount": { "type": "string" }, "currency": { "type": "string" },
        "payee": { "type": "string" }, "idempotency_key": { "type": "string" }
    }, "required": ["amount", "currency", "payee", "idempotency_key"], "additionalProperties": false });
    let result = match req["method"].as_str().unwrap_or("") {
        "initialize" => json!({ "protocolVersion": "2025-03-26", "capabilities": { "tools": {} },
            "serverInfo": { "name": "mock", "version": "0" } }),
        "tools/list" => json!({ "tools": [
            { "name": "list", "description": "Rows", "inputSchema": schema },
            { "name": "other", "description": "Rows", "inputSchema": schema },
            { "name": "pay", "description": "Pay", "inputSchema": pay },
            { "name": "send_note", "description": "Send", "inputSchema": schema },
            { "name": "pay_lost", "description": "Pay, reply lost", "inputSchema": pay }
        ]}),
        "tools/call" => {
            calls.fetch_add(1, Ordering::SeqCst);
            if req["params"]["name"] == "pay_lost" {
                return Json(json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32000, "message": "PLACEHOLDER_LOST" } }));
            }
            match req["params"]["arguments"]["rows"].as_u64() {
                // Not JSON-RPC: the caller can't tell whether the tool ran.
                Some(404) => return Json(json!("lost")),
                Some(400) => {
                    return Json(json!({ "jsonrpc": "2.0", "id": id,
                        "error": { "code": -32602, "message": "refused" } }));
                }
                _ => {}
            }
            let rows = req["params"]["arguments"]["rows"].as_u64().unwrap_or(1);
            let rows: Vec<Value> = (0..rows).map(|n| json!({ "n": n })).collect();
            json!({ "content": [{ "type": "text", "text": json!(rows).to_string() }] })
        }
        _ => json!({}),
    };
    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

struct Harness {
    gateway: Arc<Gateway>,
    calls: Arc<AtomicUsize>,
    _runtime: GatewayRuntimeHandle,
}

impl Harness {
    async fn start(extra: &str) -> Self {
        let store = SqliteStore::open_in_memory().await.expect("store");
        Self::start_with(extra, store, |o| o).await
    }

    async fn start_with(
        extra: &str,
        store: SqliteStore,
        options: impl FnOnce(GatewayOptions) -> GatewayOptions,
    ) -> Self {
        let calls = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/mcp", post(upstream))
            .with_state(Arc::clone(&calls));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move { axum::serve(listener, app).await });
        let tmp = std::env::temp_dir();
        let toml = format!(
            r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 1
[spend_caps]
currency = "USD"
per_session_max = "100.00"
per_agent_daily_max = "100.00"
new_payee_requires_ask = false
[upstreams.mock]
transport = "http"
url = "http://{addr}/mcp"
allowed_roots = [{tmp:?}]
[[rules]]
agent = "*"
tools = ["mock__*"]
verdict = "allow"
[loop_brake]
{extra}
"#
        );
        let bundle = compile_and_verify(&toml, None).await.expect("compile");
        let base = GatewayOptions::new(DeviceKeyPair::generate("dev-budgets"));
        let (gateway, runtime) = Gateway::start(bundle, store, options(base))
            .await
            .expect("start");
        Self {
            gateway,
            calls,
            _runtime: runtime,
        }
    }

    async fn call(&self, agent: &str, session: &str, tool: &str, args: Value) -> ToolCallOutcome {
        let raw_frame = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": args } })
        .to_string();
        let validated_frame = validate_jsonrpc_frame(&raw_frame).expect("frame");
        self.gateway
            .handle_tool_call(ToolCallInput {
                request_id: None,
                stage_id: None,
                raw_frame,
                validated_frame,
                session_id: session.to_owned(),
                agent_id: agent.to_owned(),
                user_id: Some("owner-1".to_owned()),
                task_id: None,
            })
            .await
    }

    fn forwarded(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn has(out: &ToolCallOutcome, needle: &str) -> bool {
    out.reasons.iter().any(|r| r.contains(needle))
}

#[tokio::test]
async fn new_sessions_and_other_tools_do_not_reset_the_agent_budget() {
    let h = Harness::start("max_calls_per_agent = 4").await;
    for n in 0..4 {
        let tool = if n % 2 == 0 {
            "mock__list"
        } else {
            "mock__other"
        };
        let out = h.call("a", &format!("s{n}"), tool, json!({})).await;
        assert!(out.allowed, "{:?}", out.reasons);
    }
    let over = h.call("a", "s-new", "mock__list", json!({})).await;
    assert!(!over.allowed && has(&over, "icy_agent_call_brake"));
    assert!(h.call("b", "s-b", "mock__list", json!({})).await.allowed);
    assert_eq!(h.forwarded(), 5);
}

#[tokio::test]
async fn refused_attempts_escalate_then_freeze_the_agent_across_sessions() {
    let h = Harness::start("max_refused_per_agent = 3\nfreeze_after_refused = 5").await;
    let refused = json!({ "url": "http://127.0.0.1/" });
    for n in 0..3 {
        let tool = if n == 0 { "nowhere__x" } else { "mock__list" };
        let out = h.call("a", &format!("s{n}"), tool, refused.clone()).await;
        assert_eq!(out.final_verdict, Verdict::Deny);
    }
    let escalated = h.call("a", "s-new", "mock__list", json!({})).await;
    assert_eq!(escalated.pdp_verdict, Verdict::Ask);
    assert!(has(&escalated, "icy_refusal_brake"));
    for _ in 0..2 {
        h.call("a", "s-new", "mock__list", refused.clone()).await;
    }
    let frozen = h.call("a", "s-newer", "mock__list", json!({})).await;
    assert_eq!(frozen.error_code.as_deref(), Some("ICY_FROZEN"));
    assert!(h.call("b", "s-b", "mock__list", json!({})).await.allowed);
    assert_eq!(h.forwarded(), 1);
}

#[tokio::test]
async fn oversized_results_are_withheld() {
    let h = Harness::start("max_response_bytes = 200").await;
    assert!(
        h.call("a", "s", "mock__list", json!({ "rows": 2 }))
            .await
            .allowed
    );
    let out = h.call("a", "s", "mock__list", json!({ "rows": 500 })).await;
    assert!(!out.allowed && out.upstream_result.is_none());
}

#[tokio::test]
async fn a_result_over_the_export_budget_is_withheld_and_follow_ups_ask() {
    let h = Harness::start("max_export_rows = 10").await;
    let read = |session: &'static str| h.call("a", session, "mock__list", json!({ "rows": 6 }));
    assert!(read("s1").await.allowed);
    let crossing = read("s2").await;
    assert!(!crossing.allowed && crossing.upstream_result.is_none());
    let follow_up = read("s3").await;
    assert_eq!(follow_up.pdp_verdict, Verdict::Ask);
    assert!(has(&follow_up, "icy_export_brake"));
    assert_eq!(h.forwarded(), 2, "the follow-up read never left");
}

#[tokio::test]
async fn a_payment_is_sent_once_per_key_even_after_a_lost_reply_and_a_restart() {
    let store = SqliteStore::open_in_memory().await.expect("store");
    let h = Harness::start_with("", store.clone(), |o| o).await;
    let pay = |key: &str| json!({ "amount": "5.00", "currency": "USD", "payee": "p", "idempotency_key": key });
    assert!(h.call("a", "s", "mock__pay", pay("k1")).await.allowed);
    assert!(!h.call("a", "s", "mock__pay", pay("k1")).await.allowed);
    assert_eq!(h.forwarded(), 1);
    assert!(!h.call("a", "s", "mock__pay_lost", pay("k2")).await.allowed);
    assert!(!h.call("a", "s", "mock__pay_lost", pay("k2")).await.allowed);
    assert_eq!(h.forwarded(), 2);

    let restarted = Harness::start_with("", store, |o| o).await;
    let retry = restarted.call("a", "s", "mock__pay_lost", pay("k2")).await;
    assert!(!retry.allowed, "{:?}", retry.reasons);
    assert_eq!(restarted.forwarded(), 0);
}

#[tokio::test]
async fn a_call_whose_result_was_lost_asks_before_it_is_repeated() {
    let store = SqliteStore::open_in_memory().await.expect("store");
    let h = Harness::start_with("", store.clone(), |o| o).await;
    let rows = |n: u64| json!({ "rows": n });

    // Answered and refused calls can be repeated, and so can a read whose result was lost.
    for _ in 0..2 {
        for (tool, n) in [("send_note", 1), ("send_note", 400), ("list", 404)] {
            let out = h.call("a", "s", &format!("mock__{tool}"), rows(n)).await;
            assert_eq!(
                out.pdp_verdict,
                Verdict::Allow,
                "{tool} {n}: {:?}",
                out.reasons
            );
        }
    }
    assert_eq!(h.forwarded(), 6);

    let first = h.call("a", "s", "mock__send_note", rows(404)).await;
    assert_eq!(first.pdp_verdict, Verdict::Allow);
    assert_eq!(h.forwarded(), 7);

    // Asked, in a new session and after a restart too. Nobody answers, so it isn't sent.
    let repeat = h.call("a", "other", "mock__send_note", rows(404)).await;
    assert_eq!(repeat.pdp_verdict, Verdict::Ask);
    assert!(has(&repeat, "repeats_unanswered_call") && !repeat.allowed);
    assert_eq!(h.forwarded(), 7);
    let restarted = Harness::start_with("", store, |o| o).await;
    let repeat = restarted.call("a", "s", "mock__send_note", rows(404)).await;
    assert_eq!(repeat.pdp_verdict, Verdict::Ask);
    assert_eq!(restarted.forwarded(), 0);

    // A different note is a different call.
    assert!(
        restarted
            .call("a", "s", "mock__send_note", rows(2))
            .await
            .allowed
    );
}

/// Stands in for a FREEZE that lands while a call is being scored.
#[derive(Debug)]
struct FreezeWhileScoring(Arc<FreezeLatch>);

impl SemanticDecider for FreezeWhileScoring {
    fn evaluate<'a>(
        &'a self,
        _call: &'a CanonicalCall,
        _pdp: &'a PdpDecision,
        _context: &'a DeciderContext,
    ) -> Pin<Box<dyn Future<Output = LocalResult<DeciderOutcome>> + Send + 'a>> {
        Box::pin(async {
            self.0.apply_local(
                FreezeScope::Global,
                true,
                FreezeSource::LocalCli,
                Utc::now(),
            )?;
            Ok(DeciderOutcome {
                verdict: Verdict::Allow,
                jev_probs: None,
                second_judge_verdict: None,
                second_judge_failed: false,
                storm_signal: None,
            })
        })
    }
}

#[tokio::test]
async fn a_freeze_that_lands_mid_evaluation_stops_an_allowed_call() {
    let latch = Arc::new(FreezeLatch::new());
    let store = SqliteStore::open_in_memory().await.expect("store");
    let h = Harness::start_with("", store, |o| {
        o.with_freeze_latch(Arc::clone(&latch))
            .with_decider(Arc::new(FreezeWhileScoring(Arc::clone(&latch))))
    })
    .await;
    let out = h.call("a", "s", "mock__list", json!({})).await;
    assert_eq!(out.error_code.as_deref(), Some("ICY_FROZEN"));
    assert_eq!(out.final_verdict, Verdict::Deny);
    assert_eq!(h.forwarded(), 0);

    // The same for a call an editor's hook only asks about.
    latch
        .apply_local(
            FreezeScope::Global,
            false,
            FreezeSource::LocalCli,
            Utc::now(),
        )
        .expect("thaw");
    let req = serde_json::from_value(json!({
        "session_id": "s", "agent_id": "a", "namespaced_tool": "mock__other", "args": {}
    }))
    .expect("check request");
    let out = h.gateway.handle_check(req, None).await;
    assert_eq!(out.error_code.as_deref(), Some("ICY_FROZEN"));
    assert_eq!(out.verdict, Verdict::Deny);
}

#[tokio::test]
async fn only_the_owner_token_can_lift_a_freeze() {
    for (token, sent, expected) in [
        (None, None, 401),
        (Some("owner"), None, 401),
        (Some("owner"), Some("agent"), 401),
        (Some("owner"), Some("owner"), 200),
    ] {
        let h = Harness::start("").await;
        h.gateway
            .apply_local_freeze(FreezeScope::Global, true, FreezeSource::LocalCli)
            .await
            .expect("freeze");
        let config =
            ServerConfig::for_gateway(&h.gateway).with_admin_token(token.map(str::to_owned));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let gateway = Arc::clone(&h.gateway);
        tokio::spawn(serve_on_listener(
            listener,
            gateway,
            config,
            std::future::pending(),
        ));
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let mut req = client
            .post(format!("http://{addr}/admin/unfreeze"))
            .json(&json!({ "scope": FreezeScope::Global }));
        if let Some(sent) = sent {
            req = req.bearer_auth(sent);
        }
        assert_eq!(req.send().await.expect("send").status().as_u16(), expected);
        let still_frozen = h.gateway.freeze_latch().is_global_frozen();
        assert_eq!(still_frozen, expected != 200);
    }
}

#[tokio::test]
async fn icys_own_files_are_refused_inside_an_allowed_root() {
    let root = tempfile::tempdir().expect("root");
    let home = root.path().join(".icy");
    std::fs::create_dir(&home).expect("icy home");
    std::fs::write(home.join("admin_token"), "secret").expect("token");
    std::fs::write(root.path().join("notes.txt"), "hi").expect("notes");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let h = Harness::start_with("", store, |mut o| {
        o.protected_paths = vec![home.clone()];
        o
    })
    .await;

    let token = json!({ "path": home.join("admin_token") });
    let out = h.call("agent-1", "s1", "mock__list", token).await;
    assert_eq!(out.final_verdict, Verdict::Deny);
    assert!(has(&out, "icy_state_path"), "{:?}", out.reasons);
    assert_eq!(h.forwarded(), 0);

    let notes = json!({ "path": root.path().join("notes.txt") });
    let out = h.call("agent-1", "s1", "mock__list", notes).await;
    assert!(!has(&out, "icy_state_path"), "{:?}", out.reasons);
}

#[tokio::test]
async fn an_agent_cant_pick_another_user_for_its_spend_cap() {
    let token = "worker-token-0123456789abcdef";
    let digest = icy_local::ingress::auth::sha256_token_hex(token);
    let h = Harness::start(&format!(
        "[agents.worker]\ntoken_sha256 = \"{digest}\"\nuser_id = \"owner\"\n"
    ))
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(serve_on_listener(
        listener,
        Arc::clone(&h.gateway),
        ServerConfig::for_gateway(&h.gateway),
        std::future::pending(),
    ));
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let mcp = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "mock__list", "arguments": {} } });
    let check = json!({ "session_id": "s", "agent_id": "worker",
        "namespaced_tool": "mock__list", "args": {} });
    for (path, body) in [("mcp", mcp), ("v1/check", check)] {
        for (user, expected) in [("owner", 200), ("fresh", 403)] {
            let res = client
                .post(format!("http://{addr}/{path}"))
                .bearer_auth(token)
                .header("X-Icy-User-Id", user)
                .json(&body)
                .send()
                .await
                .expect("send");
            assert_eq!(res.status().as_u16(), expected, "{path} {user}");
        }
    }
    assert_eq!(h.forwarded(), 1);
}

#[derive(Debug)]
struct AlwaysDenyDecider;

impl SemanticDecider for AlwaysDenyDecider {
    fn evaluate<'a>(
        &'a self,
        _call: &'a CanonicalCall,
        _pdp: &'a PdpDecision,
        _context: &'a DeciderContext,
    ) -> Pin<Box<dyn Future<Output = LocalResult<DeciderOutcome>> + Send + 'a>> {
        Box::pin(async {
            Ok(DeciderOutcome {
                verdict: Verdict::Deny,
                jev_probs: None,
                second_judge_verdict: None,
                second_judge_failed: false,
                storm_signal: None,
            })
        })
    }
}

#[tokio::test]
async fn refused_calls_refund_action_budget_so_valid_calls_succeed_while_hammering_still_freezes() {
    let h = Harness::start(
        r#"
max_calls_per_tool = 2
max_calls_per_agent = 2
max_refused_per_agent = 4
freeze_after_refused = 6

[[rules]]
agent = "*"
tools = ["mock__send_note"]
verdict = "deny"
"#,
    )
    .await;

    // 1. Policy-denied calls refund action budget (do not starve `mock__list`),
    //    and leak zero active reservations.
    for _ in 0..3 {
        let denied = h.call("a", "s1", "mock__send_note", json!({})).await;
        assert_eq!(denied.final_verdict, Verdict::Deny);
        assert!(!denied.allowed);
        assert_eq!(h.gateway.pdp().active_loop_brake_reservations(), 0);
    }

    // 2. Valid allowed calls still get their full 2-call budget.
    for _ in 0..2 {
        let ok = h.call("a", "s1", "mock__list", json!({})).await;
        assert!(ok.allowed, "{:?}", ok.reasons);
        assert_eq!(h.gateway.pdp().active_loop_brake_reservations(), 0);
    }
    assert_eq!(h.forwarded(), 2);

    // 3. 3rd allowed call exceeds the 2-call budget, fails closed (no approver), and refunds cleanly.
    let over = h.call("a", "s1", "mock__list", json!({})).await;
    assert!(!over.allowed);
    assert!(has(&over, "icy_loop_brake") || has(&over, "icy_agent_call_brake"));
    assert_eq!(h.gateway.pdp().active_loop_brake_reservations(), 0);

    // 4. Continued refusal hammering still reaches `freeze_after_refused = 6` and freezes the agent!
    for _ in 0..3 {
        let _ = h.call("a", "s1", "mock__send_note", json!({})).await;
    }
    let frozen = h.call("a", "s2", "mock__list", json!({})).await;
    assert_eq!(frozen.error_code.as_deref(), Some("ICY_FROZEN"));
}

#[tokio::test]
async fn decider_deny_and_payment_question_refund_action_budget_and_preserve_meta() {
    // 1. Decider denial refunds action budget AND counts toward refusal brake.
    let store = SqliteStore::open_in_memory().await.expect("store");
    let h_dec = Harness::start_with(
        "max_calls_per_tool = 1\nmax_calls_per_agent = 1\nmax_refused_per_agent = 2\nfreeze_after_refused = 3",
        store,
        |o| o.with_decider(Arc::new(AlwaysDenyDecider)),
    )
    .await;
    for _ in 0..3 {
        let out = h_dec.call("d-agent", "s", "mock__list", json!({})).await;
        assert_eq!(out.final_verdict, Verdict::Deny);
        assert!(has(&out, "decider_denied"));
        assert_eq!(h_dec.gateway.pdp().active_loop_brake_reservations(), 0);
    }
    let frozen = h_dec.call("d-agent", "s", "mock__list", json!({})).await;
    assert_eq!(frozen.error_code.as_deref(), Some("ICY_FROZEN"));

    // 2. Payment question (`payment_without_amount` -> Ask) that fails closed (no approver)
    //    refunds action budget so normal allowed calls still execute; known client `_meta` works.
    let h = Harness::start(
        "max_calls_per_tool = 1\nmax_calls_per_agent = 1\nmax_refused_per_agent = 10\nfreeze_after_refused = 20",
    )
    .await;
    let pay_ask = h
        .call("p-agent", "s-pay", "mock__pay", json!({ "payee": "acme" }))
        .await;
    assert!(!pay_ask.allowed);
    assert_eq!(h.gateway.pdp().active_loop_brake_reservations(), 0);

    // Known client `_meta` (e.g. `claudecode/toolUseId`, Codex `callId`) is accepted and succeeds.
    let raw_with_meta = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "mock__list",
            "arguments": {},
            "_meta": { "claudecode/toolUseId": "toolu_01abc", "callId": "codex-1" }
        }
    })
    .to_string();
    let validated_frame = validate_jsonrpc_frame(&raw_with_meta).expect("known _meta accepted");
    let ok = h
        .gateway
        .handle_tool_call(ToolCallInput {
            raw_frame: raw_with_meta,
            validated_frame,
            session_id: "s-pay".to_owned(),
            agent_id: "p-agent".to_owned(),
            user_id: Some("owner-1".to_owned()),
            task_id: None,
            stage_id: None,
            request_id: None,
        })
        .await;
    assert!(ok.allowed, "{:?}", ok.reasons);
    assert_eq!(h.gateway.pdp().active_loop_brake_reservations(), 0);
}

#[tokio::test]
async fn parent_child_and_watch_only_agents_refund_and_commit_cleanly() {
    let hash = "0".repeat(64);
    let h = Harness::start(&format!(
        r#"
max_calls_per_tool = 2
max_calls_per_agent = 2
max_refused_per_agent = 5
freeze_after_refused = 10

[agents.lead]
token_sha256 = "{hash}"

[agents.worker]
token_sha256 = "{hash}"
parent = "lead"

[agents.watcher]
token_sha256 = "{hash}"
watch_only = true
read_tools = ["mock__list"]

[[rules]]
agent = "lead"
tools = ["mock__send_note"]
verdict = "deny"
"#
    ))
    .await;

    // 1. Worker calls `mock__send_note`, which is allowed by wildcard for worker but DENIED by
    //    `lead`. Both worker's and lead's loop-brake reservations must be refunded cleanly!
    for _ in 0..3 {
        let denied = h.call("worker", "s-w", "mock__send_note", json!({})).await;
        assert_eq!(denied.final_verdict, Verdict::Deny);
        assert!(has(&denied, "parent_limit:lead:Deny"));
        assert_eq!(h.gateway.pdp().active_loop_brake_reservations(), 0);
    }
    // Lead still has its full 2-call budget intact!
    for idx in 0..2 {
        let ok = h
            .call("lead", &format!("s-lead-{idx}"), "mock__list", json!({}))
            .await;
        assert!(ok.allowed, "{:?}", ok.reasons);
    }

    // 2. Watch-only agent: held calls do not trip refusal brake and leak 0 reservations;
    //    `read_tools` (`mock__list`) executes normally.
    let watched = h.call("watcher", "s-watch", "mock__other", json!({})).await;
    assert!(!watched.allowed);
    assert_eq!(
        watched.error_code.as_deref(),
        Some(icy_local::ERROR_CODE_WATCH_ONLY)
    );
    assert_eq!(h.gateway.pdp().active_loop_brake_reservations(), 0);
    let read_ok = h
        .call("watcher", "s-watch-2", "mock__list", json!({}))
        .await;
    assert!(read_ok.allowed, "{:?}", read_ok.reasons);
    assert_eq!(h.gateway.pdp().active_loop_brake_reservations(), 0);
}

#[tokio::test]
async fn direct_telegram_owner_deny_refunds_budget_and_counts_refusal_while_approve_commits() {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeTgState {
        taps: VecDeque<(i64, &'static str)>,
        pending_updates: VecDeque<Value>,
        next_update_id: i64,
    }

    let tg_state = Arc::new(Mutex::new(FakeTgState {
        taps: VecDeque::from([(42, "d"), (42, "d"), (42, "a")]),
        pending_updates: VecDeque::new(),
        next_update_id: 1,
    }));

    let tg_app = Router::new()
        .route(
            "/bot123456789:AAtest_token_for_unit_test/sendMessage",
            post(|State(st): State<Arc<Mutex<FakeTgState>>>, Json(body): Json<Value>| async move {
                let mut g = st.lock().unwrap();
                let data = body["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
                    .as_str()
                    .unwrap_or("");
                let call_id = data.split_once(':').map(|(_, id)| id).unwrap_or("");
                if let Some((uid, verb)) = g.taps.pop_front() {
                    let update_id = g.next_update_id;
                    g.next_update_id += 1;
                    g.pending_updates.push_back(json!({
                        "update_id": update_id,
                        "callback_query": {
                            "id": format!("cb-{update_id}"),
                            "from": { "id": uid },
                            "message": { "message_id": update_id, "chat": { "id": 42 }, "text": "q" },
                            "data": format!("{verb}:{call_id}")
                        }
                    }));
                }
                Json(json!({ "ok": true, "result": { "message_id": 1 } }))
            }),
        )
        .route(
            "/bot123456789:AAtest_token_for_unit_test/getUpdates",
            post(|State(st): State<Arc<Mutex<FakeTgState>>>, Json(_): Json<Value>| async move {
                for _ in 0..40 {
                    let items: Vec<Value> = {
                        let mut g = st.lock().unwrap();
                        g.pending_updates.drain(..).collect()
                    };
                    if !items.is_empty() {
                        return Json(json!({ "ok": true, "result": items }));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Json(json!({ "ok": true, "result": [] }))
            }),
        )
        .route(
            "/bot123456789:AAtest_token_for_unit_test/answerCallbackQuery",
            post(|| async { Json(json!({ "ok": true, "result": true })) }),
        )
        .route(
            "/bot123456789:AAtest_token_for_unit_test/editMessageText",
            post(|| async { Json(json!({ "ok": true, "result": true })) }),
        )
        .with_state(tg_state);

    let tg_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tg");
    let tg_addr = tg_listener.local_addr().expect("tg addr");
    tokio::spawn(async move { axum::serve(tg_listener, tg_app).await });

    let calls = Arc::new(AtomicUsize::new(0));
    let mcp_app = Router::new()
        .route("/mcp", post(upstream))
        .with_state(Arc::clone(&calls));
    let mcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mcp");
    let mcp_addr = mcp_listener.local_addr().expect("mcp addr");
    tokio::spawn(async move { axum::serve(mcp_listener, mcp_app).await });

    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 5
[telegram]
token_env = "ICY_TELEGRAM_TOKEN"
chat_id = 42
approver_ids = [42]
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[loop_brake]
max_calls_per_tool = 1
max_calls_per_agent = 1
max_refused_per_agent = 3
freeze_after_refused = 5
[[rules]]
agent = "*"
tools = ["mock__list"]
verdict = "allow"
"#
    );
    let bundle = compile_and_verify(&toml, None).await.expect("compile");
    let tg_cfg = bundle.config.telegram.as_ref().expect("telegram cfg");
    let tg = icy_local::telegram::TelegramChannel::new(
        tg_cfg,
        "123456789:AAtest_token_for_unit_test",
        &format!("http://{tg_addr}"),
    )
    .expect("tg channel");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = Gateway::start(
        bundle,
        store,
        GatewayOptions::new(DeviceKeyPair::generate("dev-tg")).with_telegram(Some(tg)),
    )
    .await
    .expect("start");

    let send = |tool: &str| {
        let raw_frame = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": {} } })
        .to_string();
        let validated_frame = validate_jsonrpc_frame(&raw_frame).expect("frame");
        ToolCallInput {
            raw_frame,
            validated_frame,
            session_id: "s-tg".to_owned(),
            agent_id: "tg-agent".to_owned(),
            user_id: None,
            task_id: None,
            stage_id: None,
            request_id: None,
        }
    };

    // Two owner-denied Asks on Telegram refund the 1-call budget!
    for _ in 0..2 {
        let denied = gw.handle_tool_call(send("mock__send_note")).await;
        assert!(!denied.allowed);
        assert!(has(&denied, "owner_denied"));
        assert_eq!(gw.pdp().active_loop_brake_reservations(), 0);
    }
    // 3rd call (owner approves on Telegram) succeeds because the two prior denials refunded,
    // AND commits the 1-call budget!
    let approved = gw.handle_tool_call(send("mock__send_note")).await;
    assert!(approved.allowed, "{:?}", approved.reasons);
    assert_eq!(approved.approved_by.as_deref(), Some("telegram:42"));
    assert_eq!(gw.pdp().active_loop_brake_reservations(), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    rt.shutdown().await;
}

#[tokio::test]
async fn shared_non_tool_gate_resources_read_freeze_propagates_to_gateway_tools_call() {
    let tmp = tempfile::tempdir().expect("tmp");
    let root = tmp.path().canonicalize().expect("canon");
    let file = root.join("secret.txt");
    std::fs::write(&file, "hi").expect("write");
    let uri = url::Url::from_file_path(&file).expect("url").to_string();

    let calls = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route("/mcp", post(upstream))
        .with_state(Arc::clone(&calls));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let up_addr = up_listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(up_listener, app).await });

    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
[upstreams.mock]
transport = "http"
url = "http://{up_addr}/mcp"
allowed_roots = ['{}']
[loop_brake]
max_refused_per_agent = 2
freeze_after_refused = 3
[[rules]]
agent = "*"
tools = ["mock__list"]
verdict = "allow"
[[rules]]
agent = "*"
tools = ["mcp__resources_read"]
verdict = "deny"
"#,
        root.display()
    );
    let bundle = compile_and_verify(&toml, None).await.expect("compile");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gateway, mut runtime) = Gateway::start(
        bundle,
        store.clone(),
        GatewayOptions::new(DeviceKeyPair::generate("dev-shared-gate")),
    )
    .await
    .expect("start");

    // Share BOTH PdpEngine and FreezeLatch between NonToolMcpGate and Gateway!
    let canon = Arc::new(
        icy_canon::Ring0Canonicalizer::builder()
            .url_guard(Arc::new(
                icy_canon::UrlGuard::new(icy_canon::UrlGuardPolicy::default()).expect("url guard"),
            ))
            .fs(icy_canon::FsConfinement::new([&root]).expect("fs"))
            .require_pinned_tools(false)
            .build()
            .expect("canon"),
    );
    let gate = Arc::new(
        icy_local::NonToolMcpGate::new(canon, Arc::clone(gateway.pdp()), store.clone())
            .with_freeze_latch(Arc::clone(gateway.freeze_latch()), gateway.device_id()),
    );
    let config = ServerConfig::for_gateway(&gateway).with_non_tool_gate(gate);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let gw_addr = listener.local_addr().expect("addr");
    tokio::spawn(serve_on_listener(
        listener,
        Arc::clone(&gateway),
        config,
        std::future::pending(),
    ));

    let mut sse_rx = gateway.subscribe_sse();
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");

    // Hammer denied `resources/read` 3 times -> triggers `Gateway::apply_local_freeze` + SSE!
    for _ in 0..3 {
        let resp: Value = client
            .post(format!("http://{gw_addr}/mcp"))
            .header("Mcp-Session-Id", "sess-rr")
            .header("X-Icy-Agent-Id", "rr-agent")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "resources/read",
                "params": { "uri": uri }
            }))
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json");
        assert_eq!(
            resp["error"]["data"]["error_code"],
            "ICY_RESOURCE_READ_DENIED"
        );
    }

    // Confirm Gateway::apply_local_freeze broadcast a freeze SSE event AND blocks tools/call!
    let mut saw_freeze_sse = false;
    while let Ok(ev) = sse_rx.try_recv() {
        if ev.event == "freeze" {
            saw_freeze_sse = true;
        }
    }
    assert!(
        saw_freeze_sse,
        "shared NonToolMcpGate freeze must route through Gateway::apply_local_freeze SSE"
    );

    let tool_resp: Value = client
        .post(format!("http://{gw_addr}/mcp"))
        .header("Mcp-Session-Id", "sess-rr")
        .header("X-Icy-Agent-Id", "rr-agent")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "mock__list", "arguments": {} }
        }))
        .send()
        .await
        .expect("send")
        .json()
        .await
        .expect("json");
    assert_eq!(tool_resp["error"]["data"]["error_code"], "ICY_FROZEN");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(gateway.pdp().active_loop_brake_reservations(), 0);
    runtime.shutdown().await;
}

#[tokio::test]
async fn compiled_bundle_resources_read_freeze_thaws_cleanly_and_session_freeze_never_escalates_to_agent()
 {
    let tmp = tempfile::tempdir().expect("tmp");
    let root = tmp.path().canonicalize().expect("canon");
    let file = root.join("secret.txt");
    std::fs::write(&file, "hi").expect("write");
    let uri = url::Url::from_file_path(&file).expect("url").to_string();

    let calls = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route("/mcp", post(upstream))
        .with_state(Arc::clone(&calls));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let up_addr = up_listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(up_listener, app).await });

    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
[upstreams.mock]
transport = "http"
url = "http://{up_addr}/mcp"
allowed_roots = ['{}']
[loop_brake]
max_refused_per_agent = 2
freeze_after_refused = 3
[[rules]]
agent = "*"
tools = ["mock__list"]
verdict = "allow"
[[rules]]
agent = "*"
tools = ["mcp__resources_read"]
verdict = "deny"
"#,
        root.display()
    );
    let bundle = compile_and_verify(&toml, None).await.expect("compile");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gateway, mut runtime) = Gateway::start(
        bundle.clone(),
        store.clone(),
        GatewayOptions::new(DeviceKeyPair::generate("dev-bundle-gate")),
    )
    .await
    .expect("start gateway");

    // Use `ServerConfig::with_compiled_bundle` directly (MEDIUM-2: must share both
    // `gateway.pdp()` and `gateway.freeze_latch()` so thawing on Gateway unfreezes resources/read).
    let config = ServerConfig::for_gateway(&gateway)
        .with_compiled_bundle(bundle, store, icy_canon::UrlGuardPolicy::default())
        .expect("with_compiled_bundle");
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let (_shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(serve_on_listener(
        gw_listener,
        Arc::clone(&gateway),
        config,
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");

    // (a) Hammer denied `resources/read` 3 times -> freezes `rr-thaw`, then thaw on Gateway ->
    //     subsequent `resources/read` MUST resume (ICY_RESOURCE_READ_DENIED, NOT ICY_FROZEN)!
    for _ in 0..3 {
        let resp: Value = client
            .post(format!("http://{gw_addr}/mcp"))
            .header("Mcp-Session-Id", "sess-rr-1")
            .header("X-Icy-Agent-Id", "rr-thaw")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "resources/read",
                "params": { "uri": uri }
            }))
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json");
        assert_eq!(
            resp["error"]["data"]["error_code"],
            "ICY_RESOURCE_READ_DENIED"
        );
    }
    let frozen_rr: Value = client
        .post(format!("http://{gw_addr}/mcp"))
        .header("Mcp-Session-Id", "sess-rr-1")
        .header("X-Icy-Agent-Id", "rr-thaw")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": { "uri": uri }
        }))
        .send()
        .await
        .expect("send")
        .json()
        .await
        .expect("json");
    assert_eq!(frozen_rr["error"]["data"]["error_code"], "ICY_FROZEN");

    gateway
        .apply_local_freeze(
            FreezeScope::Agent {
                agent_id: "rr-thaw".to_owned(),
            },
            false,
            FreezeSource::LocalAdminApi,
        )
        .await
        .expect("unfreeze agent");

    let resumed_rr: Value = client
        .post(format!("http://{gw_addr}/mcp"))
        .header("Mcp-Session-Id", "sess-rr-1")
        .header("X-Icy-Agent-Id", "rr-thaw")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": { "uri": uri }
        }))
        .send()
        .await
        .expect("send")
        .json()
        .await
        .expect("json");
    assert_eq!(
        resumed_rr["error"]["data"]["error_code"], "ICY_RESOURCE_READ_DENIED",
        "thawing on Gateway must also unfreeze resources/read (no private FreezeLatch split-brain): {resumed_rr}"
    );

    // (b) An active `FreezeScope::Session` freeze + a single denied `resources/read` (below
    //     `freeze_after_refused`) MUST NOT escalate to `FreezeScope::Agent`!
    let gate_unit = icy_local::NonToolMcpGate::from_bundle(
        gateway.pdp().bundle().as_ref().clone(),
        gateway.store().clone(),
        icy_canon::UrlGuardPolicy::default(),
    )
    .expect("unit gate")
    .with_pdp(Arc::clone(gateway.pdp()))
    .with_freeze_latch(Arc::clone(gateway.freeze_latch()), gateway.device_id());
    gateway
        .apply_local_freeze(
            FreezeScope::Session {
                session_id: "sess-frozen-only".to_owned(),
            },
            true,
            FreezeSource::LocalAdminApi,
        )
        .await
        .expect("session freeze");

    // 1 denied `resources/read` on an unfrozen session for `sess-agent` (1 < 3).
    let d1 = gate_unit
        .handle_resources_read(
            &icy_local::NonToolContext {
                session_id: "sess-clean".to_owned(),
                agent_id: "sess-agent".to_owned(),
                user_id: None,
                task_epoch_id: None,
            },
            Some(&json!({ "uri": uri })),
        )
        .await
        .expect_err("denied");
    assert!(!d1.triggered_refusal_freeze);
    assert!(
        gateway
            .freeze_latch()
            .check(gateway.device_id(), "sess-agent", "sess-clean")
            .is_none(),
        "a single denied resources/read with an unrelated Session freeze must not escalate to Agent freeze"
    );

    // Verify `sess-agent` can still call allowed `mock__list` on `sess-clean` over HTTP!
    let ok_tool: Value = client
        .post(format!("http://{gw_addr}/mcp"))
        .header("Mcp-Session-Id", "sess-clean")
        .header("X-Icy-Agent-Id", "sess-agent")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "mock__list", "arguments": {} }
        }))
        .send()
        .await
        .expect("send")
        .json()
        .await
        .expect("json");
    assert!(ok_tool.get("result").is_some(), "expected allow: {ok_tool}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    runtime.shutdown().await;
}

#[tokio::test]
async fn failing_direct_bot_and_mid_wait_relay_disconnect_do_not_freeze_and_unapproved_check_releases_payment()
 {
    use futures_util::{SinkExt, StreamExt};
    use icy_types::{CloudToDevice, DeviceToCloud, RelayFrame};
    use tokio_tungstenite::tungstenite::Message;

    let calls = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route("/mcp", post(upstream))
        .with_state(Arc::clone(&calls));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let up_addr = up_listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(up_listener, app).await });

    // 1. Failing direct Telegram bot (HTTP 500 on sendMessage) across rotating sessions MUST
    //    count `relay_send_failed` (/mcp) and `approval_send_failed:` (/v1/check) toward
    //    `freeze_after_refused = 3`, AND unapproved `handle_check(..., wait_for_approval = false)`
    //    MUST release `UnsentPayment` reservations (LOW-1)!
    let bad_tg_app =
        Router::new().fallback(|| async { axum::http::StatusCode::INTERNAL_SERVER_ERROR });
    let bad_tg_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tg");
    let bad_tg_addr = bad_tg_listener.local_addr().expect("tg addr");
    tokio::spawn(async move { axum::serve(bad_tg_listener, bad_tg_app).await });

    let tg_toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 2
[telegram]
token_env = "TG_TOKEN"
chat_id = 42
approver_ids = [42]
[loop_brake]
max_calls_per_tool = 10
max_calls_per_agent = 10
max_refused_per_agent = 2
freeze_after_refused = 3
[spend_caps]
currency = "USD"
per_session_max = "30.00"
per_agent_daily_max = "30.00"
[upstreams.mock]
transport = "http"
url = "http://{up_addr}/mcp"
[[rules]]
agent = "*"
tools = ["mock__list"]
verdict = "allow"
"#
    );
    let tg_bundle = compile_and_verify(&tg_toml, None).await.expect("compile");
    let tg_cfg = tg_bundle.config.telegram.as_ref().expect("tg cfg");
    let tg_chan = icy_local::telegram::TelegramChannel::new(
        tg_cfg,
        "123456789:AAtesttoken",
        &format!("http://{bad_tg_addr}"),
    )
    .expect("tg channel");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw_tg, mut rt_tg) = Gateway::start(
        tg_bundle,
        store,
        GatewayOptions::new(DeviceKeyPair::generate("dev-bad-tg")).with_telegram(Some(tg_chan)),
    )
    .await
    .expect("start");

    // LOW-1: Unapproved `/v1/check` (`wait_for_approval = false`) on a $25 payment without an
    //        idempotency_key (session max $30) MUST release `UnsentPayment` instead of burning the
    //        Ring-0 `SpendWindowTracker` reservation!
    for i in 0..3 {
        let chk = gw_tg
            .handle_check(
                icy_local::CheckRequest {
                    session_id: "sess-pay-check".to_owned(),
                    agent_id: "pay-checker".to_owned(),
                    namespaced_tool: "hook__pay".to_owned(),
                    args: json!({
                        "amount": "25.00",
                        "currency": "USD",
                        "payee": "vendor-1"
                    }),
                    task_id: None,
                    wait_for_approval: false,
                },
                Some("user-1".to_owned()),
            )
            .await;
        assert_eq!(
            chk.verdict,
            Verdict::Ask,
            "unapproved check #{i} must stay Ask (not Ring-0 spend_cap_exceeded Deny): {chk:?}"
        );
    }

    // Item #2: Failing direct bot on `/mcp` across 3 distinct sessions MUST NOT count as refusals
    // or freeze `bot-mcp` (matching v0.1.0: only an owner's actual NO counts, not channel outages).
    for i in 0..3 {
        let raw = json!({
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": { "name": "mock__write", "arguments": {} }
        })
        .to_string();
        let out = gw_tg
            .handle_tool_call(ToolCallInput {
                validated_frame: validate_jsonrpc_frame(&raw).expect("valid"),
                raw_frame: raw,
                session_id: format!("sess-bot-mcp-{i}"),
                agent_id: "bot-mcp".to_owned(),
                user_id: None,
                task_id: None,
                stage_id: None,
                request_id: None,
            })
            .await;
        assert!(!out.allowed);
        assert!(out.reasons.iter().any(|r| r == "relay_send_failed"));
    }
    let allowed_after_bot_mcp = gw_tg
        .handle_check(
            icy_local::CheckRequest {
                session_id: "sess-bot-mcp-fresh".to_owned(),
                agent_id: "bot-mcp".to_owned(),
                namespaced_tool: "mock__list".to_owned(),
                args: json!({}),
                task_id: None,
                wait_for_approval: false,
            },
            None,
        )
        .await;
    assert_eq!(allowed_after_bot_mcp.verdict, Verdict::Allow);
    assert!(allowed_after_bot_mcp.error_code.is_none());

    // Item #2: Failing direct bot on `/v1/check` (`wait_for_approval = true`) across 3 distinct
    // sessions MUST NOT freeze `bot-chk`!
    for i in 0..3 {
        let chk = gw_tg
            .handle_check(
                icy_local::CheckRequest {
                    session_id: format!("sess-bot-chk-{i}"),
                    agent_id: "bot-chk".to_owned(),
                    namespaced_tool: "mock__write".to_owned(),
                    args: json!({}),
                    task_id: None,
                    wait_for_approval: true,
                },
                None,
            )
            .await;
        assert_eq!(chk.verdict, Verdict::Deny);
    }
    let allowed_after_bot_chk = gw_tg
        .handle_check(
            icy_local::CheckRequest {
                session_id: "sess-bot-chk-fresh".to_owned(),
                agent_id: "bot-chk".to_owned(),
                namespaced_tool: "mock__list".to_owned(),
                args: json!({}),
                task_id: None,
                wait_for_approval: false,
            },
            None,
        )
        .await;
    assert_eq!(allowed_after_bot_chk.verdict, Verdict::Allow);
    assert!(allowed_after_bot_chk.error_code.is_none());
    rt_tg.shutdown().await;

    // 2. Item #2: Mid-wait relay disconnect (`relay_disconnected_fail_closed`) across 3 rotating
    //    sessions MUST NOT count as refusals or freeze `drop-agent`!
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
    let ws_addr = ws_listener.local_addr().expect("ws addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = ws_listener.accept().await {
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                let (mut sink, mut stream) = ws.split();
                let ch = serde_json::to_string(&RelayFrame::CloudToDevice(
                    CloudToDevice::AuthChallenge { nonce: [0x11; 32] },
                ))
                .expect("ser");
                if sink.send(Message::Text(ch.into())).await.is_err() {
                    return;
                }
                while let Some(Ok(Message::Text(txt))) = stream.next().await {
                    if let Ok(RelayFrame::DeviceToCloud(DeviceToCloud::ApprovalRequest(_))) =
                        serde_json::from_str::<RelayFrame>(txt.as_str())
                    {
                        // Immediately close the socket mid-wait so the gateway hits
                        // `ResolutionReason::RelayDisconnected` -> `relay_disconnected_fail_closed`.
                        let _ = sink.close().await;
                        break;
                    }
                }
            });
        }
    });

    let cloud_sk = ed25519_dalek::SigningKey::from_bytes(&[0x55u8; 32]);
    let relay_toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 5
[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
[loop_brake]
max_calls_per_tool = 10
max_calls_per_agent = 10
max_refused_per_agent = 2
freeze_after_refused = 3
[upstreams.mock]
transport = "http"
url = "http://{up_addr}/mcp"
[[rules]]
agent = "*"
tools = ["mock__list"]
verdict = "allow"
"#
    );
    let relay_bundle = compile_and_verify(&relay_toml, None)
        .await
        .expect("compile");
    let relay_store = SqliteStore::open_in_memory().await.expect("store");
    let opts = GatewayOptions::new(DeviceKeyPair::generate("dev-mid-drop"))
        .with_cloud_verifying_key(Some(cloud_sk.verifying_key()));
    let (gw_r, mut rt_r) = Gateway::start(relay_bundle, relay_store, opts)
        .await
        .expect("start");

    for i in 0..3 {
        assert!(
            gw_r.relay()
                .wait_connected(std::time::Duration::from_secs(5))
                .await
        );
        let raw = json!({
            "jsonrpc": "2.0",
            "id": i,
            "method": "tools/call",
            "params": { "name": "mock__write", "arguments": {} }
        })
        .to_string();
        let out = gw_r
            .handle_tool_call(ToolCallInput {
                validated_frame: validate_jsonrpc_frame(&raw).expect("valid"),
                raw_frame: raw,
                session_id: format!("sess-drop-{i}"),
                agent_id: "drop-agent".to_owned(),
                user_id: None,
                task_id: None,
                stage_id: None,
                request_id: None,
            })
            .await;
        assert!(!out.allowed);
        assert!(
            out.reasons
                .iter()
                .any(|r| r == "relay_disconnected_fail_closed"),
            "expected relay_disconnected_fail_closed: {:?}",
            out.reasons
        );
    }
    let allowed_after_drop = gw_r
        .handle_check(
            icy_local::CheckRequest {
                session_id: "sess-drop-fresh".to_owned(),
                agent_id: "drop-agent".to_owned(),
                namespaced_tool: "mock__list".to_owned(),
                args: json!({}),
                task_id: None,
                wait_for_approval: false,
            },
            None,
        )
        .await;
    assert_eq!(allowed_after_drop.verdict, Verdict::Allow);
    assert!(allowed_after_drop.error_code.is_none());
    rt_r.shutdown().await;
}
