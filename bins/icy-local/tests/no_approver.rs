#![forbid(unsafe_code)]

//! Integration tests for fail-closed `gateway.on_no_approver` handling (`deny`, `stage`, `wait`)
//! and its interactions with direct Telegram/Slack/Discord approvals, watch-only agents, offline
//! stop (`max_offline_secs`), payment questions, freezes, session pauses, and `icy hook`.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use icy_approve::sign_approval_decision_frame_with_auth;
use icy_canon::validate_jsonrpc_frame;
use icy_config::compile_and_verify;
use icy_local::{
    CheckRequest, DeviceKeyPair, ERROR_CODE_ACTION_STAGED, ERROR_CODE_APPROVAL_RELAY_DISCONNECTED,
    ERROR_CODE_NO_APPROVER_LINKED, ERROR_CODE_STAGED_QUEUE_FULL, ERROR_CODE_WATCH_ONLY,
    FreezeSource, Gateway, GatewayOptions, GatewayRuntimeHandle, HOOK_EXIT_BLOCKED, HookOptions,
    MCP_RESOURCES_READ_NAMESPACED, ServerConfig, ToolCallInput, Verdict, evaluate_hook_stdin,
    serve_on_listener,
};
use icy_store_sqlite::SqliteStore;
use icy_types::{
    AuthStrength, CloudToDevice, DeviceToCloud, FreezeScope, RelayFrame, StagedActionStatus,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

async fn mock_mcp(State(calls): State<Arc<AtomicUsize>>, Json(req): Json<Value>) -> Json<Value> {
    let id = req["id"].clone();
    let schema = json!({
        "type": "object",
        "properties": {
            "to": { "type": "string" },
            "body": { "type": "string" },
            "payee": { "type": "string" }
        },
        "additionalProperties": false
    });
    let result = match req["method"].as_str().unwrap_or("") {
        "initialize" => json!({
            "protocolVersion": "2025-03-26",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "mock", "version": "0" }
        }),
        "tools/list" => json!({
            "tools": [
                { "name": "send", "description": "Send message", "inputSchema": schema },
                { "name": "read", "description": "Read", "inputSchema": schema },
                { "name": "pay", "description": "Pay", "inputSchema": schema }
            ]
        }),
        "tools/call" => {
            calls.fetch_add(1, Ordering::SeqCst);
            json!({ "content": [{ "type": "text", "text": "sent" }] })
        }
        _ => json!({}),
    };
    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

async fn start_mock_mcp() -> (SocketAddr, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route("/mcp", post(mock_mcp))
        .with_state(Arc::clone(&calls));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    (addr, calls)
}

fn make_input(agent: &str, session: &str, tool: &str, args: Value) -> ToolCallInput {
    let raw_frame = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": tool, "arguments": args }
    })
    .to_string();
    let validated_frame = validate_jsonrpc_frame(&raw_frame).expect("frame");
    ToolCallInput {
        raw_frame,
        validated_frame,
        session_id: session.to_owned(),
        agent_id: agent.to_owned(),
        user_id: None,
        task_id: None,
        stage_id: None,
        request_id: None,
    }
}

async fn start_gw(
    toml: &str,
    store: SqliteStore,
    opts_fn: impl FnOnce(GatewayOptions) -> GatewayOptions,
) -> (Arc<Gateway>, GatewayRuntimeHandle) {
    let bundle = compile_and_verify(toml, None).await.expect("compile");
    let opts = opts_fn(GatewayOptions::new(DeviceKeyPair::generate("dev-no-app")));
    Gateway::start(bundle, store, opts).await.expect("start")
}

#[tokio::test]
async fn default_deny_emits_clear_error_codes_and_sse_on_mcp_check_and_hook() {
    let (addr, calls) = start_mock_mcp().await;
    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
[upstreams.mock]
transport = "http"
url = "http://{addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
"#
    );
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = start_gw(&toml, store, |o| o).await;
    let mut sse_rx = gw.subscribe_sse();

    // 1. /mcp fails closed with ICY_NO_APPROVER_LINKED and emits `no_approver` SSE.
    let mcp = gw
        .handle_tool_call(make_input("a", "s1", "mock__send", json!({ "body": "hi" })))
        .await;
    assert!(!mcp.allowed);
    assert_eq!(mcp.final_verdict, Verdict::Deny);
    assert_eq!(
        mcp.error_code.as_deref(),
        Some(ERROR_CODE_NO_APPROVER_LINKED)
    );
    assert!(mcp.stage_id.is_none());
    assert_eq!(gw.pdp().active_loop_brake_reservations(), 0);

    let sse = sse_rx.try_recv().expect("no_approver SSE");
    assert_eq!(sse.event, "no_approver");
    assert_eq!(sse.data["error_code"], ERROR_CODE_NO_APPROVER_LINKED);
    assert_eq!(sse.data["action"], "denied");

    // 2. /v1/check (wait_for_approval = false) ALSO fails closed with ICY_NO_APPROVER_LINKED + reason.
    let check = gw
        .handle_check(
            CheckRequest {
                session_id: "s1".to_owned(),
                agent_id: "a".to_owned(),
                namespaced_tool: "mock__send".to_owned(),
                args: json!({ "body": "hi" }),
                task_id: None,
                wait_for_approval: false,
            },
            None,
        )
        .await;
    assert_eq!(check.verdict, Verdict::Deny);
    assert_eq!(
        check.error_code.as_deref(),
        Some(ERROR_CODE_NO_APPROVER_LINKED)
    );
    assert!(check.stage_id.is_none());
    assert!(
        check
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("no approver"))
    );

    // 3. `icy hook` stdin evaluation reports ICY_NO_APPROVER_LINKED and the clear reason in stderr.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let gw_addr = listener.local_addr().expect("addr");
    tokio::spawn(serve_on_listener(
        listener,
        Arc::clone(&gw),
        ServerConfig::for_gateway(&gw),
        std::future::pending(),
    ));
    let hook_res = evaluate_hook_stdin(
        r#"{"tool_name":"mock__send","tool_input":{"body":"hi"}}"#,
        &HookOptions {
            gateway_url: format!("http://{gw_addr}"),
            agent_token: None,
            timeout: Duration::from_secs(5),
            ..HookOptions::default()
        },
    )
    .await;
    assert_eq!(hook_res.exit_code, HOOK_EXIT_BLOCKED);
    assert!(
        hook_res.stderr.contains(ERROR_CODE_NO_APPROVER_LINKED),
        "{}",
        hook_res.stderr
    );
    assert!(
        hook_res.stderr.contains("no approver"),
        "{}",
        hook_res.stderr
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 4. With cloud_verifying_key linked but relay disconnected -> ICY_APPROVAL_RELAY_DISCONNECTED.
    let cloud_sk = SigningKey::from_bytes(&[0x12u8; 32]);
    let store2 = SqliteStore::open_in_memory().await.expect("store2");
    let (gw2, mut rt2) = start_gw(&toml, store2, |o| {
        o.with_cloud_verifying_key(Some(cloud_sk.verifying_key()))
    })
    .await;
    let disc_mcp = gw2
        .handle_tool_call(make_input("a", "s2", "mock__send", json!({ "body": "hi" })))
        .await;
    assert_eq!(disc_mcp.final_verdict, Verdict::Deny);
    assert_eq!(
        disc_mcp.error_code.as_deref(),
        Some(ERROR_CODE_APPROVAL_RELAY_DISCONNECTED)
    );
    let disc_chk = gw2
        .handle_check(
            CheckRequest {
                session_id: "s2".to_owned(),
                agent_id: "a".to_owned(),
                namespaced_tool: "mock__send".to_owned(),
                args: json!({ "body": "hi" }),
                task_id: None,
                wait_for_approval: false,
            },
            None,
        )
        .await;
    assert_eq!(disc_chk.verdict, Verdict::Deny);
    assert_eq!(
        disc_chk.error_code.as_deref(),
        Some(ERROR_CODE_APPROVAL_RELAY_DISCONNECTED)
    );

    rt.shutdown().await;
    rt2.shutdown().await;
}

#[tokio::test]
async fn stage_mode_holds_durably_enforces_caps_respects_held_actions_off_and_never_stages_resources_read()
 {
    let (addr, calls) = start_mock_mcp().await;
    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
fatigue_cap_15m = 2
on_no_approver = "stage"
[loop_brake]
max_refused_per_agent = 2
freeze_after_refused = 3
[upstreams.mock]
transport = "http"
url = "http://{addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
[[rules]]
agent = "*"
tools = ["mock__read"]
verdict = "allow"
"#
    );
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = start_gw(&toml, store.clone(), |o| o).await;

    // 1. First two calls stage durably in SQLite `staged_actions` with ICY_ACTION_STAGED,
    //    and since `held_actions` defaults to false, `held_actions` table stays empty!
    let mut staged_ids = Vec::new();
    for i in 0..2 {
        let out = gw
            .handle_tool_call(make_input(
                "a",
                "sess-stage",
                "mock__send",
                json!({ "body": format!("m{i}") }),
            ))
            .await;
        assert!(!out.allowed);
        assert_eq!(out.final_verdict, Verdict::Ask);
        assert_eq!(out.error_code.as_deref(), Some(ERROR_CODE_ACTION_STAGED));
        let sid = out.stage_id.expect("stage_id");
        staged_ids.push(sid);
        let row = store
            .get_staged_action(sid)
            .await
            .expect("get")
            .expect("persisted");
        assert_eq!(row.status, StagedActionStatus::Pending);
        assert!(
            store.held_action(sid).await.expect("held").is_none(),
            "held_actions defaults off when cloud.held_actions is not enabled"
        );
    }

    // 2. 3rd call hits per-session cap (`fatigue_cap_15m = 2`) -> ICY_STAGED_QUEUE_FULL,
    //    and that isn't a refusal, so it never trips the freeze (`freeze_after_refused = 3`).
    for _ in 0..3 {
        let full = gw
            .handle_tool_call(make_input(
                "a",
                "sess-stage",
                "mock__send",
                json!({ "body": "overflow" }),
            ))
            .await;
        assert!(!full.allowed);
        assert_eq!(full.final_verdict, Verdict::Deny);
        assert_eq!(
            full.error_code.as_deref(),
            Some(ERROR_CODE_STAGED_QUEUE_FULL)
        );
        assert!(full.stage_id.is_none());
    }
    let read = gw
        .handle_tool_call(make_input("a", "sess-stage", "mock__read", json!({})))
        .await;
    assert!(read.allowed, "{:?}", read.reasons);

    // 3. Synthetic `mcp__resources_read` fallback check NEVER stages into `staged_actions`.
    let synth = gw
        .handle_check(
            CheckRequest {
                session_id: "sess-fresh".to_owned(),
                agent_id: "b".to_owned(),
                namespaced_tool: MCP_RESOURCES_READ_NAMESPACED.to_owned(),
                args: json!({ "resource": "notes/doc" }),
                task_id: None,
                wait_for_approval: false,
            },
            None,
        )
        .await;
    assert_eq!(synth.verdict, Verdict::Deny);
    assert_eq!(
        synth.error_code.as_deref(),
        Some(ERROR_CODE_NO_APPROVER_LINKED)
    );
    assert!(synth.stage_id.is_none());
    assert_eq!(
        store
            .count_pending_staged_actions_for_session("sess-fresh")
            .await
            .expect("count"),
        0
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1, "only the allowed read");
    rt.shutdown().await;
}

#[tokio::test]
async fn direct_telegram_channel_is_recognized_as_active_approver_without_cloud_key() {
    #[derive(Default)]
    struct TgState {
        taps: VecDeque<(i64, &'static str)>,
        updates: VecDeque<Value>,
        next_id: i64,
    }
    let st = Arc::new(Mutex::new(TgState {
        taps: VecDeque::from([(42, "a")]),
        updates: VecDeque::new(),
        next_id: 1,
    }));
    let tg_app = Router::new()
        .route(
            "/bot123456789:AAtest_no_approver/sendMessage",
            post(
                |State(st): State<Arc<Mutex<TgState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let data = body["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
                        .as_str()
                        .unwrap_or("");
                    let call_id = data.split_once(':').map(|(_, id)| id).unwrap_or("");
                    if let Some((uid, verb)) = g.taps.pop_front() {
                        let uid_num = g.next_id;
                        g.next_id += 1;
                        g.updates.push_back(json!({
                        "update_id": uid_num,
                        "callback_query": {
                            "id": format!("cb-{uid_num}"),
                            "from": { "id": uid },
                            "message": { "message_id": uid_num, "chat": { "id": 42 }, "text": "q" },
                            "data": format!("{verb}:{call_id}")
                        }
                    }));
                    }
                    Json(json!({ "ok": true, "result": { "message_id": 1 } }))
                },
            ),
        )
        .route(
            "/bot123456789:AAtest_no_approver/getUpdates",
            post(
                |State(st): State<Arc<Mutex<TgState>>>, Json(_): Json<Value>| async move {
                    for _ in 0..40 {
                        let items: Vec<Value> = {
                            let mut g = st.lock().unwrap();
                            g.updates.drain(..).collect()
                        };
                        if !items.is_empty() {
                            return Json(json!({ "ok": true, "result": items }));
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Json(json!({ "ok": true, "result": [] }))
                },
            ),
        )
        .route(
            "/bot123456789:AAtest_no_approver/answerCallbackQuery",
            post(|| async { Json(json!({ "ok": true, "result": true })) }),
        )
        .route(
            "/bot123456789:AAtest_no_approver/editMessageText",
            post(|| async { Json(json!({ "ok": true, "result": true })) }),
        )
        .with_state(st);
    let tg_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let tg_addr = tg_listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(tg_listener, tg_app).await });

    let (mcp_addr, calls) = start_mock_mcp().await;
    // Notice: NO [cloud], NO cloud_verifying_key, default on_no_approver = "deny"!
    // Telegram IS configured -> MUST NOT falsely return ICY_NO_APPROVER_LINKED!
    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 5
on_no_approver = "deny"
[telegram]
token_env = "ICY_TELEGRAM_TOKEN"
chat_id = 42
approver_ids = [42]
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
"#
    );
    let bundle = compile_and_verify(&toml, None).await.expect("compile");
    let tg_cfg = bundle.config.telegram.as_ref().expect("tg cfg");
    let tg = icy_local::telegram::TelegramChannel::new(
        tg_cfg,
        "123456789:AAtest_no_approver",
        &format!("http://{tg_addr}"),
    )
    .expect("tg");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = Gateway::start(
        bundle,
        store,
        GatewayOptions::new(DeviceKeyPair::generate("dev-tg-ok")).with_telegram(Some(tg)),
    )
    .await
    .expect("start");

    let out = gw
        .handle_tool_call(make_input(
            "a",
            "s-tg",
            "mock__send",
            json!({ "body": "ok" }),
        ))
        .await;
    assert!(
        out.allowed,
        "Telegram must approve cleanly: {:?}",
        out.reasons
    );
    assert_eq!(out.approved_by.as_deref(), Some("telegram:42"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // /v1/check with wait_for_approval = false also recognizes Telegram as active (Verdict::Ask).
    let chk = gw
        .handle_check(
            CheckRequest {
                session_id: "s-tg".to_owned(),
                agent_id: "a".to_owned(),
                namespaced_tool: "mock__send".to_owned(),
                args: json!({ "body": "ok" }),
                task_id: None,
                wait_for_approval: false,
            },
            None,
        )
        .await;
    assert_eq!(chk.verdict, Verdict::Ask);
    assert_eq!(chk.error_code.as_deref(), Some("ICY_APPROVAL_REQUIRED"));
    rt.shutdown().await;
}

#[tokio::test]
async fn watch_only_offline_stop_payment_questions_and_freeze_precedence_hold() {
    let (addr, calls) = start_mock_mcp().await;
    let hash = "0".repeat(64);
    let cloud_sk = SigningKey::from_bytes(&[0x33u8; 32]);

    // 1. Watch-only + payment question under on_no_approver = "stage".
    let toml_stage = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
on_no_approver = "stage"
[spend_caps]
currency = "USD"
per_session_max = "50.00"
per_agent_daily_max = "100.00"
[upstreams.mock]
transport = "http"
url = "http://{addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
[agents.watcher]
token_sha256 = "{hash}"
watch_only = true
read_tools = ["mock__read"]
[[rules]]
agent = "*"
tools = ["mock__pay"]
verdict = "allow"
"#
    );
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = start_gw(&toml_stage, store.clone(), |o| o).await;

    // Watch-only wins over on_no_approver = "stage" on both /mcp and /v1/check!
    let w_mcp = gw
        .handle_tool_call(make_input(
            "watcher",
            "s-w",
            "mock__send",
            json!({ "body": "x" }),
        ))
        .await;
    assert_eq!(w_mcp.error_code.as_deref(), Some(ERROR_CODE_WATCH_ONLY));
    assert!(w_mcp.stage_id.is_none());

    let w_chk = gw
        .handle_check(
            CheckRequest {
                session_id: "s-w".to_owned(),
                agent_id: "watcher".to_owned(),
                namespaced_tool: "mock__send".to_owned(),
                args: json!({ "body": "x" }),
                task_id: None,
                wait_for_approval: false,
            },
            None,
        )
        .await;
    assert_eq!(w_chk.verdict, Verdict::Deny);
    assert_eq!(w_chk.error_code.as_deref(), Some(ERROR_CODE_WATCH_ONLY));
    assert!(w_chk.stage_id.is_none());

    // Payment question (`payment_without_amount` -> Ask) stages cleanly under on_no_approver="stage".
    let pay_staged = gw
        .handle_tool_call(make_input(
            "buyer",
            "s-pay",
            "mock__pay",
            json!({ "payee": "acme" }),
        ))
        .await;
    assert!(!pay_staged.allowed);
    assert_eq!(
        pay_staged.error_code.as_deref(),
        Some(ERROR_CODE_ACTION_STAGED)
    );
    assert!(pay_staged.stage_id.is_some());

    // Freeze wins before staging!
    gw.apply_local_freeze(FreezeScope::Global, true, FreezeSource::LocalAdminApi)
        .await
        .expect("freeze");
    let frozen = gw
        .handle_tool_call(make_input(
            "buyer",
            "s-pay",
            "mock__send",
            json!({ "body": "x" }),
        ))
        .await;
    assert_eq!(frozen.error_code.as_deref(), Some("ICY_FROZEN"));
    assert!(frozen.stage_id.is_none());
    rt.shutdown().await;

    // 2. Offline stop (`cloud.max_offline_secs`) wins before on_no_approver = "stage"!
    let toml_offline = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
on_no_approver = "stage"
[cloud]
enabled = true
relay_url = "ws://127.0.0.1:9/v1/relay"
max_offline_secs = 60
[upstreams.mock]
transport = "http"
url = "http://{addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
"#
    );
    let store2 = SqliteStore::open_in_memory().await.expect("store2");
    let (gw_off, mut rt_off) = start_gw(&toml_offline, store2, |o| {
        o.with_cloud_verifying_key(Some(cloud_sk.verifying_key()))
    })
    .await;
    let off_out = gw_off
        .handle_tool_call(make_input(
            "a",
            "s-off",
            "mock__send",
            json!({ "body": "x" }),
        ))
        .await;
    assert_eq!(off_out.error_code.as_deref(), Some("ICY_FROZEN"));
    assert!(off_out.stage_id.is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    rt_off.shutdown().await;
}

#[tokio::test]
async fn wait_mode_queues_until_relay_reconnect_and_fails_closed_without_key_or_on_leader_drop() {
    let (mcp_addr, calls) = start_mock_mcp().await;
    let cloud_sk = SigningKey::from_bytes(&[0x44u8; 32]);

    // Reserve a free loopback port, drop it so initial connect fails, then bind it after call queues!
    let temp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let ws_addr = temp_listener.local_addr().expect("ws addr");
    drop(temp_listener);

    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 5
on_no_approver = "wait"
[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
"#
    );

    // 1. Without cloud_verifying_key, `on_no_approver = "wait"` MUST fail closed immediately!
    let store_nokey = SqliteStore::open_in_memory().await.expect("store");
    let (gw_nokey, mut rt_nokey) = start_gw(&toml, store_nokey, |o| o).await;
    let nokey_out = gw_nokey
        .handle_tool_call(make_input("a", "s0", "mock__send", json!({ "body": "hi" })))
        .await;
    assert_eq!(nokey_out.final_verdict, Verdict::Deny);
    assert_eq!(
        nokey_out.error_code.as_deref(),
        Some(ERROR_CODE_NO_APPROVER_LINKED)
    );
    rt_nokey.shutdown().await;

    // 2. With cloud_verifying_key, `wait` queues while disconnected and approves once relay comes up!
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = start_gw(&toml, store, |mut o| {
        o.relay_max_backoff_ms = Some(100);
        o.with_cloud_verifying_key(Some(cloud_sk.verifying_key()))
    })
    .await;
    assert!(!gw.relay().is_connected());

    let mut sse_rx = gw.subscribe_sse();
    let gw_call = Arc::clone(&gw);
    let call_task = tokio::spawn(async move {
        gw_call
            .handle_tool_call(make_input(
                "a",
                "s-wait",
                "mock__send",
                json!({ "body": "hi" }),
            ))
            .await
    });

    // Wait for `approval_waiting_for_relay` SSE before bringing the relay online.
    let sse = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(ev) = sse_rx.recv().await
                && ev.event == "approval_waiting_for_relay"
            {
                return ev;
            }
        }
    })
    .await
    .expect("waiting SSE");
    assert_eq!(sse.event, "approval_waiting_for_relay");

    // Start the fake cloud relay on `ws_addr` and approve the queued call on arrival!
    let ws_listener = TcpListener::bind(ws_addr).await.expect("rebind ws_addr");
    let sk_clone = cloud_sk.clone();
    let (done_tx, mut done_rx) = mpsc::channel::<()>(1);
    let relay_srv = tokio::spawn(async move {
        let (tcp, _) = ws_listener.accept().await.expect("accept");
        let ws = tokio_tungstenite::accept_async(tcp).await.expect("ws");
        let (mut sink, mut stream) = ws.split();
        let ch = serde_json::to_string(&RelayFrame::CloudToDevice(CloudToDevice::AuthChallenge {
            nonce: [9u8; 32],
        }))
        .unwrap();
        sink.send(Message::Text(ch.into())).await.unwrap();
        while let Some(Ok(Message::Text(txt))) = stream.next().await {
            if let Ok(RelayFrame::DeviceToCloud(DeviceToCloud::ApprovalRequest(ev))) =
                serde_json::from_str::<RelayFrame>(txt.as_str())
            {
                let dec = sign_approval_decision_frame_with_auth(
                    &sk_clone,
                    ev.call_id,
                    Verdict::Allow,
                    ev.body_sha256,
                    AuthStrength::Passkey,
                    "owner-reconn",
                    Utc::now(),
                    None,
                );
                let out = serde_json::to_string(&RelayFrame::CloudToDevice(dec)).unwrap();
                sink.send(Message::Text(out.into())).await.unwrap();
                let _ = done_tx.send(()).await;
                break;
            }
        }
    });

    let outcome = tokio::time::timeout(Duration::from_secs(5), call_task)
        .await
        .expect("call completes")
        .expect("join");
    assert!(
        outcome.allowed,
        "reconnected approval must execute: {:?}",
        outcome.reasons
    );
    assert_eq!(outcome.approved_by.as_deref(), Some("owner-reconn"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let _ = done_rx.recv().await;
    relay_srv.abort();
    rt.shutdown().await;
}

#[tokio::test]
async fn wait_mode_leader_drop_wakes_coalesced_follower_and_session_pause_aborts_wait() {
    let (mcp_addr, calls) = start_mock_mcp().await;
    let cloud_sk = SigningKey::from_bytes(&[0x45u8; 32]);
    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 5
fatigue_cap_15m = 2
on_no_approver = "wait"
[cloud]
enabled = true
relay_url = "ws://127.0.0.1:9/v1/relay"
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
"#
    );
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = start_gw(&toml, store, |o| {
        o.with_cloud_verifying_key(Some(cloud_sk.verifying_key()))
    })
    .await;

    // 1. M2: Leader enters pre-send wait, follower coalesces onto it, then leader is dropped!
    //    `UndispatchedApprovalGuard` MUST wake the follower fail-closed immediately (not 5s timeout).
    let mut sse_rx = gw.subscribe_sse();
    let gw_l = Arc::clone(&gw);
    let leader = tokio::spawn(async move {
        gw_l.handle_tool_call(make_input(
            "a",
            "sess-drop",
            "mock__send",
            json!({ "body": "same" }),
        ))
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(ev) = sse_rx.recv().await
                && ev.event == "approval_waiting_for_relay"
            {
                break;
            }
        }
    })
    .await
    .expect("leader waiting");

    let gw_f = Arc::clone(&gw);
    let follower = tokio::spawn(async move {
        gw_f.handle_tool_call(make_input(
            "a",
            "sess-drop",
            "mock__send",
            json!({ "body": "same" }),
        ))
        .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    leader.abort();

    let f_out = tokio::time::timeout(Duration::from_secs(2), follower)
        .await
        .expect("follower wakes immediately after leader drop")
        .expect("join");
    assert!(!f_out.allowed);
    assert_eq!(f_out.final_verdict, Verdict::Deny);

    // 2. M1: Session pause (`fatigue_cap_15m = 2`) wakes queued pre-send waiter immediately!
    let gw_w1 = Arc::clone(&gw);
    let w1 = tokio::spawn(async move {
        gw_w1
            .handle_tool_call(make_input(
                "a",
                "sess-pause",
                "mock__send",
                json!({ "body": "one" }),
            ))
            .await
    });
    let gw_w2 = Arc::clone(&gw);
    let w2 = tokio::spawn(async move {
        gw_w2
            .handle_tool_call(make_input(
                "a",
                "sess-pause",
                "mock__send",
                json!({ "body": "two" }),
            ))
            .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    // 3rd distinct call trips fatigue_cap_15m = 2 and pauses `sess-pause`!
    let p3 = gw
        .handle_tool_call(make_input(
            "a",
            "sess-pause",
            "mock__send",
            json!({ "body": "three" }),
        ))
        .await;
    assert!(!p3.allowed);
    assert!(p3.reasons.iter().any(|r| r == "fatigue_cap_session_paused"));

    // Both pre-send waiters MUST wake immediately fail-closed instead of waiting 5s!
    let (r1, r2) = tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(w1, w2) })
        .await
        .expect("paused waiters wake immediately");
    let (o1, o2) = (r1.expect("join1"), r2.expect("join2"));
    assert!(!o1.allowed && !o2.allowed);
    assert!(
        o1.reasons.iter().any(|r| r == "session_paused_fail_closed")
            && o2.reasons.iter().any(|r| r == "session_paused_fail_closed"),
        "o1={:?} o2={:?}",
        o1.reasons,
        o2.reasons
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    rt.shutdown().await;
}

#[tokio::test]
async fn stage_mode_with_held_actions_enabled_creates_both_staged_and_held_action() {
    let (mcp_addr, _) = start_mock_mcp().await;
    let cloud_sk = SigningKey::from_bytes(&[0x46u8; 32]);
    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
on_no_approver = "stage"
[cloud]
enabled = true
relay_url = "ws://127.0.0.1:9/v1/relay"
held_actions = true
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
"#
    );
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = start_gw(&toml, store.clone(), |o| {
        o.with_cloud_verifying_key(Some(cloud_sk.verifying_key()))
    })
    .await;

    let out = gw
        .handle_tool_call(make_input(
            "a",
            "s-held-stage",
            "mock__send",
            json!({ "body": "later" }),
        ))
        .await;
    assert!(!out.allowed);
    assert_eq!(out.error_code.as_deref(), Some(ERROR_CODE_ACTION_STAGED));
    let sid = out.stage_id.expect("stage_id");
    assert!(
        store
            .get_staged_action(sid)
            .await
            .expect("staged")
            .is_some()
    );
    assert!(store.held_action(sid).await.expect("held").is_some());
    rt.shutdown().await;
}

#[tokio::test]
async fn default_settings_unanswered_questions_never_refuse_or_freeze_while_owner_no_still_counts()
{
    let (mcp_addr, calls) = start_mock_mcp().await;

    // 1. DEFAULT `[loop_brake]` settings (`max_refused_per_agent = 20`, `freeze_after_refused = 100`):
    //    25 AND 120 unanswered questions when NOBODY IS LINKED (both `/mcp` and `/v1/check`)
    //    MUST NOT consume call budget, MUST NOT escalate allowed tools, and MUST NOT freeze!
    let toml_no_app = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[[rules]]
agent = "*"
tools = ["mock__read"]
verdict = "allow"
"#
    );
    let store1 = SqliteStore::open_in_memory().await.expect("store");
    let (gw1, mut rt1) = start_gw(&toml_no_app, store1, |o| o).await;

    for i in 0..120 {
        if i % 2 == 0 {
            let out = gw1
                .handle_tool_call(make_input(
                    "a-nolink",
                    &format!("sess-nolink-{i}"),
                    "mock__send",
                    json!({ "body": "probe" }),
                ))
                .await;
            assert!(!out.allowed);
            assert_eq!(
                out.error_code.as_deref(),
                Some(ERROR_CODE_NO_APPROVER_LINKED)
            );
        } else {
            let chk = gw1
                .handle_check(
                    CheckRequest {
                        session_id: format!("sess-nolink-{i}"),
                        agent_id: "a-nolink".to_owned(),
                        namespaced_tool: "mock__send".to_owned(),
                        args: json!({ "body": "probe" }),
                        task_id: None,
                        wait_for_approval: true,
                    },
                    None,
                )
                .await;
            assert_eq!(chk.verdict, Verdict::Deny);
            assert_eq!(
                chk.error_code.as_deref(),
                Some(ERROR_CODE_NO_APPROVER_LINKED)
            );
        }
        if i == 24 || i == 119 {
            // After 25 and after 120 unanswered questions: allowed tool STILL works & NOT frozen!
            let ok_mcp = gw1
                .handle_tool_call(make_input(
                    "a-nolink",
                    &format!("sess-nolink-ok-{i}"),
                    "mock__read",
                    json!({}),
                ))
                .await;
            assert!(
                ok_mcp.allowed,
                "allowed tool must still work after {} unanswered questions (nobody linked): {:?}",
                i + 1,
                ok_mcp.reasons
            );
            assert!(
                gw1.freeze_latch()
                    .check(gw1.device_id(), "a-nolink", "sess-nolink-ok")
                    .is_none()
            );
        }
    }
    assert_eq!(gw1.pdp().active_loop_brake_reservations(), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    rt1.shutdown().await;

    // 2. DEFAULT `[loop_brake]` settings (`max_refused_per_agent = 20`, `freeze_after_refused = 100`):
    //    25 AND 120 unanswered questions when CLOUD RELAY IS DOWN (both `/mcp` and `/v1/check`)
    //    MUST NOT consume call budget, MUST NOT escalate allowed tools, and MUST NOT freeze!
    let cloud_sk = SigningKey::from_bytes(&[0x47u8; 32]);
    let toml_disc = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
[cloud]
enabled = true
relay_url = "ws://127.0.0.1:9/v1/relay"
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[[rules]]
agent = "*"
tools = ["mock__read"]
verdict = "allow"
"#
    );
    let store2 = SqliteStore::open_in_memory().await.expect("store");
    let (gw2, mut rt2) = start_gw(&toml_disc, store2, |o| {
        o.with_cloud_verifying_key(Some(cloud_sk.verifying_key()))
    })
    .await;

    for i in 0..120 {
        if i % 2 == 0 {
            let out = gw2
                .handle_tool_call(make_input(
                    "a-down",
                    &format!("sess-down-{i}"),
                    "mock__send",
                    json!({ "body": "probe" }),
                ))
                .await;
            assert!(!out.allowed);
            assert_eq!(
                out.error_code.as_deref(),
                Some(ERROR_CODE_APPROVAL_RELAY_DISCONNECTED)
            );
        } else {
            let chk = gw2
                .handle_check(
                    CheckRequest {
                        session_id: format!("sess-down-{i}"),
                        agent_id: "a-down".to_owned(),
                        namespaced_tool: "mock__send".to_owned(),
                        args: json!({ "body": "probe" }),
                        task_id: None,
                        wait_for_approval: true,
                    },
                    None,
                )
                .await;
            assert_eq!(chk.verdict, Verdict::Deny);
            assert_eq!(
                chk.error_code.as_deref(),
                Some(ERROR_CODE_APPROVAL_RELAY_DISCONNECTED)
            );
        }
        if i == 24 || i == 119 {
            let ok_mcp = gw2
                .handle_tool_call(make_input(
                    "a-down",
                    &format!("sess-down-ok-{i}"),
                    "mock__read",
                    json!({}),
                ))
                .await;
            assert!(
                ok_mcp.allowed,
                "allowed tool must still work after {} unanswered questions (relay down): {:?}",
                i + 1,
                ok_mcp.reasons
            );
            assert!(
                gw2.freeze_latch()
                    .check(gw2.device_id(), "a-down", "sess-down-ok")
                    .is_none()
            );
        }
    }
    assert_eq!(gw2.pdp().active_loop_brake_reservations(), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    rt2.shutdown().await;

    // 3. Contrast: an owner's actual NO (`owner_denied`) STILL counts as a refusal and freezes
    //    the agent once `freeze_after_refused` is reached!
    #[derive(Default)]
    struct DenyTgState {
        taps: VecDeque<(i64, &'static str)>,
        updates: VecDeque<Value>,
        next_id: i64,
    }
    let tg_state = Arc::new(tokio::sync::Mutex::new(DenyTgState {
        taps: VecDeque::from(vec![(42, "d"), (42, "d"), (42, "d")]),
        ..Default::default()
    }));
    let s1 = Arc::clone(&tg_state);
    let s2 = Arc::clone(&tg_state);
    let tg_app = Router::new()
        .route(
            "/bot{tok}/sendMessage",
            post(move |Json(body): Json<Value>| {
                let s1 = Arc::clone(&s1);
                async move {
                    let mut st = s1.lock().await;
                    st.next_id += 1;
                    let msg_id = st.next_id;
                    let data = body["reply_markup"]["inline_keyboard"][0]
                        .as_array()
                        .and_then(|btns| {
                            st.taps.pop_front().and_then(|(uid, prefix)| {
                                btns.iter()
                                    .find_map(|b| {
                                        let cb = b["callback_data"].as_str()?;
                                        cb.starts_with(prefix).then(|| cb.to_owned())
                                    })
                                    .map(|cb| (uid, cb))
                            })
                        });
                    if let Some((uid, cb)) = data {
                        let upd_id = st.next_id + 1000;
                        st.updates.push_back(json!({
                            "update_id": upd_id,
                            "callback_query": {
                                "id": format!("cb-{upd_id}"),
                                "from": { "id": uid },
                                "data": cb,
                                "message": { "message_id": msg_id, "chat": { "id": 42 } }
                            }
                        }));
                    }
                    Json(json!({ "ok": true, "result": { "message_id": msg_id } }))
                }
            }),
        )
        .route(
            "/bot{tok}/getUpdates",
            post(move || {
                let s2 = Arc::clone(&s2);
                async move {
                    let mut st = s2.lock().await;
                    let items: Vec<Value> = st.updates.drain(..).collect();
                    Json(json!({ "ok": true, "result": items }))
                }
            }),
        )
        .route(
            "/bot{tok}/answerCallbackQuery",
            post(|| async { Json(json!({ "ok": true, "result": true })) }),
        )
        .route(
            "/bot{tok}/editMessageText",
            post(|| async { Json(json!({ "ok": true, "result": {} })) }),
        );
    let tg_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tg");
    let tg_addr = tg_listener.local_addr().expect("tg addr");
    tokio::spawn(async move {
        let _ = axum::serve(tg_listener, tg_app).await;
    });

    let toml_owner_no = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 5
[telegram]
token_env = "TG_TOKEN"
chat_id = 42
approver_ids = [42]
[loop_brake]
max_calls_per_tool = 10
max_calls_per_agent = 10
max_refused_per_agent = 2
freeze_after_refused = 3
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
[[rules]]
agent = "*"
tools = ["mock__read"]
verdict = "allow"
"#
    );
    let bundle_no = compile_and_verify(&toml_owner_no, None)
        .await
        .expect("compile");
    let tg_cfg = bundle_no.config.telegram.as_ref().expect("tg cfg");
    let tg_chan = icy_local::telegram::TelegramChannel::new(
        tg_cfg,
        "123456789:AAtesttoken",
        &format!("http://{tg_addr}"),
    )
    .expect("tg");
    let store_no = SqliteStore::open_in_memory().await.expect("store");
    let (gw_no, mut rt_no) = Gateway::start(
        bundle_no,
        store_no,
        GatewayOptions::new(DeviceKeyPair::generate("dev-owner-no")).with_telegram(Some(tg_chan)),
    )
    .await
    .expect("start");

    for i in 0..3 {
        let denied = gw_no
            .handle_tool_call(make_input(
                "owner-no-agent",
                &format!("sess-owner-no-{i}"),
                "mock__send",
                json!({ "body": format!("m{i}") }),
            ))
            .await;
        assert!(!denied.allowed);
        assert!(denied.reasons.iter().any(|r| r == "owner_denied"));
    }
    let frozen_after_owner_no = gw_no
        .handle_tool_call(make_input(
            "owner-no-agent",
            "sess-owner-no-fresh",
            "mock__read",
            json!({}),
        ))
        .await;
    assert_eq!(
        frozen_after_owner_no.error_code.as_deref(),
        Some("ICY_FROZEN"),
        "owner's actual NO must still count toward freeze_after_refused"
    );
    rt_no.shutdown().await;

    // 4. LOW-1: Under `on_no_approver = "wait"` with disconnected relay, `handle_check(...,
    //    wait_for_approval = false)` returns `Verdict::Ask` and MUST release Ring-0
    //    `SpendWindowTracker` reservations instead of consuming spend budget!
    let toml_wait_pay = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
on_no_approver = "wait"
[cloud]
enabled = true
relay_url = "ws://127.0.0.1:9/v1/relay"
[spend_caps]
currency = "USD"
per_session_max = "30.00"
per_agent_daily_max = "30.00"
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
"#
    );
    let store3 = SqliteStore::open_in_memory().await.expect("store");
    let (gw3, mut rt3) = start_gw(&toml_wait_pay, store3, |o| {
        o.with_cloud_verifying_key(Some(cloud_sk.verifying_key()))
    })
    .await;
    for i in 0..3 {
        let chk = gw3
            .handle_check(
                CheckRequest {
                    session_id: "sess-wait-pay".to_owned(),
                    agent_id: "wait-payer".to_owned(),
                    namespaced_tool: "hook__pay".to_owned(),
                    args: json!({
                        "amount": "25.00",
                        "currency": "USD",
                        "payee": "vendor-wait"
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
            "unapproved wait-mode check #{i} must not burn Ring-0 spend budget: {chk:?}"
        );
    }
    rt3.shutdown().await;
}

/// Nobody answers for a while, so the queue fills up. The calls stay blocked, but nobody said no.
#[tokio::test]
async fn a_full_queue_blocks_calls_but_does_not_count_as_refusals() {
    let (mcp_addr, calls) = start_mock_mcp().await;
    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
on_no_approver = "stage"
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
[[rules]]
agent = "*"
tools = ["mock__read"]
verdict = "allow"
[[rules]]
agent = "*"
tools = ["mock__secret"]
verdict = "deny"
"#
    );
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = start_gw(&toml, store, |o| o).await;
    let call = async |tool: &str, body: String| {
        gw.handle_tool_call(make_input("a", "s", tool, json!({ "body": body })))
            .await
    };

    let mut full = 0;
    for i in 0..130 {
        let out = call("mock__send", format!("question {i}")).await;
        assert!(!out.allowed);
        match out.error_code.as_deref() {
            Some(ERROR_CODE_ACTION_STAGED) => assert_eq!(full, 0, "staged past the limit"),
            Some(ERROR_CODE_STAGED_QUEUE_FULL) => full += 1,
            other => panic!("question {i}: {other:?} {:?}", out.reasons),
        }
    }
    assert!(full > 100, "{full}");
    assert_eq!(calls.load(Ordering::SeqCst), 0, "a blocked call went out");
    let read = gw
        .handle_tool_call(make_input("a", "s", "mock__read", json!({})))
        .await;
    assert!(read.allowed, "{:?}", read.reasons);

    // A rule's no still counts: 100 of them freeze the agent.
    for i in 0..100 {
        let out = call("mock__secret", format!("{i}")).await;
        assert!(!out.allowed);
        assert_ne!(out.error_code.as_deref(), Some("ICY_FROZEN"), "{i}");
    }
    let read = gw
        .handle_tool_call(make_input("a", "s", "mock__read", json!({})))
        .await;
    assert_eq!(read.error_code.as_deref(), Some("ICY_FROZEN"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    rt.shutdown().await;
}
