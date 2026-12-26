//! Tests of held actions together with the rest of the gateway: the session and address they belong
//! to, repeated request headers, `/v1/actions` and `/v1/requests`, restarts, the queue limits,
//! `on_no_approver`, action budgets, spending limits, freezes, session pauses and watch-only agents.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::WebSocketUpgrade;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures_util::SinkExt;
use icy_approve::sign_held_action_decision;
use icy_config::compile_and_verify;
use icy_local::freeze::FreezeSource;
use icy_local::{
    DeviceKeyPair, ERROR_CODE_ACTION_STAGED, ERROR_CODE_SEALED_HANDLE_SINK_DENIED,
    ERROR_CODE_STAGED_QUEUE_FULL, Gateway, GatewayOptions, GatewayRuntimeHandle, ServerConfig,
    ToolCallInput, build_router,
};
use icy_store_sqlite::SqliteStore;
use icy_types::{
    AuthStrength, CloudToDevice, DeviceToCloud, FreezeScope, HeldAction, HeldActionDecision,
    HeldActionStatus, MoneyAmount, RelayFrame, Verdict,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

async fn start_mock_mcp() -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<Value>>>,
) {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let c = Arc::clone(&calls);
    let s = Arc::clone(&seen);
    let app = Router::new().route(
        "/mcp",
        post(move |Json(body): Json<Value>| {
            let c = Arc::clone(&c);
            let s = Arc::clone(&s);
            async move {
                let id = body.get("id").cloned().unwrap_or(json!(1));
                let method = body.get("method").and_then(Value::as_str).unwrap_or("");
                match method {
                    "initialize" => Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "mock", "version": "1.0" }
                        }
                    })),
                    "tools/list" => Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [
                                {
                                    "name": "send",
                                    "description": "send message",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": { "body": { "type": "string" } }
                                    }
                                },
                                {
                                    "name": "pay",
                                    "description": "pay vendor",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {
                                            "amount": { "type": "string" },
                                            "currency": { "type": "string" },
                                            "payee": { "type": "string" },
                                            "idempotency_key": { "type": "string" }
                                        }
                                    }
                                },
                                {
                                    "name": "read",
                                    "description": "read data",
                                    "inputSchema": { "type": "object", "properties": {} }
                                },
                                {
                                    "name": "secret",
                                    "description": "return secret",
                                    "inputSchema": { "type": "object", "properties": {} }
                                }
                            ]
                        }
                    })),
                    "tools/call" => {
                        c.fetch_add(1, Ordering::SeqCst);
                        s.lock().expect("lock").push(body.clone());
                        let tool_name = body
                            .get("params")
                            .and_then(|p| p.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let text = if tool_name == "secret" {
                            "token=sk-live-0123456789abcdef0123456789abcdef".to_owned()
                        } else {
                            "ok".to_owned()
                        };
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": text }]
                            }
                        }))
                    }
                    _ => Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, calls, seen)
}

async fn spawn_controllable_relay(
    push_rx: mpsc::Receiver<CloudToDevice>,
    accept_connections: Arc<AtomicBool>,
) -> (
    SocketAddr,
    mpsc::UnboundedReceiver<DeviceToCloud>,
    watch::Sender<u64>,
) {
    let (got_tx, got_rx) = mpsc::unbounded_channel::<DeviceToCloud>();
    let (drop_tx, drop_rx) = watch::channel(0u64);
    let push_rx = Arc::new(tokio::sync::Mutex::new(push_rx));

    #[derive(Clone)]
    struct RelayState {
        got_tx: mpsc::UnboundedSender<DeviceToCloud>,
        push_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<CloudToDevice>>>,
        accept_connections: Arc<AtomicBool>,
        drop_rx: watch::Receiver<u64>,
    }

    let state = RelayState {
        got_tx,
        push_rx,
        accept_connections,
        drop_rx,
    };

    let app = Router::new()
        .route(
            "/v1/relay",
            get(move |ws: WebSocketUpgrade, State(st): State<RelayState>| async move {
                if !st.accept_connections.load(Ordering::SeqCst) {
                    return axum::response::IntoResponse::into_response(
                        axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    );
                }
                ws.on_upgrade(move |mut socket| async move {
                    let mut drop_rx = st.drop_rx.clone();
                    drop_rx.borrow_and_update();
                    let nonce = [0x5Au8; 32];
                    let challenge = serde_json::to_string(&RelayFrame::CloudToDevice(
                        CloudToDevice::AuthChallenge { nonce },
                    ))
                    .expect("challenge");
                    if socket
                        .send(axum::extract::ws::Message::Text(challenge.into()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    loop {
                        let mut push_guard = st.push_rx.lock().await;
                        tokio::select! {
                            changed = drop_rx.changed() => {
                                if changed.is_ok() {
                                    let _ = socket.close().await;
                                }
                                break;
                            }
                            maybe_push = push_guard.recv() => {
                                drop(push_guard);
                                let Some(frame) = maybe_push else {
                                    break;
                                };
                                let txt = serde_json::to_string(&RelayFrame::CloudToDevice(frame)).expect("ser");
                                if socket.send(axum::extract::ws::Message::Text(txt.into())).await.is_err() {
                                    break;
                                }
                            }
                            incoming = socket.recv() => {
                                drop(push_guard);
                                match incoming {
                                    Some(Ok(axum::extract::ws::Message::Text(txt))) => {
                                        if let Ok(RelayFrame::DeviceToCloud(frame)) =
                                            serde_json::from_str::<RelayFrame>(txt.as_str())
                                        {
                                            let _ = st.got_tx.send(frame);
                                        }
                                    }
                                    Some(Ok(axum::extract::ws::Message::Ping(p))) => {
                                        let _ = socket.send(axum::extract::ws::Message::Pong(p)).await;
                                    }
                                    Some(Ok(axum::extract::ws::Message::Close(_))) | None | Some(Err(_)) => break,
                                    _ => {}
                                }
                            }
                        }
                    }
                })
            }),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, got_rx, drop_tx)
}

fn make_input(
    agent_id: &str,
    session_id: &str,
    tool: &str,
    args: Value,
    stage_id: Option<Uuid>,
) -> ToolCallInput {
    let raw = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool,
            "arguments": args
        }
    })
    .to_string();
    let validated = icy_canon::validate_jsonrpc_frame(&raw).expect("valid frame");
    ToolCallInput {
        raw_frame: raw,
        validated_frame: validated,
        session_id: session_id.to_owned(),
        agent_id: agent_id.to_owned(),
        user_id: Some("user-1".to_owned()),
        task_id: None,
        stage_id,
        request_id: None,
    }
}

fn sign_yes(cloud_sk: &SigningKey, held: &HeldAction) -> CloudToDevice {
    CloudToDevice::HeldActionDecision(sign_held_action_decision(
        cloud_sk,
        HeldActionDecision {
            stage_id: held.stage_id,
            body_sha256: held.body_sha256,
            approved: true,
            auth_strength: AuthStrength::Passkey,
            decided_by: "owner".to_owned(),
            decided_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::minutes(10),
            cloud_sig: [0; 64],
        },
    ))
}

async fn recv_held_question(got: &mut mpsc::UnboundedReceiver<DeviceToCloud>) -> HeldAction {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let DeviceToCloud::HeldAction(h) = got.recv().await.expect("frame") {
                return h;
            }
        }
    })
    .await
    .expect("held action question")
}

async fn recv_held_status(
    got: &mut mpsc::UnboundedReceiver<DeviceToCloud>,
    stage_id: Uuid,
    expected: HeldActionStatus,
) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let DeviceToCloud::HeldActionResult(res) = got.recv().await.expect("frame")
                && res.stage_id == stage_id
                && res.status == expected
            {
                return;
            }
        }
    })
    .await
    .expect("expected held action status");
}

async fn start_gw(
    toml: &str,
    store: SqliteStore,
    kp: DeviceKeyPair,
    cloud_vk: Option<VerifyingKey>,
) -> (Arc<Gateway>, GatewayRuntimeHandle) {
    let bundle = compile_and_verify(toml, None).await.expect("compile");
    let mut opts = GatewayOptions::new(kp).with_cloud_verifying_key(cloud_vk);
    opts.relay_max_backoff_ms = Some(100);
    Gateway::start(bundle, store, opts).await.expect("start")
}

async fn spawn_http_server(gw: Arc<Gateway>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let cfg = ServerConfig::for_gateway(&gw);
    let router = build_router(gw, cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (addr, handle)
}

#[tokio::test]
async fn held_action_retry_headers_legacy_endpoints_session_binding_and_meta_preservation() {
    let (mcp_addr, calls, seen) = start_mock_mcp().await;
    let cloud_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let kp = DeviceKeyPair::generate("dev-c1");
    let (push_tx, push_rx) = mpsc::channel(16);
    let accept = Arc::new(AtomicBool::new(true));
    let (ws_addr, mut got, _drop_tx) = spawn_controllable_relay(push_rx, Arc::clone(&accept)).await;

    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 1
on_ask_timeout = "stage"
[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
held_actions = true
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
"#
    );
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = start_gw(&toml, store.clone(), kp, Some(cloud_sk.verifying_key())).await;
    assert!(gw.relay().wait_connected(Duration::from_secs(3)).await);

    let (gw_addr, srv_handle) = spawn_http_server(Arc::clone(&gw)).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");

    // 1. Stage via HTTP MCP with _meta.progressToken and X-Icy-Request-Id
    //    (without X-Icy-Agent-Id -> defaults to "default-agent").
    let mcp_body = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "mock__send",
            "arguments": { "body": "hello-meta" },
            "_meta": {
                "progressToken": "prog-42"
            }
        }
    });
    let staged_resp: Value = client
        .post(format!("http://{gw_addr}/mcp"))
        .header("Mcp-Session-Id", "sess-A")
        .header("X-Icy-Request-Id", "req-meta-1")
        .json(&mcp_body)
        .send()
        .await
        .expect("send")
        .json()
        .await
        .expect("json");
    let stage_id_str = staged_resp["error"]["data"]["stage_id"]
        .as_str()
        .unwrap_or_else(|| panic!("expected stage_id in response: {staged_resp}"));
    let stage_id = Uuid::parse_str(stage_id_str).expect("uuid");
    let held = recv_held_question(&mut got).await;
    assert_eq!(held.stage_id, stage_id);
    assert_eq!(held.agent_id, "default-agent");

    // 2. Legacy unconfigured GET /v1/actions/{stage_id} and GET /v1/requests/{request_id}
    //    MUST authenticate as "default-agent" and return 200 (not 404).
    let act_resp = client
        .get(format!("http://{gw_addr}/v1/actions/{stage_id}"))
        .send()
        .await
        .expect("get action");
    assert_eq!(act_resp.status(), reqwest::StatusCode::OK);
    let act_json: Value = act_resp.json().await.expect("act json");
    assert_eq!(act_json["status"], json!("waiting"));

    let req_resp = client
        .get(format!("http://{gw_addr}/v1/requests/req-meta-1"))
        .send()
        .await
        .expect("get request");
    assert_eq!(req_resp.status(), reqwest::StatusCode::OK);
    let req_json: Value = req_resp.json().await.expect("req json");
    assert_eq!(req_json["stage_id"], json!(stage_id_str));

    // 3. Approve the held action via signed CloudToDevice::HeldActionDecision.
    push_tx
        .send(sign_yes(&cloud_sk, &held))
        .await
        .expect("push");
    recv_held_status(&mut got, stage_id, HeldActionStatus::Approved).await;

    // 4. Duplicate X-Icy-Stage-Id and duplicate X-Icy-Request-Id headers MUST fail closed with 400!
    let dup_stage = client
        .post(format!("http://{gw_addr}/mcp"))
        .header("Mcp-Session-Id", "sess-A")
        .header("X-Icy-Stage-Id", stage_id_str)
        .header("X-Icy-Stage-Id", stage_id_str)
        .json(&mcp_body)
        .send()
        .await
        .expect("dup stage");
    assert_eq!(dup_stage.status(), reqwest::StatusCode::BAD_REQUEST);
    let dup_stage_json: Value = dup_stage.json().await.expect("json");
    assert_eq!(
        dup_stage_json["error"]["data"]["error_code"],
        json!("ICY_INVALID_STAGE_ID")
    );

    let dup_req = client
        .post(format!("http://{gw_addr}/mcp"))
        .header("Mcp-Session-Id", "sess-A")
        .header("X-Icy-Request-Id", "req-dup")
        .header("X-Icy-Request-Id", "req-dup")
        .json(&mcp_body)
        .send()
        .await
        .expect("dup req");
    assert_eq!(dup_req.status(), reqwest::StatusCode::BAD_REQUEST);
    let dup_req_json: Value = dup_req.json().await.expect("json");
    assert_eq!(
        dup_req_json["error"]["data"]["error_code"],
        json!("ICY_INVALID_REQUEST_ID")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 5. Cross-session replay (sess-B replaying sess-A's stage_id) MUST fail closed with
    //    ICY_PASS_MISMATCH and leave the pass unused for sess-A!
    let cross_sess: Value = client
        .post(format!("http://{gw_addr}/mcp"))
        .header("Mcp-Session-Id", "sess-B")
        .header("X-Icy-Stage-Id", stage_id_str)
        .json(&mcp_body)
        .send()
        .await
        .expect("cross sess")
        .json()
        .await
        .expect("json");
    assert_eq!(
        cross_sess["error"]["data"]["error_code"],
        json!("ICY_PASS_MISMATCH")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 6. Original session (sess-A) retries with _meta preserved -> succeeds once!
    let ok_resp: Value = client
        .post(format!("http://{gw_addr}/mcp"))
        .header("Mcp-Session-Id", "sess-A")
        .header("X-Icy-Stage-Id", stage_id_str)
        .json(&mcp_body)
        .send()
        .await
        .expect("retry ok")
        .json()
        .await
        .expect("json");
    assert!(ok_resp.get("result").is_some(), "expected ok: {ok_resp}");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(seen.lock().expect("seen").len(), 1);
    let audit = store.read_audit_rows_after(0, 20).await.expect("audit");
    let retried_row = audit
        .iter()
        .find(|r| {
            r.row
                .approved_by
                .as_deref()
                .is_some_and(|s| s.starts_with("held:"))
        })
        .expect("retried audit row");
    assert_eq!(retried_row.row.session_id, "sess-A");

    srv_handle.abort();
    rt.shutdown().await;
}

#[tokio::test]
async fn held_action_fails_closed_across_restart_and_sealed_sink_clears_approved_by() {
    let (mcp_addr, calls, _seen) = start_mock_mcp().await;
    let cloud_sk = SigningKey::from_bytes(&[0x32u8; 32]);
    let kp = DeviceKeyPair::generate("dev-c2");
    let (push_tx, push_rx) = mpsc::channel(16);
    let accept = Arc::new(AtomicBool::new(true));
    let (ws_addr, mut got, _drop_tx) = spawn_controllable_relay(push_rx, Arc::clone(&accept)).await;

    let tmp = tempfile::tempdir().expect("tmp");
    let db_path = tmp.path().join("icy.db");

    let cfg_enabled = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 1
on_ask_timeout = "stage"
[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
held_actions = true
[sealed_handles]
enabled = true
[loop_brake]
max_calls_per_tool = 1
max_calls_per_agent = 2
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
[[rules]]
agent = "*"
tools = ["mock__read", "mock__secret"]
verdict = "allow"
"#
    );

    let store1 = SqliteStore::open(&db_path).await.expect("open db 1");
    let (gw1, mut rt1) = start_gw(
        &cfg_enabled,
        store1.clone(),
        kp,
        Some(cloud_sk.verifying_key()),
    )
    .await;
    assert!(gw1.relay().wait_connected(Duration::from_secs(3)).await);

    // Stage + approve action 1 with an X-Icy-Request-Id (for restart fail-closed test).
    let mut req1_input = make_input(
        "a",
        "sess-r",
        "mock__send",
        json!({ "body": "restart-check" }),
        None,
    );
    req1_input.request_id = Some("req-restart-1".to_owned());
    let staged1 = gw1.handle_tool_call(req1_input).await;
    let sid1 = staged1.stage_id.expect("sid1");
    let held1 = recv_held_question(&mut got).await;
    push_tx
        .send(sign_yes(&cloud_sk, &held1))
        .await
        .expect("push");
    recv_held_status(&mut got, sid1, HeldActionStatus::Approved).await;
    assert_eq!(
        gw1.request_record("a", "req-restart-1")
            .await
            .expect("req record")
            .expect("exists")
            .status,
        Some(HeldActionStatus::Approved)
    );

    // Stage + approve action 2 containing an unknown sealed handle -> sealed_vault.rehydrate_args
    // MUST fail closed with ICY_SEALED_HANDLE_SINK_DENIED, clear approved_by = None in outcome &
    // audit_log, AND refund the action-budget slot!
    let fake_handle = "{{ICY_REF:api_key:0123456789abcdef}}";
    let staged2 = gw1
        .handle_tool_call(make_input(
            "b",
            "sess-seal",
            "mock__send",
            json!({ "body": fake_handle }),
            None,
        ))
        .await;
    let sid2 = staged2.stage_id.expect("sid2");
    let held2 = recv_held_question(&mut got).await;
    push_tx
        .send(sign_yes(&cloud_sk, &held2))
        .await
        .expect("push");
    recv_held_status(&mut got, sid2, HeldActionStatus::Approved).await;

    let sealed_denied = gw1
        .handle_tool_call(make_input(
            "b",
            "sess-seal",
            "mock__send",
            json!({ "body": fake_handle }),
            Some(sid2),
        ))
        .await;
    assert!(!sealed_denied.allowed);
    assert_eq!(sealed_denied.final_verdict, Verdict::Deny);
    assert_eq!(
        sealed_denied.error_code.as_deref(),
        Some(ERROR_CODE_SEALED_HANDLE_SINK_DENIED)
    );
    assert_eq!(
        sealed_denied.approved_by, None,
        "approved_by must be cleared on sealed-handle denial"
    );
    let audit_rows = store1.read_audit_rows_after(0, 20).await.expect("audit");
    let denied_row = audit_rows
        .iter()
        .find(|r| r.row.call_id == sealed_denied.call_id)
        .expect("audit row for sealed denial");
    assert_eq!(
        denied_row.row.approved_by, None,
        "persisted audit_log must have approved_by = None on sealed-handle denial"
    );
    // Budget for agent `b` had 1 slot committed by staging sid2; sealed_denied refunded its own slot,
    // so an allowed `mock__read` (max_calls_per_agent = 2) still succeeds!
    let after_refund = gw1
        .handle_tool_call(make_input("b", "sess-seal", "mock__read", json!({}), None))
        .await;
    assert!(after_refund.allowed, "{:?}", after_refund.denial_reason);
    assert_eq!(gw1.pdp().active_loop_brake_reservations(), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    rt1.shutdown().await;
    store1.close().await;

    // Restart with `held_actions = false`: held_action_status MUST return None AND retry MUST fail
    // closed with ICY_PASS_NOT_APPROVED without executing upstream!
    let cfg_disabled = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
held_actions = false
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
"#
    );
    let store2 = SqliteStore::open(&db_path).await.expect("open db 2");
    let (gw2, mut rt2) = start_gw(
        &cfg_disabled,
        store2.clone(),
        DeviceKeyPair::generate("dev-c2-off"),
        Some(cloud_sk.verifying_key()),
    )
    .await;
    assert!(
        gw2.held_action_status("a", sid1)
            .await
            .expect("status")
            .is_none(),
        "held_action_status must return None when held_actions = false after restart"
    );
    assert_ne!(
        gw2.request_record("a", "req-restart-1")
            .await
            .expect("req record")
            .expect("exists")
            .status,
        Some(HeldActionStatus::Approved),
        "request_record must NEVER report Approved when held_actions = false after restart"
    );
    let mut dup_disabled = make_input(
        "a",
        "sess-r",
        "mock__send",
        json!({ "body": "restart-check" }),
        None,
    );
    dup_disabled.request_id = Some("req-restart-1".to_owned());
    let dup_disabled_out = gw2.handle_tool_call(dup_disabled).await;
    assert_ne!(
        dup_disabled_out.earlier.as_ref().and_then(|e| e.status),
        Some(HeldActionStatus::Approved),
        "duplicate X-Icy-Request-Id must NEVER report Approved when held_actions = false"
    );
    let retry_disabled = gw2
        .handle_tool_call(make_input(
            "a",
            "sess-r",
            "mock__send",
            json!({ "body": "restart-check" }),
            Some(sid1),
        ))
        .await;
    assert!(!retry_disabled.allowed);
    assert_eq!(
        retry_disabled.error_code.as_deref(),
        Some("ICY_PASS_NOT_APPROVED")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    rt2.shutdown().await;

    // Restart with `held_actions = true` BUT `cloud_verifying_key = None`:
    // held_action_status MUST return None, request_record / duplicate X-Icy-Request-Id MUST NOT
    // report Approved, AND retry MUST fail closed with ICY_PASS_NOT_APPROVED!
    let (gw3, mut rt3) = start_gw(
        &cfg_enabled,
        store2.clone(),
        DeviceKeyPair::generate("dev-c2-nokey"),
        None,
    )
    .await;
    assert!(
        gw3.held_action_status("a", sid1)
            .await
            .expect("status")
            .is_none(),
        "held_action_status must return None when cloud_verifying_key is absent after restart"
    );
    assert_ne!(
        gw3.request_record("a", "req-restart-1")
            .await
            .expect("req record")
            .expect("exists")
            .status,
        Some(HeldActionStatus::Approved),
        "request_record must NEVER report Approved when cloud_verifying_key is absent"
    );
    let mut dup_nokey = make_input(
        "a",
        "sess-r",
        "mock__send",
        json!({ "body": "restart-check" }),
        None,
    );
    dup_nokey.request_id = Some("req-restart-1".to_owned());
    let dup_nokey_out = gw3.handle_tool_call(dup_nokey).await;
    assert_ne!(
        dup_nokey_out.earlier.as_ref().and_then(|e| e.status),
        Some(HeldActionStatus::Approved),
        "duplicate X-Icy-Request-Id must NEVER report Approved when cloud_verifying_key is absent"
    );
    let retry_nokey = gw3
        .handle_tool_call(make_input(
            "a",
            "sess-r",
            "mock__send",
            json!({ "body": "restart-check" }),
            Some(sid1),
        ))
        .await;
    assert!(!retry_nokey.allowed);
    assert_eq!(
        retry_nokey.error_code.as_deref(),
        Some("ICY_PASS_NOT_APPROVED")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    rt3.shutdown().await;
    store2.close().await;
}

#[tokio::test]
async fn rule_of_two_stage_global_queue_cap_emits_queue_full_without_freezing_the_agent() {
    let (mcp_addr, calls, _seen) = start_mock_mcp().await;
    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
rule_of_two_mode = "stage"
[loop_brake]
max_calls_per_tool = 10
max_calls_per_agent = 10
max_refused_per_agent = 3
freeze_after_refused = 3
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
[[rules]]
agent = "*"
tools = ["mock__read", "mock__send"]
verdict = "allow"
"#
    );
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = start_gw(
        &toml,
        store.clone(),
        DeviceKeyPair::generate("dev-r2-cap"),
        None,
    )
    .await;

    // Fill the global staged outbox cap (`MAX_PENDING_STAGED_ACTIONS_GLOBAL` = 256).
    let now = Utc::now();
    for i in 0..icy_local::MAX_PENDING_STAGED_ACTIONS_GLOBAL {
        let call = icy_types::CanonicalCall {
            call_id: Uuid::now_v7(),
            session_id: format!("seed-sess-{i}"),
            agent_id: "seed-agent".to_owned(),
            task_id: None,
            upstream: "mock".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mock__send".to_owned(),
            canonical_args: json!({ "body": "seed" }),
            canonical_args_sha256: [0x99u8; 32],
            resolved_paths: Vec::new(),
            resolved_urls: Vec::new(),
            money: None,
            scope_verified: true,
            received_at: now,
        };
        store
            .insert_staged_action(&icy_types::StagedAction {
                stage_id: Uuid::now_v7(),
                call_id: call.call_id,
                canonical_call: call,
                body_sha256: [0x99u8; 32],
                status: icy_types::StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            })
            .await
            .expect("seed staged");
    }

    // Mark 3 distinct sessions Untrusted + Sensitive so `mock__send` triggers Rule-of-Two staging,
    // which hits the global staged queue cap -> MUST return ICY_STAGED_QUEUE_FULL (not
    // stage_persist_error). Nobody said no, so it must not trip `freeze_after_refused = 3`.
    let r2_taint = icy_types::TaintState {
        trust: icy_types::TrustLevel::Untrusted,
        sens: icy_types::SensitivityLevel::Sensitive,
        tainted_sources: vec!["untrusted+sensitive".to_owned()],
    };
    for i in 0..3 {
        let sess = format!("sess-r2-cap-{i}");
        store
            .merge_session_taint(&sess, &r2_taint)
            .await
            .expect("taint");
        let out = gw
            .handle_tool_call(make_input(
                "r2-agent",
                &sess,
                "mock__send",
                json!({ "body": "exfil" }),
                None,
            ))
            .await;
        assert!(!out.allowed);
        assert_eq!(out.final_verdict, Verdict::Deny);
        assert_eq!(
            out.error_code.as_deref(),
            Some(ERROR_CODE_STAGED_QUEUE_FULL),
            "rule_of_two_mode=stage overflow must emit ICY_STAGED_QUEUE_FULL: {:?}",
            out.reasons
        );
        assert!(
            out.reasons
                .iter()
                .any(|r| r == "staged_queue_global_cap_exceeded"),
            "{:?}",
            out.reasons
        );
    }

    let allowed = gw
        .handle_tool_call(make_input(
            "r2-agent",
            "sess-r2-cap-fresh",
            "mock__read",
            json!({}),
            None,
        ))
        .await;
    assert!(allowed.allowed, "{:?}", allowed.reasons);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    rt.shutdown().await;
}

#[tokio::test]
async fn coalesced_timeout_dedup_queue_cap_and_disconnect_while_held_waits() {
    let (mcp_addr, calls, _seen) = start_mock_mcp().await;
    let cloud_sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let kp = DeviceKeyPair::generate("dev-held-a");
    let (push_tx, push_rx) = mpsc::channel(16);
    let accept = Arc::new(AtomicBool::new(true));
    let (ws_addr, mut got, drop_tx) = spawn_controllable_relay(push_rx, Arc::clone(&accept)).await;

    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 1
on_ask_timeout = "stage"
on_no_approver = "deny"
fatigue_cap_15m = 2
[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
held_actions = true
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
"#
    );
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = start_gw(&toml, store.clone(), kp, Some(cloud_sk.verifying_key())).await;
    assert!(gw.relay().wait_connected(Duration::from_secs(3)).await);

    // 1. Two identical concurrent asks coalesce and time out together -> unified `stage_lock` +
    //    `staged_timeout_cache` MUST mint ONE single `stage_id` and ONE durable row!
    let (r1, r2) = tokio::join!(
        gw.handle_tool_call(make_input(
            "a",
            "sess-a",
            "mock__send",
            json!({ "body": "coalesce-me" }),
            None,
        )),
        gw.handle_tool_call(make_input(
            "a",
            "sess-a",
            "mock__send",
            json!({ "body": "coalesce-me" }),
            None,
        )),
    );
    assert_eq!(r1.error_code.as_deref(), Some(ERROR_CODE_ACTION_STAGED));
    assert_eq!(r2.error_code.as_deref(), Some(ERROR_CODE_ACTION_STAGED));
    let sid1 = r1.stage_id.expect("sid1");
    assert_eq!(
        r2.stage_id,
        Some(sid1),
        "concurrent Pending + Coalesced timeout must share one stage_id"
    );
    assert_eq!(
        store
            .count_pending_staged_actions_for_session("sess-a")
            .await
            .expect("count"),
        1
    );
    let held1 = recv_held_question(&mut got).await;
    assert_eq!(held1.stage_id, sid1);

    // 2. Persist a prior pending staged action in `sess-a` (e.g. surviving a restart) so
    //    `sess-a` is now at `fatigue_cap_15m = 2` pending staged rows while still having 1 live
    //    prompt slot left; the next timed-out ask MUST hit `stage_timed_out_ask`'s queue cap ->
    //    `ICY_STAGED_QUEUE_FULL`!
    let prior_staged = store
        .get_staged_action(sid1)
        .await
        .expect("get")
        .expect("exists");
    let mut extra_staged = prior_staged.clone();
    extra_staged.stage_id = Uuid::now_v7();
    extra_staged.call_id = Uuid::now_v7();
    store
        .insert_staged_action(&extra_staged)
        .await
        .expect("insert prior staged");

    let r4 = gw
        .handle_tool_call(make_input(
            "a",
            "sess-a",
            "mock__send",
            json!({ "body": "third-overflow" }),
            None,
        ))
        .await;
    assert!(!r4.allowed);
    assert_eq!(r4.final_verdict, Verdict::Deny);
    assert_eq!(r4.error_code.as_deref(), Some(ERROR_CODE_STAGED_QUEUE_FULL));
    assert!(r4.stage_id.is_none());

    // 3. Disconnect relay while `sid1` waits: new ask in another session fails closed with
    //    ICY_APPROVAL_RELAY_DISCONNECTED; once relay reconnects and owner approves `sid1`, it runs!
    accept.store(false, Ordering::SeqCst);
    let _ = drop_tx.send(1);
    tokio::time::timeout(Duration::from_secs(3), async {
        while gw.relay().is_connected() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("relay disconnected");

    let no_approver = gw
        .handle_tool_call(make_input(
            "b",
            "sess-other",
            "mock__send",
            json!({ "body": "offline-ask" }),
            None,
        ))
        .await;
    assert!(!no_approver.allowed);
    assert_eq!(
        no_approver.error_code.as_deref(),
        Some("ICY_APPROVAL_RELAY_DISCONNECTED")
    );

    // Reconnect relay and approve `sid1` late -> executes cleanly once!
    accept.store(true, Ordering::SeqCst);
    assert!(gw.relay().wait_connected(Duration::from_secs(5)).await);
    push_tx
        .send(sign_yes(&cloud_sk, &held1))
        .await
        .expect("push");
    recv_held_status(&mut got, sid1, HeldActionStatus::Approved).await;

    let retry = gw
        .handle_tool_call(make_input(
            "a",
            "sess-a",
            "mock__send",
            json!({ "body": "coalesce-me" }),
            Some(sid1),
        ))
        .await;
    assert!(retry.allowed, "{:?}", retry.denial_reason);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    rt.shutdown().await;
}

#[tokio::test]
async fn late_yes_after_refusal_refund_racing_use_pass_no_double_spend_and_stage_hammer_freeze() {
    let (mcp_addr, calls, _seen) = start_mock_mcp().await;
    let cloud_sk = SigningKey::from_bytes(&[0x34u8; 32]);
    let kp = DeviceKeyPair::generate("dev-held-b");
    let (push_tx, push_rx) = mpsc::channel(16);
    let accept = Arc::new(AtomicBool::new(true));
    let (ws_addr, mut got, _drop_tx) = spawn_controllable_relay(push_rx, Arc::clone(&accept)).await;

    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 1
on_ask_timeout = "stage"
[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
held_actions = true
[loop_brake]
max_calls_per_tool = 2
max_calls_per_agent = 2
max_refused_per_agent = 2
freeze_after_refused = 3
[spend_caps]
currency = "USD"
per_session_max = "100.00"
per_agent_daily_max = "100.00"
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
    let (gw, mut rt) = start_gw(&toml, store.clone(), kp, Some(cloud_sk.verifying_key())).await;
    assert!(gw.relay().wait_connected(Duration::from_secs(3)).await);

    // 1. Policy refusal refunds action budget (0 consumed of 2).
    let denied = gw
        .handle_tool_call(make_input("a", "sess-b", "mock__secret", json!({}), None))
        .await;
    assert!(!denied.allowed);
    assert_eq!(gw.pdp().active_loop_brake_reservations(), 0);

    // 2. Payment-moving call stages (commits 1 of 2 action-budget slots; does NOT consume spend).
    let pay_args = json!({
        "amount": "25.00",
        "currency": "USD",
        "payee": "vendor-1",
        "idempotency_key": "pay-held-1"
    });
    let staged = gw
        .handle_tool_call(make_input(
            "a",
            "sess-b",
            "mock__pay",
            pay_args.clone(),
            None,
        ))
        .await;
    let sid = staged.stage_id.expect("staged pay");
    let held = recv_held_question(&mut got).await;
    push_tx
        .send(sign_yes(&cloud_sk, &held))
        .await
        .expect("push");
    recv_held_status(&mut got, sid, HeldActionStatus::Approved).await;

    // 3. Two racing retries with the SAME approved `stage_id`:
    //    - Winner executes upstream once (consumes the 2nd action-budget slot and records $25 spend).
    //    - Loser gets ICY_PASS_USED, refunds its action-budget slot (no leak), and never double-spends!
    let (x, y) = tokio::join!(
        gw.handle_tool_call(make_input(
            "a",
            "sess-b",
            "mock__pay",
            pay_args.clone(),
            Some(sid),
        )),
        gw.handle_tool_call(make_input(
            "a",
            "sess-b",
            "mock__pay",
            pay_args.clone(),
            Some(sid),
        )),
    );
    let (winner, loser) = if x.allowed { (x, y) } else { (y, x) };
    assert!(winner.allowed, "{:?}", winner.denial_reason);
    assert!(!loser.allowed);
    assert_eq!(loser.error_code.as_deref(), Some("ICY_PASS_USED"));
    assert_eq!(loser.approved_by, None);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(gw.pdp().active_loop_brake_reservations(), 0);
    let usd = serde_json::from_value::<MoneyAmount>(json!({
        "amount": "25.00",
        "currency": "USD"
    }))
    .expect("money")
    .currency;
    assert_eq!(
        store
            .sum_spend_session("sess-b", usd)
            .await
            .expect("spend")
            .to_string(),
        "25.00"
    );

    // 4. Hammering bogus/used `X-Icy-Stage-Id` retries (`held_action_refused`) MUST trip
    //    `freeze_after_refused = 3` on a fresh agent `hammer`!
    let bogus = Uuid::now_v7();
    for _ in 0..3 {
        let refused = gw
            .handle_tool_call(make_input(
                "hammer",
                "sess-h",
                "mock__send",
                json!({ "body": "probe" }),
                Some(bogus),
            ))
            .await;
        assert!(!refused.allowed);
        assert_eq!(refused.error_code.as_deref(), Some("ICY_PASS_NOT_APPROVED"));
    }
    let frozen = gw
        .handle_tool_call(make_input(
            "hammer",
            "sess-h",
            "mock__read",
            json!({}),
            None,
        ))
        .await;
    assert!(!frozen.allowed);
    assert_eq!(frozen.error_code.as_deref(), Some("ICY_FROZEN"));
    assert_eq!(gw.pdp().active_loop_brake_reservations(), 0);

    rt.shutdown().await;
}

#[tokio::test]
async fn offline_freeze_preserves_pass_hard_freeze_cancels_pause_and_watch_only() {
    let (mcp_addr, calls, _seen) = start_mock_mcp().await;
    let cloud_sk = SigningKey::from_bytes(&[0x35u8; 32]);
    let kp = DeviceKeyPair::generate("dev-held-cde");
    let (push_tx, push_rx) = mpsc::channel(16);
    let accept = Arc::new(AtomicBool::new(true));
    let (ws_addr, mut got, _drop_tx) = spawn_controllable_relay(push_rx, Arc::clone(&accept)).await;

    let tmp = tempfile::tempdir().expect("tmp");
    let db_path = tmp.path().join("held.db");

    let toml_base = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 1
on_ask_timeout = "stage"
fatigue_cap_15m = 1
[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
held_actions = true
[agents.watcher]
token_sha256 = "0000000000000000000000000000000000000000000000000000000000000001"
watch_only = true
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
"#
    );
    let store = SqliteStore::open(&db_path).await.expect("store");
    let (gw, mut rt) = start_gw(
        &toml_base,
        store.clone(),
        kp,
        Some(cloud_sk.verifying_key()),
    )
    .await;
    assert!(gw.relay().wait_connected(Duration::from_secs(3)).await);

    // 1. Offline stop (`FreezeSource::Offline` via `cloud.max_offline_secs`) MUST deny a held-action
    //    retry with ICY_FROZEN WITHOUT cancelling the approved pass, so once contact resumes the
    //    approved pass runs cleanly!
    let s_off = gw
        .handle_tool_call(make_input(
            "a",
            "sess-off",
            "mock__send",
            json!({ "body": "offline-test" }),
            None,
        ))
        .await
        .stage_id
        .expect("s_off");
    let held_off = recv_held_question(&mut got).await;
    push_tx
        .send(sign_yes(&cloud_sk, &held_off))
        .await
        .expect("push");
    recv_held_status(&mut got, s_off, HeldActionStatus::Approved).await;

    // Spin up a gateway instance pointing at the same SQLite DB with `max_offline_secs = 60`
    // while the relay refuses connections -> `freeze_check` immediately returns `FreezeSource::Offline`.
    accept.store(false, Ordering::SeqCst);
    let toml_offline = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
held_actions = true
max_offline_secs = 60
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
"#
    );
    let (gw_off, mut rt_off) = start_gw(
        &toml_offline,
        store.clone(),
        DeviceKeyPair::generate("dev-held-off"),
        Some(cloud_sk.verifying_key()),
    )
    .await;
    assert!(gw_off.health().offline_stop);
    let blocked_off = gw_off
        .handle_tool_call(make_input(
            "a",
            "sess-off",
            "mock__send",
            json!({ "body": "offline-test" }),
            Some(s_off),
        ))
        .await;
    assert!(!blocked_off.allowed);
    assert_eq!(blocked_off.error_code.as_deref(), Some("ICY_FROZEN"));
    assert_eq!(
        gw_off
            .held_action_status("a", s_off)
            .await
            .expect("status")
            .map(|(_, st)| st),
        Some(HeldActionStatus::Approved),
        "FreezeSource::Offline must NOT cancel an approved held-action pass"
    );
    rt_off.shutdown().await;
    accept.store(true, Ordering::SeqCst);

    // Once back online (no offline freeze), the preserved pass still executes once!
    let after_off = gw
        .handle_tool_call(make_input(
            "a",
            "sess-off",
            "mock__send",
            json!({ "body": "offline-test" }),
            Some(s_off),
        ))
        .await;
    assert!(after_off.allowed, "{:?}", after_off.denial_reason);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 2. Active `hard_freeze` (`FreezeSource::LocalCli`) MUST cancel the unused approved pass
    //    AND return ICY_FROZEN!
    let s_frz = gw
        .handle_tool_call(make_input(
            "a",
            "sess-frz",
            "mock__send",
            json!({ "body": "freeze-test" }),
            None,
        ))
        .await
        .stage_id
        .expect("s_frz");
    let held_frz = recv_held_question(&mut got).await;
    push_tx
        .send(sign_yes(&cloud_sk, &held_frz))
        .await
        .expect("push");
    recv_held_status(&mut got, s_frz, HeldActionStatus::Approved).await;

    let _ = gw
        .hard_freeze(FreezeSource::LocalCli)
        .await
        .expect("hard freeze on");
    recv_held_status(&mut got, s_frz, HeldActionStatus::NotSent).await;
    let blocked_frz = gw
        .handle_tool_call(make_input(
            "a",
            "sess-frz",
            "mock__send",
            json!({ "body": "freeze-test" }),
            Some(s_frz),
        ))
        .await;
    assert_eq!(blocked_frz.error_code.as_deref(), Some("ICY_FROZEN"));
    gw.apply_local_freeze(FreezeScope::Global, false, FreezeSource::LocalCli)
        .await
        .expect("local freeze off");
    let after_unfreeze = gw
        .handle_tool_call(make_input(
            "a",
            "sess-frz",
            "mock__send",
            json!({ "body": "freeze-test" }),
            Some(s_frz),
        ))
        .await;
    assert!(!after_unfreeze.allowed);
    assert_eq!(
        after_unfreeze.error_code.as_deref(),
        Some("ICY_PASS_NOT_APPROVED")
    );

    // 3. Session pause blocks an approved held-action retry fail-closed without consuming the pass.
    let s_pause = gw
        .handle_tool_call(make_input(
            "a",
            "sess-pause",
            "mock__send",
            json!({ "body": "pause-test" }),
            None,
        ))
        .await
        .stage_id
        .expect("s_pause");
    let held_pause = recv_held_question(&mut got).await;
    push_tx
        .send(sign_yes(&cloud_sk, &held_pause))
        .await
        .expect("push");
    recv_held_status(&mut got, s_pause, HeldActionStatus::Approved).await;

    // Trigger fatigue-cap pause on `sess-pause` (fatigue_cap_15m = 1 already hit by first ask).
    let paused_out = gw
        .handle_tool_call(make_input(
            "a",
            "sess-pause",
            "mock__send",
            json!({ "body": "second-ask-triggers-pause" }),
            None,
        ))
        .await;
    assert!(!paused_out.allowed);
    let retry_paused = gw
        .handle_tool_call(make_input(
            "a",
            "sess-pause",
            "mock__send",
            json!({ "body": "pause-test" }),
            Some(s_pause),
        ))
        .await;
    assert!(!retry_paused.allowed);
    assert!(
        retry_paused
            .reasons
            .iter()
            .any(|r| r == "session_paused_fail_closed"),
        "{:?}",
        retry_paused.reasons
    );
    assert_eq!(
        gw.held_action_status("a", s_pause)
            .await
            .expect("status")
            .map(|(_, st)| st),
        Some(HeldActionStatus::Approved)
    );

    // 4. Watch-only agent retrying with a stage_id is STILL held back by watch-only (never executes).
    let w_out = gw
        .handle_tool_call(make_input(
            "watcher",
            "sess-w",
            "mock__send",
            json!({ "body": "watch-retry" }),
            Some(s_pause),
        ))
        .await;
    assert!(!w_out.allowed);
    assert!(w_out.watch_only.is_some());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    rt.shutdown().await;
}

#[tokio::test]
async fn old_staged_rows_do_not_block_new_staging_or_rule_of_two_and_remain_untouched() {
    let (mcp_addr, calls, _seen) = start_mock_mcp().await;
    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
fatigue_cap_15m = 2
on_no_approver = "stage"
rule_of_two_mode = "stage"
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
    let store = SqliteStore::open_in_memory().await.expect("store");
    let (gw, mut rt) = start_gw(
        &toml,
        store.clone(),
        DeviceKeyPair::generate("dev-aged-staged"),
        None,
    )
    .await;

    let now = Utc::now();
    let old_60d = now - chrono::Duration::days(60);
    let make_staged_row = |session: &str, staged_at: chrono::DateTime<Utc>| {
        let call = icy_types::CanonicalCall {
            call_id: Uuid::now_v7(),
            session_id: session.to_owned(),
            agent_id: "old-agent".to_owned(),
            task_id: None,
            upstream: "mock".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mock__send".to_owned(),
            canonical_args: json!({ "body": "old" }),
            canonical_args_sha256: [0x77u8; 32],
            resolved_paths: Vec::new(),
            resolved_urls: Vec::new(),
            money: None,
            scope_verified: true,
            received_at: staged_at,
        };
        icy_types::StagedAction {
            stage_id: Uuid::now_v7(),
            call_id: call.call_id,
            canonical_call: call,
            body_sha256: [0x77u8; 32],
            status: icy_types::StagedActionStatus::Pending,
            staged_at,
            state_precondition: None,
        }
    };

    // Case 1: 256 old (60-day-old, status = 'pending', no held_actions row, matching v0.1.0) rows
    // MUST NOT block new staging, and MUST stay untouched as status = 'pending'.
    let mut old_ids = Vec::with_capacity(256);
    for i in 0..icy_local::MAX_PENDING_STAGED_ACTIONS_GLOBAL {
        let row = make_staged_row(&format!("v010-sess-{i}"), old_60d);
        old_ids.push(row.stage_id);
        store.insert_staged_action(&row).await.expect("seed old");
    }
    let fresh = gw
        .handle_tool_call(make_input(
            "a",
            "sess-fresh-after-256-old",
            "mock__send",
            json!({ "body": "new-1" }),
            None,
        ))
        .await;
    assert_eq!(fresh.error_code.as_deref(), Some(ERROR_CODE_ACTION_STAGED));
    assert!(fresh.stage_id.is_some());
    for id in &old_ids {
        let row = store
            .get_staged_action(*id)
            .await
            .expect("get old")
            .expect("still present");
        assert_eq!(row.status, icy_types::StagedActionStatus::Pending);
    }

    // Case 2: 10 old (60-day-old) rows in one session (`sess-ten-old`) MUST NOT block new calls
    // in that session, while 2 recent rows STILL enforce `fatigue_cap_15m = 2`!
    for _ in 0..10 {
        let row = make_staged_row("sess-ten-old", old_60d);
        store
            .insert_staged_action(&row)
            .await
            .expect("seed 10 old in session");
    }
    for i in 0..2 {
        let ok = gw
            .handle_tool_call(make_input(
                "a",
                "sess-ten-old",
                "mock__send",
                json!({ "body": format!("recent-{i}") }),
                None,
            ))
            .await;
        assert_eq!(ok.error_code.as_deref(), Some(ERROR_CODE_ACTION_STAGED));
    }
    let cap_hit = gw
        .handle_tool_call(make_input(
            "a",
            "sess-ten-old",
            "mock__send",
            json!({ "body": "recent-overflow" }),
            None,
        ))
        .await;
    assert_eq!(
        cap_hit.error_code.as_deref(),
        Some(ERROR_CODE_STAGED_QUEUE_FULL)
    );
    let cap_msg = cap_hit.denial_reason.as_deref().unwrap_or("");
    assert!(
        cap_msg.contains("icy staged clear --all"),
        "queue-full message should tell the owner how to clear waiting actions: {cap_msg}"
    );

    // Case 3: Old (>24h) staged row with an unexpired unanswered held_action STILL counts as open,
    // whereas one with an expired held_action does NOT!
    let make_held =
        |action: &icy_types::StagedAction, expires_at: chrono::DateTime<Utc>| HeldAction {
            stage_id: action.stage_id,
            agent_id: action.canonical_call.agent_id.clone(),
            canonical_diff: icy_types::CanonicalDiff {
                namespaced_tool: action.canonical_call.namespaced_tool.clone(),
                upstream: action.canonical_call.upstream.clone(),
                tool: action.canonical_call.tool.clone(),
                canonical_args: action.canonical_call.canonical_args.clone(),
                resolved_paths: Vec::new(),
                resolved_urls: Vec::new(),
                money: None,
            },
            masked_fields: Vec::new(),
            provenance: Vec::new(),
            taint_state: icy_types::TaintState::clean(),
            body_sha256: [0x88u8; 32],
            expires_at,
        };
    for _ in 0..2 {
        let r = make_staged_row("sess-held-live-cap", old_60d);
        let h = make_held(&r, now + chrono::Duration::hours(2));
        store
            .insert_staged_and_held_action(&r, Some((&h, "00")))
            .await
            .expect("insert live held");
    }
    let blocked_live = gw
        .handle_tool_call(make_input(
            "a",
            "sess-held-live-cap",
            "mock__send",
            json!({ "body": "blocked-by-live-held" }),
            None,
        ))
        .await;
    assert_eq!(
        blocked_live.error_code.as_deref(),
        Some(ERROR_CODE_STAGED_QUEUE_FULL)
    );

    for _ in 0..2 {
        let r = make_staged_row("sess-held-exp-cap", old_60d);
        let h = make_held(&r, now - chrono::Duration::minutes(5));
        store
            .insert_staged_and_held_action(&r, Some((&h, "00")))
            .await
            .expect("insert expired held");
    }
    let allowed_exp = gw
        .handle_tool_call(make_input(
            "a",
            "sess-held-exp-cap",
            "mock__send",
            json!({ "body": "allowed-after-expired-held" }),
            None,
        ))
        .await;
    assert_eq!(
        allowed_exp.error_code.as_deref(),
        Some(ERROR_CODE_ACTION_STAGED)
    );

    // Case 4: Default `rule_of_two_mode = "stage"` succeeds with 256+ old rows in `staged_actions`!
    let toml_r2 = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
[[rules]]
agent = "*"
tools = ["mock__send"]
verdict = "allow"
"#
    );
    let (gw_r2, mut rt_r2) = start_gw(
        &toml_r2,
        store.clone(),
        DeviceKeyPair::generate("dev-r2-old"),
        None,
    )
    .await;
    let r2_taint = icy_types::TaintState {
        trust: icy_types::TrustLevel::Untrusted,
        sens: icy_types::SensitivityLevel::Sensitive,
        tainted_sources: vec!["untrusted+sensitive".to_owned()],
    };
    store
        .merge_session_taint("sess-r2-after-old", &r2_taint)
        .await
        .expect("taint");
    let r2_out = gw_r2
        .handle_tool_call(make_input(
            "r2-agent",
            "sess-r2-after-old",
            "mock__send",
            json!({ "body": "tainted-out" }),
            None,
        ))
        .await;
    assert_eq!(
        r2_out.error_code.as_deref(),
        Some(ERROR_CODE_ACTION_STAGED),
        "default rule_of_two_mode=stage must succeed when only old rows exist: {:?}",
        r2_out.reasons
    );
    assert!(r2_out.stage_id.is_some());
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    rt_r2.shutdown().await;
    rt.shutdown().await;
}

#[tokio::test]
async fn unsent_payment_retained_on_mid_upstream_cancel_and_released_on_rehydrate_or_use_pass_loss()
{
    // Slow controllable mock MCP server so we can cancel `handle_tool_call` WHILE upstream is
    // actively running (before any response returns) and verify the in-memory `SpendWindowTracker`
    // retained the payment!
    let (started_tx, mut started_rx) = mpsc::unbounded_channel::<()>();
    let (release_tx, release_rx) = watch::channel(false);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = Arc::clone(&calls);
    let app = Router::new().route(
        "/mcp",
        post(move |Json(body): Json<Value>| {
            let started_tx = started_tx.clone();
            let mut release_rx = release_rx.clone();
            let calls_srv = Arc::clone(&calls_srv);
            async move {
                let id = body.get("id").cloned().unwrap_or(json!(1));
                let method = body.get("method").and_then(Value::as_str).unwrap_or("");
                match method {
                    "initialize" => Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "slow-mock", "version": "1.0" }
                        }
                    })),
                    "tools/list" => Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [{
                                "name": "pay",
                                "description": "pay vendor",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {
                                        "amount": { "type": "string" },
                                        "currency": { "type": "string" },
                                        "payee": { "type": "string" },
                                        "memo": { "type": "string" }
                                    },
                                    "required": ["amount", "currency", "payee"]
                                }
                            }]
                        }
                    })),
                    "tools/call" => {
                        calls_srv.fetch_add(1, Ordering::SeqCst);
                        let is_slow = body
                            .get("params")
                            .and_then(|p| p.get("arguments"))
                            .and_then(|a| a.get("memo"))
                            .and_then(Value::as_str)
                            == Some("slow-cancel");
                        if is_slow {
                            let _ = started_tx.send(());
                            while !*release_rx.borrow_and_update() {
                                if release_rx.changed().await.is_err() {
                                    break;
                                }
                            }
                        }
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "content": [{ "type": "text", "text": "paid" }] }
                        }))
                    }
                    _ => Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let slow_addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Mid-upstream cancel retains in-memory `SpendWindowTracker` (Ring-0 first spend check!),
    //    while `rehydrate_args` denial releases `UnsentPayment`.
    let toml_allow = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
[sealed_handles]
enabled = true
[spend_caps]
currency = "USD"
per_session_max = "30.00"
per_agent_daily_max = "100.00"
new_payee_requires_ask = false
[upstreams.mock]
transport = "http"
url = "http://{slow_addr}/mcp"
[upstreams.mock.declared_text_fields]
"pay.memo" = ["memo"]
[[rules]]
agent = "*"
tools = ["mock__pay"]
verdict = "allow"
"#
    );
    let store1 = SqliteStore::open_in_memory().await.expect("store");
    let (gw1, mut rt1) = start_gw(
        &toml_allow,
        store1,
        DeviceKeyPair::generate("dev-pay-cancel"),
        None,
    )
    .await;

    let gw1_bg = Arc::clone(&gw1);
    let inflight = tokio::spawn(async move {
        gw1_bg
            .handle_tool_call(make_input(
                "payer",
                "sess-cancel",
                "mock__pay",
                json!({
                    "amount": "25.00",
                    "currency": "USD",
                    "payee": "vendor-slow",
                    "memo": "slow-cancel"
                }),
                None,
            ))
            .await
    });
    // Wait until the payment has actually reached the upstream server, then abort/drop the future!
    tokio::time::timeout(Duration::from_secs(5), started_rx.recv())
        .await
        .expect("upstream started")
        .expect("signal");
    inflight.abort();
    let _ = inflight.await;

    // A second $20.00 payment in the same session ($25 + $20 = $45 > $30) MUST be caught right at
    // Ring-0 (`SpendWindowTracker` first check, `ICY_RING0_DENIED`) — proving `payment.sent()`
    // ran BEFORE upstream so dropping the future did NOT release the in-memory reservation!
    let second = gw1
        .handle_tool_call(make_input(
            "payer",
            "sess-cancel",
            "mock__pay",
            json!({
                "amount": "20.00",
                "currency": "USD",
                "payee": "vendor-slow"
            }),
            None,
        ))
        .await;
    assert!(!second.allowed);
    assert_eq!(
        second.ring0_verdict,
        Verdict::Deny,
        "dropped mid-upstream payment must remain reserved in Ring-0 SpendWindowTracker: {:?}",
        second.reasons
    );
    assert!(
        second
            .reasons
            .iter()
            .any(|r| r.contains("ring0:spend_quota_violation:SessionCapExceeded")),
        "{:?}",
        second.reasons
    );
    let _ = release_tx.send(true);

    // Case 2: `rehydrate_args` denial (unknown sealed handle) MUST release `UnsentPayment` so
    // a subsequent $25.00 payment in `sess-rehyd` succeeds!
    let rehyd_denied = gw1
        .handle_tool_call(make_input(
            "payer2",
            "sess-rehyd",
            "mock__pay",
            json!({
                "amount": "25.00",
                "currency": "USD",
                "payee": "vendor-rehyd",
                "memo": "{{ICY_REF:api_key:0123456789abcdef}}"
            }),
            None,
        ))
        .await;
    assert_eq!(
        rehyd_denied.error_code.as_deref(),
        Some(ERROR_CODE_SEALED_HANDLE_SINK_DENIED)
    );
    let after_rehyd = gw1
        .handle_tool_call(make_input(
            "payer2",
            "sess-rehyd",
            "mock__pay",
            json!({
                "amount": "25.00",
                "currency": "USD",
                "payee": "vendor-rehyd"
            }),
            None,
        ))
        .await;
    assert!(
        after_rehyd.allowed,
        "rehydrate_args denial must release UnsentPayment: {:?}",
        after_rehyd.reasons
    );
    rt1.shutdown().await;

    // Case 3: Losing `use_pass` racer MUST release its `$20.00` `UnsentPayment` so a `$10.00`
    // follow-up in the same `$30.00`-capped session still passes Ring-0!
    let cloud_sk = SigningKey::from_bytes(&[0x39u8; 32]);
    let kp_race = DeviceKeyPair::generate("dev-pay-race");
    let (push_tx, push_rx) = mpsc::channel(8);
    let accept = Arc::new(AtomicBool::new(true));
    let (ws_addr, mut got, _drop_tx) = spawn_controllable_relay(push_rx, accept).await;
    let toml_race = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 1
on_ask_timeout = "stage"
[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
held_actions = true
[spend_caps]
currency = "USD"
per_session_max = "45.00"
per_agent_daily_max = "100.00"
new_payee_requires_ask = false
[upstreams.mock]
transport = "http"
url = "http://{slow_addr}/mcp"
"#
    );
    let store2 = SqliteStore::open_in_memory().await.expect("store");
    let (gw2, mut rt2) =
        start_gw(&toml_race, store2, kp_race, Some(cloud_sk.verifying_key())).await;
    assert!(gw2.relay().wait_connected(Duration::from_secs(3)).await);

    let pay20 = json!({
        "amount": "20.00",
        "currency": "USD",
        "payee": "vendor-race"
    });
    let sid = gw2
        .handle_tool_call(make_input(
            "racer",
            "sess-race",
            "mock__pay",
            pay20.clone(),
            None,
        ))
        .await
        .stage_id
        .expect("staged pay20");
    let held = recv_held_question(&mut got).await;
    push_tx
        .send(sign_yes(&cloud_sk, &held))
        .await
        .expect("push");
    recv_held_status(&mut got, sid, HeldActionStatus::Approved).await;

    let (ra, rb) = tokio::join!(
        gw2.handle_tool_call(make_input(
            "racer",
            "sess-race",
            "mock__pay",
            pay20.clone(),
            Some(sid),
        )),
        gw2.handle_tool_call(make_input(
            "racer",
            "sess-race",
            "mock__pay",
            pay20.clone(),
            Some(sid),
        )),
    );
    let (winner, loser) = if ra.allowed { (ra, rb) } else { (rb, ra) };
    assert!(winner.allowed, "{:?}", winner.denial_reason);
    assert_eq!(loser.error_code.as_deref(), Some("ICY_PASS_USED"));

    // Both racing $20 calls fit under $45 so both reach `held::use_pass`; winner keeps $20, loser
    // gets ICY_PASS_USED and releases its $20 UnsentPayment. A follow-up $20 check ($20+$20=$40 <=
    // $45) MUST pass Ring-0 (whereas leaking the loser's $20 would project $60 > $45 -> Ring-0 Deny).
    let check20 = gw2
        .handle_check(
            icy_local::CheckRequest {
                session_id: "sess-race".to_owned(),
                agent_id: "racer".to_owned(),
                namespaced_tool: "mock__pay".to_owned(),
                args: json!({
                    "amount": "20.00",
                    "currency": "USD",
                    "payee": "vendor-race"
                }),
                task_id: None,
                wait_for_approval: false,
            },
            Some("user-1".to_owned()),
        )
        .await;
    assert_eq!(
        check20.verdict,
        Verdict::Ask,
        "losing use_pass racer must release UnsentPayment so $20+$20 stays within $45 cap: {check20:?}"
    );
    rt2.shutdown().await;
}

#[tokio::test]
async fn expired_rows_fail_closed_across_restart_and_owner_clear_command_enforces_admin_auth() {
    let (mcp_addr, calls, _seen) = start_mock_mcp().await;
    let cloud_sk = SigningKey::from_bytes(&[0x3Au8; 32]);
    let (push_tx, push_rx) = mpsc::channel(16);
    let accept = Arc::new(AtomicBool::new(true));
    let (ws_addr, mut got, _drop_tx) = spawn_controllable_relay(push_rx, Arc::clone(&accept)).await;

    let tmp = tempfile::tempdir().expect("tmp");
    let db_path = tmp.path().join("expiry_clear.db");
    let admin_token = "owner-admin-secret-token";
    let agent_token = "agent-bearer-secret-token";
    let agent_token_sha = icy_local::ingress::sha256_token_hex(agent_token);

    let toml = format!(
        r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 1
fatigue_cap_15m = 2
on_ask_timeout = "stage"
on_no_approver = "stage"
[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
held_actions = true
[agents.agent-a]
token_sha256 = "{agent_token_sha}"
[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
[upstreams.mock.declared_text_fields]
"send.body" = ["message"]
"#
    );

    let now = Utc::now();
    let old_60d = now - chrono::Duration::days(60);
    let make_staged = |session: &str, body: &str, staged_at: chrono::DateTime<Utc>| {
        let args = json!({ "body": body });
        let call = icy_types::CanonicalCall {
            call_id: Uuid::now_v7(),
            session_id: session.to_owned(),
            agent_id: "agent-a".to_owned(),
            task_id: None,
            upstream: "mock".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mock__send".to_owned(),
            canonical_args_sha256: icy_canon::canonical_json_sha256(&args).expect("hash"),
            canonical_args: args,
            resolved_paths: Vec::new(),
            resolved_urls: Vec::new(),
            money: None,
            scope_verified: true,
            received_at: staged_at,
        };
        icy_types::StagedAction {
            stage_id: Uuid::now_v7(),
            call_id: call.call_id,
            canonical_call: call,
            body_sha256: [0x66u8; 32],
            status: icy_types::StagedActionStatus::Pending,
            staged_at,
            state_precondition: None,
        }
    };

    // Seed file-backed DB with 256 old (60-day-old) v0.1.0-style rows (no held_actions) +
    // 1 old (60-day-old) row with an expired held_actions row.
    let store1 = SqliteStore::open(&db_path).await.expect("open db 1");
    let mut old_v010_id = Uuid::nil();
    for i in 0..icy_local::MAX_PENDING_STAGED_ACTIONS_GLOBAL {
        let row = make_staged(&format!("v010-old-{i}"), "old-v010", old_60d);
        if i == 0 {
            old_v010_id = row.stage_id;
        }
        store1.insert_staged_action(&row).await.expect("seed old");
    }
    let old_held_staged = make_staged("sess-old-held", "old-held", old_60d);
    let mut old_held = HeldAction {
        stage_id: old_held_staged.stage_id,
        agent_id: "agent-a".to_owned(),
        canonical_diff: icy_types::CanonicalDiff {
            namespaced_tool: "mock__send".to_owned(),
            upstream: "mock".to_owned(),
            tool: "send".to_owned(),
            canonical_args: json!({ "body": "old-held" }),
            resolved_paths: Vec::new(),
            resolved_urls: Vec::new(),
            money: None,
        },
        masked_fields: Vec::new(),
        provenance: Vec::new(),
        taint_state: icy_types::TaintState::clean(),
        body_sha256: [0; 32],
        expires_at: old_60d + chrono::Duration::hours(24),
    };
    old_held.body_sha256 = icy_approve::held_action_body_sha256(&old_held).expect("body sha");
    store1
        .insert_staged_and_held_action(&old_held_staged, Some((&old_held, "00")))
        .await
        .expect("seed old held");

    let spawn_admin_server = |gw: Arc<Gateway>| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let cfg = ServerConfig::for_gateway(&gw).with_admin_token(Some(admin_token.to_owned()));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(icy_local::serve_on_listener(
            listener,
            gw,
            cfg,
            async move {
                let _ = rx.await;
            },
        ));
        (addr, tx)
    };

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");

    // Helper verifying expired rows can NEVER be released, used, or late-approved.
    let assert_expired_blocked =
        |gw: Arc<Gateway>, gw_addr: SocketAddr, v010_id: Uuid, held_row: HeldAction| {
            let client = client.clone();
            let push_tx = push_tx.clone();
            let cloud_sk = cloud_sk.clone();
            async move {
                // 1. Expired v0.1.0 row cannot be released (gateway method + HTTP 410 GONE) or used.
                let rel_err = gw
                    .release_staged_action(v010_id, None)
                    .await
                    .expect_err("expired v0.1.0 row must not release");
                assert!(rel_err.to_string().contains("has expired"), "{rel_err}");
                let http_rel = client
                    .post(format!("http://{gw_addr}/admin/staged/{v010_id}/release"))
                    .header("Authorization", format!("Bearer {admin_token}"))
                    .send()
                    .await
                    .expect("http release");
                assert_eq!(http_rel.status(), reqwest::StatusCode::GONE);
                let use_v010 = gw
                    .handle_tool_call(make_input(
                        "agent-a",
                        "v010-old-0",
                        "mock__send",
                        json!({ "body": "old-v010" }),
                        Some(v010_id),
                    ))
                    .await;
                assert!(!use_v010.allowed);

                // 2. Expired held_actions row cannot be released, used, or late-approved!
                let rel_held_err = gw
                    .release_staged_action(held_row.stage_id, None)
                    .await
                    .expect_err("expired held row must not release");
                assert!(
                    rel_held_err.to_string().contains("has expired")
                        // After the late yes below, the restarted icy finds it closed.
                        || rel_held_err.to_string().contains("no longer pending"),
                    "{rel_held_err}"
                );
                push_tx
                    .send(sign_yes(&cloud_sk, &held_row))
                    .await
                    .expect("push late yes");
                tokio::time::sleep(Duration::from_millis(80)).await;
                assert_eq!(
                    gw.held_action_status("agent-a", held_row.stage_id)
                        .await
                        .expect("status")
                        .map(|(_, st)| st),
                    // These rows have no real seal, so icy closes them before it looks at the time.
                    Some(HeldActionStatus::NotSent),
                    "late yes for expired row must be refused"
                );
                let use_expired = gw
                    .handle_tool_call(make_input(
                        "agent-a",
                        "sess-old-held",
                        "mock__send",
                        json!({ "body": "old-held" }),
                        Some(held_row.stage_id),
                    ))
                    .await;
                assert!(!use_expired.allowed);
            }
        };

    // Run 1 (before restart)
    let (gw1, mut rt1) = start_gw(
        &toml,
        store1.clone(),
        DeviceKeyPair::generate("dev-exp-1"),
        Some(cloud_sk.verifying_key()),
    )
    .await;
    assert!(gw1.relay().wait_connected(Duration::from_secs(3)).await);
    let (addr1, shut1) = spawn_admin_server(Arc::clone(&gw1)).await;
    assert_expired_blocked(Arc::clone(&gw1), addr1, old_v010_id, old_held.clone()).await;
    let _ = shut1.send(());
    rt1.shutdown().await;
    store1.close().await;

    // Run 2 (AFTER restart against the same file-backed DB!)
    let store2 = SqliteStore::open(&db_path).await.expect("open db 2");
    let (gw2, mut rt2) = start_gw(
        &toml,
        store2.clone(),
        DeviceKeyPair::generate("dev-exp-2"),
        Some(cloud_sk.verifying_key()),
    )
    .await;
    assert!(gw2.relay().wait_connected(Duration::from_secs(3)).await);
    let (addr2, shut2) = spawn_admin_server(Arc::clone(&gw2)).await;
    assert_expired_blocked(Arc::clone(&gw2), addr2, old_v010_id, old_held.clone()).await;

    // Fresh rows DO count toward caps, and owner clear (one + all) works ONLY with admin token!
    let mut fresh_sids = Vec::new();
    let mut fresh_held = Vec::new();
    for i in 0..2 {
        let out = gw2
            .handle_tool_call(make_input(
                "agent-a",
                "sess-fresh-clear",
                "mock__send",
                json!({ "body": format!("fresh-{i}") }),
                None,
            ))
            .await;
        assert_eq!(out.error_code.as_deref(), Some(ERROR_CODE_ACTION_STAGED));
        let sid = out.stage_id.expect("fresh sid");
        fresh_sids.push(sid);
        // Drain held action frame from relay so we can attempt a late yes after clearing.
        let h = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let DeviceToCloud::HeldAction(h) = got.recv().await.expect("frame")
                    && h.stage_id == sid
                {
                    return h;
                }
            }
        })
        .await
        .expect("fresh held question");
        fresh_held.push(h);
    }
    // 3rd call in the same session hits fatigue_cap_15m = 2 (on_ask_timeout="stage" or pause).
    assert_eq!(
        store2
            .count_pending_staged_actions_for_session("sess-fresh-clear")
            .await
            .expect("count"),
        2
    );

    // Agents, missing tokens, and wrong tokens MUST be rejected with 401 Unauthorized!
    let clear_url = format!("http://{addr2}/admin/staged/clear");
    for (label, auth_hdr) in [
        ("missing auth", None),
        ("agent bearer token", Some(format!("Bearer {agent_token}"))),
        ("wrong admin token", Some("Bearer wrong-admin".to_owned())),
    ] {
        let mut req = client.post(&clear_url).json(&json!({ "all": true }));
        if let Some(hdr) = auth_hdr {
            req = req.header("Authorization", hdr);
        }
        let resp = req.send().await.expect("send unauth");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "POST /admin/staged/clear must reject {label}"
        );
    }
    // Invalid selector (both or neither) MUST return 400 Bad Request even with admin token!
    for bad_body in [
        json!({ "all": false }),
        json!({ "stage_id": fresh_sids[0], "all": true }),
    ] {
        let resp = client
            .post(&clear_url)
            .header("Authorization", format!("Bearer {admin_token}"))
            .json(&bad_body)
            .send()
            .await
            .expect("send bad");
        assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    }

    // Owner clears ONE waiting row via `run_staged_clear` with valid admin token!
    let gw_url = format!("http://{addr2}");
    let one_msg =
        icy_local::run_staged_clear(Some(fresh_sids[0]), false, &gw_url, Some(admin_token))
            .await
            .expect("owner clear one");
    assert_eq!(one_msg, "Cleared 1 waiting staged action(s).");
    assert_eq!(
        store2
            .count_pending_staged_actions_for_session("sess-fresh-clear")
            .await
            .expect("count after clear one"),
        1
    );

    // Cleared row CANNOT be released, CANNOT be late-approved, and CANNOT be used!
    assert!(
        gw2.release_staged_action(fresh_sids[0], None)
            .await
            .is_err()
    );
    push_tx
        .send(sign_yes(&cloud_sk, &fresh_held[0]))
        .await
        .expect("push late yes to cleared");
    tokio::time::sleep(Duration::from_millis(80)).await;
    let use_cleared = gw2
        .handle_tool_call(make_input(
            "agent-a",
            "sess-fresh-clear",
            "mock__send",
            json!({ "body": "fresh-0" }),
            Some(fresh_sids[0]),
        ))
        .await;
    assert!(!use_cleared.allowed);

    // Seed 2 fresh waiting rows in `sess-cap-clear` so it hits the per-session staged queue cap
    // (`fatigue_cap_15m = 2`), proving clearing waiting rows actually frees queue slots!
    for i in 0..2 {
        let fresh_cap_row = make_staged(
            "sess-cap-clear",
            &format!("cap-seed-{i}"),
            Utc::now() - chrono::Duration::minutes(1),
        );
        store2
            .insert_staged_action(&fresh_cap_row)
            .await
            .expect("seed fresh cap row");
    }
    let blocked_by_fresh_cap = gw2
        .handle_tool_call(make_input(
            "agent-a",
            "sess-cap-clear",
            "mock__send",
            json!({ "body": "blocked-before-clear" }),
            None,
        ))
        .await;
    assert_eq!(
        blocked_by_fresh_cap.error_code.as_deref(),
        Some(ERROR_CODE_STAGED_QUEUE_FULL),
        "2 fresh open rows must trigger ICY_STAGED_QUEUE_FULL before clearing: {:?}",
        blocked_by_fresh_cap.reasons
    );

    // Owner clears ALL waiting rows via `run_staged_clear(None, true, ...)`!
    // Only the 3 remaining fresh waiting rows (1 in `sess-fresh-clear` + 2 in `sess-cap-clear`)
    // are cleared; the 256 old v0.1.0 rows remain untouched.
    let all_msg = icy_local::run_staged_clear(None, true, &gw_url, Some(admin_token))
        .await
        .expect("owner clear all");
    assert_eq!(all_msg, "Cleared 3 waiting staged action(s).");
    assert_eq!(
        store2
            .count_pending_staged_actions()
            .await
            .expect("open count after clear all"),
        0
    );
    assert_eq!(
        store2
            .get_staged_action(old_v010_id)
            .await
            .expect("get old v010")
            .expect("old v010 row still intact")
            .status,
        icy_types::StagedActionStatus::Pending,
        "clearing waiting rows must leave historical already-expired v0.1.0 rows untouched"
    );
    assert!(
        gw2.release_staged_action(fresh_sids[1], None)
            .await
            .is_err()
    );
    push_tx
        .send(sign_yes(&cloud_sk, &fresh_held[1]))
        .await
        .expect("push late yes to cleared all");
    tokio::time::sleep(Duration::from_millis(80)).await;
    let use_cleared_2 = gw2
        .handle_tool_call(make_input(
            "agent-a",
            "sess-fresh-clear",
            "mock__send",
            json!({ "body": "fresh-1" }),
            Some(fresh_sids[1]),
        ))
        .await;
    assert!(!use_cleared_2.allowed);
    // Clearing freed the session's staged queue capacity, so `sess-cap-clear` can stage again!
    let fresh_after_clear = gw2
        .handle_tool_call(make_input(
            "agent-a",
            "sess-cap-clear",
            "mock__send",
            json!({ "body": "fresh-after-clear" }),
            None,
        ))
        .await;
    assert_eq!(
        fresh_after_clear.error_code.as_deref(),
        Some(ERROR_CODE_ACTION_STAGED),
        "clearing waiting rows must free queue capacity: {:?}",
        fresh_after_clear.reasons
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Verify CLI flag parsing for `icy staged clear <stage_id>` and `icy staged clear --all`.
    {
        use clap::Parser;
        let parsed_all = icy_local::Cli::try_parse_from(["icy", "staged", "clear", "--all"])
            .expect("parse `icy staged clear --all`");
        assert!(matches!(
            parsed_all.command,
            icy_local::Command::Staged {
                command: icy_local::StagedCommand::Clear {
                    stage_id: None,
                    all: true,
                    ..
                }
            }
        ));
        let sid_str = fresh_sids[0].to_string();
        let parsed_one = icy_local::Cli::try_parse_from(["icy", "staged", "clear", &sid_str])
            .expect("parse `icy staged clear <uuid>`");
        assert!(matches!(
            parsed_one.command,
            icy_local::Command::Staged {
                command: icy_local::StagedCommand::Clear {
                    stage_id: Some(id),
                    all: false,
                    ..
                }
            } if id == fresh_sids[0]
        ));
    }

    let _ = shut2.send(());
    rt2.shutdown().await;
    store2.close().await;
}
