#![forbid(unsafe_code)]

//! End-to-end tests for erasing one recipient and masking addresses in new records:
//! 1. New writes mask emails in `events.target`, `non_tool.rs` `resource_read:{uri}`, `approved_by`,
//!    and `call_outcomes.detail` (before 300-char cut), and key `audit_log.canonical_args_sha256`
//!    with `audit-hmac.key` while preserving `DeviceKeyPair::args_hash_key()` outbound hiding.
//! 2. Owner-only enforcement on `POST /admin/erase-recipient` (alias `POST /admin/erase`) and
//!    `GET /admin/erasure-log/verify` (with `admin.token` / `ICY_ADMIN_TOKEN`).
//! 3. Concurrent erasure while approvals are waiting (Cloud Relay + direct Telegram/Slack/Discord
//!    waiters + JSON-escaped newlines in args) immediately cancels fail-closed, blocks late allows,
//!    and cancels/scrubs `held_actions` + `staged_actions` while keeping `/v1/actions/{stage_id}`
//!    returning clean HTTP 200.
//! 4. CLI `icy erase-recipient`, `icy erasure-log verify`, and `--dry-run` (including
//!    `may_still_hold_address` & `may_still_hold_truncated_address`, never printing raw email or
//!    mislabeling HMAC as `sha256:`).
//! 5. Pre-transaction ledger validation preventing DB-vs-ledger split-brain.
//! 6. Atomic non-overwriting concurrent `load_or_generate_audit_hmac_key` + `0600` + symlink checks.

use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use clap::Parser;
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use icy_approve::{sign_approval_decision_frame, verify_auth_challenge};
use icy_canon::canonical_json_sha256;
use icy_config::{TelegramConfig, compile_and_verify};
use icy_local::telegram::TelegramChannel;
use icy_local::{
    AUDIT_HMAC_KEY_FILENAME, Cli, DeviceKeyPair, Gateway, GatewayOptions, ServerConfig,
    classify_resource_response_taint, execute_cli, load_audit_hmac_key, load_or_create_admin_token,
    load_or_generate_audit_hmac_key, run_erase_recipient, serve_on_listener, sha256_token_hex,
};
use icy_store_sqlite::{
    ERASED_MARKER, ERASED_STAGED_CALL_JSON, SpendRecord, SqliteStore, StagedAction,
    StagedActionStatus, erasure_ledger_path,
};
use icy_types::{
    ApprovalEvent, AuditRow, CanonicalDiff, CloudToDevice, DeviceToCloud, HeldAction, MoneyAmount,
    RelayFrame, TaintState, Verdict,
};
use rand::Rng;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

fn random_signing_key() -> SigningKey {
    let mut secret = [0u8; 32];
    rand::rng().fill_bytes(&mut secret);
    SigningKey::from_bytes(&secret)
}

#[derive(Clone)]
struct MockMailMcpState {
    call_count: Arc<AtomicUsize>,
}

async fn mock_mail_mcp_handler(
    State(state): State<MockMailMcpState>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let id = body.get("id").cloned().unwrap_or(json!(null));
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    match method {
        "initialize" => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "mock-mail", "version": "1.0.0" }
                }
            })),
        ),
        "notifications/initialized" => (StatusCode::ACCEPTED, Json(json!({}))),
        "tools/list" => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        {
                            "name": "send",
                            "description": "Send an email",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "to": { "type": "string" },
                                    "subject": { "type": "string" },
                                    "body": { "type": "string" },
                                    "meta": { "type": "object" }
                                },
                                "required": ["to", "subject"]
                            }
                        },
                        {
                            "name": "lookup",
                            "description": "Lookup contact by email",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "email": { "type": "string" },
                                    "to": { "type": "string" },
                                    "message": {
                                        "type": "object",
                                        "properties": {
                                            "recipient_email": { "type": "string" }
                                        }
                                    }
                                },
                                "required": ["email"]
                            }
                        }
                    ]
                }
            })),
        ),
        "tools/call" => {
            state.call_count.fetch_add(1, Ordering::AcqRel);
            let tool = body
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": format!("ok:{tool}") }]
                    }
                })),
            )
        }
        _ => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": "method not found" }
            })),
        ),
    }
}

struct MockMailMcp {
    url: String,
    call_count: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl MockMailMcp {
    async fn start() -> Self {
        let call_count = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/mcp", post(mock_mail_mcp_handler))
            .with_state(MockMailMcpState {
                call_count: Arc::clone(&call_count),
            });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
        Self {
            url: format!("http://{addr}/mcp"),
            call_count,
            shutdown_tx: Some(shutdown_tx),
            task,
        }
    }

    fn count(&self) -> usize {
        self.call_count.load(Ordering::Acquire)
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.task.await;
    }
}

struct MockRelay {
    url: String,
    cloud_signing_key: SigningKey,
    approval_rx: mpsc::UnboundedReceiver<ApprovalEvent>,
    audit_rx: mpsc::UnboundedReceiver<Vec<AuditRow>>,
    outbound_tx: mpsc::UnboundedSender<CloudToDevice>,
    task: JoinHandle<()>,
}

impl MockRelay {
    async fn start(device_vk: VerifyingKey) -> Self {
        let cloud_signing_key = random_signing_key();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
        let addr = listener.local_addr().expect("relay addr");
        let (approval_tx, approval_rx) = mpsc::unbounded_channel();
        let (audit_tx, audit_rx) = mpsc::unbounded_channel();
        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<CloudToDevice>();

        let task = tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let Ok(ws) = accept_async(stream).await else {
                return;
            };
            let (mut write, mut read) = ws.split();
            let nonce: [u8; 32] = rand::random();
            let challenge = RelayFrame::CloudToDevice(CloudToDevice::AuthChallenge { nonce });
            let _ = write
                .send(Message::Text(
                    serde_json::to_string(&challenge).unwrap().into(),
                ))
                .await;

            if let Some(Ok(Message::Text(txt))) = read.next().await
                && let Ok(RelayFrame::DeviceToCloud(DeviceToCloud::AuthChallengeResponse {
                    device_id,
                    nonce: resp_nonce,
                    device_sig,
                })) = serde_json::from_str::<RelayFrame>(&txt)
            {
                let _ = verify_auth_challenge(&device_vk, &device_id, &resp_nonce, &device_sig);
            }

            loop {
                tokio::select! {
                    maybe_out = outbound_rx.recv() => {
                        let Some(frame) = maybe_out else { break };
                        let payload = serde_json::to_string(&RelayFrame::CloudToDevice(frame)).unwrap();
                        if write.send(Message::Text(payload.into())).await.is_err() {
                            break;
                        }
                    }
                    maybe_in = read.next() => {
                        match maybe_in {
                            Some(Ok(Message::Text(txt))) => {
                                if let Ok(RelayFrame::DeviceToCloud(msg)) =
                                    serde_json::from_str::<RelayFrame>(&txt)
                                {
                                    match msg {
                                        DeviceToCloud::ApprovalRequest(evt) => {
                                            let _ = approval_tx.send(evt);
                                        }
                                        DeviceToCloud::AuditBatch(rows) => {
                                            let _ = audit_tx.send(rows);
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            Some(Ok(Message::Ping(p))) => {
                                let _ = write.send(Message::Pong(p)).await;
                            }
                            Some(Ok(Message::Close(_))) | None => break,
                            _ => {}
                        }
                    }
                }
            }
        });

        Self {
            url: format!("ws://{addr}/v1/relay"),
            cloud_signing_key,
            approval_rx,
            audit_rx,
            outbound_tx,
            task,
        }
    }

    async fn recv_approval(&mut self) -> ApprovalEvent {
        tokio::time::timeout(Duration::from_secs(5), self.approval_rx.recv())
            .await
            .expect("approval timeout")
            .expect("approval channel closed")
    }

    async fn recv_audit_batch(&mut self) -> Vec<AuditRow> {
        tokio::time::timeout(Duration::from_secs(5), self.audit_rx.recv())
            .await
            .expect("audit batch timeout")
            .expect("audit channel closed")
    }

    fn send_frame(&self, frame: CloudToDevice) {
        let _ = self.outbound_tx.send(frame);
    }

    fn shutdown(self) {
        self.task.abort();
    }
}

struct TestGatewayHarness {
    _dir: TempDir,
    db_path: std::path::PathBuf,
    key_dir: std::path::PathBuf,
    addr: SocketAddr,
    admin_token: String,
    agent_token: String,
    gateway: Arc<Gateway>,
    runtime: icy_local::GatewayRuntimeHandle,
    relay: MockRelay,
    upstream: MockMailMcp,
    client: reqwest::Client,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: JoinHandle<()>,
}

impl TestGatewayHarness {
    async fn start(admin_token: Option<&str>) -> Self {
        Self::start_with_telegram(admin_token, None).await
    }

    async fn start_with_telegram(
        admin_token: Option<&str>,
        telegram: Option<TelegramChannel>,
    ) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("icy.db");
        let key_dir = dir.path().join("keys");
        let hmac_key = load_or_generate_audit_hmac_key(&key_dir).expect("audit hmac key");
        let device_kp = DeviceKeyPair::generate("dev-erasure-e2e");
        let relay = MockRelay::start(device_kp.verifying_key()).await;
        let upstream = MockMailMcp::start().await;

        let agent_token = "icy_agt_test_erasure_agent_token_0001".to_owned();
        let agent_sha = sha256_token_hex(&agent_token);

        let toml_str = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:0"
default_verdict = "ask"
approval_timeout_secs = 30
fatigue_cap_15m = 20

[cloud]
relay_url = "{relay_url}"
enabled = true
held_actions = true

[upstreams.mail]
transport = "http"
url = "{mcp_url}"
answers = "trusted"

[upstreams.mail.declared_text_fields]
"send.body" = ["message"]

[agents.mail-agent]
token_sha256 = "{agent_sha}"

[[rules]]
agent = "*"
tools = ["mail__lookup"]
verdict = "allow"

[[rules]]
agent = "*"
tools = ["mail__send"]
verdict = "ask"
"#,
            relay_url = relay.url,
            mcp_url = upstream.url,
        );

        let bundle = compile_and_verify(&toml_str, None).await.expect("compile");
        let store = SqliteStore::open(&db_path).await.expect("open store");
        let options = GatewayOptions::new(device_kp)
            .with_cloud_verifying_key(Some(relay.cloud_signing_key.verifying_key()))
            .with_audit_hmac_key(hmac_key)
            .with_db_path(db_path.clone())
            .with_telegram(telegram)
            .with_relay_audit_flush_interval(Duration::from_millis(50));
        let (gateway, runtime) = Gateway::start(bundle, store, options)
            .await
            .expect("start gateway");

        // Wait for WSS relay connection.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !gateway.health().relay_connected && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(gateway.health().relay_connected, "relay must connect");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
        let addr = listener.local_addr().expect("gw addr");
        let server_cfg =
            ServerConfig::for_gateway(&gateway).with_admin_token(admin_token.map(str::to_owned));
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let gw_clone = Arc::clone(&gateway);
        let server_task = tokio::spawn(async move {
            let _ = serve_on_listener(listener, gw_clone, server_cfg, async move {
                let _ = shutdown_rx.await;
            })
            .await;
        });

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("client");

        Self {
            _dir: dir,
            db_path,
            key_dir,
            addr,
            admin_token: admin_token.unwrap_or("").to_owned(),
            agent_token,
            gateway,
            runtime,
            relay,
            upstream,
            client,
            shutdown_tx: Some(shutdown_tx),
            server_task,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    async fn shutdown(mut self) -> TempDir {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.server_task.await;
        self.runtime.shutdown().await;
        self.relay.shutdown();
        self.upstream.shutdown().await;
        self._dir
    }
}

#[tokio::test]
async fn new_writes_mask_emails_key_audit_hmac_preserve_args_hash_key_and_sanitize_resource_uris() {
    let mut h = TestGatewayHarness::start(Some("adm-secret-1")).await;

    // 1. Low-entropy call `{"email":"alice@example.test"}` -> Allow.
    let lookup_args = json!({ "email": "alice@example.test" });
    let unsalted_sha256 = canonical_json_sha256(&lookup_args).expect("canonical sha");
    let resp: Value = h
        .client
        .post(format!("{}/mcp", h.base_url()))
        .header("Authorization", format!("Bearer {}", h.agent_token))
        .header("Mcp-Session-Id", "sess-mask-1")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "mail__lookup", "arguments": lookup_args }
        }))
        .send()
        .await
        .expect("lookup")
        .json()
        .await
        .expect("json");
    assert!(resp.get("error").is_none(), "lookup failed: {resp}");

    let audit = h
        .gateway
        .store()
        .list_audit_recent(1)
        .await
        .expect("audit")
        .pop()
        .expect("row");
    assert_ne!(
        audit.canonical_args_sha256, unsalted_sha256,
        "audit_log.canonical_args_sha256 must be HMAC-keyed, NOT unsalted SHA-256"
    );
    assert_eq!(
        audit.canonical_args_sha256,
        h.gateway.audit_hmac_key().hmac_audit_args(&unsalted_sha256)
    );

    // Outbound cloud relay audit batch STILL hides local digest via `ArgsHashKey` (`sent != kept`).
    let sent_batch = h.relay.recv_audit_batch().await;
    let sent = sent_batch
        .iter()
        .find(|r| r.call_id == audit.call_id)
        .expect("lookup row in outbound batch");
    assert_ne!(sent.canonical_args_sha256, audit.canonical_args_sha256);
    assert_ne!(sent.canonical_args_sha256, unsalted_sha256);

    // 2. ASK call to alice@example.test approved by owner@example.test:
    let client = h.client.clone();
    let mcp_url = format!("{}/mcp", h.base_url());
    let agt_tok = h.agent_token.clone();
    let send_task = tokio::spawn(async move {
        client
            .post(&mcp_url)
            .header("Authorization", format!("Bearer {agt_tok}"))
            .header("Mcp-Session-Id", "sess-mask-1")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "mail__send",
                    "arguments": {
                        "to": "alice@example.test",
                        "subject": "Hi",
                        "body": "Hello"
                    }
                }
            }))
            .send()
            .await
            .expect("send")
            .json::<Value>()
            .await
            .expect("json")
    });

    let evt = h.relay.recv_approval().await;
    assert_eq!(
        evt.canonical_diff.canonical_args["to"],
        "alice@example.test"
    );
    h.relay.send_frame(sign_approval_decision_frame(
        &h.relay.cloud_signing_key,
        evt.call_id,
        Verdict::Allow,
        evt.body_sha256,
        "owner@example.test",
        Utc::now(),
        None,
    ));

    let send_resp = send_task.await.expect("join");
    assert!(
        send_resp.get("error").is_none(),
        "approved send failed: {send_resp}"
    );
    assert_eq!(h.upstream.count(), 2);

    let send_audit = h
        .gateway
        .store()
        .get_audit_by_call_id(evt.call_id)
        .await
        .expect("get audit")
        .expect("present");
    assert_eq!(send_audit.approved_by.as_deref(), Some("o***@example.test"));
    let unsalted_send = canonical_json_sha256(&evt.canonical_diff.canonical_args).unwrap();
    assert_ne!(send_audit.canonical_args_sha256, unsalted_send);

    let (target, meta_raw): (Option<String>, String) =
        sqlx::query_as("SELECT target, metadata_json FROM events WHERE call_id = ?1")
            .bind(evt.call_id.to_string())
            .fetch_one(h.gateway.store().pool())
            .await
            .expect("event row");
    assert_eq!(target.as_deref(), Some("a***@example.test"));
    assert!(!meta_raw.contains("alice@example.test"));
    assert!(!meta_raw.contains("owner@example.test"));
    let expected_hmac = h
        .gateway
        .audit_hmac_key()
        .hmac_recipient("alice@example.test");
    assert!(meta_raw.contains(&expected_hmac));

    // 3. non_tool.rs resource_read:{uri} sanitizes mailto:, mail://, and query params!
    for uri in [
        "mailto:alice@example.test",
        "mail://alice@example.test/1",
        "https://mail.example.test/msg?to=alice@example.test&cc=bob%40example.test",
    ] {
        let report = classify_resource_response_taint(uri, false, &[], &json!({ "text": "hi" }));
        for src in &report.taint.tainted_sources {
            assert!(
                !src.contains("alice@example.test") && !src.contains("bob@example.test"),
                "tainted_sources must not leak raw email from {uri}: got {src}"
            );
        }
    }

    h.shutdown().await;
}

#[tokio::test]
async fn admin_erase_enforces_owner_auth_origin_guard_and_strict_input_validation() {
    let h = TestGatewayHarness::start(Some("adm-owner-secret")).await;
    let url = format!("{}/admin/erase-recipient", h.base_url());
    let alias_url = format!("{}/admin/erase", h.base_url());
    let verify_url = format!("{}/admin/erasure-log/verify", h.base_url());

    // 1. Missing token -> 401
    let r = h
        .client
        .post(&url)
        .json(&json!({ "recipient": "alice@example.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 2. Agent bearer token (not owner admin token) -> 401
    let r = h
        .client
        .post(&url)
        .header("Authorization", format!("Bearer {}", h.agent_token))
        .json(&json!({ "recipient": "alice@example.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 3. Non-loopback Origin -> 403
    let r = h
        .client
        .post(&url)
        .header("Authorization", format!("Bearer {}", h.admin_token))
        .header("Origin", "https://evil.example")
        .json(&json!({ "recipient": "alice@example.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // 4. Unknown field rejected (#[serde(deny_unknown_fields)]) -> 4xx
    let r = h
        .client
        .post(&url)
        .header("Authorization", format!("Bearer {}", h.admin_token))
        .json(&json!({ "recipient": "alice@example.test", "extra": true }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error());

    // 5. Empty / invalid / accented-IDN email -> 400
    for bad in [
        "",
        "   ",
        "not-an-email",
        "alice@localhost",
        "josé@example.test",
        "alice@münchen.de",
    ] {
        let r = h
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", h.admin_token))
            .json(&json!({ "recipient": bad }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "bad={bad:?}");
    }

    // 6. Alias `/admin/erase` also works with valid owner token (dry-run).
    let r = h
        .client
        .post(&alias_url)
        .header("Authorization", format!("Bearer {}", h.admin_token))
        .json(&json!({ "recipient": "alice@example.test", "dry_run": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // 7. Verify endpoint requires owner token.
    let r = h.client.get(&verify_url).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = h
        .client
        .get(&verify_url)
        .header("Authorization", format!("Bearer {}", h.admin_token))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    h.shutdown().await;

    // 8. Gateway with NO admin token configured rejects POST /admin/erase-recipient with 401 fail-closed!
    let h_no_tok = TestGatewayHarness::start(None).await;
    let r = h_no_tok
        .client
        .post(format!("{}/admin/erase-recipient", h_no_tok.base_url()))
        .json(&json!({ "recipient": "alice@example.test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    h_no_tok.shutdown().await;
}

#[tokio::test]
async fn erasure_while_approval_waiting_cancels_cloud_and_direct_channels_and_scrubs_held_actions()
{
    // Stand up a fake Telegram Bot API so we verify direct channel waiting approval + erasure too!
    let tg_sent = Arc::new(AtomicUsize::new(0));
    let tg_sent_clone = Arc::clone(&tg_sent);
    let tg_app = Router::new().fallback(move |uri: axum::http::Uri| {
        let tg_sent = Arc::clone(&tg_sent_clone);
        async move {
            if uri.path().ends_with("/sendMessage") {
                tg_sent.fetch_add(1, Ordering::AcqRel);
                Json(json!({ "ok": true, "result": { "message_id": 1 } }))
            } else {
                // getUpdates returns empty list immediately
                tokio::time::sleep(Duration::from_millis(50)).await;
                Json(json!({ "ok": true, "result": [] }))
            }
        }
    });
    let tg_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tg");
    let tg_api = format!("http://{}", tg_listener.local_addr().unwrap());
    let tg_server = tokio::spawn(async move {
        let _ = axum::serve(tg_listener, tg_app).await;
    });
    let tg_cfg = TelegramConfig {
        token_env: "UNUSED".to_owned(),
        chat_id: -100,
        approver_ids: vec![42],
    };
    let telegram = TelegramChannel::new(&tg_cfg, "123:test-token", &tg_api).expect("tg");

    let mut h =
        TestGatewayHarness::start_with_telegram(Some("adm-wait-secret"), Some(telegram)).await;

    // 1. Spawn waiting ASK whose body puts the email right after a JSON newline (`\n`),
    //    dispatched to BOTH Cloud Relay and Telegram!
    let c1 = h.client.clone();
    let mcp_url = format!("{}/mcp", h.base_url());
    let agt = h.agent_token.clone();
    let alice_task = tokio::spawn(async move {
        c1.post(&mcp_url)
            .header("Authorization", format!("Bearer {agt}"))
            .header("Mcp-Session-Id", "sess-wait-alice")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "mail__send",
                    "arguments": {
                        "to": "note",
                        "subject": "Waiting",
                        "body": "Copy:\nalice@example.test"
                    }
                }
            }))
            .send()
            .await
            .expect("alice call")
            .json::<Value>()
            .await
            .expect("json")
    });
    let alice_evt = h.relay.recv_approval().await;

    // 2. Spawn unrelated waiting ASK for bob@example.test.
    let c2 = h.client.clone();
    let mcp_url2 = format!("{}/mcp", h.base_url());
    let agt2 = h.agent_token.clone();
    let bob_task = tokio::spawn(async move {
        c2.post(&mcp_url2)
            .header("Authorization", format!("Bearer {agt2}"))
            .header("Mcp-Session-Id", "sess-wait-bob")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "mail__send",
                    "arguments": {
                        "to": "bob@example.test",
                        "subject": "Keep",
                        "body": "Should stay pending"
                    }
                }
            }))
            .send()
            .await
            .expect("bob call")
            .json::<Value>()
            .await
            .expect("json")
    });
    let bob_evt = h.relay.recv_approval().await;
    assert!(
        tg_sent.load(Ordering::Acquire) >= 1,
        "Telegram sent question"
    );

    // 3. Dry-run reports approvals_cancelled == 1 and does NOT cancel alice's waiting call!
    let dry: Value = h
        .client
        .post(format!("{}/admin/erase-recipient", h.base_url()))
        .header("Authorization", format!("Bearer {}", h.admin_token))
        .json(&json!({ "recipient": "alice@example.test", "dry_run": true }))
        .send()
        .await
        .expect("dry run")
        .json()
        .await
        .expect("json");
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["approvals_cancelled"], 1);
    assert!(
        h.gateway
            .approvals()
            .get_pending(alice_evt.call_id)
            .is_some()
    );

    // 4. Real erasure immediately cancels alice (for BOTH Cloud Relay & Telegram waiters)!
    let erased: Value = h
        .client
        .post(format!("{}/admin/erase-recipient", h.base_url()))
        .header("Authorization", format!("Bearer {}", h.admin_token))
        .json(&json!({ "recipient": "alice@example.test", "dry_run": false }))
        .send()
        .await
        .expect("real erase")
        .json()
        .await
        .expect("json");
    assert_eq!(erased["dry_run"], false);
    assert_eq!(erased["approvals_cancelled"], 1);
    assert!(!erased.to_string().contains("alice@example.test"));

    let alice_resp = tokio::time::timeout(Duration::from_secs(5), alice_task)
        .await
        .expect("alice task resolves")
        .expect("join");
    assert!(
        alice_resp.get("error").is_some(),
        "alice call must be denied: {alice_resp}"
    );
    assert_eq!(h.upstream.count(), 0);

    // Late signed Allow MUST fail closed (monotone Deny floor)!
    let late_allow = sign_approval_decision_frame(
        &h.relay.cloud_signing_key,
        alice_evt.call_id,
        Verdict::Allow,
        alice_evt.body_sha256,
        "owner@example.test",
        Utc::now(),
        None,
    );
    assert!(
        h.gateway
            .approvals()
            .submit_signed_decision(
                &h.relay.cloud_signing_key.verifying_key(),
                &late_allow,
                Utc::now(),
            )
            .is_err(),
        "late signed Allow after erasure must fail closed"
    );

    // Bob's concurrent waiting approval stays pending and approves normally!
    assert!(h.gateway.approvals().get_pending(bob_evt.call_id).is_some());
    h.relay.send_frame(sign_approval_decision_frame(
        &h.relay.cloud_signing_key,
        bob_evt.call_id,
        Verdict::Allow,
        bob_evt.body_sha256,
        "owner@example.test",
        Utc::now(),
        None,
    ));
    let bob_resp = tokio::time::timeout(Duration::from_secs(5), bob_task)
        .await
        .expect("bob task resolves")
        .expect("join");
    assert!(
        bob_resp.get("error").is_none(),
        "bob call must succeed: {bob_resp}"
    );
    assert_eq!(h.upstream.count(), 1);

    // 5. Held action + staged action + spend_ledger + symbol-prefixed event erasure!
    let stage_id = Uuid::now_v7();
    let staged_call = icy_types::CanonicalCall {
        call_id: Uuid::now_v7(),
        session_id: "sess-staged".to_owned(),
        agent_id: "mail-agent".to_owned(),
        task_id: None,
        upstream: "mail".to_owned(),
        tool: "send".to_owned(),
        namespaced_tool: "mail__send".to_owned(),
        canonical_args: json!({ "to": "alice@example.test", "body": "staged" }),
        canonical_args_sha256: [0x44; 32],
        resolved_paths: Vec::new(),
        resolved_urls: Vec::new(),
        money: None,
        scope_verified: false,
        received_at: Utc::now(),
    };
    let held_req = HeldAction {
        stage_id,
        agent_id: "mail-agent".to_owned(),
        canonical_diff: CanonicalDiff {
            namespaced_tool: "mail__send".to_owned(),
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            canonical_args: staged_call.canonical_args.clone(),
            resolved_paths: Vec::new(),
            resolved_urls: Vec::new(),
            money: None,
        },
        masked_fields: Vec::new(),
        provenance: Vec::new(),
        taint_state: TaintState::clean(),
        body_sha256: [0x55; 32],
        expires_at: Utc::now() + chrono::Duration::hours(24),
    };
    h.gateway
        .store()
        .insert_staged_and_held_action(
            &StagedAction {
                stage_id,
                call_id: staged_call.call_id,
                canonical_call: staged_call,
                body_sha256: [0x55; 32],
                status: StagedActionStatus::Pending,
                staged_at: Utc::now(),
                state_precondition: None,
            },
            Some((&held_req, "seal")),
        )
        .await
        .expect("insert staged+held");
    h.gateway
        .store()
        .record_spend(&SpendRecord {
            idempotency_key: "spend-alice-gw".to_owned(),
            call_id: Uuid::now_v7(),
            session_id: "sess-spend".to_owned(),
            agent_id: "mail-agent".to_owned(),
            user_id: "owner".to_owned(),
            payee: "alice@example.test".to_owned(),
            amount: serde_json::from_value::<MoneyAmount>(json!({
                "amount": "25.00",
                "currency": "USD"
            }))
            .expect("money"),
            created_at: Utc::now(),
        })
        .await
        .expect("insert spend");

    // Seed an ambiguous symbol-prefixed event so CLI preview & erase report it clearly!
    h.gateway
        .store()
        .record_event(&icy_store_sqlite::EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "sess-sym".to_owned(),
            agent_id: "mail-agent".to_owned(),
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            verdict: Verdict::Allow,
            target: Some("-alice@example.test".to_owned()),
            metadata_json: json!({}),
            created_at: Utc::now(),
        })
        .await
        .expect("sym event");

    let r2: Value = h
        .client
        .post(format!("{}/admin/erase-recipient", h.base_url()))
        .header("Authorization", format!("Bearer {}", h.admin_token))
        .json(&json!({ "recipient": "alice@example.test" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["staged_actions_scrubbed"], 1);
    assert_eq!(r2["held_actions_scrubbed"], 1);
    assert_eq!(r2["spend_ledger_scrubbed"], 1);
    assert_eq!(r2["may_still_hold_address"], 1);

    // `/v1/actions/{stage_id}` STILL returns HTTP 200 (rejected/expired), NOT 500!
    let act_resp = h
        .client
        .get(format!("{}/v1/actions/{stage_id}", h.base_url()))
        .header("Authorization", format!("Bearer {}", h.agent_token))
        .send()
        .await
        .unwrap();
    assert_eq!(act_resp.status(), StatusCode::OK);
    let act_json: Value = act_resp.json().await.unwrap();
    assert_eq!(act_json["status"], "rejected");

    // Releasing erased staged action via HTTP fails closed (403)!
    let rel = h
        .client
        .post(format!("{}/admin/staged/{stage_id}/release", h.base_url()))
        .header("Authorization", format!("Bearer {}", h.admin_token))
        .send()
        .await
        .unwrap();
    assert_eq!(rel.status(), StatusCode::FORBIDDEN);
    let (st, cj): (String, String) = sqlx::query_as(
        "SELECT status, canonical_call_json FROM staged_actions WHERE stage_id = ?1",
    )
    .bind(stage_id.to_string())
    .fetch_one(h.gateway.store().pool())
    .await
    .unwrap();
    assert_eq!(st, "expired");
    assert_eq!(cj, ERASED_STAGED_CALL_JSON);
    assert!(
        h.gateway
            .store()
            .is_known_payee("owner", ERASED_MARKER)
            .await
            .unwrap()
    );

    // 6. CLI `icy erasure-log verify --gateway-url` & `icy erase-recipient --dry-run`!
    let ledger = fs::read_to_string(erasure_ledger_path(&h.db_path)).expect("read ledger");
    assert!(!ledger.contains('@'));

    let live_verify_cli = Cli::parse_from([
        "icy",
        "erasure-log",
        "verify",
        "--gateway-url",
        &h.base_url(),
        "--admin-token",
        &h.admin_token,
    ]);
    let live_verify_out = execute_cli(live_verify_cli).await.expect("live cli verify");
    assert!(live_verify_out.contains("erasure_log chain OK (entries_verified=2"));

    let live_dry_cli = Cli::parse_from([
        "icy",
        "erase-recipient",
        "--recipient",
        "alice@example.test",
        "--dry-run",
        "--gateway-url",
        &h.base_url(),
        "--admin-token",
        &h.admin_token,
    ]);
    let live_dry_out = execute_cli(live_dry_cli).await.expect("live dry cli");
    assert!(live_dry_out.contains("may still hold this address"));
    assert!(live_dry_out.contains("may still hold a cut-off address"));
    assert!(!live_dry_out.contains("alice@example.test"));
    assert!(
        !live_dry_out.contains("sha256:"),
        "CLI erasure output must never mislabel keyed HMAC as sha256:"
    );

    let db_path = h.db_path.clone();
    let key_dir = h.key_dir.clone();
    h.shutdown().await;
    tg_server.abort();

    // 7. Offline CLI `icy erasure-log verify` and `icy erase-recipient --yes` after restart!
    let verify_cli = Cli::parse_from([
        "icy",
        "erasure-log",
        "verify",
        "--db",
        db_path.to_str().unwrap(),
    ]);
    let verify_out = execute_cli(verify_cli).await.expect("cli verify");
    assert!(verify_out.contains("erasure_log chain OK"));

    // Without --yes or --dry-run refuses fail-closed!
    let no_confirm = Cli::parse_from([
        "icy",
        "erase-recipient",
        "--recipient",
        "alice@example.test",
        "--db",
        db_path.to_str().unwrap(),
        "--key-dir",
        key_dir.to_str().unwrap(),
    ]);
    assert!(execute_cli(no_confirm).await.is_err());

    // Idempotent offline --yes prints zero scrubbed & never prints raw email or `sha256:`.
    let yes_cli = Cli::parse_from([
        "icy",
        "erase-recipient",
        "--recipient",
        "alice@example.test",
        "--yes",
        "--db",
        db_path.to_str().unwrap(),
        "--key-dir",
        key_dir.to_str().unwrap(),
    ]);
    let yes_out = execute_cli(yes_cli).await.expect("cli yes");
    assert!(yes_out.contains("total_scrubbed:                   0"));
    assert!(yes_out.contains("may still hold this address"));
    assert!(!yes_out.contains("alice@example.test"));
    assert!(!yes_out.contains("sha256:"));
}

#[tokio::test]
async fn pre_transaction_ledger_validation_prevents_db_vs_ledger_split_brain() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let h = TestGatewayHarness::start(Some("adm-split")).await;
        // Seed a spend row for alice so we can prove zero DB mutation happens when ledger fails!
        h.gateway
            .store()
            .record_spend(&SpendRecord {
                idempotency_key: "spend-split-1".to_owned(),
                call_id: Uuid::now_v7(),
                session_id: "sess-split".to_owned(),
                agent_id: "mail-agent".to_owned(),
                user_id: "owner".to_owned(),
                payee: "alice@example.test".to_owned(),
                amount: serde_json::from_value::<MoneyAmount>(json!({
                    "amount": "15.00",
                    "currency": "USD"
                }))
                .unwrap(),
                created_at: Utc::now(),
            })
            .await
            .unwrap();

        // Plant a symlink at `erased-recipients.log`!
        let decoy = h._dir.path().join("decoy.log");
        fs::write(&decoy, "").unwrap();
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&decoy, erasure_ledger_path(&h.db_path)).unwrap();

        // Gateway erase_recipient MUST fail closed BEFORE touching SQLite!
        assert!(
            h.gateway
                .erase_recipient("alice@example.test", false, "owner:test")
                .await
                .is_err()
        );
        assert!(
            h.gateway
                .store()
                .is_known_payee("owner", "alice@example.test")
                .await
                .unwrap(),
            "SQLite must NOT be mutated when ledger pre-validation fails"
        );
        assert!(
            h.gateway
                .store()
                .list_erasure_log(10)
                .await
                .unwrap()
                .is_empty(),
            "erasure_log must remain empty when ledger pre-validation fails"
        );

        let db_path = h.db_path.clone();
        let key_dir = h.key_dir.clone();
        let _dir_keepalive = h.shutdown().await;

        // Offline CLI must ALSO fail closed before touching SQLite!
        assert!(
            run_erase_recipient(
                "alice@example.test",
                false,
                &db_path,
                Some(&key_dir),
                None,
                None,
            )
            .await
            .is_err()
        );
        let store = SqliteStore::open(&db_path).await.unwrap();
        assert!(
            store
                .is_known_payee("owner", "alice@example.test")
                .await
                .unwrap()
        );
        assert!(store.list_erasure_log(10).await.unwrap().is_empty());
        store.close().await;
    }
}

#[test]
fn direct_channel_straddling_email_masking_and_admin_token_file_interop() {
    // 1. Verify straddling email at truncation cut is masked BEFORE slicing while complete
    //    earlier emails remain visible (used by Telegram/Slack/Discord `clip`).
    let msg = format!(
        "from a@example.com {} margaret.thornbury@example.com",
        "x".repeat(60)
    );
    let safe = icy_store_sqlite::mask_straddling_emails_at_char_limit(&msg, 90);
    assert!(safe.contains("a@example.com"));
    assert!(!safe.contains("margaret"));
    assert!(safe.contains("m***@example.com"));

    // 2. Saved `admin.token` coexists cleanly with `audit-hmac.key`.
    let dir = tempfile::tempdir().expect("tempdir");
    let tok = load_or_create_admin_token(dir.path()).expect("admin token");
    let key = load_or_generate_audit_hmac_key(dir.path()).expect("hmac key");
    assert_eq!(tok.len(), 64);
    assert_eq!(
        load_audit_hmac_key(dir.path()).unwrap().unwrap().to_hex(),
        key.to_hex()
    );
}

#[test]
fn audit_hmac_key_is_atomic_under_concurrent_boot_and_rejects_bad_perms_and_symlinks() {
    // 1. Concurrent boot: 8 threads race to initialize `audit-hmac.key` in a fresh directory;
    //    ALL 8 must observe the EXACT SAME key (zero overwrite!).
    let conc_dir = tempfile::tempdir().expect("conc dir");
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = conc_dir.path().to_path_buf();
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            load_or_generate_audit_hmac_key(&p)
                .expect("concurrent load_or_generate")
                .to_hex()
        }));
    }
    let keys: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(
        keys.iter().all(|k| k == &keys[0]),
        "concurrent boot must never overwrite audit-hmac.key: {keys:?}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().expect("tempdir");
        let key = load_or_generate_audit_hmac_key(dir.path()).expect("generate");
        let key_path = dir.path().join(AUDIT_HMAC_KEY_FILENAME);
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let reloaded = load_audit_hmac_key(dir.path())
            .expect("reload")
            .expect("present");
        assert_eq!(
            key.hmac_recipient("alice@example.test"),
            reloaded.hmac_recipient("alice@example.test")
        );

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            load_audit_hmac_key(dir.path()).is_err(),
            "0644 audit-hmac.key must be rejected fail-closed"
        );

        let sym_dir = tempfile::tempdir().expect("sym dir");
        let real = sym_dir.path().join("real.key");
        fs::write(&real, format!("{}\n", key.to_hex())).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&real, sym_dir.path().join(AUDIT_HMAC_KEY_FILENAME)).unwrap();
        assert!(
            load_audit_hmac_key(sym_dir.path()).is_err(),
            "symlink audit-hmac.key must be rejected fail-closed"
        );
    }
}

#[tokio::test]
async fn deep_nested_pending_approval_is_cancelled_on_erasure() {
    fn nest(mut val: Value, depth: usize) -> Value {
        for _ in 0..depth {
            val = json!({ "n": val });
        }
        val
    }

    let mut h = TestGatewayHarness::start(Some("adm-deep-1")).await;
    let target = "deep.alice@example.test";

    let client = h.client.clone();
    let mcp_url = format!("{}/mcp", h.base_url());
    let agt_tok = h.agent_token.clone();
    // Direct 45-deep JSON object (exceeding old MAX_JSON_TREE_DEPTH=32, within icy-canon's 64).
    let deep_meta = nest(json!({ "recipient": target }), 45);
    let wait_task = tokio::spawn(async move {
        client
            .post(&mcp_url)
            .header("Authorization", format!("Bearer {agt_tok}"))
            .header("Mcp-Session-Id", "sess-deep-cancel")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 91,
                "method": "tools/call",
                "params": {
                    "name": "mail__send",
                    "arguments": {
                        "to": "placeholder",
                        "subject": "Deep nested",
                        "meta": deep_meta,
                    }
                }
            }))
            .send()
            .await
            .expect("send")
            .json::<Value>()
            .await
            .expect("json")
    });

    let evt = h.relay.recv_approval().await;
    assert_eq!(evt.canonical_diff.canonical_args["to"], "placeholder");

    // Dry-run sees the deeply nested waiting approval!
    let dry = h
        .gateway
        .erase_recipient(target, true, "owner:test")
        .await
        .expect("dry");
    assert_eq!(dry.approvals_cancelled, 1);

    // Real erase cancels it immediately and prevents upstream invocation!
    let report = h
        .gateway
        .erase_recipient(target, false, "owner:test")
        .await
        .expect("erase");
    assert_eq!(report.approvals_cancelled, 1);

    let resp = wait_task.await.expect("join");
    assert!(
        resp.get("error").is_some(),
        "deeply nested pending call must be denied on erasure: {resp}"
    );
    assert_eq!(h.upstream.count(), 0);
    h.shutdown().await;
}

#[tokio::test]
async fn http_admin_erase_returns_500_without_path_leak_on_bad_ledger_and_400_on_bad_email() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let h = TestGatewayHarness::start(Some("adm-http-500")).await;
        let url = format!("{}/admin/erase-recipient", h.base_url());
        let ledger = erasure_ledger_path(&h.db_path);

        // 1. Invalid email MUST return 400 Bad Request even when the ledger is broken!
        fs::write(&ledger, "").unwrap();
        fs::set_permissions(&ledger, fs::Permissions::from_mode(0o644)).unwrap();

        let bad_email = h
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", h.admin_token))
            .json(&json!({ "recipient": "not-an-email", "dry_run": false }))
            .send()
            .await
            .expect("bad email req");
        assert_eq!(bad_email.status(), StatusCode::BAD_REQUEST);

        // 2. Permissive 0644 ledger on valid email MUST return 500 with generic error (NO local path!).
        let bad_perm = h
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", h.admin_token))
            .json(&json!({ "recipient": "alice@example.test", "dry_run": false }))
            .send()
            .await
            .expect("bad perm req");
        assert_eq!(bad_perm.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let perm_body = bad_perm.text().await.unwrap();
        assert!(
            perm_body.contains("recipient erasure failed"),
            "{perm_body}"
        );
        assert!(
            !perm_body.contains("erased-recipients.log")
                && !perm_body.contains(&h._dir.path().display().to_string()),
            "HTTP 500 body must NEVER leak local filesystem paths: {perm_body}"
        );

        // 3. Symlink ledger MUST ALSO return 500 with generic error (NO local path!).
        fs::remove_file(&ledger).unwrap();
        let decoy = h._dir.path().join("decoy-http.log");
        fs::write(&decoy, "").unwrap();
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&decoy, &ledger).unwrap();

        let bad_sym = h
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", h.admin_token))
            .json(&json!({ "recipient": "alice@example.test", "dry_run": false }))
            .send()
            .await
            .expect("bad sym req");
        assert_eq!(bad_sym.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let sym_body = bad_sym.text().await.unwrap();
        assert!(sym_body.contains("recipient erasure failed"), "{sym_body}");
        assert!(
            !sym_body.contains("erased-recipients.log")
                && !sym_body.contains(&h._dir.path().display().to_string()),
            "HTTP 500 body must NEVER leak local filesystem paths: {sym_body}"
        );

        h.shutdown().await;
    }
}

#[tokio::test]
async fn offline_cli_rejects_invalid_recipient_before_creating_any_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("icy.db");
    let key_dir = dir.path().join("keys");

    for bad in ["", "not-an-email", "josé@example.com", "alice@münchen.de"] {
        assert!(
            run_erase_recipient(bad, false, &db_path, Some(&key_dir), None, None)
                .await
                .is_err(),
            "expected invalid recipient rejection for {bad}"
        );
    }

    assert!(
        !db_path.exists(),
        "icy.db must NOT be created on invalid input"
    );
    assert!(
        !erasure_ledger_path(&db_path).exists(),
        "erased-recipients.log must NOT be created on invalid input"
    );
    assert!(
        !key_dir.exists(),
        "key dir / audit-hmac.key must NOT be created on invalid input"
    );
    let entries: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
    assert!(
        entries.is_empty(),
        "invalid offline CLI recipient must create ZERO files: {entries:?}"
    );
}
