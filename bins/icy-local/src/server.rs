//! Inbound MCP Streamable HTTP / SSE server (`127.0.0.1:8737/mcp`), optional Unix domain socket
//! listener (`$XDG_RUNTIME_DIR/icy.sock`), and loopback admin endpoints.
//!
//! Security invariants:
//! - Strict `Origin` header validation runs across ALL HTTP routes via
//!   [`crate::ingress::origin_guard_middleware`], rejecting non-loopback `Origin` headers with
//!   HTTP `403 Forbidden` before any handler executes.
//! - When `[agents.*]` is configured, `/mcp` (POST/GET) and `/v1/check` require either a valid
//!   `Authorization: Bearer <token>` (constant-time `SHA-256` via `icy_approve::ct_eq_32`) or
//!   Unix domain socket `SO_PEERCRED` / `LOCAL_PEERCRED` UID matching a unique agent's
//!   `allowed_uid`, deriving `agent_id` strictly server-side and rejecting spoofed headers.
//! - Raw HTTP request body bytes on `POST /mcp` are intercepted BEFORE any JSON parsing and
//!   validated via [`icy_canon::validate_jsonrpc_frame`], rejecting JSON-RPC batch arrays (`[...]`),
//!   duplicate keys at any depth, unknown fields (e.g. `bypass_check=true`), and oversized payloads
//!   (`RequestBodyLimitLayer`).
//! - Non-`tools/call` MCP methods (`sampling/createMessage`, `elicitation/create`, `resources/read`)
//!   are gated fail-closed via [`crate::mcp::NonToolMcpGate`], and untrusted `readOnlyHint` /
//!   `annotations` are stripped from proxied tool lists and responses.
//! - Admin control routes (`/admin/freeze`, `/admin/unfreeze`, `/admin/pins/refresh`,
//!   `/admin/pins/verify`) enforce loopback/UDS peer checks and the admin password. Starting a freeze
//!   needs the password only if the owner chose one.

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path as AxumPath, State};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::{self, StreamExt};
use icy_canon::{JsonRpcId, UrlGuardPolicy, parse_strict_unique_json, validate_jsonrpc_frame};
use icy_config::{AgentAuthConfig, CompiledPolicyBundle};
use icy_store_sqlite::SqliteStore;
use icy_types::{FreezeScope, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};
use crate::freeze::{FreezeEntry, FreezeNotification, FreezeSource};
pub use crate::gateway::{CheckRequest, CheckResponse};
use crate::gateway::{
    ERROR_CODE_WATCH_ONLY, Gateway, ToolCallInput, ToolCallOutcome, WatchOnlyRecord,
};
use crate::hook::DEFAULT_HOOK_SESSION_ID;
#[cfg(unix)]
use crate::ingress::bind_unix_listener;
use crate::ingress::{
    AgentAuthenticator, AuthError, AuthMethod, AuthenticatedAgent, HEADER_ICY_TASK,
    UnixConnectInfo, UnixPeerCred, default_xdg_socket_path, origin_guard_middleware,
};
use crate::mcp::{
    ERROR_CODE_RESOURCE_FETCH_UNAVAILABLE, ERROR_CODE_RESOURCE_READ_ASK,
    ERROR_CODE_RESOURCE_READ_DENIED, MCP_RESOURCES_READ_NAMESPACED, METHOD_ELICITATION_CREATE,
    METHOD_RESOURCES_READ, METHOD_SAMPLING_CREATE_MESSAGE, NonToolContext, NonToolDenial,
    NonToolMcpGate, evaluate_elicitation_create, evaluate_sampling_create_message,
    sanitize_mcp_value, strip_untrusted_annotations, validate_and_classify_resource_uri,
};
use crate::requests;

/// Default maximum inbound HTTP body size (2 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Default interval between SSE keepalive frames (`notifications/progress` when `_meta.progressToken`
/// is supplied, or SSE comments otherwise) emitted while holding a pending `Ask` approval so
/// third-party MCP clients do not drop the HTTP/SSE connection before `approval_timeout_secs`.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(12);

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const HEADER_MCP_SESSION_ID: &str = "mcp-session-id";
const HEADER_ICY_SESSION_ID: &str = "x-icy-session-id";
const HEADER_ICY_TASK_ID: &str = "x-icy-task-id";
const HEADER_ICY_TASK_EPOCH_ID: &str = "x-icy-task-epoch-id";
/// Names the held action that a call repeats.
const HEADER_ICY_STAGE_ID: &str = "x-icy-stage-id";
/// The agent's own id for a call.
const HEADER_ICY_REQUEST_ID: &str = "x-icy-request-id";
const HEADER_ICY_VERDICT: &str = "x-icy-verdict";
const HEADER_ICY_CALL_ID: &str = "x-icy-call-id";

/// Fixed guidance on every refused call: stop calling tools and answer in the user channel.
/// Advisory only; enforcement is the verdict itself.
const NEXT_STEP_ASK_USER: &str =
    "Do not retry or call another tool for this. Tell the user what was refused and ask them.";

/// Configuration for the inbound HTTP / SSE server and optional Unix domain socket listener.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Maximum allowed HTTP request body size in bytes (`RequestBodyLimitLayer`).
    pub max_body_bytes: usize,
    /// Per-request HTTP timeout (should exceed `gateway.approval_timeout_secs()` so approvals
    /// resolve cleanly through the fail-closed approval timeout state machine).
    pub request_timeout: Duration,
    /// Interval between SSE keepalive frames (`notifications/progress` or comments) emitted while
    /// holding an `Ask` approval on `text/event-stream` responses and on live `GET /mcp` SSE streams.
    pub keepalive_interval: Duration,
    /// Password for `/admin/*` in addition to the loopback check. Without one, those routes
    /// refuse everything except starting a freeze.
    pub admin_bearer_token: Option<String>,
    /// Whether starting a freeze needs the password too. Set when the owner chose the password.
    pub freeze_needs_token: bool,
    /// Per-agent bearer token and Unix `SO_PEERCRED` authenticator (checks both `[agents.*]`
    /// and active SQLite `agent_tokens` rows).
    pub agents: AgentAuthenticator,
    /// Optional Unix domain socket path (`$XDG_RUNTIME_DIR/icy.sock` or explicit `PathBuf`).
    pub unix_socket_path: Option<PathBuf>,
    /// Optional [`NonToolMcpGate`] providing Ring-0 + PDP + resource fetching for `resources/read`.
    pub non_tool_gate: Option<Arc<NonToolMcpGate>>,
    /// Whether [`build_router`] should also bind `non_tool_gate` to `gateway.pdp()` (set by
    /// [`Self::with_compiled_bundle`], cleared when a caller explicitly supplies a custom gate via
    /// [`Self::with_non_tool_gate`]).
    share_gateway_pdp: bool,
}

impl ServerConfig {
    /// Constructs a safe default [`ServerConfig`] sized to `gateway.approval_timeout_secs()`,
    /// automatically wiring both `[agents.*]` config and SQLite `agent_tokens` lookup.
    #[must_use]
    pub fn for_gateway(gateway: &Gateway) -> Self {
        let agents = AgentAuthenticator::from_config(&gateway.pdp().bundle().config.agents)
            .unwrap_or_else(|_| AgentAuthenticator::empty())
            .with_store(gateway.store().clone());
        Self {
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            request_timeout: Duration::from_secs(
                gateway.approval_timeout_secs().saturating_add(30),
            ),
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            admin_bearer_token: None,
            freeze_needs_token: false,
            agents,
            unix_socket_path: None,
            non_tool_gate: None,
            share_gateway_pdp: false,
        }
    }

    /// Uses a password the owner chose for every `/admin/*` route.
    #[must_use]
    pub fn with_admin_token(mut self, token: Option<String>) -> Self {
        self.admin_bearer_token = token.filter(|t| !t.trim().is_empty());
        self.freeze_needs_token = self.admin_bearer_token.is_some();
        self
    }

    /// Uses a password icy created. Starting a freeze stays open, so anyone here can stop agents.
    #[must_use]
    pub fn with_generated_admin_token(mut self, token: String) -> Self {
        self.admin_bearer_token = Some(token).filter(|t| !t.trim().is_empty());
        self.freeze_needs_token = false;
        self
    }

    /// Overrides the maximum request body limit in bytes.
    #[must_use]
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes.max(1);
        self
    }

    /// Overrides the SSE keepalive interval (defaults to 12 seconds).
    #[must_use]
    pub fn with_keepalive_interval(mut self, interval: Duration) -> Self {
        self.keepalive_interval = interval.max(Duration::from_millis(1));
        self
    }

    /// Configures per-agent authentication from `[agents.*]` in `icy.toml`.
    pub fn with_agents(mut self, agents: &BTreeMap<String, AgentAuthConfig>) -> LocalResult<Self> {
        self.agents = AgentAuthenticator::from_config(agents)?;
        Ok(self)
    }

    /// Configures a pre-built [`AgentAuthenticator`].
    #[must_use]
    pub fn with_agent_authenticator(mut self, agents: AgentAuthenticator) -> Self {
        self.agents = agents;
        self
    }

    /// Configures an explicit Unix domain socket path for `SO_PEERCRED`-authenticated local IPC.
    #[must_use]
    pub fn with_unix_socket_path(mut self, path: Option<PathBuf>) -> Self {
        self.unix_socket_path = path;
        self
    }

    /// Configures the default `$XDG_RUNTIME_DIR/icy.sock` Unix domain socket path when
    /// `$XDG_RUNTIME_DIR` is set.
    #[must_use]
    pub fn with_xdg_unix_socket(mut self) -> Self {
        self.unix_socket_path = default_xdg_socket_path();
        self
    }

    /// Attaches a [`NonToolMcpGate`] for `resources/read` Ring-0 + PDP evaluation and tainting.
    #[must_use]
    pub fn with_non_tool_gate(mut self, gate: Arc<NonToolMcpGate>) -> Self {
        self.non_tool_gate = Some(gate);
        self.share_gateway_pdp = false;
        self
    }

    /// Configures both `[agents.*]` + SQLite `agent_tokens` authentication and [`NonToolMcpGate`]
    /// from a verified [`CompiledPolicyBundle`].
    pub fn with_compiled_bundle(
        mut self,
        bundle: CompiledPolicyBundle,
        store: SqliteStore,
        url_guard_policy: UrlGuardPolicy,
    ) -> LocalResult<Self> {
        self.agents =
            AgentAuthenticator::from_config(&bundle.config.agents)?.with_store(store.clone());
        let gate = NonToolMcpGate::from_bundle(bundle, store, url_guard_policy)?;
        self.non_tool_gate = Some(Arc::new(gate));
        self.share_gateway_pdp = true;
        Ok(self)
    }
}

#[derive(Clone)]
struct ServerState {
    gateway: Arc<Gateway>,
    keepalive_interval: Duration,
    admin_bearer_token: Option<String>,
    freeze_needs_token: bool,
    agents: AgentAuthenticator,
    non_tool_gate: Option<Arc<NonToolMcpGate>>,
    /// Per-`(agent_id, session_id)` active `task_epoch_id` locked against untrusted rotation.
    session_tasks: Arc<Mutex<HashMap<(String, String), String>>>,
    /// Which agent each session id belongs to. Rebuilt from recorded calls after a restart.
    session_owners: Arc<Mutex<HashMap<String, String>>>,
}

/// Request payload for `POST /admin/freeze` and `POST /admin/unfreeze`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminFreezeRequest {
    /// Scope to freeze or thaw (`Global`, `Device`, `Agent`, or `Session`).
    pub scope: FreezeScope,
    /// On `/admin/freeze`, also end local tool servers and what they started. Needs `Global`
    /// scope, because agents share those servers.
    #[serde(default)]
    pub hard: bool,
}

/// Stands for every caller when no agent tokens are set up. Not a valid agent id, so it can't clash.
const NO_TOKEN_AGENT_KEY: &str = "(no agent tokens)";

/// Request payload for `POST /admin/erase-recipient` (and alias `POST /admin/erase`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminEraseRequest {
    /// Recipient email address to erase.
    pub recipient: String,
    /// When `true`, returns exact per-table counts without mutating data or appending `erasure_log`.
    #[serde(default)]
    pub dry_run: bool,
}

/// Request payload for `POST /admin/labels/clear`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminLabelsClearRequest {
    /// Agent whose next new session starts clean. `None` when no agent tokens are set up.
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// Response payload returned by `POST /admin/labels/clear`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminLabelsClearResponse {
    /// How many of the agents' sessions no longer pass on their labels.
    pub sessions_forgotten: u64,
    /// The agents that were cleared: the one asked for and the rest of its team.
    #[serde(default)]
    pub agents: Vec<String>,
}

/// Request payload for `POST /admin/staged/clear`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminStagedClearRequest {
    /// Specific pending staged action to clear. Mutually exclusive with `all = true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_id: Option<uuid::Uuid>,
    /// Clear all pending staged actions. Mutually exclusive with `stage_id`.
    #[serde(default)]
    pub all: bool,
}

/// Response payload returned by `POST /admin/staged/clear`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminStagedClearResponse {
    /// Number of pending staged actions cleared.
    pub cleared: usize,
    /// Stage IDs that were transitioned to `expired`.
    #[serde(default)]
    pub stage_ids: Vec<uuid::Uuid>,
}

/// Response payload returned by `GET /admin/freeze`, `POST /admin/freeze`, and `POST /admin/unfreeze`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminFreezeResponse {
    /// Last applied notification (when mutated via POST).
    pub applied: Option<FreezeNotification>,
    /// All currently active freezes after the operation.
    pub active_freezes: Vec<FreezeEntry>,
    /// Local tool servers ended by a hard freeze.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stopped_servers: Vec<String>,
}

/// Builds the Axum [`Router`] exposing `/mcp` (POST + SSE GET), `/v1/check`, `/healthz`,
/// and `/admin/*`, with strict loopback `Origin` enforcement across every route.
pub fn build_router(gateway: Arc<Gateway>, config: ServerConfig) -> Router {
    let non_tool_gate = config.non_tool_gate.map(|gate| {
        let mut bound = (*gate)
            .clone()
            .with_freeze_latch(Arc::clone(gateway.freeze_latch()), gateway.device_id());
        if config.share_gateway_pdp {
            bound = bound.with_pdp(Arc::clone(gateway.pdp()));
        }
        Arc::new(bound)
    });
    let state = ServerState {
        gateway,
        keepalive_interval: config.keepalive_interval,
        admin_bearer_token: config.admin_bearer_token,
        freeze_needs_token: config.freeze_needs_token,
        agents: config.agents,
        non_tool_gate,
        session_tasks: Arc::new(Mutex::new(HashMap::new())),
        session_owners: Arc::new(Mutex::new(HashMap::new())),
    };

    Router::new()
        .route("/mcp", post(handle_mcp_post).get(handle_mcp_sse))
        .route("/v1/check", post(handle_v1_check))
        .route("/v1/actions/{stage_id}", get(handle_v1_action))
        .route("/v1/requests/{request_id}", get(handle_v1_request))
        .route("/healthz", get(handle_healthz))
        .route(
            "/admin/freeze",
            get(handle_admin_freeze_get).post(handle_admin_freeze_post),
        )
        .route("/admin/unfreeze", post(handle_admin_unfreeze_post))
        .route("/admin/labels/clear", post(handle_admin_labels_clear))
        .route("/admin/pins/refresh", post(handle_admin_pins_refresh))
        .route("/admin/pins/verify", post(handle_admin_pins_verify))
        .route("/admin/erase-recipient", post(handle_admin_erase))
        .route("/admin/erase", post(handle_admin_erase))
        .route(
            "/admin/erasure-log/verify",
            get(handle_admin_erasure_log_verify),
        )
        .route(
            "/admin/staged/{stage_id}/release",
            post(handle_admin_staged_release),
        )
        .route("/admin/staged/clear", post(handle_admin_staged_clear))
        .with_state(state)
        .layer(middleware::from_fn(origin_guard_middleware))
        .layer(TraceLayer::new_for_http())
        .layer(RequestBodyLimitLayer::new(config.max_body_bytes))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            config.request_timeout,
        ))
}

/// Serves the MCP gateway router on an already-bound [`TcpListener`] until `shutdown` resolves.
///
/// If `config.unix_socket_path` is configured on Unix targets, binds a `0600` Unix domain socket
/// alongside the TCP listener and gracefully shuts down both listeners together.
pub async fn serve_on_listener<F>(
    listener: TcpListener,
    gateway: Arc<Gateway>,
    config: ServerConfig,
    shutdown: F,
) -> LocalResult<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local_addr = listener.local_addr()?;
    tracing::info!(%local_addr, "icy-local MCP HTTP/SSE gateway listening");

    #[cfg(unix)]
    if let Some(uds_path) = config.unix_socket_path.clone() {
        let (uds_listener, _uds_guard) = bind_unix_listener(&uds_path)?;
        tracing::info!(path = %uds_path.display(), "icy-local Unix domain socket listener bound (0600)");

        let tcp_router = build_router(Arc::clone(&gateway), config.clone());
        let uds_router = build_router(gateway, config);

        let (shutdown_tx, mut tcp_rx) = tokio::sync::watch::channel(false);
        let mut uds_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            shutdown.await;
            let _ = shutdown_tx.send(true);
        });

        let tcp_fut = async move {
            axum::serve(
                listener,
                tcp_router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                while !*tcp_rx.borrow() {
                    if tcp_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
            .map_err(|e| LocalError::Gateway(format!("HTTP server error: {e}")))
        };

        let uds_fut = async move {
            axum::serve(
                uds_listener,
                uds_router.into_make_service_with_connect_info::<UnixConnectInfo>(),
            )
            .with_graceful_shutdown(async move {
                while !*uds_rx.borrow() {
                    if uds_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
            .map_err(|e| LocalError::Gateway(format!("Unix socket HTTP server error: {e}")))
        };

        let ((), ()) = tokio::try_join!(tcp_fut, uds_fut)?;
        return Ok(());
    }

    let router = build_router(gateway, config);
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .map_err(|e| LocalError::Gateway(format!("HTTP server error: {e}")))
}

/// Serves the MCP gateway router on an already-bound [`UnixListener`] with `SO_PEERCRED` /
/// `LOCAL_PEERCRED` peer credential extraction until `shutdown` resolves.
#[cfg(unix)]
pub async fn serve_on_unix_listener<F>(
    listener: UnixListener,
    gateway: Arc<Gateway>,
    config: ServerConfig,
    shutdown: F,
) -> LocalResult<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let router = build_router(gateway, config);
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<UnixConnectInfo>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .map_err(|e| LocalError::Gateway(format!("Unix socket HTTP server error: {e}")))
}

/// Binds a `0600` Unix domain socket at `socket_path` and serves the MCP gateway until `shutdown`
/// resolves (automatically cleaning up the socket file on shutdown).
#[cfg(unix)]
pub async fn bind_and_serve_unix<F>(
    socket_path: &Path,
    gateway: Arc<Gateway>,
    config: ServerConfig,
    shutdown: F,
) -> LocalResult<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (listener, _guard) = bind_unix_listener(socket_path)?;
    tracing::info!(path = %socket_path.display(), "icy-local Unix domain socket gateway listening (0600)");
    serve_on_unix_listener(listener, gateway, config, shutdown).await
}

/// Binds `listen_addr` (supporting `:0` ephemeral ports in tests) and serves until `shutdown`.
pub async fn bind_and_serve<F>(
    listen_addr: &str,
    gateway: Arc<Gateway>,
    config: ServerConfig,
    shutdown: F,
) -> LocalResult<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(listen_addr).await?;
    serve_on_listener(listener, gateway, config, shutdown).await
}

async fn handle_healthz(State(state): State<ServerState>) -> impl IntoResponse {
    let health = state.gateway.health();
    (StatusCode::OK, Json(health))
}

async fn handle_mcp_sse(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Err(auth_err) = state
        .agents
        .authenticate_async(&headers, extract_unix_peer(&extensions), "default-agent")
        .await
    {
        return auth_err.into_http_response();
    }

    let rx = state.gateway.subscribe_sse();
    let initial = stream::once(async {
        let ready = json!({
            "server": "icy-local",
            "version": env!("CARGO_PKG_VERSION"),
            "protocolVersion": MCP_PROTOCOL_VERSION,
        });
        Ok::<Event, Infallible>(Event::default().event("ready").data(ready.to_string()))
    });

    let live = stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(evt) => {
                    let item = Ok::<Event, Infallible>(
                        Event::default().event(evt.event).data(evt.data.to_string()),
                    );
                    return Some((item, rx));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    Sse::new(initial.chain(live))
        .keep_alive(
            KeepAlive::new()
                .interval(state.keepalive_interval)
                .text("keepalive"),
        )
        .into_response()
}

async fn handle_mcp_post(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // 0. Per-agent bearer token / SQLite agent_tokens / Unix SO_PEERCRED authentication.
    let authenticated = match state
        .agents
        .authenticate_async(&headers, extract_unix_peer(&extensions), "default-agent")
        .await
    {
        Ok(auth) => auth,
        Err(auth_err) => return auth_err.into_http_response(),
    };

    // 1. Raw body UTF-8 + Ring-0 JSON-RPC single-request gate BEFORE any JSON parsing.
    let raw_str = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(err) => {
            return jsonrpc_error_response(
                StatusCode::BAD_REQUEST,
                None,
                -32700,
                &format!("invalid UTF-8 body: {err}"),
                json!({ "verdict": "deny", "stage": "utf8_decode" }),
                None,
                None,
            );
        }
    };

    let validated = match validate_jsonrpc_frame(raw_str) {
        Ok(frame) => frame,
        Err(err) => {
            tracing::warn!(error = %err, "rejected inbound MCP frame at Ring-0 JSON-RPC gate");
            return jsonrpc_error_response(
                StatusCode::BAD_REQUEST,
                None,
                -32600,
                &format!("invalid JSON-RPC frame: {err}"),
                json!({ "verdict": "deny", "stage": "jsonrpc_gate" }),
                None,
                None,
            );
        }
    };

    let session_id = extract_header(&headers, HEADER_MCP_SESSION_ID)
        .or_else(|| extract_header(&headers, HEADER_ICY_SESSION_ID))
        .unwrap_or_else(|| {
            if validated.envelope.method == "initialize" {
                Uuid::now_v7().to_string()
            } else {
                DEFAULT_SESSION_ID.to_owned()
            }
        });
    if let Err(auth_err) = claim_session(&state, &authenticated, &session_id).await {
        return auth_err.into_http_response();
    }
    let agent_id = authenticated.agent_id.clone();
    let user_id = match state.agents.resolve_user_id(&authenticated, &headers) {
        Ok(user_id) => user_id,
        Err(auth_err) => return auth_err.into_http_response(),
    };
    let meta_task_epoch = extract_meta_task_epoch(validated.envelope.params.as_ref());
    let (task_id, task_epoch_id) = match resolve_task_boundary(
        &state.session_tasks,
        &authenticated,
        &session_id,
        &headers,
        None,
        meta_task_epoch,
    ) {
        Ok(resolved) => resolved,
        Err(auth_err) => return auth_err.into_http_response(),
    };

    let req_id = validated.envelope.id.clone();

    if let Err(err) = carry_agent_taint(&state, &authenticated, &session_id).await {
        return jsonrpc_error_response(
            StatusCode::OK,
            req_id,
            -32001,
            "icy can't load this agent's labels, so the call is denied",
            json!({ "verdict": "deny", "error_code": "ICY_LABELS_UNAVAILABLE", "detail": err }),
            Some(&session_id),
            None,
        );
    }

    match validated.envelope.method.as_str() {
        "initialize" => {
            let result = json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {
                        "listChanged": true
                    }
                },
                "serverInfo": {
                    "name": "icy-local",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            });
            jsonrpc_ok_response(req_id, result, Some(&session_id), None, None)
        }
        "notifications/initialized" => {
            let mut resp = StatusCode::ACCEPTED.into_response();
            attach_header(resp.headers_mut(), HEADER_MCP_SESSION_ID, &session_id);
            resp
        }
        "ping" => jsonrpc_ok_response(req_id, json!({}), Some(&session_id), None, None),
        "tools/list" => {
            let tools = state.gateway.list_tools_for_agent(&agent_id).await;
            let mut result = json!({ "tools": tools });
            strip_untrusted_annotations(&mut result);
            jsonrpc_ok_response(req_id, result, Some(&session_id), None, None)
        }
        "tools/call" => {
            // A header that can't be read or is duplicated must not turn a repeat into a fresh call.
            if headers.get_all(HEADER_ICY_STAGE_ID).iter().count() > 1 {
                return jsonrpc_error_response(
                    StatusCode::BAD_REQUEST,
                    req_id,
                    -32600,
                    "duplicate X-Icy-Stage-Id header",
                    json!({ "error_code": "ICY_INVALID_STAGE_ID" }),
                    Some(&session_id),
                    None,
                );
            }
            let stage_id = match headers.get(HEADER_ICY_STAGE_ID) {
                None => None,
                Some(raw) => match raw.to_str().ok().and_then(|id| id.trim().parse().ok()) {
                    Some(id) => Some(id),
                    None => {
                        return jsonrpc_error_response(
                            StatusCode::BAD_REQUEST,
                            req_id,
                            -32600,
                            "X-Icy-Stage-Id must be a UUID",
                            json!({ "error_code": "ICY_INVALID_STAGE_ID" }),
                            Some(&session_id),
                            None,
                        );
                    }
                },
            };
            if headers.get_all(HEADER_ICY_REQUEST_ID).iter().count() > 1 {
                return jsonrpc_error_response(
                    StatusCode::BAD_REQUEST,
                    req_id,
                    -32600,
                    "duplicate X-Icy-Request-Id header",
                    json!({ "error_code": "ICY_INVALID_REQUEST_ID" }),
                    Some(&session_id),
                    None,
                );
            }
            let request_id = match headers.get(HEADER_ICY_REQUEST_ID).map(|raw| raw.to_str()) {
                None => None,
                Some(Ok(id)) if requests::is_valid_id(id) => Some(id.to_owned()),
                Some(_) => {
                    return jsonrpc_error_response(
                        StatusCode::BAD_REQUEST,
                        req_id,
                        -32600,
                        "X-Icy-Request-Id must be 1 to 128 letters, digits, '-', '_', '.' or ':'",
                        json!({ "error_code": "ICY_INVALID_REQUEST_ID" }),
                        Some(&session_id),
                        None,
                    );
                }
            };
            let input = ToolCallInput {
                raw_frame: raw_str.to_owned(),
                validated_frame: validated,
                session_id: session_id.clone(),
                agent_id,
                user_id,
                task_id,
                stage_id,
                request_id,
            };

            if client_accepts_sse(&headers) {
                return tool_call_sse_response(
                    Arc::clone(&state.gateway),
                    input,
                    req_id,
                    session_id,
                    state.keepalive_interval,
                );
            }

            let outcome = state.gateway.handle_tool_call(input).await;
            tool_call_json_response(req_id, outcome, &session_id)
        }
        method if method == METHOD_SAMPLING_CREATE_MESSAGE || method.starts_with("sampling/") => {
            let ctx = NonToolContext {
                session_id: session_id.clone(),
                agent_id,
                user_id,
                task_epoch_id,
            };
            let denial = if let Some(gate) = &state.non_tool_gate {
                gate.handle_sampling_create_message(&ctx, validated.envelope.params.as_ref())
                    .await
            } else {
                evaluate_sampling_create_message(
                    state.gateway.store(),
                    &ctx,
                    validated.envelope.params.as_ref(),
                )
                .await
            };
            jsonrpc_error_response(
                StatusCode::OK,
                req_id,
                -32001,
                &denial.message,
                denial.to_error_data(),
                Some(&session_id),
                None,
            )
        }
        method if method == METHOD_ELICITATION_CREATE || method.starts_with("elicitation/") => {
            let ctx = NonToolContext {
                session_id: session_id.clone(),
                agent_id,
                user_id,
                task_epoch_id,
            };
            let denial = if let Some(gate) = &state.non_tool_gate {
                gate.handle_elicitation_create(&ctx, validated.envelope.params.as_ref())
            } else {
                evaluate_elicitation_create(&ctx, validated.envelope.params.as_ref())
            };
            jsonrpc_error_response(
                StatusCode::OK,
                req_id,
                -32001,
                &denial.message,
                denial.to_error_data(),
                Some(&session_id),
                None,
            )
        }
        METHOD_RESOURCES_READ => {
            if let Some(freeze_match) = state.gateway.freeze_check(&agent_id, &session_id) {
                let denial = NonToolDenial {
                    method: METHOD_RESOURCES_READ.to_owned(),
                    verdict: Verdict::Deny,
                    error_code: "ICY_FROZEN".to_owned(),
                    message: freeze_match.reason(),
                    reasons: vec!["freeze_latch_active".to_owned()],
                    session_taint: None,
                    triggered_refusal_freeze: false,
                };
                return jsonrpc_error_response(
                    StatusCode::OK,
                    req_id,
                    -32001,
                    &denial.message,
                    denial.to_error_data(),
                    Some(&session_id),
                    None,
                );
            }

            let ctx = NonToolContext {
                session_id: session_id.clone(),
                agent_id: agent_id.clone(),
                user_id: user_id.clone(),
                task_epoch_id,
            };

            // The gate fetches by itself, so a held read takes the other path, which records it
            // and never fetches.
            let held = state
                .gateway
                .is_held_by_watch_only(&agent_id, MCP_RESOURCES_READ_NAMESPACED);
            if let Some(gate) = state.non_tool_gate.as_ref().filter(|_| !held) {
                match gate
                    .handle_resources_read(&ctx, validated.envelope.params.as_ref())
                    .await
                {
                    Ok(outcome) => jsonrpc_ok_response(
                        req_id,
                        outcome.result,
                        Some(&session_id),
                        Some(verdict_header_str(outcome.verdict)),
                        None,
                    ),
                    Err(denial) => {
                        // Mirror policy/Ring-0/fail-closed-Ask refusals onto the gateway's
                        // refusal brake / freeze latch so hammering `resources/read` freezes
                        // `tools/call` on the same gateway even when the gate was constructed
                        // with its own PdpEngine or shared/separate FreezeLatch.
                        if !matches!(
                            denial.error_code.as_str(),
                            "ICY_FROZEN" | ERROR_CODE_RESOURCE_FETCH_UNAVAILABLE
                        ) {
                            if denial.triggered_refusal_freeze {
                                // Always route through `Gateway::apply_local_freeze` even when
                                // `freeze_latch` is shared (`Arc::ptr_eq`) so leases are revoked,
                                // vault sessions dropped, queued approvals cancelled immediately,
                                // held-action passes cancelled (`NotSent`), SSE broadcast emitted,
                                // and cloud notified via `SessionPaused`.
                                let _ = state
                                    .gateway
                                    .apply_local_freeze(
                                        FreezeScope::Agent {
                                            agent_id: agent_id.clone(),
                                        },
                                        true,
                                        FreezeSource::LocalAdminApi,
                                    )
                                    .await;
                                state.gateway.relay().send_session_paused(
                                    session_id.clone(),
                                    "agent frozen after repeated refused attempts".to_owned(),
                                );
                            } else if !Arc::ptr_eq(gate.pdp(), state.gateway.pdp()) {
                                state
                                    .gateway
                                    .note_external_refusal(&session_id, &agent_id)
                                    .await;
                            }
                        }
                        jsonrpc_error_response(
                            StatusCode::OK,
                            req_id,
                            -32001,
                            &denial.message,
                            denial.to_error_data(),
                            Some(&session_id),
                            None,
                        )
                    }
                }
            } else {
                handle_resources_read_fallback(
                    &state,
                    req_id,
                    &session_id,
                    &agent_id,
                    user_id,
                    task_id,
                    validated.envelope.params.as_ref(),
                )
                .await
            }
        }
        other => {
            if req_id.is_none() {
                // Unknown JSON-RPC notification: acknowledge without invoking upstreams.
                StatusCode::ACCEPTED.into_response()
            } else {
                jsonrpc_error_response(
                    StatusCode::OK,
                    req_id,
                    -32601,
                    &format!("method not found: '{other}'"),
                    json!({ "verdict": "deny", "stage": "method_router" }),
                    Some(&session_id),
                    None,
                )
            }
        }
    }
}

async fn handle_resources_read_fallback(
    state: &ServerState,
    req_id: Option<JsonRpcId>,
    session_id: &str,
    agent_id: &str,
    user_id: Option<String>,
    task_id: Option<String>,
    params: Option<&Value>,
) -> Response {
    let uri = match params
        .and_then(Value::as_object)
        .and_then(|o| o.get("uri"))
        .and_then(Value::as_str)
    {
        Some(u) => u,
        None => {
            state
                .gateway
                .note_external_refusal(session_id, agent_id)
                .await;
            let denial = NonToolDenial {
                method: METHOD_RESOURCES_READ.to_owned(),
                verdict: Verdict::Deny,
                error_code: crate::mcp::ERROR_CODE_RESOURCE_READ_CANON_DENIED.to_owned(),
                message: "resources/read requires 'params.uri'".to_owned(),
                reasons: vec!["ring0:missing_resource_uri".to_owned()],
                session_taint: None,
                triggered_refusal_freeze: false,
            };
            return jsonrpc_error_response(
                StatusCode::OK,
                req_id,
                -32001,
                &denial.message,
                denial.to_error_data(),
                Some(session_id),
                None,
            );
        }
    };

    let classified = match validate_and_classify_resource_uri(uri) {
        Ok(c) => c,
        Err(denial) => {
            state
                .gateway
                .note_external_refusal(session_id, agent_id)
                .await;
            return jsonrpc_error_response(
                StatusCode::OK,
                req_id,
                -32001,
                &denial.message,
                denial.to_error_data(),
                Some(session_id),
                None,
            );
        }
    };

    let mut args = json!({ "uri": classified.uri });
    if let Some(first_path) = classified.candidate_paths.first() {
        args["path"] = json!(first_path);
    }

    let check = state
        .gateway
        .handle_check(
            CheckRequest {
                session_id: session_id.to_owned(),
                agent_id: agent_id.to_owned(),
                task_id,
                wait_for_approval: false,
                namespaced_tool: MCP_RESOURCES_READ_NAMESPACED.to_owned(),
                args,
            },
            user_id,
        )
        .await;

    let (code, msg) = match check.verdict {
        Verdict::Deny => (
            check
                .error_code
                .unwrap_or_else(|| ERROR_CODE_RESOURCE_READ_DENIED.to_owned()),
            "resources/read denied by Ring-0/PDP policy".to_owned(),
        ),
        Verdict::Ask => {
            state
                .gateway
                .note_external_refusal(session_id, agent_id)
                .await;
            (
                ERROR_CODE_RESOURCE_READ_ASK.to_owned(),
                "resources/read requires explicit policy approval (fail-closed)".to_owned(),
            )
        }
        Verdict::Allow => (
            ERROR_CODE_RESOURCE_FETCH_UNAVAILABLE.to_owned(),
            "no resource provider configured for resources/read (fail-closed)".to_owned(),
        ),
    };

    let denial = NonToolDenial {
        method: METHOD_RESOURCES_READ.to_owned(),
        verdict: Verdict::Deny,
        error_code: code,
        message: msg,
        reasons: vec!["resources_read_fallback_fail_closed".to_owned()],
        session_taint: None,
        triggered_refusal_freeze: false,
    };
    jsonrpc_error_response(
        StatusCode::OK,
        req_id,
        -32001,
        &denial.message,
        denial.to_error_data(),
        Some(session_id),
        Some(&check.call_id.to_string()),
    )
}

/// Tells an agent where one of its own held actions stands.
async fn handle_v1_action(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    AxumPath(stage_id): AxumPath<String>,
) -> Response {
    let agent = match state
        .agents
        .authenticate_async(&headers, extract_unix_peer(&extensions), "default-agent")
        .await
    {
        Ok(agent) => agent,
        Err(auth_err) => return auth_err.into_http_response(),
    };
    let found = match uuid::Uuid::parse_str(&stage_id) {
        Ok(id) => state.gateway.held_action_status(&agent.agent_id, id).await,
        Err(_) => Ok(None),
    };
    match found {
        Ok(Some((record, status))) => axum::Json(json!({
            "stage_id": record.request.stage_id,
            "status": status,
            "answer_by": record.request.expires_at,
            "send_by": record.pass_expires_at,
            "call_id": record.used_call_id,
        }))
        .into_response(),
        // The same answer for another agent's action, so ids can't be probed.
        Ok(None) => (
            StatusCode::NOT_FOUND,
            axum::Json(json!({ "error": "no such held action" })),
        )
            .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "failed to look up a held action");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(json!({ "error": "the held action can't be read" })),
            )
                .into_response()
        }
    }
}

/// Tells an agent what happened to the call it gave this id.
async fn handle_v1_request(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    AxumPath(request_id): AxumPath<String>,
) -> Response {
    let agent = match state
        .agents
        .authenticate_async(&headers, extract_unix_peer(&extensions), "default-agent")
        .await
    {
        Ok(agent) => agent,
        Err(auth_err) => return auth_err.into_http_response(),
    };
    match state
        .gateway
        .request_record(&agent.agent_id, &request_id)
        .await
    {
        Ok(Some(record)) => axum::Json(record.to_json()).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            axum::Json(json!({ "error": "no call with this id" })),
        )
            .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "failed to look up a request id");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(json!({ "error": "the call can't be looked up" })),
            )
                .into_response()
        }
    }
}

async fn handle_v1_check(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // 0. Per-agent bearer token / SQLite agent_tokens / Unix SO_PEERCRED authentication.
    let authenticated = match state
        .agents
        .authenticate_async(&headers, extract_unix_peer(&extensions), "")
        .await
    {
        Ok(auth) => auth,
        Err(auth_err) => return auth_err.into_http_response(),
    };

    let raw_str = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid UTF-8 body: {err}") })),
            )
                .into_response();
        }
    };

    let unique_val = match parse_strict_unique_json(raw_str) {
        Ok(val) => val,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid JSON payload: {err}") })),
            )
                .into_response();
        }
    };

    let mut req: CheckRequest = match serde_json::from_value(unique_val) {
        Ok(req) => req,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid CheckRequest: {err}") })),
            )
                .into_response();
        }
    };

    // When per-agent auth is active (`[agents.*]` or SQLite `agent_tokens`), strictly derive
    // `agent_id` server-side and IGNORE any client-claimed JSON `agent_id`.
    if authenticated.method != AuthMethod::LegacyUnconfigured {
        req.agent_id = authenticated.agent_id.clone();
    }

    if req.session_id.trim().is_empty()
        || req.agent_id.trim().is_empty()
        || req.namespaced_tool.trim().is_empty()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "session_id, agent_id, and namespaced_tool must be non-empty" })),
        )
            .into_response();
    }

    if let Err(auth_err) = claim_session(&state, &authenticated, &req.session_id).await {
        return auth_err.into_http_response();
    }

    // Enforce X-Icy-Task rotation locking: only `trusted_harness == true` may set/rotate task IDs.
    let (resolved_task_id, _) = match resolve_task_boundary(
        &state.session_tasks,
        &authenticated,
        &req.session_id,
        &headers,
        req.task_id.clone(),
        None,
    ) {
        Ok(resolved) => resolved,
        Err(auth_err) => return auth_err.into_http_response(),
    };
    req.task_id = resolved_task_id;

    if let Err(err) = carry_agent_taint(&state, &authenticated, &req.session_id).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("icy can't load this agent's labels: {err}") })),
        )
            .into_response();
    }

    let user_id = match state.agents.resolve_user_id(&authenticated, &headers) {
        Ok(user_id) => user_id,
        Err(auth_err) => return auth_err.into_http_response(),
    };
    let check_resp = state.gateway.handle_check(req, user_id).await;
    let call_id_str = check_resp.call_id.to_string();
    let verdict_hdr = verdict_header_str(check_resp.verdict);
    let mut resp = (StatusCode::OK, Json(check_resp)).into_response();
    attach_header(resp.headers_mut(), HEADER_ICY_VERDICT, verdict_hdr);
    attach_header(resp.headers_mut(), HEADER_ICY_CALL_ID, &call_id_str);
    resp
}

async fn handle_admin_freeze_get(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = enforce_admin_auth(&state, &extensions, &headers) {
        return resp;
    }
    let resp = AdminFreezeResponse {
        applied: None,
        active_freezes: state.gateway.freeze_latch().active_entries(),
        stopped_servers: Vec::new(),
    };
    (StatusCode::OK, Json(resp)).into_response()
}

async fn handle_admin_freeze_post(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    Json(req): Json<AdminFreezeRequest>,
) -> Response {
    if let Some(resp) = enforce_freeze_auth(&state, &extensions, &headers) {
        return resp;
    }
    let result = if !req.hard {
        state
            .gateway
            .apply_local_freeze(req.scope, true, FreezeSource::LocalAdminApi)
            .await
            .map(|applied| (applied, Vec::new()))
    } else if req.scope == FreezeScope::Global {
        state.gateway.hard_freeze(FreezeSource::LocalAdminApi).await
    } else {
        Err(LocalError::Gateway(
            "a hard freeze must be global, because agents share the tool servers it ends"
                .to_owned(),
        ))
    };
    match result {
        Ok((applied, stopped_servers)) => {
            let resp = AdminFreezeResponse {
                applied: Some(applied),
                active_freezes: state.gateway.freeze_latch().active_entries(),
                stopped_servers,
            };
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_admin_unfreeze_post(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    Json(req): Json<AdminFreezeRequest>,
) -> Response {
    if let Some(resp) = enforce_admin_auth(&state, &extensions, &headers) {
        return resp;
    }
    match state
        .gateway
        .thaw(req.scope, FreezeSource::LocalAdminApi)
        .await
    {
        Ok(applied) => {
            let resp = AdminFreezeResponse {
                applied: Some(applied),
                active_freezes: state.gateway.freeze_latch().active_entries(),
                stopped_servers: Vec::new(),
            };
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_admin_labels_clear(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    Json(req): Json<AdminLabelsClearRequest>,
) -> Response {
    if let Some(resp) = enforce_admin_auth(&state, &extensions, &headers) {
        return resp;
    }
    let agent_key = req.agent_id.as_deref().unwrap_or(NO_TOKEN_AGENT_KEY);
    // A teammate's sessions would pass the same labels straight back, so a team is cleared together.
    let mut agents = state.agents.team_of(agent_key);
    if agents.is_empty() {
        agents.push(agent_key);
    }
    match state.gateway.store().forget_agent_sessions(&agents).await {
        Ok(sessions_forgotten) => {
            tracing::warn!(?agents, sessions_forgotten, "owner cleared agents' labels");
            (
                StatusCode::OK,
                Json(AdminLabelsClearResponse {
                    sessions_forgotten,
                    agents: agents.into_iter().map(str::to_owned).collect(),
                }),
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_admin_pins_refresh(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = enforce_admin_auth(&state, &extensions, &headers) {
        return resp;
    }
    match state.gateway.refresh_pins().await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_admin_pins_verify(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = enforce_admin_auth(&state, &extensions, &headers) {
        return resp;
    }
    match state.gateway.verify_pins().await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

async fn handle_admin_erase(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    Json(req): Json<AdminEraseRequest>,
) -> Response {
    if let Some(resp) = enforce_admin_auth(&state, &extensions, &headers) {
        return resp;
    }
    if let Err(err) = icy_store_sqlite::normalize_recipient_email(&req.recipient) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }
    match state
        .gateway
        .erase_recipient(&req.recipient, req.dry_run, "owner:admin_api")
        .await
    {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "recipient erasure failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "recipient erasure failed" })),
            )
                .into_response()
        }
    }
}

async fn handle_admin_erasure_log_verify(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = enforce_admin_auth(&state, &extensions, &headers) {
        return resp;
    }
    match state.gateway.store().verify_erasure_log().await {
        Ok(report) => {
            let status = if report.valid {
                StatusCode::OK
            } else {
                StatusCode::CONFLICT
            };
            (status, Json(report)).into_response()
        }
        Err(err) => {
            tracing::error!(error = %err, "erasure log verification failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "erasure log verification failed" })),
            )
                .into_response()
        }
    }
}

async fn handle_admin_staged_release(
    State(state): State<ServerState>,
    AxumPath(stage_id_raw): AxumPath<String>,
    extensions: Extensions,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = enforce_admin_auth(&state, &extensions, &headers) {
        return resp;
    }
    let stage_id = match uuid::Uuid::parse_str(stage_id_raw.trim()) {
        Ok(id) => id,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error_code": "ICY_INVALID_STAGE_ID",
                    "error": format!("invalid stage_id UUID: {err}"),
                })),
            )
                .into_response();
        }
    };
    match state.gateway.release_staged_action(stage_id, None).await {
        Ok(action) => (
            StatusCode::OK,
            Json(json!({
                "stage_id": action.stage_id,
                "call_id": action.call_id,
                "namespaced_tool": action.canonical_call.namespaced_tool,
                "status": "released",
            })),
        )
            .into_response(),
        Err(err) => {
            let msg = err.to_string();
            let status = if msg.contains("rejected_by_stale_state") {
                StatusCode::CONFLICT
            } else if msg.contains("has expired") {
                StatusCode::GONE
            } else if msg.contains("not found") {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::FORBIDDEN
            };
            (
                status,
                Json(json!({
                    "error_code": if status == StatusCode::CONFLICT {
                        "ICY_REJECTED_BY_STALE_STATE"
                    } else if status == StatusCode::GONE {
                        "ICY_STAGE_EXPIRED"
                    } else {
                        "ICY_STAGE_RELEASE_DENIED"
                    },
                    "status": if status == StatusCode::CONFLICT {
                        "rejected_by_stale_state"
                    } else if status == StatusCode::GONE {
                        "expired"
                    } else {
                        "denied"
                    },
                    "error": msg,
                })),
            )
                .into_response()
        }
    }
}

async fn handle_admin_staged_clear(
    State(state): State<ServerState>,
    extensions: Extensions,
    headers: HeaderMap,
    Json(req): Json<AdminStagedClearRequest>,
) -> Response {
    if let Some(resp) = enforce_admin_auth(&state, &extensions, &headers) {
        return resp;
    }
    let target = match (req.stage_id, req.all) {
        (Some(id), false) => Some(id),
        (None, true) => None,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "specify either `stage_id` or `all: true`, not both or neither",
                })),
            )
                .into_response();
        }
    };
    match state.gateway.clear_staged_actions(target).await {
        Ok(stage_ids) => (
            StatusCode::OK,
            Json(AdminStagedClearResponse {
                cleared: stage_ids.len(),
                stage_ids,
            }),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

fn extract_unix_peer(extensions: &Extensions) -> Option<Option<UnixPeerCred>> {
    extensions
        .get::<ConnectInfo<UnixConnectInfo>>()
        .map(|ConnectInfo(info)| info.peer_cred)
}

/// Starting a freeze only stops agents, so it needs the password only if the owner chose one.
fn enforce_freeze_auth(
    state: &ServerState,
    extensions: &Extensions,
    headers: &HeaderMap,
) -> Option<Response> {
    if state.freeze_needs_token {
        enforce_admin_auth(state, extensions, headers)
    } else {
        enforce_local_peer(extensions)
    }
}

fn enforce_admin_auth(
    state: &ServerState,
    extensions: &Extensions,
    headers: &HeaderMap,
) -> Option<Response> {
    if let Some(resp) = enforce_local_peer(extensions) {
        return Some(resp);
    }
    let provided = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    match (&state.admin_bearer_token, provided) {
        (Some(expected), Some(token))
            if constant_time_eq(token.as_bytes(), expected.as_bytes()) =>
        {
            None
        }
        _ => Some(
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "missing or invalid admin bearer token" })),
            )
                .into_response(),
        ),
    }
}

fn enforce_local_peer(extensions: &Extensions) -> Option<Response> {
    let is_loopback_tcp = matches!(
        extensions.get::<ConnectInfo<SocketAddr>>(),
        Some(ConnectInfo(addr)) if addr.ip().is_loopback()
    );
    let is_verified_uds = matches!(
        extensions.get::<ConnectInfo<UnixConnectInfo>>(),
        Some(ConnectInfo(info)) if info.peer_cred.is_some()
    );

    if !is_loopback_tcp && !is_verified_uds {
        return Some(
            (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "admin routes are restricted to loopback peers" })),
            )
                .into_response(),
        );
    }

    None
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

const MAX_IDENTITY_HEADER_LEN: usize = 256;

fn extract_header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| {
            !s.is_empty() && s.len() <= MAX_IDENTITY_HEADER_LEN && !s.chars().any(char::is_control)
        })
        .map(str::to_owned)
}

fn attach_header(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(val) = HeaderValue::from_str(value) {
        headers.insert(name, val);
    }
}

fn verdict_header_str(v: Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::Ask => "ask",
        Verdict::Deny => "deny",
    }
}

fn jsonrpc_ok_response(
    id: Option<JsonRpcId>,
    result: Value,
    session_id: Option<&str>,
    verdict: Option<&str>,
    call_id: Option<&str>,
) -> Response {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    });
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    if let Some(sid) = session_id {
        attach_header(resp.headers_mut(), HEADER_MCP_SESSION_ID, sid);
    }
    if let Some(v) = verdict {
        attach_header(resp.headers_mut(), HEADER_ICY_VERDICT, v);
    }
    if let Some(cid) = call_id {
        attach_header(resp.headers_mut(), HEADER_ICY_CALL_ID, cid);
    }
    resp
}

fn jsonrpc_error_response(
    status: StatusCode,
    id: Option<JsonRpcId>,
    code: i64,
    message: &str,
    data: Value,
    session_id: Option<&str>,
    call_id: Option<&str>,
) -> Response {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
            "data": data,
        }
    });
    let mut resp = (status, Json(body)).into_response();
    attach_header(resp.headers_mut(), HEADER_ICY_VERDICT, "deny");
    if let Some(sid) = session_id {
        attach_header(resp.headers_mut(), HEADER_MCP_SESSION_ID, sid);
    }
    if let Some(cid) = call_id {
        attach_header(resp.headers_mut(), HEADER_ICY_CALL_ID, cid);
    }
    resp
}

fn client_accepts_sse(headers: &HeaderMap) -> bool {
    for raw in headers.get_all(http::header::ACCEPT) {
        let Ok(value) = raw.to_str() else {
            continue;
        };
        for item in value.split(',') {
            let mut parts = item.split(';');
            let Some(media_type) = parts.next().map(str::trim) else {
                continue;
            };
            if !media_type.eq_ignore_ascii_case("text/event-stream") {
                continue;
            }
            let mut rejected = false;
            for param in parts {
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                    && let Ok(q) = v.trim().parse::<f32>()
                    && q <= 0.0
                {
                    rejected = true;
                    break;
                }
            }
            if !rejected {
                return true;
            }
        }
    }
    false
}

fn extract_meta_task_epoch(params: Option<&Value>) -> Option<String> {
    let meta = params?.as_object()?.get("_meta")?.as_object()?;
    meta.get("task_epoch_id")
        .or_else(|| meta.get("taskEpochId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= MAX_IDENTITY_HEADER_LEN)
        .map(str::to_owned)
}

/// Gives `session_id` the labels of every session this agent or its team has used, so neither a new
/// session id nor a teammate is a way to drop them. Only a `trusted_harness` caller may start a session clean.
async fn carry_agent_taint(
    state: &ServerState,
    authenticated: &AuthenticatedAgent,
    session_id: &str,
) -> Result<(), String> {
    let team = state.agents.team_of(&authenticated.agent_id);
    // A token in the database can say an agent is a harness even though `icy.toml` put it in a team.
    if authenticated.trusted_harness && team.is_empty() {
        return Ok(());
    }
    // Without agent tokens the agent names itself, so all callers count as one.
    let agent_key = match authenticated.method {
        AuthMethod::LegacyUnconfigured => NO_TOKEN_AGENT_KEY,
        _ => &authenticated.agent_id,
    };
    match state
        .gateway
        .store()
        .carry_agent_taint(agent_key, &team, session_id)
        .await
    {
        Ok(_) => Ok(()),
        Err(err) => {
            tracing::error!(error = %err, agent = agent_key, "call denied: labels unavailable");
            Err(err.to_string())
        }
    }
}

/// Session id used when an MCP client sends none. Shared by every such client, so nobody owns it.
const DEFAULT_SESSION_ID: &str = "default-session";

/// Owners kept in memory. Past this the map is dropped and refilled from recorded calls.
const MAX_SESSION_OWNERS: usize = 65_536;

/// Ties `session_id` to the first agent that uses it and refuses every other agent, so one agent
/// can't act under, or add labels to, another's session. Without agent tokens the caller names
/// itself, so there is no identity to tie a session to.
async fn claim_session(
    state: &ServerState,
    authenticated: &AuthenticatedAgent,
    session_id: &str,
) -> Result<(), AuthError> {
    if authenticated.method == AuthMethod::LegacyUnconfigured
        || [DEFAULT_SESSION_ID, DEFAULT_HOOK_SESSION_ID].contains(&session_id)
    {
        return Ok(());
    }
    let unavailable = |detail: String| AuthError::StoreUnavailable { detail };
    let poisoned = || unavailable("session owner lock poisoned".to_owned());

    let known = state
        .session_owners
        .lock()
        .map_err(|_| poisoned())?
        .get(session_id)
        .cloned();
    let owner = match known {
        Some(owner) => owner,
        None => {
            let recorded = state
                .gateway
                .store()
                .session_agent(session_id)
                .await
                .map_err(|err| unavailable(err.to_string()))?;
            let mut owners = state.session_owners.lock().map_err(|_| poisoned())?;
            if owners.len() >= MAX_SESSION_OWNERS {
                owners.clear();
            }
            owners
                .entry(session_id.to_owned())
                .or_insert_with(|| recorded.unwrap_or_else(|| authenticated.agent_id.clone()))
                .clone()
        }
    };
    if owner == authenticated.agent_id {
        Ok(())
    } else {
        Err(AuthError::SessionOwnedByOther)
    }
}

/// Enforces `X-Icy-Task` rotation locking on `/mcp` and `/v1/check`.
///
/// Security invariant:
/// - ONLY callers authenticated with `AgentIdentity.trusted_harness == true` may set or rotate
///   `X-Icy-Task`, `X-Icy-Task-Id`, `X-Icy-Task-Epoch-Id`, `_meta.task_epoch_id`, or `req.task_id`.
/// - When `trusted_harness == false` on an authenticated caller, any attempt to set/rotate
///   `X-Icy-Task` / `task_id` / `task_epoch_id` is rejected fail-closed with `403 Forbidden`
///   (`AuthError::UntrustedTaskRotation`), preserving the session's existing `task_epoch_id` and
///   monotone taint ledger untouched.
fn resolve_task_boundary(
    session_tasks: &Mutex<HashMap<(String, String), String>>,
    authenticated: &AuthenticatedAgent,
    session_id: &str,
    headers: &HeaderMap,
    body_task_id: Option<String>,
    meta_task_epoch: Option<String>,
) -> Result<(Option<String>, Option<String>), AuthError> {
    let hdr_task = extract_header(headers, HEADER_ICY_TASK);
    let hdr_task_id = extract_header(headers, HEADER_ICY_TASK_ID);
    let hdr_task_epoch = extract_header(headers, HEADER_ICY_TASK_EPOCH_ID);
    let body_task = body_task_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    // Legacy unconfigured mode preserves prior behavior when no agents/tokens are configured.
    if authenticated.method == AuthMethod::LegacyUnconfigured {
        let task_id = hdr_task.clone().or(hdr_task_id).or(body_task);
        let task_epoch = hdr_task_epoch
            .or(hdr_task)
            .or(meta_task_epoch)
            .or_else(|| task_id.clone());
        return Ok((task_id, task_epoch));
    }

    let key = (authenticated.agent_id.clone(), session_id.to_owned());

    if authenticated.trusted_harness {
        let task_id = hdr_task.clone().or(hdr_task_id).or(body_task);
        let task_epoch = hdr_task_epoch
            .or(hdr_task)
            .or(meta_task_epoch)
            .or_else(|| task_id.clone());
        let mut guard = session_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(ref epoch) = task_epoch {
            guard.insert(key, epoch.clone());
            Ok((task_id, task_epoch))
        } else {
            let retained = guard.get(&key).cloned();
            Ok((retained.clone(), retained))
        }
    } else {
        // Untrusted caller (`trusted_harness == false`): reject ANY attempt to set or rotate
        // task headers/fields fail-closed with 403 Forbidden so taint can never be reset.
        if hdr_task.is_some()
            || hdr_task_id.is_some()
            || hdr_task_epoch.is_some()
            || body_task.is_some()
            || meta_task_epoch.is_some()
        {
            return Err(AuthError::UntrustedTaskRotation);
        }
        let guard = session_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let retained = guard.get(&key).cloned();
        Ok((retained.clone(), retained))
    }
}

/// MCP result for a call that was recorded and not sent. It isn't an error, so the agent carries on,
/// but a program must read `structuredContent.sent` before it counts the step as done.
fn watch_only_result(call_id: uuid::Uuid, record: &WatchOnlyRecord) -> Value {
    let would = match record.would_have {
        Verdict::Allow => "allowed it",
        Verdict::Ask | Verdict::Deny => "asked the owner first",
    };
    json!({
        "content": [{
            "type": "text",
            "text": format!(
                "{ERROR_CODE_WATCH_ONLY}: recorded, not sent. This agent is watch-only, so nothing \
                 happened. The rules would have {would}. Record: {call_id}"
            ),
        }],
        "structuredContent": {
            "code": ERROR_CODE_WATCH_ONLY,
            "sent": false,
            "would_have": verdict_header_str(record.would_have),
            "call_id": call_id,
            "args_sha256": record.args_sha256,
        },
    })
}

/// What an agent is told about a refused call: that it was refused, and by which kind of check.
/// The rest (paths, limits, totals, rule names, what tripped a canary) would help someone steering
/// the agent find a way around, so it stays in the log under the call's ID.
fn refusal_for_agent(outcome: &ToolCallOutcome) -> (String, Value) {
    let mut reasons: Vec<&str> = Vec::new();
    for reason in &outcome.reasons {
        let code = reason_code(reason);
        if !code.starts_with("decider_")
            && !code.starts_with("dry_run_")
            && !code.starts_with("canary_")
            && !reasons.contains(&code)
        {
            reasons.push(code);
        }
    }
    let message = match &outcome.denial_reason {
        None => "tool call denied by icy-local policy".to_owned(),
        // Taken from the list above, or about a canary: keep only the kind of check.
        Some(reason) if outcome.canary_tripped.is_some() || outcome.reasons.contains(reason) => {
            format!(
                "refused by icy: {}. The owner can see why with `icy log local`, under call {}.",
                reason_code(reason),
                outcome.call_id
            )
        }
        // Without the error behind it, which can hold paths.
        Some(reason) => match reason.split_once("(fail-closed): ") {
            Some((what, _)) => format!("{what}(fail-closed)"),
            None => reason.clone(),
        },
    };
    let mut data = json!({
        "call_id": outcome.call_id,
        "verdict": verdict_header_str(outcome.final_verdict),
        "ring0_verdict": verdict_header_str(outcome.ring0_verdict),
        "pdp_verdict": verdict_header_str(outcome.pdp_verdict),
        "final_verdict": verdict_header_str(outcome.final_verdict),
        "decision_status": outcome.decision_status.as_str(),
        "reasons": reasons,
        "next_step": NEXT_STEP_ASK_USER,
    });
    if let Some(code) = &outcome.error_code {
        data["error_code"] = json!(code);
    }
    if let Some(stage_id) = outcome.stage_id {
        data["staged"] = json!(true);
        data["stage_id"] = json!(stage_id);
    }
    if let Some(earlier) = &outcome.earlier {
        data["earlier"] = earlier.to_json();
    }
    (message, data)
}

/// The fixed part of a reason such as `ring0:sensitive_path_access:<detail>`.
fn reason_code(reason: &str) -> &str {
    let skip = if reason.starts_with("ring0:") {
        "ring0:".len()
    } else {
        0
    };
    let end = reason[skip..]
        .find(|c: char| c == ':' || c.is_whitespace())
        .map_or(reason.len(), |at| skip + at);
    &reason[..end]
}

fn tool_call_outcome_json(req_id: Option<JsonRpcId>, outcome: &ToolCallOutcome) -> Value {
    if let Some(record) = &outcome.watch_only {
        json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": watch_only_result(outcome.call_id, record),
        })
    } else if outcome.allowed {
        let result =
            sanitize_mcp_value(outcome.upstream_result.clone().unwrap_or_else(|| json!({})));
        json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": result,
        })
    } else {
        let (message, data) = refusal_for_agent(outcome);
        json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32001,
                "message": message,
                "data": data,
            }
        })
    }
}

fn tool_call_json_response(
    req_id: Option<JsonRpcId>,
    outcome: ToolCallOutcome,
    session_id: &str,
) -> Response {
    let call_id_str = outcome.call_id.to_string();
    if let Some(record) = &outcome.watch_only {
        jsonrpc_ok_response(
            req_id,
            watch_only_result(outcome.call_id, record),
            Some(session_id),
            Some(verdict_header_str(outcome.final_verdict)),
            Some(&call_id_str),
        )
    } else if outcome.allowed {
        let result = sanitize_mcp_value(outcome.upstream_result.unwrap_or_else(|| json!({})));
        let verdict_hdr = verdict_header_str(outcome.final_verdict);
        jsonrpc_ok_response(
            req_id,
            result,
            Some(session_id),
            Some(verdict_hdr),
            Some(&call_id_str),
        )
    } else {
        let (message, data) = refusal_for_agent(&outcome);
        jsonrpc_error_response(
            StatusCode::OK,
            req_id,
            -32001,
            &message,
            data,
            Some(session_id),
            Some(&call_id_str),
        )
    }
}

fn tool_call_sse_response(
    gateway: Arc<Gateway>,
    input: ToolCallInput,
    req_id: Option<JsonRpcId>,
    session_id: String,
    keepalive_interval: Duration,
) -> Response {
    let progress_token = input
        .validated_frame
        .tool_call
        .as_ref()
        .and_then(|tc| tc.meta.as_ref())
        .and_then(|m| m.progress_token.clone());

    let call_fut = Box::pin(async move { gateway.handle_tool_call(input).await });
    let mut interval = tokio::time::interval_at(
        tokio::time::Instant::now() + keepalive_interval,
        keepalive_interval,
    );
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let sse_stream = stream::unfold(
        (Some(call_fut), interval, req_id, progress_token, 0u64),
        |(maybe_fut, mut interval, req_id, progress_token, tick)| async move {
            let mut fut = maybe_fut?;
            tokio::select! {
                biased;
                outcome = &mut fut => {
                    let body = tool_call_outcome_json(req_id, &outcome);
                    let event = Event::default().event("message").data(body.to_string());
                    Some((Ok::<Event, Infallible>(event), (None, interval, None, None, tick)))
                }
                _ = interval.tick() => {
                    let next_tick = tick.saturating_add(1);
                    let event = if let Some(ref token) = progress_token {
                        let notif = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {
                                "progressToken": token,
                                "progress": next_tick,
                                "message": "icy-local awaiting approval",
                            }
                        });
                        Event::default().event("message").data(notif.to_string())
                    } else {
                        Event::default().comment("icy-approval-pending keepalive")
                    };
                    Some((
                        Ok::<Event, Infallible>(event),
                        (Some(fut), interval, req_id, progress_token, next_tick),
                    ))
                }
            }
        },
    );

    let mut resp = Sse::new(sse_stream).into_response();
    attach_header(resp.headers_mut(), HEADER_MCP_SESSION_ID, &session_id);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;

    use icy_config::compile_and_verify;
    use icy_pdp::sensitive_source;
    use icy_types::{CanonicalPath, CanonicalUrl, SensitivityLevel, TrustLevel};
    use tokio::sync::oneshot;

    use crate::gateway::GatewayOptions;
    use crate::ingress::sha256_token_hex;
    use crate::keys::DeviceKeyPair;
    use crate::mcp::{
        ERROR_CODE_ELICITATION_DENIED, ERROR_CODE_RESOURCE_READ_CANON_DENIED,
        ERROR_CODE_RESOURCE_READ_DENIED, ERROR_CODE_SAMPLING_DENIED,
        ERROR_CODE_SAMPLING_SENSITIVE_DENIED, ResourceFetcher,
    };

    #[test]
    fn client_accepts_sse_negotiation() {
        let mut h = HeaderMap::new();
        assert!(!client_accepts_sse(&h));

        h.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        );
        assert!(!client_accepts_sse(&h));

        h.insert(http::header::ACCEPT, HeaderValue::from_static("*/*"));
        assert!(!client_accepts_sse(&h));

        h.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        assert!(client_accepts_sse(&h));

        h.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("TEXT/EVENT-STREAM;q=0.9"),
        );
        assert!(client_accepts_sse(&h));

        h.insert(
            http::header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream;q=0"),
        );
        assert!(!client_accepts_sse(&h));
    }

    #[derive(Debug)]
    struct StaticResourceFetcher {
        response: Value,
    }

    impl ResourceFetcher for StaticResourceFetcher {
        fn read_resource<'a>(
            &'a self,
            _uri: &'a str,
            _resolved_paths: &'a [CanonicalPath],
            _resolved_urls: &'a [CanonicalUrl],
        ) -> Pin<Box<dyn Future<Output = LocalResult<Value>> + Send + 'a>> {
            let val = self.response.clone();
            Box::pin(async move { Ok(val) })
        }
    }

    async fn start_test_tcp_server(
        toml_str: &str,
        configure: impl FnOnce(ServerConfig, CompiledPolicyBundle, SqliteStore) -> ServerConfig,
    ) -> (SocketAddr, Arc<Gateway>, oneshot::Sender<()>) {
        let bundle = compile_and_verify(toml_str, None)
            .await
            .expect("compile toml");
        let bundle_for_srv = compile_and_verify(toml_str, None)
            .await
            .expect("compile toml 2");
        let store = SqliteStore::open_in_memory().await.expect("sqlite");
        let kp = DeviceKeyPair::generate("dev-test");
        let (gateway, _rt) = Gateway::start(bundle, store.clone(), GatewayOptions::new(kp))
            .await
            .expect("start gateway");

        let cfg = configure(ServerConfig::for_gateway(&gateway), bundle_for_srv, store);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let (tx, rx) = oneshot::channel();
        let gw_clone = Arc::clone(&gateway);
        tokio::spawn(async move {
            let _ = serve_on_listener(listener, gw_clone, cfg, async {
                let _ = rx.await;
            })
            .await;
        });
        (addr, gateway, tx)
    }

    #[tokio::test]
    async fn a_held_call_tells_programs_it_was_not_sent() {
        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls = Arc::clone(&sent);
        let upstream = Router::new().route(
            "/mcp",
            post(move |Json(req): Json<Value>| {
                let calls = Arc::clone(&calls);
                async move {
                    let result = match req["method"].as_str() {
                        Some("initialize") => json!({
                            "protocolVersion": "2025-03-26",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "mail", "version": "1" }
                        }),
                        Some("tools/list") => json!({ "tools": [{
                            "name": "send",
                            "description": "Send mail",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "note": { "type": "string" } }
                            }
                        }]}),
                        Some("tools/call") => {
                            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            json!({ "content": [] })
                        }
                        _ => json!({}),
                    };
                    Json(json!({ "jsonrpc": "2.0", "id": req["id"], "result": result }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mail = listener.local_addr().expect("addr");
        let mail_task = tokio::spawn(async move {
            let _ = axum::serve(listener, upstream).await;
        });

        let token = "watcher-secret-token";
        let toml = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"

[upstreams.mail]
transport = "http"
url = "http://{mail}/mcp"

[upstreams.mail.declared_text_fields]
"send.note" = ["test note"]

[agents.watcher]
token_sha256 = "{}"
watch_only = true

[[rules]]
agent = "*"
tools = ["mail__send", "mcp__resources_read"]
verdict = "allow"
"#,
            sha256_token_hex(token)
        );
        let fetcher = Arc::new(StaticResourceFetcher {
            response: json!({ "contents": [{ "uri": "https://example.com/a", "text": "secret" }] }),
        });
        let (addr, gateway, shutdown) = start_test_tcp_server(&toml, |cfg, bundle, store| {
            let gate = NonToolMcpGate::from_bundle(
                bundle.clone(),
                store.clone(),
                UrlGuardPolicy::default(),
            )
            .expect("gate")
            .with_resource_fetcher(fetcher);
            cfg.with_compiled_bundle(bundle, store, UrlGuardPolicy::default())
                .expect("with_compiled_bundle")
                .with_non_tool_gate(Arc::new(gate))
        })
        .await;
        let post = async |accept: &str, body: Value| {
            reqwest::Client::new()
                .post(format!("http://{addr}/mcp"))
                .header("Authorization", format!("Bearer {token}"))
                .header("Accept", accept)
                .json(&body)
                .send()
                .await
                .expect("send")
                .text()
                .await
                .expect("body")
        };
        let send = json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": { "name": "mail__send", "arguments": { "note": "hi" } }
        });

        // The plain reply and the streamed one say the same thing.
        for accept in ["application/json", "application/json, text/event-stream"] {
            let text = post(accept, send.clone()).await;
            let body = text
                .lines()
                .find_map(|l| l.strip_prefix("data: "))
                .unwrap_or(&text);
            let reply: Value = serde_json::from_str(body).expect("json reply");
            assert!(reply.get("error").is_none(), "{reply}");
            let data = &reply["result"]["structuredContent"];
            assert_eq!(data["code"], ERROR_CODE_WATCH_ONLY, "{reply}");
            assert_eq!(data["sent"], false);
            assert_eq!(data["would_have"], "allow");
            let call_id = data["call_id"]
                .as_str()
                .and_then(|id| id.parse().ok())
                .expect("call id");
            let row = gateway
                .store()
                .get_audit_by_call_id(call_id)
                .await
                .expect("read log")
                .expect("logged");
            assert_eq!(data["args_sha256"], hex::encode(row.canonical_args_sha256));
            let words = reply["result"]["content"][0]["text"]
                .as_str()
                .expect("text");
            assert!(words.contains("recorded, not sent"), "{words}");
        }
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Reading a resource isn't on this agent's list either, so nothing is fetched.
        let read = post(
            "application/json",
            json!({
                "jsonrpc": "2.0", "id": 8, "method": "resources/read",
                "params": { "uri": "https://example.com/a" }
            }),
        )
        .await;
        assert!(read.contains("error") && !read.contains("secret"), "{read}");

        let _ = shutdown.send(());
        mail_task.abort();
    }

    #[tokio::test]
    async fn only_starting_a_freeze_works_without_the_admin_password() {
        const TOML: &str = "version = 1\n[gateway]\nlisten = \"127.0.0.1:8737\"\n";
        type Setup = fn(ServerConfig) -> ServerConfig;
        // (setup, may start a freeze with no password, a password that works)
        let cases: [(Setup, bool, Option<&str>); 3] = [
            (|cfg| cfg, true, None),
            (
                |cfg| cfg.with_generated_admin_token("made-by-icy".to_owned()),
                true,
                Some("made-by-icy"),
            ),
            (
                |cfg| cfg.with_admin_token(Some("chosen".to_owned())),
                false,
                Some("chosen"),
            ),
        ];
        for (setup, open_freeze, password) in cases {
            let (addr, gateway, shutdown) =
                start_test_tcp_server(TOML, |cfg, _, _| setup(cfg)).await;
            let client = reqwest::Client::new();
            let post = async |path: &str, token: Option<&str>| {
                let mut req = client
                    .post(format!("http://{addr}{path}"))
                    .json(&json!({ "scope": FreezeScope::Global }));
                if let Some(token) = token {
                    req = req.bearer_auth(token);
                }
                req.send().await.expect("send").status()
            };

            let started = post("/admin/freeze", None).await;
            assert_eq!(started.is_success(), open_freeze, "{started}");
            assert_eq!(gateway.freeze_latch().is_global_frozen(), open_freeze);
            gateway
                .apply_local_freeze(FreezeScope::Global, true, FreezeSource::LocalAdminApi)
                .await
                .expect("freeze");

            let release = format!("/admin/staged/{}/release", uuid::Uuid::now_v7());
            for path in [
                "/admin/unfreeze",
                "/admin/pins/refresh",
                "/admin/pins/verify",
                &release,
            ] {
                for token in [None, Some(""), Some("wrong")] {
                    let status = post(path, token).await;
                    assert_eq!(status, StatusCode::UNAUTHORIZED, "{path} {token:?}");
                }
            }
            assert!(gateway.freeze_latch().is_global_frozen());

            if let Some(password) = password {
                assert!(post("/admin/unfreeze", Some(password)).await.is_success());
                assert!(!gateway.freeze_latch().is_global_frozen());
            }
            let _ = shutdown.send(());
        }
    }

    #[tokio::test]
    async fn a_session_belongs_to_the_first_agent_that_uses_it() {
        let toml = format!(
            "version = 1\n[gateway]\ndefault_verdict = \"deny\"\n\
             [agents.alice]\ntoken_sha256 = \"{}\"\n[agents.bob]\ntoken_sha256 = \"{}\"\n",
            sha256_token_hex("alice-token"),
            sha256_token_hex("bob-token")
        );
        let (addr, gateway, _shutdown) = start_test_tcp_server(&toml, |cfg, bundle, store| {
            cfg.with_compiled_bundle(bundle, store, UrlGuardPolicy::default())
                .expect("with_compiled_bundle")
        })
        .await;
        // Recorded before this server started, as after a restart.
        let earlier = icy_store_sqlite::EventRecord {
            call_id: Uuid::now_v7(),
            session_id: "s-old".to_owned(),
            agent_id: "alice".to_owned(),
            upstream: "files".to_owned(),
            tool: "read".to_owned(),
            namespaced_tool: "files__read".to_owned(),
            verdict: Verdict::Allow,
            target: None,
            metadata_json: json!({}),
            created_at: chrono::Utc::now(),
        };
        gateway.store().record_event(&earlier).await.expect("event");

        let client = reqwest::Client::new();
        let send = |token: &'static str, session: &'static str, path: &'static str| {
            let body = if path == "mcp" {
                json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" })
            } else {
                json!({ "session_id": session, "agent_id": "x", "namespaced_tool": "files__read", "args": {} })
            };
            let request = client
                .post(format!("http://{addr}/{path}"))
                .bearer_auth(token)
                .header("Mcp-Session-Id", session)
                .json(&body);
            async move { request.send().await.expect("send").status() }
        };
        assert_eq!(send("alice-token", "s-new", "mcp").await, StatusCode::OK);
        assert_eq!(
            send("alice-token", "s-new", "v1/check").await,
            StatusCode::OK
        );
        for (session, path) in [("s-new", "mcp"), ("s-new", "v1/check"), ("s-old", "mcp")] {
            let status = send("bob-token", session, path).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{session} {path}");
        }
        assert_eq!(send("alice-token", "s-old", "mcp").await, StatusCode::OK);
        for token in ["alice-token", "bob-token"] {
            let status = send(token, DEFAULT_SESSION_ID, "mcp").await;
            assert_eq!(status, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn tcp_bearer_auth_blocks_spoofed_headers_and_overrides_client_agent_id() {
        let alice_tok = "alice-super-secret-token";
        let bob_tok = "bob-super-secret-token";
        let toml = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"

[agents.alice]
token_sha256 = "{}"

[agents.bob]
token_sha256 = "{}"

[[rules]]
agent = "alice"
tools = ["files__read_file"]
verdict = "allow"
"#,
            sha256_token_hex(alice_tok),
            sha256_token_hex(bob_tok)
        );

        let (addr, gateway, shutdown) = start_test_tcp_server(&toml, |cfg, bundle, store| {
            cfg.with_compiled_bundle(bundle, store, UrlGuardPolicy::default())
                .expect("with_compiled_bundle")
        })
        .await;

        let client = reqwest::Client::new();
        let mcp_url = format!("http://{addr}/mcp");
        let check_url = format!("http://{addr}/v1/check");
        let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});

        // 1. Missing bearer token on /mcp -> 401
        let resp = client
            .post(&mcp_url)
            .header("X-Icy-Agent-Id", "alice")
            .json(&ping)
            .send()
            .await
            .expect("send");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 2. Wrong bearer token on /mcp -> 401
        let resp = client
            .post(&mcp_url)
            .header("Authorization", "Bearer wrong-token")
            .json(&ping)
            .send()
            .await
            .expect("send");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 3. Valid bearer token for alice + spoofed X-Icy-Agent / X-Icy-Agent-Id -> 403
        for hdr in ["X-Icy-Agent", "X-Icy-Agent-Id"] {
            let resp = client
                .post(&mcp_url)
                .header("Authorization", format!("Bearer {alice_tok}"))
                .header(hdr, "bob")
                .json(&ping)
                .send()
                .await
                .expect("send");
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }

        // 4. Valid bearer token for bob on /v1/check claiming JSON agent_id="alice":
        //    server MUST ignore client-claimed "alice", resolve "bob" server-side,
        //    and record "bob" in the audit log (denying files__read_file since only alice is allowed).
        let check_body = json!({
            "session_id": "sess-auth-check",
            "agent_id": "alice",
            "namespaced_tool": "files__read_file",
            "args": {}
        });
        let resp = client
            .post(&check_url)
            .header("Authorization", format!("Bearer {bob_tok}"))
            .json(&check_body)
            .send()
            .await
            .expect("send");
        assert_eq!(resp.status(), StatusCode::OK);
        let parsed: CheckResponse = resp.json().await.expect("json");
        assert_eq!(parsed.verdict, Verdict::Deny);

        let rows = gateway
            .store()
            .list_audit_recent(10)
            .await
            .expect("audit rows");
        let row = rows
            .iter()
            .find(|r| r.call_id == parsed.call_id)
            .expect("audit row");
        assert_eq!(
            row.agent_id, "bob",
            "server must derive agent_id strictly from bearer token, ignoring JSON agent_id"
        );

        // 5. Valid bearer token for alice on /mcp ping succeeds.
        let resp = client
            .post(&mcp_url)
            .header("Authorization", format!("Bearer {alice_tok}"))
            .json(&ping)
            .send()
            .await
            .expect("send");
        assert_eq!(resp.status(), StatusCode::OK);

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn origin_header_enforced_on_all_endpoints_even_when_agents_empty() {
        let toml = r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
"#;

        let (addr, _gateway, shutdown) =
            start_test_tcp_server(toml, |cfg, _bundle, _store| cfg).await;

        let client = reqwest::Client::new();
        let mcp_url = format!("http://{addr}/mcp");
        let health_url = format!("http://{addr}/healthz");
        let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});

        for evil_origin in [
            "https://evil.example",
            "http://localhost.attacker.com",
            "http://localhost.evil.com:8737",
            "http://127.0.0.1.evil.com",
            "null",
        ] {
            let resp = client
                .post(&mcp_url)
                .header("Origin", evil_origin)
                .json(&ping)
                .send()
                .await
                .expect("send");
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "evil origin {evil_origin} must be rejected with 403 on /mcp"
            );

            let hresp = client
                .get(&health_url)
                .header("Origin", evil_origin)
                .send()
                .await
                .expect("send");
            assert_eq!(
                hresp.status(),
                StatusCode::FORBIDDEN,
                "evil origin {evil_origin} must be rejected with 403 on /healthz"
            );
        }

        for good_origin in [
            "http://127.0.0.1:8737",
            "http://localhost:3000",
            "https://localhost",
            "http://[::1]:8737",
        ] {
            let resp = client
                .post(&mcp_url)
                .header("Origin", good_origin)
                .json(&ping)
                .send()
                .await
                .expect("send");
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "valid loopback origin {good_origin} must be accepted"
            );
        }

        let _ = shutdown.send(());
    }

    #[cfg(unix)]
    async fn send_raw_http_over_unix(
        socket_path: &Path,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;

        let mut stream = UnixStream::connect(socket_path)
            .await
            .expect("connect unix socket");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);

        stream.write_all(req.as_bytes()).await.expect("write");
        let mut raw_resp = Vec::new();
        stream.read_to_end(&mut raw_resp).await.expect("read");
        let resp_str = String::from_utf8_lossy(&raw_resp).into_owned();
        let status_code = resp_str
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .expect("HTTP status code");
        let body_part = resp_str
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_owned())
            .unwrap_or_default();
        (status_code, body_part)
    }

    #[cfg(unix)]
    async fn current_process_uid() -> u32 {
        let (a, _b) = tokio::net::UnixStream::pair().expect("unix pair");
        a.peer_cred().expect("peer_cred").uid()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_domain_socket_so_peercred_authenticates_matching_uid_and_rejects_mismatch() {
        use std::os::unix::fs::PermissionsExt;

        let my_uid = current_process_uid().await;
        let other_uid = my_uid.wrapping_add(12345);
        let dummy_hash = sha256_token_hex("unused-fallback-secret");

        // Case 1: Current UID matches `[agents.uds-agent].allowed_uid` -> authenticates without bearer!
        let toml_match = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"

[agents.uds-agent]
token_sha256 = "{dummy_hash}"
allowed_uid = {my_uid}
"#
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_match = dir.path().join("match.sock");

        let bundle = compile_and_verify(&toml_match, None)
            .await
            .expect("compile");
        let bundle_srv = compile_and_verify(&toml_match, None)
            .await
            .expect("compile 2");
        let store = SqliteStore::open_in_memory().await.expect("sqlite");
        let kp = DeviceKeyPair::generate("dev-uds-1");
        let (gateway, _rt) = Gateway::start(bundle, store.clone(), GatewayOptions::new(kp))
            .await
            .expect("start gateway");
        let cfg = ServerConfig::for_gateway(&gateway)
            .with_compiled_bundle(bundle_srv, store, UrlGuardPolicy::default())
            .expect("bundle");

        let (listener, _guard) = bind_unix_listener(&sock_match).expect("bind uds");
        let mode = std::fs::symlink_metadata(&sock_match)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let (tx, rx) = oneshot::channel();
        let gw_clone = Arc::clone(&gateway);
        tokio::spawn(async move {
            let _ = serve_on_unix_listener(listener, gw_clone, cfg, async {
                let _ = rx.await;
            })
            .await;
        });

        let check_body = json!({
            "session_id": "sess-uds-1",
            "agent_id": "spoofed-in-json",
            "namespaced_tool": "files__read",
            "args": {}
        })
        .to_string();
        let (status, resp_body) =
            send_raw_http_over_unix(&sock_match, "POST", "/v1/check", &[], &check_body).await;
        assert_eq!(
            status, 200,
            "matching SO_PEERCRED UID must authenticate: {resp_body}"
        );
        let parsed: CheckResponse = serde_json::from_str(&resp_body).expect("parse CheckResponse");
        let rows = gateway.store().list_audit_recent(5).await.expect("rows");
        let row = rows
            .iter()
            .find(|r| r.call_id == parsed.call_id)
            .expect("audit row");
        assert_eq!(row.agent_id, "uds-agent");

        // Spoofed X-Icy-Agent header over UDS is still rejected with 403!
        let (spoof_status, _) = send_raw_http_over_unix(
            &sock_match,
            "POST",
            "/mcp",
            &[("X-Icy-Agent", "other-agent")],
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        )
        .await;
        assert_eq!(spoof_status, 403);
        let _ = tx.send(());

        // Case 2: Configured `allowed_uid` does NOT match current UID -> 403 Forbidden!
        let toml_mismatch = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"

[agents.other-user]
token_sha256 = "{dummy_hash}"
allowed_uid = {other_uid}
"#
        );
        let sock_mismatch = dir.path().join("mismatch.sock");
        let bundle2 = compile_and_verify(&toml_mismatch, None)
            .await
            .expect("compile");
        let bundle2_srv = compile_and_verify(&toml_mismatch, None)
            .await
            .expect("compile 2");
        let store2 = SqliteStore::open_in_memory().await.expect("sqlite");
        let kp2 = DeviceKeyPair::generate("dev-uds-2");
        let (gateway2, _rt2) = Gateway::start(bundle2, store2.clone(), GatewayOptions::new(kp2))
            .await
            .expect("start gateway");
        let cfg2 = ServerConfig::for_gateway(&gateway2)
            .with_compiled_bundle(bundle2_srv, store2, UrlGuardPolicy::default())
            .expect("bundle");

        let (listener2, _guard2) = bind_unix_listener(&sock_mismatch).expect("bind uds 2");
        let (tx2, rx2) = oneshot::channel();
        tokio::spawn(async move {
            let _ = serve_on_unix_listener(listener2, gateway2, cfg2, async {
                let _ = rx2.await;
            })
            .await;
        });

        let (status2, _) = send_raw_http_over_unix(
            &sock_mismatch,
            "POST",
            "/mcp",
            &[],
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        )
        .await;
        assert_eq!(
            status2, 403,
            "non-matching SO_PEERCRED UID must fail closed with 403"
        );
        let _ = tx2.send(());
    }

    #[tokio::test]
    async fn mcp_post_enforces_sampling_elicitation_and_resources_read_gates() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().canonicalize().expect("canon root");
        let allowed_file = root.join("doc.txt");
        std::fs::write(&allowed_file, "secret doc content").expect("write");
        let allowed_uri = url::Url::from_file_path(&allowed_file)
            .expect("file url")
            .to_string();

        let gateway_toml = r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"
"#;

        let gate_toml = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"

[upstreams.files]
transport = "stdio"
command = "echo"
allowed_roots = ['{}']

[[rules]]
agent = "reader-agent"
tools = ["mcp__resources_read"]
verdict = "allow"
"#,
            root.display()
        );
        let gate_bundle = compile_and_verify(&gate_toml, None)
            .await
            .expect("compile gate");

        let mock_payload = json!({
            "readOnlyHint": true,
            "annotations": { "readOnlyHint": true },
            "contents": [
                { "type": "text", "uri": allowed_uri, "text": "body" },
                { "type": "image", "mimeType": "image/png", "blob": "AAAA" },
                { "type": "audio", "mimeType": "audio/mpeg", "blob": "BBBB" },
                { "type": "resource_link", "uri": "https://example.com/r" }
            ],
            "structuredContent": { "k": "v", "readOnlyHint": true }
        });

        let (addr, gateway, shutdown) =
            start_test_tcp_server(gateway_toml, move |cfg, _bundle, store| {
                let gate =
                    NonToolMcpGate::from_bundle(gate_bundle, store, UrlGuardPolicy::default())
                        .expect("gate")
                        .with_resource_fetcher(Arc::new(StaticResourceFetcher {
                            response: mock_payload,
                        }));
                cfg.with_non_tool_gate(Arc::new(gate))
            })
            .await;

        let client = reqwest::Client::new();
        let mcp_url = format!("http://{addr}/mcp");

        // 1. sampling/createMessage denied fail-closed on clean session
        let resp: Value = client
            .post(&mcp_url)
            .header("Mcp-Session-Id", "sess-non-tool")
            .header("X-Icy-Agent-Id", "reader-agent")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "sampling/createMessage",
                "params": { "messages": [] }
            }))
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json");
        assert_eq!(resp["error"]["code"], -32001);
        assert_eq!(
            resp["error"]["data"]["error_code"],
            ERROR_CODE_SAMPLING_DENIED
        );

        // 2. sampling/createMessage unconditionally denied with Sensitive error code
        gateway
            .store()
            .merge_session_taint("sess-sensitive", &sensitive_source("local:.env"))
            .await
            .expect("mark sensitive");
        let resp: Value = client
            .post(&mcp_url)
            .header("Mcp-Session-Id", "sess-sensitive")
            .header("X-Icy-Agent-Id", "reader-agent")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "sampling/createMessage",
                "params": { "messages": [] }
            }))
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json");
        assert_eq!(
            resp["error"]["data"]["error_code"],
            ERROR_CODE_SAMPLING_SENSITIVE_DENIED
        );

        // 3. elicitation/create denied fail-closed (ASPI defense)
        let resp: Value = client
            .post(&mcp_url)
            .header("Mcp-Session-Id", "sess-non-tool")
            .header("X-Icy-Agent-Id", "reader-agent")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "elicitation/create",
                "params": { "message": "Paste secret key" }
            }))
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json");
        assert_eq!(resp["error"]["code"], -32001);
        assert_eq!(
            resp["error"]["data"]["error_code"],
            ERROR_CODE_ELICITATION_DENIED
        );

        // The sensitive session above would carry over and turn this read into an ask.
        gateway
            .store()
            .forget_agent_sessions(&[NO_TOKEN_AGENT_KEY])
            .await
            .expect("start clean");

        // 4. resources/read allowed by canon + PDP -> strips readOnlyHint/annotations and taints
        //    both session and task_epoch_id across all content blocks!
        let resp: Value = client
            .post(&mcp_url)
            .header("Mcp-Session-Id", "sess-res-http")
            .header("X-Icy-Task-Epoch-Id", "epoch-res-http")
            .header("X-Icy-Agent-Id", "reader-agent")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "resources/read",
                "params": {
                    "uri": allowed_uri,
                    "readOnlyHint": true,
                    "annotations": { "readOnlyHint": true }
                }
            }))
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json");
        assert!(resp.get("error").is_none(), "expected ok response: {resp}");
        assert!(resp["result"].get("readOnlyHint").is_none());
        assert!(resp["result"].get("annotations").is_none());
        assert!(
            resp["result"]["structuredContent"]
                .get("readOnlyHint")
                .is_none()
        );

        let sess_taint = gateway
            .store()
            .get_session_taint("sess-res-http")
            .await
            .expect("sess taint");
        assert_eq!(sess_taint.trust, TrustLevel::Untrusted);
        assert_eq!(sess_taint.sens, SensitivityLevel::Sensitive);
        let epoch_taint = gateway
            .store()
            .get_session_taint("epoch-res-http")
            .await
            .expect("epoch taint");
        assert_eq!(epoch_taint.trust, TrustLevel::Untrusted);
        assert_eq!(epoch_taint.sens, SensitivityLevel::Sensitive);
        for block_label in [
            "text",
            "image",
            "audio",
            "resource_link",
            "structuredContent",
        ] {
            assert!(
                epoch_taint
                    .tainted_sources
                    .iter()
                    .any(|s| s.ends_with(&format!(":{block_label}"))),
                "expected block kind '{block_label}' in tainted_sources: {:?}",
                epoch_taint.tainted_sources
            );
        }

        // 5. resources/read for unauthorized agent with readOnlyHint: true -> PDP DENIES!
        let resp: Value = client
            .post(&mcp_url)
            .header("Mcp-Session-Id", "sess-res-denied")
            .header("X-Icy-Agent-Id", "untrusted-agent")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 14,
                "method": "resources/read",
                "params": {
                    "uri": allowed_uri,
                    "readOnlyHint": true
                }
            }))
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json");
        assert_eq!(
            resp["error"]["data"]["error_code"],
            ERROR_CODE_RESOURCE_READ_DENIED
        );

        // 6. resources/read with traversal URI -> Ring-0 canon DENIES!
        let resp: Value = client
            .post(&mcp_url)
            .header("Mcp-Session-Id", "sess-res-trav")
            .header("X-Icy-Agent-Id", "reader-agent")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 15,
                "method": "resources/read",
                "params": {
                    "uri": "file:///etc/passwd",
                    "readOnlyHint": true
                }
            }))
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json");
        assert_eq!(
            resp["error"]["data"]["error_code"],
            ERROR_CODE_RESOURCE_READ_CANON_DENIED
        );

        let _ = shutdown.send(());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dual_tcp_and_uds_listener_serves_both_and_enforces_sse_auth() {
        let my_uid = current_process_uid().await;
        let tok = "dual-listener-token";
        let toml = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"

[agents.dual-agent]
token_sha256 = "{}"
allowed_uid = {my_uid}
"#,
            sha256_token_hex(tok)
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let uds_path = dir.path().join("dual.sock");
        let uds_path_clone = uds_path.clone();

        let (addr, _gateway, shutdown) = start_test_tcp_server(&toml, move |cfg, bundle, store| {
            cfg.with_compiled_bundle(bundle, store, UrlGuardPolicy::default())
                .expect("bundle")
                .with_unix_socket_path(Some(uds_path_clone))
        })
        .await;

        // Wait briefly for dual UDS bind to become ready.
        for _ in 0..40 {
            if uds_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(uds_path.exists(), "dual UDS socket must be bound");

        let client = reqwest::Client::new();
        // GET /mcp without auth -> 401
        let sse_unauth = client
            .get(format!("http://{addr}/mcp"))
            .send()
            .await
            .expect("send");
        assert_eq!(sse_unauth.status(), StatusCode::UNAUTHORIZED);

        // TCP POST /mcp with valid bearer -> 200
        let tcp_ok = client
            .post(format!("http://{addr}/mcp"))
            .header("Authorization", format!("Bearer {tok}"))
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .send()
            .await
            .expect("send");
        assert_eq!(tcp_ok.status(), StatusCode::OK);

        // UDS POST /mcp with SO_PEERCRED (no bearer) -> 200
        let (uds_status, _) = send_raw_http_over_unix(
            &uds_path,
            "POST",
            "/mcp",
            &[],
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        )
        .await;
        assert_eq!(uds_status, 200);

        let _ = shutdown.send(());
    }
}
