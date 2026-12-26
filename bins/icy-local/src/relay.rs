//! Outbound persistent WebSocket (`wss://` / loopback `ws://`) relay client to `icy-cloud`.
//!
//! Security invariants:
//! - Only connects to `wss://` endpoints (or explicit loopback `ws://127.0.0.1:` / `ws://[::1]:`
//!   for local/e2e testing).
//! - Authenticates every connection via Ed25519 challenge-response (`CloudToDevice::AuthChallenge`
//!   → `DeviceToCloud::AuthChallengeResponse`) before sending any approvals or audit batches.
//! - Delegates incoming `ApprovalDecision` and `FreezeCommand` frames to [`RelayHandler`], which
//!   MUST verify `cloud_sig` (and `body_sha256` for approvals) with the configured cloud
//!   `VerifyingKey` before applying.
//! - Fails closed on disconnect: invokes [`RelayHandler::on_disconnected`] so all active pending
//!   approvals immediately fail closed to `Verdict::Deny` (never `Allow`), and reconnects using
//!   bounded exponential backoff with jitter (`rand::RngExt::random_range`).

use std::collections::VecDeque;
use std::fmt::Debug;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use icy_types::{
    ApprovalEvent, AuditRow, CloudToDevice, DeviceToCloud, HeldAction, HeldActionDecision,
    HeldActionResult, PinDiffRequest, RelayFrame,
};
use rand::RngExt;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

use crate::error::{LocalError, LocalResult};

/// Default interval between outbound `DeviceToCloud::Heartbeat` frames.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// Default maximum reconnect backoff in milliseconds (30 seconds).
pub const DEFAULT_MAX_BACKOFF_MS: u64 = 30_000;

/// Default maximum number of audit rows batched per `DeviceToCloud::AuditBatch` frame.
pub const DEFAULT_AUDIT_BATCH_SIZE: usize = 16;

/// Default periodic audit batch flush interval.
pub const DEFAULT_AUDIT_FLUSH_INTERVAL: Duration = Duration::from_millis(200);

/// Default handshake timeout waiting for `CloudToDevice::AuthChallenge`.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_BUFFERED_AUDIT_ROWS: usize = 512;
const MAX_BUFFERED_ALERTS: usize = 128;
const OUTBOUND_CHANNEL_CAPACITY: usize = 256;

/// Computes bounded exponential backoff with jitter in milliseconds.
#[must_use]
pub fn reconnect_backoff_ms(attempt: u32, max_ms: u64) -> u64 {
    let cap = max_ms.max(1);
    let exp = 250u64.saturating_mul(1u64.checked_shl(attempt.min(16)).unwrap_or(u64::MAX));
    let capped = exp.min(cap);
    let jitter = rand::rng().random_range(0..=capped / 4);
    capped.saturating_add(jitter).min(cap)
}

/// Validates that `relay_url` uses `wss://` with a non-empty host (no userinfo or backslashes)
/// or an explicit literal loopback `ws://127.0.0.1[:port]` / `ws://[::1][:port]` endpoint for
/// local testing.
pub fn validate_relay_url(relay_url: &str) -> LocalResult<()> {
    if relay_url.is_empty()
        || relay_url.contains('\\')
        || relay_url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(LocalError::Relay(
            "relay_url must be non-empty without whitespace, control chars, or backslashes"
                .to_owned(),
        ));
    }

    let Some((raw_scheme, rest)) = relay_url.split_once("://") else {
        return Err(LocalError::Relay(format!(
            "relay_url '{relay_url}' must include a wss:// or loopback ws:// scheme"
        )));
    };
    let raw_authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if raw_authority.is_empty() || raw_authority.contains('@') {
        return Err(LocalError::Relay(format!(
            "relay_url '{relay_url}' has an empty authority or forbidden userinfo"
        )));
    }

    let parsed = url::Url::parse(relay_url)?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(LocalError::Relay(
            "relay_url must not contain userinfo".to_owned(),
        ));
    }

    match parsed.scheme() {
        "wss" => {
            if !raw_scheme.eq_ignore_ascii_case("wss") || parsed.host().is_none() {
                return Err(LocalError::Relay(format!(
                    "wss relay_url '{relay_url}' must specify a non-empty host"
                )));
            }
            Ok(())
        }
        "ws" => {
            let is_literal_loopback = is_raw_literal_loopback_authority(raw_authority)
                && matches!(
                    parsed.host(),
                    Some(url::Host::Ipv4(v4)) if v4 == std::net::Ipv4Addr::LOCALHOST
                )
                || (is_raw_literal_loopback_v6_authority(raw_authority)
                    && matches!(
                        parsed.host(),
                        Some(url::Host::Ipv6(v6)) if v6 == std::net::Ipv6Addr::LOCALHOST
                    ));
            if !raw_scheme.eq_ignore_ascii_case("ws") || !is_literal_loopback {
                return Err(LocalError::Relay(format!(
                    "plaintext ws:// relay_url '{relay_url}' is only permitted for literal loopback 127.0.0.1 or [::1]"
                )));
            }
            Ok(())
        }
        _ => Err(LocalError::Relay(format!(
            "relay_url '{relay_url}' must use wss:// (or literal loopback ws://127.0.0.1 / ws://[::1])"
        ))),
    }
}

fn is_raw_literal_loopback_authority(raw_authority: &str) -> bool {
    if raw_authority == "127.0.0.1" {
        return true;
    }
    if let Some(port) = raw_authority.strip_prefix("127.0.0.1:") {
        return !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_raw_literal_loopback_v6_authority(raw_authority: &str) -> bool {
    if raw_authority == "[::1]" {
        return true;
    }
    if let Some(port) = raw_authority.strip_prefix("[::1]:") {
        return !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// How long a new connection waits before it counts as contact. The service sends a freeze it still
/// has to deliver right after sign-in, and no call may slip out before it.
const SETTLE: Duration = Duration::from_secs(3);

/// A connection with no message at all for this many heartbeats is closed and opened again. Each
/// heartbeat sends a ping, so a live one always has something to say.
const SILENT_HEARTBEATS: u32 = 3;

/// When the service was last heard from.
#[derive(Debug)]
struct Contact {
    start: Instant,
    /// Milliseconds after `start`, plus one. Zero means never.
    heard: AtomicU64,
}

impl Contact {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            heard: AtomicU64::new(0),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX - 1)
    }

    fn mark(&self) {
        self.heard.store(self.elapsed_ms() + 1, Ordering::Release);
    }

    fn within(&self, limit: Duration) -> bool {
        let heard = self.heard.load(Ordering::Acquire);
        heard != 0 && u128::from((self.elapsed_ms() + 1).saturating_sub(heard)) < limit.as_millis()
    }
}

/// Configuration for the outbound persistent WSS relay client.
#[derive(Clone, Debug)]
pub struct RelayClientConfig {
    /// Cloud relay URL (`wss://...` in prod or `ws://127.0.0.1:...` in tests).
    pub relay_url: String,
    /// Stable local device identifier.
    pub device_id: String,
    /// Interval between `Heartbeat` frames.
    pub heartbeat_interval: Duration,
    /// Maximum reconnect backoff duration in milliseconds.
    pub max_backoff_ms: u64,
    /// Timeout waiting for `AuthChallenge` after TCP/WS connect.
    pub handshake_timeout: Duration,
    /// Audit batch flush threshold.
    pub audit_batch_size: usize,
    /// Periodic audit batch flush interval.
    pub audit_flush_interval: Duration,
}

impl RelayClientConfig {
    /// Creates a [`RelayClientConfig`] with production-safe defaults.
    #[must_use]
    pub fn new(relay_url: impl Into<String>, device_id: impl Into<String>) -> Self {
        Self {
            relay_url: relay_url.into(),
            device_id: device_id.into(),
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            max_backoff_ms: DEFAULT_MAX_BACKOFF_MS,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            audit_batch_size: DEFAULT_AUDIT_BATCH_SIZE,
            audit_flush_interval: DEFAULT_AUDIT_FLUSH_INTERVAL,
        }
    }
}

/// Callback boundary implemented by the gateway to perform Ed25519 signing/verification and
/// fail-closed handling of cloud frames and disconnects.
pub trait RelayHandler: Send + Sync + Debug {
    /// Signs an `AuthChallenge` `(device_id, nonce)` using the device's Ed25519 private key.
    fn sign_auth_challenge(&self, device_id: &str, nonce: &[u8; 32]) -> [u8; 64];

    /// Handles an incoming `CloudToDevice::ApprovalDecision` (MUST verify `cloud_sig` +
    /// `body_sha256` before accepting).
    fn on_approval_decision(&self, frame: CloudToDevice);

    /// Handles an incoming `CloudToDevice::FreezeCommand` (MUST verify `cloud_sig` before
    /// updating [`crate::freeze::FreezeLatch`] and cancelling pending approvals).
    fn on_freeze_command(&self, frame: CloudToDevice);

    /// Handles an incoming `CloudToDevice::PolicySync` (MUST verify `cloud_sig`, `body_sha256`,
    /// and SymCC floor containment before atomically swapping live policies).
    fn on_policy_sync(&self, _frame: CloudToDevice) {}

    /// Handles an incoming `CloudToDevice::PinApprovalDecision` (MUST verify `cloud_sig`,
    /// `new_bundle_sha256`, `auth_strength`, and `expires_at` before updating `tool_schema_pins`).
    fn on_pin_approval_decision(&self, _frame: CloudToDevice) {}

    /// Handles an incoming `CloudToDevice::HeldActionDecision` (MUST verify `cloud_sig` and
    /// `body_sha256` before creating a pass).
    fn on_held_action_decision(&self, _decision: HeldActionDecision) {}

    /// Invoked whenever the active WSS connection drops so pending approvals fail closed to `Deny`.
    fn on_disconnected(&self);
}

#[derive(Debug)]
enum OutboundCommand {
    ApprovalRequest {
        session_epoch: u64,
        event: Box<ApprovalEvent>,
    },
    AuditRow(Box<AuditRow>),
    SessionPaused {
        session_id: String,
        reason: String,
    },
    PinDiffRequest(Box<PinDiffRequest>),
    HeldAction(Box<HeldAction>),
    HeldActionResult(HeldActionResult),
}

/// Bounded alerts and audit rows buffered across transient relay disconnects.
#[derive(Default)]
struct PendingOutboundBuffers {
    audits: VecDeque<AuditRow>,
    session_pauses: VecDeque<(String, String)>,
    pin_diffs: VecDeque<PinDiffRequest>,
}

impl PendingOutboundBuffers {
    fn push_audit(&mut self, row: AuditRow) {
        if self.audits.len() >= MAX_BUFFERED_AUDIT_ROWS {
            self.audits.pop_front();
        }
        self.audits.push_back(row);
    }

    fn push_session_pause(&mut self, session_id: String, reason: String) {
        if self.session_pauses.len() >= MAX_BUFFERED_ALERTS {
            self.session_pauses.pop_front();
        }
        self.session_pauses.push_back((session_id, reason));
    }

    fn push_pin_diff(&mut self, req: PinDiffRequest) {
        if self.pin_diffs.len() >= MAX_BUFFERED_ALERTS {
            self.pin_diffs.pop_front();
        }
        self.pin_diffs.push_back(req);
    }
}

/// Result of waiting for the outbound WSS approval relay to reach the authenticated state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RelayWaitOutcome {
    /// The relay authenticated and is ready to dispatch outbound frames.
    Connected,
    /// The wait timeout elapsed before the relay connected.
    TimedOut,
    /// The relay is disabled or its background task shut down and will not reconnect.
    Closed,
}

/// Cloneable handle for submitting frames to the outbound WSS relay client.
#[derive(Clone, Debug)]
pub struct RelayHandle {
    /// Monotonic relay session epoch: even = disconnected, odd = connected for that exact epoch.
    session_state: Arc<AtomicU64>,
    contact: Arc<Contact>,
    connected_rx: watch::Receiver<bool>,
    outbound_tx: Option<mpsc::Sender<OutboundCommand>>,
}

impl RelayHandle {
    /// Returns a disabled/offline [`RelayHandle`] for local-only mode (`cloud.enabled = false`).
    ///
    /// Approval dispatches fail closed immediately because no cloud relay is connected.
    #[must_use]
    pub fn disabled() -> Self {
        let (_tx, rx) = watch::channel(false);
        Self {
            session_state: Arc::new(AtomicU64::new(0)),
            contact: Arc::new(Contact::new()),
            connected_rx: rx,
            outbound_tx: None,
        }
    }

    /// Spawns the background outbound WSS relay task with reconnect backoff and returns
    /// `(RelayHandle, RelayTaskHandle)`.
    pub fn spawn(
        config: RelayClientConfig,
        handler: Arc<dyn RelayHandler>,
    ) -> LocalResult<(Self, RelayTaskHandle)> {
        validate_relay_url(&config.relay_url)?;

        let session_state = Arc::new(AtomicU64::new(0));
        let (connected_tx, connected_rx) = watch::channel(false);
        let (outbound_tx, outbound_rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let loop_state = Arc::clone(&session_state);
        let contact = Arc::new(Contact::new());
        let loop_contact = Arc::clone(&contact);
        let task = tokio::spawn(async move {
            run_relay_loop(
                config,
                handler,
                loop_state,
                loop_contact,
                connected_tx,
                outbound_rx,
                shutdown_rx,
            )
            .await;
        });

        let handle = Self {
            session_state,
            contact,
            connected_rx,
            outbound_tx: Some(outbound_tx),
        };
        let task_handle = RelayTaskHandle {
            shutdown_tx,
            task: Some(task),
        };
        Ok((handle, task_handle))
    }

    /// Returns `true` when the outbound WSS relay is configured and enabled (`[cloud] enabled = true`).
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.outbound_tx.is_some()
    }

    /// Returns `true` when the outbound WSS relay is authenticated and connected.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.session_state.load(Ordering::Acquire) & 1 == 1
    }

    /// Whether the service was heard from less than `limit` ago, on a connection old enough to have
    /// delivered a waiting freeze.
    #[must_use]
    pub fn heard_within(&self, limit: Duration) -> bool {
        self.contact.within(limit)
    }

    /// Waits up to `timeout` for the relay to reach the authenticated connected state,
    /// distinguishing timeout from a disabled/shut-down relay task.
    pub async fn wait_connected_outcome(&self, timeout: Duration) -> RelayWaitOutcome {
        if self.is_connected() {
            return RelayWaitOutcome::Connected;
        }
        if self.outbound_tx.is_none() {
            return RelayWaitOutcome::Closed;
        }
        let mut rx = self.connected_rx.clone();
        let fut = async move {
            loop {
                if *rx.borrow_and_update() {
                    return RelayWaitOutcome::Connected;
                }
                if rx.changed().await.is_err() {
                    return RelayWaitOutcome::Closed;
                }
            }
        };
        tokio::time::timeout(timeout, fut)
            .await
            .unwrap_or(RelayWaitOutcome::TimedOut)
    }

    /// Waits up to `timeout` for the relay to reach the authenticated connected state.
    pub async fn wait_connected(&self, timeout: Duration) -> bool {
        matches!(
            self.wait_connected_outcome(timeout).await,
            RelayWaitOutcome::Connected
        )
    }

    /// Dispatches an `ApprovalRequest(ApprovalEvent)` over the active WSS relay, tagged with the
    /// active connection epoch so a racing disconnect can never deliver a ghost prompt on a
    /// subsequent reconnect.
    ///
    /// Fails closed with [`LocalError::Relay`] if the relay is disabled or disconnected.
    pub async fn send_approval_request(&self, event: ApprovalEvent) -> LocalResult<()> {
        let session_epoch = self.session_state.load(Ordering::Acquire);
        if session_epoch & 1 == 0 {
            return Err(LocalError::Relay(
                "cloud relay disconnected; failing closed on approval request".to_owned(),
            ));
        }
        let Some(tx) = &self.outbound_tx else {
            return Err(LocalError::Relay(
                "cloud relay disabled; failing closed on approval request".to_owned(),
            ));
        };
        tx.send(OutboundCommand::ApprovalRequest {
            session_epoch,
            event: Box::new(event),
        })
        .await
        .map_err(|_| {
            LocalError::Relay("outbound relay channel closed; failing closed".to_owned())
        })?;
        // Re-check epoch after enqueue so a disconnect racing with `tx.send` still fails closed.
        if self.session_state.load(Ordering::Acquire) != session_epoch {
            return Err(LocalError::Relay(
                "cloud relay disconnected during approval enqueue; failing closed".to_owned(),
            ));
        }
        Ok(())
    }

    /// Enqueues an [`AuditRow`] for async `DeviceToCloud::AuditBatch` upload (best-effort; row is
    /// already durably persisted in local SQLite).
    pub fn enqueue_audit(&self, row: AuditRow) {
        if let Some(tx) = &self.outbound_tx
            && let Err(err) = tx.try_send(OutboundCommand::AuditRow(Box::new(row)))
        {
            tracing::warn!(error = %err, "dropping async cloud audit batch enqueue (channel full/closed)");
        }
    }

    /// Sends a `DeviceToCloud::SessionPaused` notification (e.g. fatigue cap exceeded or decider storm).
    pub fn send_session_paused(&self, session_id: String, reason: String) {
        if let Some(tx) = &self.outbound_tx
            && let Err(err) = tx.try_send(OutboundCommand::SessionPaused { session_id, reason })
        {
            tracing::warn!(error = %err, "failed to enqueue SessionPaused frame");
        }
    }

    /// Follows whether the relay is connected.
    #[must_use]
    pub fn connection_changes(&self) -> watch::Receiver<bool> {
        self.connected_rx.clone()
    }

    /// Sends a held action to the owner. Best effort: it is sent again on every reconnect.
    pub fn send_held_action(&self, held: HeldAction) {
        self.try_send(OutboundCommand::HeldAction(Box::new(held)));
    }

    /// Reports what happened to a held action. Best effort, like [`Self::send_held_action`].
    pub fn send_held_action_result(&self, result: HeldActionResult) {
        self.try_send(OutboundCommand::HeldActionResult(result));
    }

    fn try_send(&self, command: OutboundCommand) {
        if self.is_connected()
            && let Some(tx) = &self.outbound_tx
            && let Err(err) = tx.try_send(command)
        {
            tracing::warn!(error = %err, "failed to enqueue a held action frame");
        }
    }

    /// Sends a `DeviceToCloud::PinDiffRequest` notification when upstream MCP tool schema drift
    /// or rug-pull is detected so the owner can review and approve remotely via Passkey/TOTP.
    pub fn send_pin_diff_request(&self, req: PinDiffRequest) {
        if let Some(tx) = &self.outbound_tx
            && let Err(err) = tx.try_send(OutboundCommand::PinDiffRequest(Box::new(req)))
        {
            tracing::warn!(error = %err, "failed to enqueue PinDiffRequest frame");
        }
    }
}

/// Lifecycle handle for cleanly shutting down the background WSS relay task.
#[derive(Debug)]
pub struct RelayTaskHandle {
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl RelayTaskHandle {
    /// Signals graceful shutdown and awaits termination of the background relay task.
    pub async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for RelayTaskHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn run_relay_loop(
    config: RelayClientConfig,
    handler: Arc<dyn RelayHandler>,
    session_state: Arc<AtomicU64>,
    contact: Arc<Contact>,
    connected_tx: watch::Sender<bool>,
    mut outbound_rx: mpsc::Receiver<OutboundCommand>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut attempt: u32 = 0;
    let mut pending = PendingOutboundBuffers::default();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        match connect_and_run_session(
            &config,
            &handler,
            &session_state,
            &contact,
            &connected_tx,
            &mut outbound_rx,
            &mut shutdown_rx,
            &mut pending,
        )
        .await
        {
            Ok(SessionExit::Shutdown) => break,
            Ok(SessionExit::Disconnected { was_authenticated }) => {
                let was_connected = mark_disconnected(&session_state, &connected_tx);
                if was_authenticated || was_connected {
                    attempt = 0;
                    handler.on_disconnected();
                    drain_stale_outbound_after_disconnect(&mut outbound_rx, &mut pending);
                }
            }
            Err(err) => {
                let was_connected = mark_disconnected(&session_state, &connected_tx);
                if was_connected {
                    handler.on_disconnected();
                    drain_stale_outbound_after_disconnect(&mut outbound_rx, &mut pending);
                }
                tracing::warn!(
                    relay_url = %config.relay_url,
                    attempt,
                    error = %err,
                    "WSS relay connection failed; scheduling reconnect with backoff"
                );
            }
        }

        if *shutdown_rx.borrow() {
            break;
        }

        let delay_ms = reconnect_backoff_ms(attempt, config.max_backoff_ms);
        attempt = attempt.saturating_add(1);
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    mark_disconnected(&session_state, &connected_tx);
}

enum SessionExit {
    Shutdown,
    Disconnected { was_authenticated: bool },
}

#[allow(clippy::too_many_arguments)]
async fn connect_and_run_session(
    config: &RelayClientConfig,
    handler: &Arc<dyn RelayHandler>,
    session_state: &AtomicU64,
    contact: &Contact,
    connected_tx: &watch::Sender<bool>,
    outbound_rx: &mut mpsc::Receiver<OutboundCommand>,
    shutdown_rx: &mut watch::Receiver<bool>,
    pending: &mut PendingOutboundBuffers,
) -> LocalResult<SessionExit> {
    let (ws_stream, _resp) = tokio::select! {
        res = connect_async(&config.relay_url) => res?,
        _ = shutdown_rx.changed() => {
            if *shutdown_rx.borrow() {
                return Ok(SessionExit::Shutdown);
            }
            return Ok(SessionExit::Disconnected { was_authenticated: false });
        }
    };

    let (mut sink, mut stream) = ws_stream.split();

    // 1. Wait for CloudToDevice::AuthChallenge and reply with signed AuthChallengeResponse.
    let challenge_nonce = tokio::time::timeout(config.handshake_timeout, async {
        while let Some(msg_res) = stream.next().await {
            let msg = msg_res?;
            match msg {
                Message::Text(text) => {
                    let frame = decode_cloud_frame(text.as_str())?;
                    if let CloudToDevice::AuthChallenge { nonce } = frame {
                        return Ok(nonce);
                    }
                    return Err(LocalError::Relay(
                        "expected AuthChallenge as first cloud frame".to_owned(),
                    ));
                }
                Message::Binary(bin) => {
                    let text = std::str::from_utf8(&bin).map_err(|e| {
                        LocalError::Relay(format!("non-UTF8 binary auth challenge: {e}"))
                    })?;
                    let frame = decode_cloud_frame(text)?;
                    if let CloudToDevice::AuthChallenge { nonce } = frame {
                        return Ok(nonce);
                    }
                    return Err(LocalError::Relay(
                        "expected AuthChallenge as first cloud frame".to_owned(),
                    ));
                }
                Message::Ping(payload) => {
                    sink.send(Message::Pong(payload)).await?;
                }
                Message::Pong(_) => {}
                Message::Close(_) => {
                    return Err(LocalError::Relay(
                        "relay closed connection before AuthChallenge".to_owned(),
                    ));
                }
                Message::Frame(_) => {}
            }
        }
        Err(LocalError::Relay(
            "relay stream ended before AuthChallenge".to_owned(),
        ))
    })
    .await
    .map_err(|_| LocalError::Timeout("timed out waiting for cloud AuthChallenge".to_owned()))??;

    let device_sig = handler.sign_auth_challenge(&config.device_id, &challenge_nonce);
    let auth_resp = DeviceToCloud::AuthChallengeResponse {
        device_id: config.device_id.clone(),
        nonce: challenge_nonce,
        device_sig,
    };
    send_device_frame(&mut sink, auth_resp).await?;

    let current_epoch = mark_connected(session_state, connected_tx);
    tracing::info!(
        relay_url = %config.relay_url,
        device_id = %config.device_id,
        session_epoch = current_epoch,
        "authenticated to icy-cloud WSS relay"
    );

    // Flush any security alerts and audit rows buffered while disconnected.
    flush_pending_alerts(&mut sink, pending).await?;
    flush_audit_batch(&mut sink, &mut pending.audits, config.audit_batch_size).await?;

    let mut heartbeat = tokio::time::interval(config.heartbeat_interval);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let signed_in = Instant::now();
    let mut last_message = signed_in;
    let settled = tokio::time::sleep(SETTLE);
    tokio::pin!(settled);
    let mut settling = true;
    // Skip immediate initial tick.
    heartbeat.tick().await;

    let mut audit_flush = tokio::time::interval(config.audit_flush_interval);
    audit_flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    audit_flush.tick().await;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    let _ = flush_pending_alerts(&mut sink, pending).await;
                    let _ = flush_audit_batch(&mut sink, &mut pending.audits, usize::MAX).await;
                    let _ = sink.send(Message::Close(None)).await;
                    return Ok(SessionExit::Shutdown);
                }
            }
            // Ask for a sign of life now, so calls don't wait for the next heartbeat.
            () = &mut settled, if settling => {
                settling = false;
                sink.send(Message::Ping(Vec::new().into())).await?;
            }
            _ = heartbeat.tick() => {
                if last_message.elapsed() > config.heartbeat_interval * SILENT_HEARTBEATS {
                    tracing::warn!("the relay connection went silent; connecting again");
                    return Ok(SessionExit::Disconnected { was_authenticated: true });
                }
                sink.send(Message::Ping(Vec::new().into())).await?;
                send_device_frame(
                    &mut sink,
                    DeviceToCloud::Heartbeat {
                        device_id: config.device_id.clone(),
                        sent_at: Utc::now(),
                    },
                ).await?;
            }
            _ = audit_flush.tick() => {
                if !pending.audits.is_empty() {
                    flush_audit_batch(&mut sink, &mut pending.audits, config.audit_batch_size).await?;
                }
            }
            maybe_cmd = outbound_rx.recv() => {
                match maybe_cmd {
                    Some(OutboundCommand::ApprovalRequest { session_epoch, event }) => {
                        if session_epoch != current_epoch {
                            tracing::debug!(
                                call_id = %event.call_id,
                                queued_epoch = session_epoch,
                                current_epoch,
                                "dropping stale ApprovalRequest tagged with prior relay session epoch"
                            );
                            continue;
                        }
                        send_device_frame(&mut sink, DeviceToCloud::ApprovalRequest(*event)).await?;
                    }
                    Some(OutboundCommand::AuditRow(row)) => {
                        pending.push_audit(*row);
                        if pending.audits.len() >= config.audit_batch_size {
                            flush_audit_batch(&mut sink, &mut pending.audits, config.audit_batch_size).await?;
                        }
                    }
                    Some(OutboundCommand::SessionPaused { session_id, reason }) => {
                        let frame = DeviceToCloud::SessionPaused {
                            session_id: session_id.clone(),
                            reason: reason.clone(),
                        };
                        if let Err(err) = send_device_frame(&mut sink, frame).await {
                            if pending.session_pauses.len() < MAX_BUFFERED_ALERTS {
                                pending.session_pauses.push_front((session_id, reason));
                            }
                            return Err(err);
                        }
                    }
                    Some(OutboundCommand::HeldAction(held)) => {
                        send_device_frame(&mut sink, DeviceToCloud::HeldAction(*held)).await?;
                    }
                    Some(OutboundCommand::HeldActionResult(result)) => {
                        send_device_frame(&mut sink, DeviceToCloud::HeldActionResult(result)).await?;
                    }
                    Some(OutboundCommand::PinDiffRequest(req)) => {
                        let req_clone = (*req).clone();
                        if let Err(err) =
                            send_device_frame(&mut sink, DeviceToCloud::PinDiffRequest(*req)).await
                        {
                            if pending.pin_diffs.len() < MAX_BUFFERED_ALERTS {
                                pending.pin_diffs.push_front(req_clone);
                            }
                            return Err(err);
                        }
                    }
                    None => {
                        let _ = flush_pending_alerts(&mut sink, pending).await;
                        let _ = flush_audit_batch(&mut sink, &mut pending.audits, usize::MAX).await;
                        let _ = sink.send(Message::Close(None)).await;
                        return Ok(SessionExit::Shutdown);
                    }
                }
            }
            maybe_msg = stream.next() => {
                let heard = matches!(&maybe_msg, Some(Ok(msg)) if !msg.is_close());
                match maybe_msg {
                    Some(Ok(Message::Text(text))) => {
                        handle_cloud_text(text.as_str(), handler);
                    }
                    Some(Ok(Message::Binary(bin))) => {
                        match std::str::from_utf8(&bin) {
                            Ok(text) => handle_cloud_text(text, handler),
                            Err(err) => tracing::warn!(error = %err, "ignoring non-UTF8 relay binary frame"),
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        sink.send(Message::Pong(payload)).await?;
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
                    Some(Ok(Message::Close(_))) | None => {
                        return Ok(SessionExit::Disconnected { was_authenticated: true });
                    }
                    Some(Err(err)) => {
                        return Err(LocalError::from(err));
                    }
                }
                // After the message is handled, so a freeze counts before the contact does.
                if heard {
                    last_message = Instant::now();
                    if signed_in.elapsed() >= SETTLE {
                        contact.mark();
                    }
                }
            }
        }
    }
}

fn handle_cloud_text(text: &str, handler: &Arc<dyn RelayHandler>) {
    match decode_cloud_frame(text) {
        Ok(frame @ CloudToDevice::ApprovalDecision { .. }) => {
            handler.on_approval_decision(frame);
        }
        Ok(frame @ CloudToDevice::FreezeCommand { .. }) => {
            handler.on_freeze_command(frame);
        }
        Ok(frame @ CloudToDevice::PolicySync { .. }) => {
            handler.on_policy_sync(frame);
        }
        Ok(frame @ CloudToDevice::PinApprovalDecision(_)) => {
            handler.on_pin_approval_decision(frame);
        }
        Ok(CloudToDevice::HeldActionDecision(decision)) => {
            handler.on_held_action_decision(decision);
        }
        Ok(CloudToDevice::AuthChallenge { .. }) => {
            tracing::warn!("ignoring unexpected mid-session AuthChallenge frame");
        }
        Err(err) => {
            tracing::warn!(error = %err, "rejecting malformed cloud relay frame (fail-closed)");
        }
    }
}

/// Decodes an incoming JSON relay text payload strictly into [`CloudToDevice`].
///
/// Accepts the canonical [`RelayFrame::CloudToDevice`] envelope (and rejects `DeviceToCloud`,
/// unknown fields, or malformed JSON fail-closed).
pub fn decode_cloud_frame(text: &str) -> LocalResult<CloudToDevice> {
    let frame: RelayFrame = serde_json::from_str(text)?;
    match frame {
        RelayFrame::CloudToDevice(inner) => Ok(inner),
        RelayFrame::DeviceToCloud(_) => Err(LocalError::Relay(
            "unexpected device_to_cloud frame received from cloud relay".to_owned(),
        )),
    }
}

/// Encodes a [`DeviceToCloud`] frame inside the canonical [`RelayFrame`] wire envelope.
pub fn encode_device_frame(frame: DeviceToCloud) -> LocalResult<String> {
    Ok(serde_json::to_string(&RelayFrame::DeviceToCloud(frame))?)
}

async fn send_device_frame<S>(sink: &mut S, frame: DeviceToCloud) -> LocalResult<()>
where
    S: SinkExt<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    let text = encode_device_frame(frame)?;
    sink.send(Message::text(text)).await?;
    Ok(())
}

async fn flush_audit_batch<S>(
    sink: &mut S,
    pending: &mut VecDeque<AuditRow>,
    max_batch: usize,
) -> LocalResult<()>
where
    S: SinkExt<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    if pending.is_empty() {
        return Ok(());
    }
    let take_n = pending.len().min(max_batch.max(1));
    let mut batch = Vec::with_capacity(take_n);
    for _ in 0..take_n {
        if let Some(row) = pending.pop_front() {
            batch.push(row);
        }
    }
    if let Err(err) = send_device_frame(sink, DeviceToCloud::AuditBatch(batch.clone())).await {
        // Requeue at front so rows are not lost on transient socket drop.
        for row in batch.into_iter().rev() {
            if pending.len() < MAX_BUFFERED_AUDIT_ROWS {
                pending.push_front(row);
            }
        }
        return Err(err);
    }
    Ok(())
}

async fn flush_pending_alerts<S>(
    sink: &mut S,
    pending: &mut PendingOutboundBuffers,
) -> LocalResult<()>
where
    S: SinkExt<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    while let Some((session_id, reason)) = pending.session_pauses.pop_front() {
        let frame = DeviceToCloud::SessionPaused {
            session_id: session_id.clone(),
            reason: reason.clone(),
        };
        if let Err(err) = send_device_frame(sink, frame).await {
            if pending.session_pauses.len() < MAX_BUFFERED_ALERTS {
                pending.session_pauses.push_front((session_id, reason));
            }
            return Err(err);
        }
    }
    while let Some(req) = pending.pin_diffs.pop_front() {
        let req_clone = req.clone();
        if let Err(err) = send_device_frame(sink, DeviceToCloud::PinDiffRequest(req)).await {
            if pending.pin_diffs.len() < MAX_BUFFERED_ALERTS {
                pending.pin_diffs.push_front(req_clone);
            }
            return Err(err);
        }
    }
    Ok(())
}

fn drain_stale_outbound_after_disconnect(
    outbound_rx: &mut mpsc::Receiver<OutboundCommand>,
    pending: &mut PendingOutboundBuffers,
) {
    while let Ok(cmd) = outbound_rx.try_recv() {
        match cmd {
            OutboundCommand::AuditRow(row) => {
                pending.push_audit(*row);
            }
            OutboundCommand::ApprovalRequest { event, .. } => {
                tracing::debug!(
                    call_id = %event.call_id,
                    "dropping unsent ApprovalRequest queued for dropped relay session"
                );
            }
            OutboundCommand::SessionPaused { session_id, reason } => {
                pending.push_session_pause(session_id, reason);
            }
            OutboundCommand::PinDiffRequest(req) => {
                pending.push_pin_diff(*req);
            }
            // Held actions & results are re-reported by `held::keep_reporting` on every reconnect.
            OutboundCommand::HeldAction(_) | OutboundCommand::HeldActionResult(_) => {}
        }
    }
}

fn mark_connected(state: &AtomicU64, tx: &watch::Sender<bool>) -> u64 {
    let mut cur = state.load(Ordering::Acquire);
    loop {
        let next = if cur & 1 == 0 {
            cur.wrapping_add(1)
        } else {
            cur
        };
        match state.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                let _ = tx.send(true);
                return next;
            }
            Err(actual) => cur = actual,
        }
    }
}

fn mark_disconnected(state: &AtomicU64, tx: &watch::Sender<bool>) -> bool {
    let mut cur = state.load(Ordering::Acquire);
    loop {
        if cur & 1 == 0 {
            let _ = tx.send(false);
            return false;
        }
        let next = cur.wrapping_add(1);
        match state.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                let _ = tx.send(false);
                return true;
            }
            Err(actual) => cur = actual,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_relay_url_schemes_fail_closed() {
        assert!(validate_relay_url("wss://app.icy.run/v1/relay").is_ok());
        assert!(validate_relay_url("ws://127.0.0.1:9999/v1/relay").is_ok());
        assert!(validate_relay_url("ws://[::1]:9999/v1/relay").is_ok());
        assert!(validate_relay_url("ws://app.icy.run/v1/relay").is_err());
        assert!(validate_relay_url("http://127.0.0.1:9999/v1/relay").is_err());
        assert!(validate_relay_url("").is_err());

        // Adversarial authority-spoofing, obfuscated loopback, and empty-host rejections.
        assert!(validate_relay_url("ws://127.0.0.1:@evil.example/v1/relay").is_err());
        assert!(validate_relay_url("ws://127.0.0.1:80@evil.example/v1/relay").is_err());
        assert!(validate_relay_url(r"ws://127.0.0.1:80\@evil.example/v1/relay").is_err());
        assert!(validate_relay_url("ws://127.1:9999/v1/relay").is_err());
        assert!(validate_relay_url("ws://2130706433:9999/v1/relay").is_err());
        assert!(validate_relay_url("ws://0x7f000001:9999/v1/relay").is_err());
        assert!(validate_relay_url("wss://").is_err());
        assert!(validate_relay_url("wss:///v1/relay").is_err());
        assert!(validate_relay_url("wss://user:pass@app.icy.run/v1/relay").is_err());
    }

    #[test]
    fn contact_counts_only_when_recent() {
        let contact = Contact::new();
        assert!(!contact.within(Duration::MAX), "never heard");
        contact.mark();
        assert!(contact.within(Duration::from_secs(60)));
        std::thread::sleep(Duration::from_millis(30));
        assert!(!contact.within(Duration::from_millis(20)));
        contact.mark();
        assert!(contact.within(Duration::from_secs(60)));
    }

    #[test]
    fn backoff_is_bounded_and_nonzero() {
        for attempt in 0..20 {
            let ms = reconnect_backoff_ms(attempt, 5_000);
            assert!((250..=5_000).contains(&ms), "attempt={attempt} ms={ms}");
        }
    }

    fn sample_approval_event() -> ApprovalEvent {
        ApprovalEvent {
            call_id: uuid::Uuid::now_v7(),
            canonical_diff: icy_types::CanonicalDiff {
                upstream: "gmail".to_owned(),
                tool: "send".to_owned(),
                namespaced_tool: "gmail__send".to_owned(),
                canonical_args: serde_json::json!({ "to": "a@example.com" }),
                resolved_paths: vec![],
                resolved_urls: vec![],
                money: None,
            },
            provenance: vec![],
            taint_state: icy_types::TaintState::clean(),
            expires_at: Utc::now() + chrono::Duration::seconds(60),
            body_sha256: [0x11u8; 32],
        }
    }

    fn sample_audit_row() -> AuditRow {
        AuditRow {
            call_id: uuid::Uuid::now_v7(),
            session_id: "sess-1".to_owned(),
            agent_id: "agent-1".to_owned(),
            task_id: None,
            namespaced_tool: "gmail__send".to_owned(),
            canonical_args_sha256: [0x22u8; 32],
            ring0_verdict: icy_types::Verdict::Allow,
            pdp_verdict: icy_types::Verdict::Deny,
            jev_probs: None,
            second_judge_verdict: None,
            final_verdict: icy_types::Verdict::Deny,
            decision_status: icy_types::DecisionStatus::Denied,
            taint_state: icy_types::TaintState::clean(),
            latency_ms: 1,
            approved_by: None,
            sealed_handles_count: 0,
            canary_tripped: None,
            created_at: Utc::now(),
        }
    }

    fn sample_pin_diff() -> PinDiffRequest {
        PinDiffRequest {
            pin_request_id: uuid::Uuid::now_v7(),
            upstream: "gmail".to_owned(),
            added_tools: vec![],
            removed_tools: vec![],
            changed_schemas: vec![],
            new_bundle_sha256: [0x33u8; 32],
            expires_at: Utc::now() + chrono::Duration::seconds(300),
        }
    }

    #[test]
    fn disconnect_drain_drops_only_approval_requests_and_preserves_alerts_and_audits() {
        let (tx, mut rx) = mpsc::channel(16);
        let audit = sample_audit_row();
        let pin = sample_pin_diff();
        let approval = sample_approval_event();

        tx.try_send(OutboundCommand::ApprovalRequest {
            session_epoch: 1,
            event: Box::new(approval),
        })
        .expect("send approval");
        tx.try_send(OutboundCommand::SessionPaused {
            session_id: "sess-alert".to_owned(),
            reason: "fatigue_cap".to_owned(),
        })
        .expect("send pause");
        tx.try_send(OutboundCommand::PinDiffRequest(Box::new(pin.clone())))
            .expect("send pin");
        tx.try_send(OutboundCommand::AuditRow(Box::new(audit.clone())))
            .expect("send audit");

        let mut pending = PendingOutboundBuffers::default();
        drain_stale_outbound_after_disconnect(&mut rx, &mut pending);

        assert!(rx.try_recv().is_err(), "outbound channel must be drained");
        assert_eq!(pending.audits.len(), 1);
        assert_eq!(pending.audits[0].call_id, audit.call_id);
        assert_eq!(pending.session_pauses.len(), 1);
        assert_eq!(
            pending.session_pauses[0],
            ("sess-alert".to_owned(), "fatigue_cap".to_owned())
        );
        assert_eq!(pending.pin_diffs.len(), 1);
        assert_eq!(pending.pin_diffs[0].pin_request_id, pin.pin_request_id);
    }

    #[tokio::test]
    async fn stale_epoch_approval_request_is_rejected_and_alerts_survive_reconnect() {
        #[derive(Debug)]
        struct TestHandler;
        impl RelayHandler for TestHandler {
            fn sign_auth_challenge(&self, _device_id: &str, _nonce: &[u8; 32]) -> [u8; 64] {
                [0u8; 64]
            }
            fn on_approval_decision(&self, _frame: CloudToDevice) {}
            fn on_freeze_command(&self, _frame: CloudToDevice) {}
            fn on_disconnected(&self) {}
        }

        let state = Arc::new(AtomicU64::new(0));
        let contact = Arc::new(Contact::new());
        let (conn_tx, conn_rx) = watch::channel(false);
        let (out_tx, mut out_rx) = mpsc::channel(16);
        let handle = RelayHandle {
            session_state: Arc::clone(&state),
            contact: Arc::clone(&contact),
            connected_rx: conn_rx,
            outbound_tx: Some(out_tx.clone()),
        };

        assert!(!handle.is_connected());
        let epoch1 = mark_connected(&state, &conn_tx);
        assert_eq!(epoch1, 1);
        assert!(handle.is_connected());

        assert!(mark_disconnected(&state, &conn_tx));
        assert!(!handle.is_connected());
        assert!(
            handle
                .send_approval_request(sample_approval_event())
                .await
                .is_err()
        );

        let ghost_ev = sample_approval_event();
        out_tx
            .send(OutboundCommand::ApprovalRequest {
                session_epoch: epoch1,
                event: Box::new(ghost_ev),
            })
            .await
            .expect("inject stale epoch approval");

        let mut pending = PendingOutboundBuffers::default();
        pending.push_session_pause("sess-reconn".to_owned(), "canary_tripped".to_owned());
        let pin = sample_pin_diff();
        let expected_pin_id = pin.pin_request_id;
        pending.push_pin_diff(pin);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (recvd_tx, mut recvd_rx) = mpsc::channel::<DeviceToCloud>(16);
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let ws = tokio_tungstenite::accept_async(tcp).await.expect("ws");
            let (mut sink, mut stream) = ws.split();
            let challenge =
                serde_json::to_string(&RelayFrame::CloudToDevice(CloudToDevice::AuthChallenge {
                    nonce: [7u8; 32],
                }))
                .unwrap();
            sink.send(Message::Text(challenge.into())).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = stream.next().await {
                if let Ok(RelayFrame::DeviceToCloud(d2c)) =
                    serde_json::from_str::<RelayFrame>(txt.as_str())
                {
                    let _ = recvd_tx.send(d2c).await;
                }
            }
        });

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let cfg = RelayClientConfig::new(format!("ws://{addr}/v1/relay"), "dev-epoch-test");
        let handler: Arc<dyn RelayHandler> = Arc::new(TestHandler);
        let session_task = tokio::spawn(async move {
            connect_and_run_session(
                &cfg,
                &handler,
                &state,
                &contact,
                &conn_tx,
                &mut out_rx,
                &mut shutdown_rx,
                &mut pending,
            )
            .await
        });

        assert!(handle.wait_connected(Duration::from_secs(3)).await);
        let fresh_ev = sample_approval_event();
        let fresh_id = fresh_ev.call_id;
        handle
            .send_approval_request(fresh_ev)
            .await
            .expect("fresh epoch-3 approval sends");

        let mut saw_pause = false;
        let mut saw_pin = false;
        let mut approval_ids = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline
            && !(saw_pause && saw_pin && !approval_ids.is_empty())
        {
            if let Ok(Some(frame)) =
                tokio::time::timeout(Duration::from_millis(500), recvd_rx.recv()).await
            {
                match frame {
                    DeviceToCloud::SessionPaused { session_id, reason } => {
                        assert_eq!(session_id, "sess-reconn");
                        assert_eq!(reason, "canary_tripped");
                        saw_pause = true;
                    }
                    DeviceToCloud::PinDiffRequest(p) => {
                        assert_eq!(p.pin_request_id, expected_pin_id);
                        saw_pin = true;
                    }
                    DeviceToCloud::ApprovalRequest(ev) => {
                        approval_ids.push(ev.call_id);
                    }
                    _ => {}
                }
            }
        }

        assert!(saw_pause, "buffered SessionPaused must survive disconnect");
        assert!(saw_pin, "buffered PinDiffRequest must survive disconnect");
        assert_eq!(
            approval_ids,
            vec![fresh_id],
            "stale epoch-1 ghost ApprovalRequest must be dropped; only fresh epoch-3 sent"
        );

        let _ = shutdown_tx.send(true);
        let _ = session_task.await;
        server.abort();
    }
}
