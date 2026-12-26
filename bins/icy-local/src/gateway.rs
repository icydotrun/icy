//! Core `icy-local` MCP gateway runtime and 7-step fail-closed hot-path pipeline.
//!
//! Hot-path order for every `tools/call` (strictly monotone `max(ring0, pdp, decider)`):
//! 1. **Freeze latch** (`FreezeLatch::check`) — immediately blocks matching `Global`/`Device`/`Agent`/`Session` freezes with `Verdict::Deny`.
//! 2. **JSON-RPC single-request gate & upstream pin lookup** (`icy-canon` + `UpstreamManager`).
//! 3. **Ring-0 canonicalization** (`Ring0Canonicalizer::canonicalize_call` — filesystem `openat2`, URL/PSL/SSRF, exact `Decimal` spend, MCP schema pin & rug-pull verification).
//! 4. **Policy evaluation** (`PdpEngine::evaluate` — Cedar v4.16.0 + Dogwood SQLite temporal queries + 2-axis taint + Rule-of-Two; ZERO hot-path SMT).
//! 5. **Optional semantic decider hook** (`SemanticDecider` — Phase 3 extension preserving `max(ring0, pdp, decider)`).
//! 6. **Approval controller** (`ApprovalController` — 15-min fatigue cap, ASPI-safe `ApprovalEvent` over WSS, Ed25519 + `body_sha256` verification, fail-closed timeout/disconnect/freeze → `Deny`).
//! 7. **Forward allowed call → taint return payload & artifacts → record event & spend in SQLite → commit monotone `AuditRow` + enqueue async `AuditBatch`**.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use icy_approve::{
    ApprovalController, ApprovalResolution, CoalesceKey, DEFAULT_MAX_LEASES, LeaseAuthPolicy,
    LeaseStore, RegisterOutcome, ResolutionReason, StatePreconditionVerifier, ThreadCountOracle,
    build_approval_event, capture_file_sha256_precondition, capture_git_head_precondition,
    compute_approval_body_sha256, enforce_monotone_floor, sign_auth_challenge,
    verify_and_transition_staged_action, verify_freeze_command_frame, verify_policy_sync_frame,
};
use icy_canon::{
    CanonRequest, FsConfinement, Ring0Canonicalizer, SpendPolicy, SpendWindowTracker, UrlGuard,
    UrlGuardPolicy, ValidatedJsonRpcFrame, canonical_json_sha256, hex_encode_32, is_startup_path,
};
use icy_config::{CanaryTokensConfig, CompiledPolicyBundle, NoApproverBehavior, runs_commands};
use icy_decider::OwnerApprovalReset;
use icy_intent::{
    BackTranslation, CedarEvalContext, CompiledSessionPolicy, IntentCompiler, IntentError,
    SessionEvalOutcome, TrustedPromptInput, parse_intent_ir_json,
};
use icy_pdp::{PdpDecision, PdpEngine, PdpError, PdpRequest};
use icy_store_sqlite::{
    ArtifactKind, AuditHmacKey, CallOutcome, CallRequest, CanaryTokenRecord, DryRunHit,
    ERASED_MARKER, ErasureOptions, ErasureReport, EventRecord, HeldActionRecord, SpendOutcome,
    SpendRecord, SqliteStore, contains_email_case_insensitive, contains_email_in_json,
    extract_normalized_emails, extract_normalized_emails_from_json, mask_emails_in_str,
    normalize_recipient_email, open_erasure_ledger_for_append, sanitize_resource_uri_for_audit,
};
use icy_types::{
    ApprovalEvent, AskTimeoutBehavior, AuditRow, CanaryEvent, CanonicalCall, CanonicalDiff,
    CloudToDevice, DecisionStatus, DeviceToCloud, FreezeScope, HeldActionDecision,
    HeldActionStatus, PinApprovalDecision, PinDiffRequest, ProvenanceEntry, SensitivityLevel,
    StagedAction, StagedActionStatus, StatePrecondition, TaintState, TrustLevel, Verdict,
};
use icy_vault::{
    AllowedSinks, CanaryEngine, CanaryKind, DiffRedactor, RedactionKey, SealedVault, SeededCanary,
    redact_canonical_diff,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{broadcast, mpsc, watch};
use uuid::Uuid;

use crate::decider::{DeciderOutcome, NoopDecider, SemanticDecider};
use crate::decider_context::{self, DeciderContext, ToolOutputLog};
use crate::discord::{DiscordChannel, DiscordTaskHandle};
use crate::error::{LocalError, LocalResult};
use crate::extract::{
    ExtractedCallMetadata, classify_return_payload_taint, count_result_rows, extract_call_metadata,
};
use crate::freeze::{FreezeLatch, FreezeMatch, FreezeNotification, FreezeSource};
use crate::held::{self, PassRefusal};
use crate::keys::{ArgsHashKey, DeviceKeyPair, generate_audit_hmac_key};
use crate::pin_update::{
    DEFAULT_PIN_DIFF_TTL_SECS, PinUpdateRegistry, build_pin_diff_request,
    verify_pin_approval_decision,
};
use crate::policy_sync::{PolicySyncOrder, apply_policy_sync_frame_with_id};
use crate::relay::{
    RelayClientConfig, RelayHandle, RelayHandler, RelayTaskHandle, RelayWaitOutcome,
};
use crate::requests::{
    self, ERROR_CODE_DUPLICATE_REQUEST, ERROR_CODE_REQUEST_ID_REUSED, OpenCall, OpenCalls,
    RequestRecord,
};
use crate::slack::{SlackChannel, SlackTaskHandle};
use crate::telegram::{TelegramChannel, TelegramTaskHandle};
use crate::telemetry::{TelemetryExporter, TelemetryExporterOptions, TelemetryTaskHandle};
use crate::upstream::{
    DEFAULT_UPSTREAM_TIMEOUT, McpListedTool, PinRefreshReport, PinSyncReport, UpstreamManager,
};

const SSE_CHANNEL_CAPACITY: usize = 128;

/// Error code emitted when a sealed secret handle targets an unapproved sink or an unknown/dropped
/// session handle (fail-closed).
pub const ERROR_CODE_SEALED_HANDLE_SINK_DENIED: &str = "ICY_SEALED_HANDLE_SINK_DENIED";

/// Error code emitted when an outbound tool call trips a planted canary token.
pub const ERROR_CODE_CANARY_TRIPPED: &str = "ICY_CANARY_TRIPPED";

/// Error code emitted when an `ASK` times out with `on_ask_timeout = "stage"` or cannot reach an
/// approver with `on_no_approver = "stage"` and is demoted into the Morning Outbox (`staged_actions`).
pub const ERROR_CODE_ACTION_STAGED: &str = "ICY_ACTION_STAGED";

/// Error code emitted when an `ASK` requires owner approval but no direct channel or linked
/// cloud verifying key is configured (`on_no_approver = "deny"`, or fail-closed runtime guard
/// under `"wait"`).
pub const ERROR_CODE_NO_APPROVER_LINKED: &str = "ICY_NO_APPROVER_LINKED";

/// Error code emitted when an `ASK` requires owner approval but the outbound approval relay is
/// disconnected or disabled (and no direct channel such as Telegram/Slack/Discord is active).
pub const ERROR_CODE_APPROVAL_RELAY_DISCONNECTED: &str = "ICY_APPROVAL_RELAY_DISCONNECTED";

/// Error code emitted when `gateway.on_no_approver = "stage"` refuses to stage additional calls
/// because the per-session (`fatigue_cap_15m`) or global pending outbox cap is full.
pub const ERROR_CODE_STAGED_QUEUE_FULL: &str = "ICY_STAGED_QUEUE_FULL";

/// Hard device-wide ceiling on pending rows in `staged_actions` under `on_no_approver = "stage"`.
pub const MAX_PENDING_STAGED_ACTIONS_GLOBAL: u64 = 256;

/// Reason recorded when a call repeats one whose result never came back.
const REPEATS_UNANSWERED: &str = "repeats_unanswered_call";

/// Error code emitted when an authenticated agent invokes an MCP upstream outside its configured
/// `[agents.<agent_id>].allowed_upstreams` allowlist.
pub const ERROR_CODE_UPSTREAM_NOT_ALLOWED: &str = "ICY_UPSTREAM_NOT_ALLOWED";
/// Error code for a call that was recorded and not sent, because its agent is watch-only.
pub const ERROR_CODE_WATCH_ONLY: &str = "ICY_WATCH_ONLY";
/// Error code for a watch-only call that was not sent and could not be recorded either.
pub const ERROR_CODE_RECORD_FAILED: &str = "ICY_RECORD_FAILED";

/// Construction options for [`Gateway::start`].
#[derive(Clone, Debug)]
pub struct GatewayOptions {
    /// Local device Ed25519 identity used to authenticate outbound WSS relay sessions.
    pub device_keypair: DeviceKeyPair,
    /// Configured Ed25519 public key of `icy-cloud` used to verify `ApprovalDecision` and
    /// `FreezeCommand` signatures. Required for approving `Ask` calls or accepting cloud freezes.
    pub cloud_verifying_key: Option<VerifyingKey>,
    /// Optional pre-constructed [`FreezeLatch`] (defaults to a fresh in-memory latch).
    pub freeze_latch: Option<Arc<FreezeLatch>>,
    /// Per-request timeout for upstream stdio/HTTP MCP servers.
    pub upstream_timeout: Duration,
    /// Optional Phase 3 semantic decider hook (defaults to [`NoopDecider`]).
    pub decider: Option<Arc<dyn SemanticDecider>>,
    /// URL guard policy applied to Ring-0 URL canonicalization and external HTTP upstreams.
    pub url_guard_policy: UrlGuardPolicy,
    /// Optional override for WSS audit batch flush interval (defaults to 200 ms).
    pub relay_audit_flush_interval: Option<Duration>,
    /// Optional override for WSS heartbeat interval (defaults to 15 s).
    pub relay_heartbeat_interval: Option<Duration>,
    /// Optional override for WSS reconnect max backoff in ms (defaults to 30,000 ms).
    pub relay_max_backoff_ms: Option<u64>,
    /// Optional tuning overrides for the async OTLP/SIEM telemetry exporter task.
    pub telemetry_options: Option<TelemetryExporterOptions>,
    /// Optional approvals through the owner's own Telegram bot.
    pub telegram: Option<TelegramChannel>,
    /// Optional approvals through the owner's own Slack app.
    pub slack: Option<SlackChannel>,
    /// Optional approvals through the owner's own Discord bot.
    pub discord: Option<DiscordChannel>,
    /// icy's own keys, tokens, config and database. No call may name a path in or under these,
    /// even inside an allowed root: an agent that reads the admin token could lift a freeze.
    pub protected_paths: Vec<PathBuf>,
    /// Dedicated local `0600` 256-bit HMAC-SHA256 key for keying `audit_log.canonical_args_sha256`,
    /// `events.metadata_json.target_hmacs`, and `erasure_log.subject_hmac`.
    /// Defaults to a fresh ephemeral CSPRNG key when omitted (e.g. in-memory tests).
    pub audit_hmac_key: Option<AuditHmacKey>,
    /// Optional path to the file-backed SQLite DB, used to append keyed HMAC entries to the
    /// out-of-band `0600` `erased-recipients.log` ledger beside the DB.
    pub db_path: Option<PathBuf>,
}

impl GatewayOptions {
    /// Creates [`GatewayOptions`] with safe defaults for `device_keypair`.
    #[must_use]
    pub fn new(device_keypair: DeviceKeyPair) -> Self {
        Self {
            device_keypair,
            cloud_verifying_key: None,
            freeze_latch: None,
            upstream_timeout: DEFAULT_UPSTREAM_TIMEOUT,
            decider: None,
            url_guard_policy: UrlGuardPolicy::default(),
            relay_audit_flush_interval: None,
            relay_heartbeat_interval: None,
            relay_max_backoff_ms: None,
            telemetry_options: None,
            telegram: None,
            slack: None,
            discord: None,
            protected_paths: Vec::new(),
            audit_hmac_key: None,
            db_path: None,
        }
    }

    /// Asks through the owner's own Discord bot, with or without the cloud relay.
    #[must_use]
    pub fn with_discord(mut self, discord: Option<DiscordChannel>) -> Self {
        self.discord = discord;
        self
    }

    /// Asks through the owner's own Slack app, with or without the cloud relay.
    #[must_use]
    pub fn with_slack(mut self, slack: Option<SlackChannel>) -> Self {
        self.slack = slack;
        self
    }

    /// Asks through the owner's own Telegram bot, with or without the cloud relay.
    #[must_use]
    pub fn with_telegram(mut self, telegram: Option<TelegramChannel>) -> Self {
        self.telegram = telegram;
        self
    }

    /// Configures the cloud Ed25519 verifying key.
    #[must_use]
    pub fn with_cloud_verifying_key(mut self, key: Option<VerifyingKey>) -> Self {
        self.cloud_verifying_key = key;
        self
    }

    /// Configures a persisted or shared [`FreezeLatch`].
    #[must_use]
    pub fn with_freeze_latch(mut self, latch: Arc<FreezeLatch>) -> Self {
        self.freeze_latch = Some(latch);
        self
    }

    /// Configures the optional Phase 3 semantic decider hook.
    #[must_use]
    pub fn with_decider(mut self, decider: Arc<dyn SemanticDecider>) -> Self {
        self.decider = Some(decider);
        self
    }

    /// Configures the Ring-0 [`UrlGuardPolicy`].
    #[must_use]
    pub fn with_url_guard_policy(mut self, policy: UrlGuardPolicy) -> Self {
        self.url_guard_policy = policy;
        self
    }

    /// Configures the upstream MCP request timeout.
    #[must_use]
    pub fn with_upstream_timeout(mut self, timeout: Duration) -> Self {
        self.upstream_timeout = timeout;
        self
    }

    /// Overrides the WSS relay audit batch flush interval.
    #[must_use]
    pub fn with_relay_audit_flush_interval(mut self, interval: Duration) -> Self {
        self.relay_audit_flush_interval = Some(interval);
        self
    }

    /// Configures custom options for the out-of-band OTLP/SIEM telemetry exporter.
    #[must_use]
    pub fn with_telemetry_options(mut self, options: TelemetryExporterOptions) -> Self {
        self.telemetry_options = Some(options);
        self
    }

    /// Configures the dedicated local `0600` [`AuditHmacKey`] used for keyed audit arg HMACs and
    /// recipient erasure fingerprints.
    #[must_use]
    pub fn with_audit_hmac_key(mut self, key: AuditHmacKey) -> Self {
        self.audit_hmac_key = Some(key);
        self
    }

    /// Records the file-backed SQLite DB path so recipient erasures also append keyed HMACs to the
    /// out-of-band `0600` `erased-recipients.log` ledger beside the DB.
    #[must_use]
    pub fn with_db_path(mut self, db_path: PathBuf) -> Self {
        self.db_path = Some(db_path);
        self
    }
}

/// Lifecycle handle for background gateway tasks (outbound WSS relay & OTLP/SIEM exporter).
#[derive(Debug)]
pub struct GatewayRuntimeHandle {
    relay_task: Option<RelayTaskHandle>,
    telemetry_task: Option<TelemetryTaskHandle>,
    telegram_task: Option<TelegramTaskHandle>,
    slack_task: Option<SlackTaskHandle>,
    discord_task: Option<DiscordTaskHandle>,
}

impl GatewayRuntimeHandle {
    /// Gracefully shuts down background tasks (flushing pending audit batches if connected).
    pub async fn shutdown(&mut self) {
        self.telegram_task = None;
        self.slack_task = None;
        self.discord_task = None;
        if let Some(mut task) = self.telemetry_task.take() {
            task.shutdown().await;
        }
        if let Some(mut task) = self.relay_task.take() {
            task.shutdown().await;
        }
    }
}

/// Validated `tools/call` request passed from the HTTP/SSE server into [`Gateway::handle_tool_call`].
#[derive(Clone, Debug)]
pub struct ToolCallInput {
    /// Raw JSON-RPC 2.0 request string (validated again by Ring-0 canonicalizer).
    pub raw_frame: String,
    /// Pre-validated single JSON-RPC 2.0 frame produced by `icy_canon::validate_jsonrpc_frame`.
    pub validated_frame: ValidatedJsonRpcFrame,
    /// Session identifier (`Mcp-Session-Id` / `X-Icy-Session-Id`).
    pub session_id: String,
    /// Agent identifier (`X-Icy-Agent-Id`).
    pub agent_id: String,
    /// Optional owner/user identifier (`AgentAuthenticator::resolve_user_id`).
    pub user_id: Option<String>,
    /// Optional task identifier (`X-Icy-Task-Id`) used for `GrantScope::Task` leases and coalescing.
    pub task_id: Option<String>,
    /// The held action this call repeats (`X-Icy-Stage-Id`). The call then goes out only on the
    /// owner's yes to that action.
    pub stage_id: Option<Uuid>,
    /// The agent's own id for this call (`X-Icy-Request-Id`). Not used when `stage_id` is set,
    /// because that already names the call.
    pub request_id: Option<String>,
}

/// A call that was recorded and not sent, because its agent is watch-only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchOnlyRecord {
    /// What the rules would have answered: [`Verdict::Allow`] or [`Verdict::Ask`].
    pub would_have: Verdict,
    /// SHA-256 (hex) of the canonical arguments, the same value as in the audit row.
    pub args_sha256: String,
}

/// Result returned by [`Gateway::handle_tool_call`].
#[derive(Clone, Debug)]
pub struct ToolCallOutcome {
    /// Unique call identifier persisted in SQLite `audit_log`.
    pub call_id: Uuid,
    /// `true` iff the call was authorized and successfully forwarded to upstream.
    pub allowed: bool,
    /// Ring-0 canonicalizer verdict.
    pub ring0_verdict: Verdict,
    /// Deterministic PDP verdict.
    pub pdp_verdict: Verdict,
    /// Final monotone verdict persisted in `audit_log`.
    pub final_verdict: Verdict,
    /// Explicit evaluation outcome status persisted in `audit_log`.
    pub decision_status: DecisionStatus,
    /// Deterministic sorted list of matched `dry_run = true` rule IDs.
    pub dry_run_matched_rules: Vec<String>,
    /// Human approver identity when an `Ask` call was approved with a valid signed decision.
    pub approved_by: Option<String>,
    /// JSON-RPC `result` returned by the upstream MCP server when allowed.
    pub upstream_result: Option<Value>,
    /// Concise denial explanation when `allowed == false`.
    pub denial_reason: Option<String>,
    /// Optional structured machine-readable error code (e.g. `ICY_SEALED_HANDLE_SINK_DENIED`
    /// or `ICY_CANARY_TRIPPED`).
    pub error_code: Option<String>,
    /// Number of distinct secrets sealed into opaque handles on the inbound tool result.
    pub sealed_handles_count: u32,
    /// Canary tripwire event when an outbound call tripped a planted canary token.
    pub canary_tripped: Option<CanaryEvent>,
    /// Morning Outbox `stage_id` when a timed-out `ASK` was demoted to `staged_actions`.
    pub stage_id: Option<Uuid>,
    /// The call that already used this request id. Nothing was sent this time.
    pub earlier: Option<RequestRecord>,
    /// Machine-readable audit reason codes.
    pub reasons: Vec<String>,
    /// Set when the call was recorded and not sent because its agent is watch-only.
    pub watch_only: Option<WatchOnlyRecord>,
    /// Whether the audit row was written.
    pub recorded: bool,
    /// Total end-to-end gateway latency in milliseconds.
    pub latency_ms: u64,
}

/// Strict request payload accepted by `POST /v1/check`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckRequest {
    pub session_id: String,
    pub agent_id: String,
    pub namespaced_tool: String,
    pub args: Value,
    #[serde(default)]
    pub task_id: Option<String>,
    /// When the answer is `Ask`, send the question to the owner and hold this request until they
    /// answer or it times out. Without it, an `Ask` comes back at once and nobody is asked.
    #[serde(default)]
    pub wait_for_approval: bool,
}

/// Response payload returned by `POST /v1/check` (never contains plaintext secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResponse {
    pub call_id: Uuid,
    pub verdict: Verdict,
    pub error_code: Option<String>,
    pub canary_tripped: Option<CanaryEvent>,
    /// Who approved this exact call. The caller may run it only if `verdict` is `Allow`, or if it
    /// is `Ask` and this is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// Morning Outbox `stage_id` when `gateway.on_no_approver = "stage"` holds an unapprovable
    /// call for later review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_id: Option<Uuid>,
    /// Owner-facing explanation when an `ASK` is denied or staged due to missing/disconnected
    /// approval channels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Reason a live `ASK` cannot immediately dispatch to an approver.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ApproverUnavailable {
    /// Neither a direct approval channel (Telegram/Slack/Discord) nor a `cloud_verifying_key` is
    /// linked to this device.
    NoApproverLinked,
    /// A cloud verifying key is linked (and no direct channel is configured), but the outbound
    /// approval relay is disabled or disconnected.
    RelayDisconnected,
}

impl ApproverUnavailable {
    const fn reason_code(self) -> &'static str {
        match self {
            Self::NoApproverLinked => "missing_cloud_verifying_key",
            Self::RelayDisconnected => "relay_disconnected",
        }
    }

    const fn stage_reason(self) -> &'static str {
        match self {
            Self::NoApproverLinked => "no_approver_staged",
            Self::RelayDisconnected => "relay_disconnected_staged",
        }
    }

    const fn error_code(self) -> &'static str {
        match self {
            Self::NoApproverLinked => ERROR_CODE_NO_APPROVER_LINKED,
            Self::RelayDisconnected => ERROR_CODE_APPROVAL_RELAY_DISCONNECTED,
        }
    }

    fn deny_message(self) -> String {
        match self {
            Self::NoApproverLinked => {
                "Approval required, but no approver is linked to this device (no Telegram/Slack/Discord \
                 channel and no cloud verifying key); call denied fail-closed. Connect Telegram, Slack, \
                 Discord, or `icy login`, or set `gateway.on_no_approver = \"stage\"` to hold calls for \
                 later review."
                    .to_owned()
            }
            Self::RelayDisconnected => {
                "Approval required, but the approval relay is disconnected; call denied fail-closed. \
                 Reconnect the approval relay, or set `gateway.on_no_approver = \"stage\"` \
                 (or `\"wait\"` when an approver is linked) to hold calls until an approver is reachable."
                    .to_owned()
            }
        }
    }

    fn wait_refused_message(self) -> String {
        match self {
            Self::NoApproverLinked => {
                "Approval required, but no approver is linked to this device (missing cloud verifying key); \
                 cannot wait for a signed decision without a linked approver key, so call denied fail-closed. \
                 Link an approver with `icy login`, or set `gateway.on_no_approver = \"stage\"` to hold calls \
                 for later review."
                    .to_owned()
            }
            Self::RelayDisconnected => {
                "Approval required, but the cloud approval relay is disabled; cannot wait for relay reconnect, \
                 so call denied fail-closed. Enable `[cloud]` and link an approver with `icy login`, or set \
                 `gateway.on_no_approver = \"stage\"`."
                    .to_owned()
            }
        }
    }

    fn staged_message(self, stage_id: Uuid) -> String {
        match self {
            Self::NoApproverLinked => format!(
                "Approval required, but no approver is linked to this device; action held in Morning Outbox \
                 (stage_id={stage_id}). Link an approver with `icy login` and review staged actions."
            ),
            Self::RelayDisconnected => format!(
                "Approval required, but the approval relay is disconnected; action held in Morning Outbox \
                 (stage_id={stage_id}). Reconnect the approval relay and review staged actions."
            ),
        }
    }

    fn wait_check_message(self) -> String {
        match self {
            Self::NoApproverLinked => self.wait_refused_message(),
            Self::RelayDisconnected => {
                "Approval required, but the approval relay is currently disconnected; \
                 reconnect the approval relay so the owner can approve this action."
                    .to_owned()
            }
        }
    }
}

enum PendingDispatchFailure {
    Frozen { reason: String },
    SessionPaused { reason: String },
    RelayDisconnected { error_code: String, message: String },
    RelaySendFailed { detail: String },
}

enum StageNoApproverFailure {
    QueueFull {
        reason_code: String,
        message: String,
    },
    PersistOrRedaction {
        reason_code: String,
        message: String,
    },
}

/// RAII guard that fails closed an undispatched pending approval if the leader future is dropped
/// before dispatch succeeds, preventing orphaned `pending` / `in_flight_by_key` entries from
/// hanging coalesced followers or post-reconnect retries.
struct UndispatchedApprovalGuard {
    approvals: Arc<ApprovalController>,
    call_id: Uuid,
    armed: bool,
}

impl UndispatchedApprovalGuard {
    fn new(approvals: Arc<ApprovalController>, call_id: Uuid) -> Self {
        Self {
            approvals,
            call_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for UndispatchedApprovalGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self
                .approvals
                .record_terminal_deny(self.call_id, Utc::now());
        }
    }
}

/// Tracks active sessions that hold sealed secret handles so `Global`/`Device`/`Agent`/`Session`
/// freeze commands wipe all affected in-memory handles deterministically.
#[derive(Debug, Default)]
struct VaultSessionTracker {
    sessions: Mutex<HashMap<String, HashSet<String>>>,
}

impl VaultSessionTracker {
    fn track(&self, session_id: &str, agent_id: &str) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .entry(session_id.to_owned())
            .or_default()
            .insert(agent_id.to_owned());
    }

    fn remove_session(&self, session_id: &str) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(session_id);
    }

    fn drop_for_freeze(
        &self,
        sealed_vault: &SealedVault,
        local_device_id: &str,
        scope: &FreezeScope,
    ) -> usize {
        let (drop_all, sids_to_drop): (bool, Vec<String>) = {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match scope {
                FreezeScope::Global => (true, guard.drain().map(|(sid, _)| sid).collect()),
                FreezeScope::Device { device_id } => {
                    if device_id == local_device_id {
                        (true, guard.drain().map(|(sid, _)| sid).collect())
                    } else {
                        (false, Vec::new())
                    }
                }
                FreezeScope::Agent { agent_id } => {
                    let matching: Vec<String> = guard
                        .iter()
                        .filter(|(_, agents)| agents.contains(agent_id))
                        .map(|(sid, _)| sid.clone())
                        .collect();
                    for sid in &matching {
                        guard.remove(sid);
                    }
                    (false, matching)
                }
                FreezeScope::Session { session_id } => {
                    guard.remove(session_id);
                    (false, vec![session_id.clone()])
                }
            }
        };

        if drop_all {
            sealed_vault.drop_all();
        } else {
            for sid in &sids_to_drop {
                sealed_vault.drop_session(sid);
            }
        }
        sids_to_drop.len()
    }
}

/// Health snapshot exposed by `GET /healthz`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayHealth {
    /// Always `"ok"` when the HTTP server is serving.
    pub status: String,
    /// Local device identifier.
    pub device_id: String,
    /// `true` if any global or scoped freeze is currently active.
    pub frozen: bool,
    /// Count of active freeze scopes.
    pub active_freezes: usize,
    /// Count of connected MCP upstreams.
    pub upstreams: usize,
    /// `true` if outbound WSS relay is currently authenticated and connected.
    pub relay_connected: bool,
    /// Whether every call is refused because the service has been out of reach for longer than
    /// `[cloud] max_offline_secs`.
    #[serde(default)]
    pub offline_stop: bool,
}

/// Notification broadcast to live `GET /mcp` SSE subscribers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewaySseEvent {
    /// SSE event name (e.g. `"freeze"`, `"pins_refreshed"`).
    pub event: String,
    /// JSON payload.
    pub data: Value,
}

#[derive(Debug)]
struct GatewayRelayHandler {
    device_keypair: DeviceKeyPair,
    cloud_verifying_key: Option<VerifyingKey>,
    freeze_latch: Arc<FreezeLatch>,
    pdp: Arc<PdpEngine>,
    policy_sync_lock: Arc<tokio::sync::Mutex<()>>,
    policy_sync_order: Arc<PolicySyncOrder>,
    approvals: Arc<ApprovalController>,
    leases: Arc<LeaseStore>,
    sealed_vault: Arc<SealedVault>,
    vault_sessions: Arc<VaultSessionTracker>,
    store: SqliteStore,
    canon: Arc<Ring0Canonicalizer>,
    upstreams: Arc<UpstreamManager>,
    pin_updates: Arc<PinUpdateRegistry>,
    sse_tx: broadcast::Sender<GatewaySseEvent>,
    /// Pending approvals were also asked on a channel the owner runs, so they outlive a relay disconnect.
    asks_directly: bool,
    agent_parents: Arc<BTreeMap<String, String>>,
    /// Set when `[cloud] held_actions` is on.
    held_reports: Option<mpsc::UnboundedSender<Uuid>>,
    used_yeses: Arc<held::UsedYeses>,
}

impl GatewayRelayHandler {
    /// Ends a freeze. The freeze lasts until every waiting action has noted when it ended, so a yes
    /// that was given during it and comes right after this command is refused too.
    fn on_thaw_command(&self, scope: FreezeScope, issued_at: DateTime<Utc>) {
        let store = self.store.clone();
        let reports = self.held_reports.clone();
        let freeze_latch = Arc::clone(&self.freeze_latch);
        let agent_parents = Arc::clone(&self.agent_parents);
        let device_id = self.device_keypair.device_id().to_owned();
        let sse_tx = self.sse_tx.clone();
        tokio::spawn(async move {
            if is_frozen_scope(&freeze_latch, &scope) {
                let scopes = with_workers(&agent_parents, &scope);
                cancel_passes(&store, reports.as_ref(), &device_id, &scopes, issued_at).await;
            }
            // Refused if a newer freeze came in meanwhile.
            match freeze_latch.apply_verified_cloud_command(scope.clone(), false, issued_at) {
                Ok(notification) => {
                    tracing::info!(scope = ?scope, "applied signed cloud THAW");
                    let _ = sse_tx.send(GatewaySseEvent {
                        event: "freeze".to_owned(),
                        data: serde_json::to_value(&notification).unwrap_or_else(|_| json!({})),
                    });
                }
                Err(err) => tracing::warn!(error = %err, "rejected cloud thaw"),
            }
        });
    }
}

impl RelayHandler for GatewayRelayHandler {
    fn sign_auth_challenge(&self, device_id: &str, nonce: &[u8; 32]) -> [u8; 64] {
        sign_auth_challenge(self.device_keypair.signing_key(), device_id, nonce)
    }

    fn on_approval_decision(&self, frame: CloudToDevice) {
        let Some(cloud_vk) = &self.cloud_verifying_key else {
            tracing::warn!(
                "rejecting incoming ApprovalDecision because no cloud_verifying_key is configured (fail-closed)"
            );
            let _ = self.approvals.deny_all_pending_on_disconnect();
            return;
        };

        match self
            .approvals
            .submit_signed_decision(cloud_vk, &frame, Utc::now())
        {
            Ok(resolution) => {
                crate::receipts::keep_answer(&self.store, frame);
                tracing::info!(
                    call_id = %resolution.call_id,
                    verdict = ?resolution.verdict,
                    approved_by = ?resolution.approved_by,
                    reason = ?resolution.reason,
                    "applied verified cloud ApprovalDecision"
                );
            }
            Err(err) => {
                // Note: ApprovalController::submit_signed_decision already resolves the targeted
                // pending waiter fail-closed to Verdict::Deny on bad sig / body_sha256 mismatch /
                // expired TTL / non-terminal verdict.
                tracing::warn!(
                    error = %err,
                    "rejected invalid or tampered ApprovalDecision fail-closed"
                );
            }
        }
    }

    fn on_freeze_command(&self, frame: CloudToDevice) {
        let Some(cloud_vk) = &self.cloud_verifying_key else {
            tracing::warn!(
                "rejecting incoming FreezeCommand because no cloud_verifying_key is configured"
            );
            return;
        };

        let (scope, active, issued_at) = match verify_freeze_command_frame(cloud_vk, &frame) {
            Ok(verified) => verified,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "rejected unverified or tampered FreezeCommand (invalid Ed25519 signature)"
                );
                return;
            }
        };

        if !active {
            self.on_thaw_command(scope, issued_at);
            return;
        }

        match self
            .freeze_latch
            .apply_verified_cloud_command(scope.clone(), true, issued_at)
        {
            Ok(notification) => {
                for worker in with_workers(&self.agent_parents, &scope)
                    .into_iter()
                    .skip(1)
                {
                    let _ = self.approvals.deny_all_pending_for_freeze(&worker);
                    let _ = self.leases.revoke_for_freeze(&worker);
                    let _ = self.vault_sessions.drop_for_freeze(
                        &self.sealed_vault,
                        self.device_keypair.device_id(),
                        &worker,
                    );
                }
                let store = self.store.clone();
                let reports = self.held_reports.clone();
                let device_id = self.device_keypair.device_id().to_owned();
                let scopes = with_workers(&self.agent_parents, &scope);
                tokio::spawn(async move {
                    cancel_passes(&store, reports.as_ref(), &device_id, &scopes, issued_at).await;
                });
                let cancelled = self.approvals.deny_all_pending_for_freeze(&scope);
                let revoked_leases = self.leases.revoke_for_freeze(&scope);
                let dropped_vault_sessions = self.vault_sessions.drop_for_freeze(
                    &self.sealed_vault,
                    self.device_keypair.device_id(),
                    &scope,
                );
                tracing::warn!(
                    scope = ?scope,
                    cancelled_pending = cancelled.len(),
                    revoked_leases,
                    dropped_vault_sessions,
                    "applied signed cloud FREEZE, cancelled matching pending approvals, revoked active leases, and dropped sealed vault sessions"
                );
                let _ = self.sse_tx.send(GatewaySseEvent {
                    event: "freeze".to_owned(),
                    data: serde_json::to_value(&notification).unwrap_or_else(|_| json!({})),
                });
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "rejected cloud FreezeCommand during freeze latch application"
                );
            }
        }
    }

    fn on_policy_sync(&self, frame: CloudToDevice) {
        let Some(cloud_vk) = self.cloud_verifying_key else {
            tracing::warn!(
                "rejecting incoming PolicySync because no cloud_verifying_key is configured (fail-closed)"
            );
            return;
        };

        // Fast synchronous cryptographic gate before spawning async SymCC verification.
        let issued_at = match verify_policy_sync_frame(&cloud_vk, &frame) {
            Ok((_, _, _, issued_at)) => issued_at,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "rejected unverified or tampered PolicySync (invalid Ed25519 signature or body_sha256)"
                );
                return;
            }
        };
        // Checked here, in arrival order, because the spawned tasks below may run in any order.
        if let Err(err) = self.policy_sync_order.accept(issued_at) {
            tracing::warn!(error = %err, "rejected out-of-date PolicySync (existing policy preserved)");
            return;
        }

        let pdp = Arc::clone(&self.pdp);
        let policy_sync_lock = Arc::clone(&self.policy_sync_lock);
        let sse_tx = self.sse_tx.clone();
        tokio::spawn(async move {
            let _guard = policy_sync_lock.lock().await;
            let base_config = pdp.bundle().config.clone();
            match apply_policy_sync_frame_with_id(&cloud_vk, &base_config, &frame).await {
                Ok((policy_id, new_bundle)) => match pdp.swap_bundle(new_bundle) {
                    Ok(()) => {
                        tracing::info!(
                            %policy_id,
                            "atomically swapped live PolicySync bundle after SymCC floor proof"
                        );
                        let _ = sse_tx.send(GatewaySseEvent {
                            event: "policy_sync".to_owned(),
                            data: json!({ "policy_id": policy_id }),
                        });
                    }
                    Err(err) => {
                        tracing::warn!(
                            %policy_id,
                            error = %err,
                            "rejected PolicySync during atomic PdpEngine::swap_bundle (existing policy preserved)"
                        );
                    }
                },
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "rejected PolicySync fail-closed during TOML/SymCC verification (existing policy preserved)"
                    );
                }
            }
        });
    }

    fn on_held_action_decision(&self, decision: HeldActionDecision) {
        let Some(reports) = self.held_reports.clone() else {
            tracing::warn!("ignoring an answer to a held action: not set up for them");
            return;
        };
        let store = self.store.clone();
        let guard = held::PassGuard {
            cloud: self.cloud_verifying_key,
            device: self.device_keypair.args_hash_key(),
            device_id: self.device_keypair.device_id().to_owned(),
            freezes: Arc::clone(&self.freeze_latch),
            agent_parents: Arc::clone(&self.agent_parents),
            used: Arc::clone(&self.used_yeses),
        };
        tokio::spawn(async move {
            let stage_id = decision.stage_id;
            match held::apply_decision(&guard, &store, &decision, Utc::now()).await {
                Ok(()) => tracing::info!(
                    %stage_id,
                    approved = decision.approved,
                    decided_by = %mask_emails_in_str(&decision.decided_by),
                    "the owner answered a held action"
                ),
                Err(err) => {
                    tracing::warn!(%stage_id, error = %err, "refused an answer to a held action");
                }
            }
            let _ = reports.send(stage_id);
        });
    }

    fn on_pin_approval_decision(&self, frame: CloudToDevice) {
        let Some(cloud_vk) = self.cloud_verifying_key else {
            tracing::warn!(
                "rejecting incoming PinApprovalDecision because no cloud_verifying_key is configured (fail-closed)"
            );
            return;
        };
        let CloudToDevice::PinApprovalDecision(decision) = frame else {
            tracing::warn!("unexpected frame routed to on_pin_approval_decision");
            return;
        };

        let pin_updates = Arc::clone(&self.pin_updates);
        let store = self.store.clone();
        let canon = Arc::clone(&self.canon);
        let upstreams = Arc::clone(&self.upstreams);
        let sse_tx = self.sse_tx.clone();
        tokio::spawn(async move {
            match apply_pin_approval_decision(
                &cloud_vk,
                &pin_updates,
                &store,
                &canon,
                &upstreams,
                &sse_tx,
                &decision,
            )
            .await
            {
                Ok(true) => {
                    tracing::info!(
                        pin_request_id = %decision.pin_request_id,
                        upstream = %decision.upstream,
                        decided_by = %decision.decided_by,
                        auth_strength = %decision.auth_strength,
                        "applied verified remote PinApprovalDecision and unblocked upstream"
                    );
                }
                Ok(false) => {
                    tracing::info!(
                        pin_request_id = %decision.pin_request_id,
                        upstream = %decision.upstream,
                        decided_by = %decision.decided_by,
                        "remote PinApprovalDecision explicitly rejected pin update (upstream remains blocked)"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        pin_request_id = %decision.pin_request_id,
                        upstream = %decision.upstream,
                        error = %err,
                        "rejected invalid or unauthorized PinApprovalDecision fail-closed"
                    );
                }
            }
        });
    }

    fn on_disconnected(&self) {
        if self.asks_directly {
            tracing::warn!(
                "WSS relay disconnected; pending approvals can still be answered on your own channels"
            );
            return;
        }
        let denied = self.approvals.deny_all_pending_on_disconnect();
        tracing::warn!(
            denied_pending = denied.len(),
            "WSS relay disconnected; failed closed all active pending approvals to Deny"
        );
    }
}

async fn apply_pin_approval_decision(
    cloud_vk: &VerifyingKey,
    pin_updates: &PinUpdateRegistry,
    store: &SqliteStore,
    canon: &Ring0Canonicalizer,
    upstreams: &UpstreamManager,
    sse_tx: &broadcast::Sender<GatewaySseEvent>,
    decision: &PinApprovalDecision,
) -> LocalResult<bool> {
    let pending = pin_updates.get(decision.pin_request_id).ok_or_else(|| {
        LocalError::Denied(format!(
            "unknown or already-consumed pin_request_id {}",
            decision.pin_request_id
        ))
    })?;

    let now = Utc::now();
    verify_pin_approval_decision(&pending.request, decision, cloud_vk, now)?;

    // Consume single-use pending entry ONLY after full cryptographic & auth-strength verification.
    let Some(consumed) = pin_updates.remove(decision.pin_request_id) else {
        return Err(LocalError::Denied(format!(
            "pin_request_id {} was already consumed concurrently",
            decision.pin_request_id
        )));
    };

    if !decision.approved {
        let _ = sse_tx.send(GatewaySseEvent {
            event: "pin_update_rejected".to_owned(),
            data: json!({
                "pin_request_id": decision.pin_request_id,
                "upstream": decision.upstream,
                "decided_by": decision.decided_by,
            }),
        });
        return Ok(false);
    }

    let mut refreshed_tools = Vec::with_capacity(consumed.candidate_definitions.len());
    for def in consumed.candidate_definitions {
        let namespaced = def.namespaced_tool();
        let (canonical_json, sha256) = def.canonical_pin_digest()?;
        store
            .refresh_tool_pin(
                &def.upstream,
                &def.name,
                &namespaced,
                sha256,
                &canonical_json,
            )
            .await?;
        let _ = canon.refresh_tool_pin(def.clone(), now)?;
        upstreams.apply_approved_tool_pin(def, sha256)?;
        refreshed_tools.push(namespaced);
    }

    let _ = sse_tx.send(GatewaySseEvent {
        event: "pin_update_approved".to_owned(),
        data: json!({
            "pin_request_id": decision.pin_request_id,
            "upstream": decision.upstream,
            "decided_by": decision.decided_by,
            "auth_strength": decision.auth_strength.as_str(),
            "refreshed_tools": refreshed_tools,
        }),
    });

    Ok(true)
}

const MAX_COALESCED_EXEC_HISTORY: usize = 1024;

#[derive(Clone, Debug)]
enum CoalescedExecOutcome {
    Ok {
        result: Value,
        taint_state: TaintState,
        sealed_handles_count: u32,
    },
    Err(String),
}

#[derive(Debug)]
struct CoalescedExecSlot {
    waiters: usize,
    executor_claimed: bool,
    tx: watch::Sender<Option<CoalescedExecOutcome>>,
}

#[derive(Debug, Default)]
struct CoalescedExecState {
    in_flight: HashMap<Uuid, CoalescedExecSlot>,
    completed: HashMap<Uuid, CoalescedExecOutcome>,
    completed_order: VecDeque<Uuid>,
}

#[derive(Clone, Debug, Default)]
struct CoalescedExecRegistry {
    state: Arc<Mutex<CoalescedExecState>>,
}

enum ExecClaim {
    AlreadyCompleted(CoalescedExecOutcome),
    Claimed {
        tx: watch::Sender<Option<CoalescedExecOutcome>>,
        rx: watch::Receiver<Option<CoalescedExecOutcome>>,
    },
    WaitForResult(watch::Receiver<Option<CoalescedExecOutcome>>),
}

impl CoalescedExecRegistry {
    fn join(&self, canonical_call_id: Uuid) -> CoalescedWaiterGuard {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let slot = guard.in_flight.entry(canonical_call_id).or_insert_with(|| {
            let (tx, _rx) = watch::channel(None);
            CoalescedExecSlot {
                waiters: 0,
                executor_claimed: false,
                tx,
            }
        });
        slot.waiters += 1;
        CoalescedWaiterGuard {
            registry: self.clone(),
            canonical_call_id,
        }
    }

    fn claim_or_subscribe(&self, canonical_call_id: Uuid) -> ExecClaim {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(done) = guard.completed.get(&canonical_call_id).cloned() {
            return ExecClaim::AlreadyCompleted(done);
        }
        let slot = guard.in_flight.entry(canonical_call_id).or_insert_with(|| {
            let (tx, _rx) = watch::channel(None);
            CoalescedExecSlot {
                waiters: 1,
                executor_claimed: false,
                tx,
            }
        });
        let rx = slot.tx.subscribe();
        if !slot.executor_claimed {
            slot.executor_claimed = true;
            ExecClaim::Claimed {
                tx: slot.tx.clone(),
                rx,
            }
        } else {
            ExecClaim::WaitForResult(rx)
        }
    }

    fn complete(
        &self,
        canonical_call_id: Uuid,
        tx: &watch::Sender<Option<CoalescedExecOutcome>>,
        outcome: CoalescedExecOutcome,
    ) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let is_new = !guard.completed.contains_key(&canonical_call_id);
        guard.completed.insert(canonical_call_id, outcome.clone());
        if is_new {
            guard.completed_order.push_back(canonical_call_id);
            while guard.completed_order.len() > MAX_COALESCED_EXEC_HISTORY {
                if let Some(oldest) = guard.completed_order.pop_front() {
                    guard.completed.remove(&oldest);
                }
            }
        }
        let _ = tx.send(Some(outcome));
    }
}

struct CoalescedWaiterGuard {
    registry: CoalescedExecRegistry,
    canonical_call_id: Uuid,
}

impl CoalescedWaiterGuard {
    fn canonical_call_id(&self) -> Uuid {
        self.canonical_call_id
    }

    fn claim_or_subscribe(&self) -> ExecClaim {
        self.registry.claim_or_subscribe(self.canonical_call_id)
    }
}

impl Drop for CoalescedWaiterGuard {
    fn drop(&mut self) {
        let mut guard = self
            .registry
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(slot) = guard.in_flight.get_mut(&self.canonical_call_id) {
            slot.waiters = slot.waiters.saturating_sub(1);
            if slot.waiters == 0 {
                guard.in_flight.remove(&self.canonical_call_id);
            }
        }
    }
}

async fn await_exec_outcome(
    mut rx: watch::Receiver<Option<CoalescedExecOutcome>>,
) -> CoalescedExecOutcome {
    loop {
        if let Some(outcome) = rx.borrow_and_update().clone() {
            return outcome;
        }
        if rx.changed().await.is_err() {
            if let Some(outcome) = rx.borrow_and_update().clone() {
                return outcome;
            }
            return CoalescedExecOutcome::Err(
                "coalesced upstream execution channel closed unexpectedly".to_owned(),
            );
        }
    }
}

/// Complete local MCP security gateway state shared across HTTP/SSE handlers and tests.
#[derive(Debug)]
pub struct Gateway {
    device_id: String,
    args_hash_key: ArgsHashKey,
    approval_timeout_secs: u64,
    cloud_verifying_key: Option<VerifyingKey>,
    freeze_latch: Arc<FreezeLatch>,
    used_yeses: Arc<held::UsedYeses>,
    canon: Arc<Ring0Canonicalizer>,
    pdp: Arc<PdpEngine>,
    policy_sync_lock: Arc<tokio::sync::Mutex<()>>,
    policy_sync_order: Arc<PolicySyncOrder>,
    store: SqliteStore,
    upstreams: Arc<UpstreamManager>,
    approvals: Arc<ApprovalController>,
    leases: Arc<LeaseStore>,
    pin_updates: Arc<PinUpdateRegistry>,
    staged_timeout_cache: Mutex<HashMap<Uuid, Uuid>>,
    stage_lock: tokio::sync::Mutex<()>,
    session_paused_tx: broadcast::Sender<String>,
    intent_compiler: Arc<IntentCompiler>,
    session_intents: Arc<RwLock<HashMap<String, Arc<CompiledSessionPolicy>>>>,
    sealed_vault: Arc<SealedVault>,
    sealed_handles_enabled: bool,
    allowed_sinks: Arc<AllowedSinks>,
    canary_engine: Arc<CanaryEngine>,
    canary_tokens_config: CanaryTokensConfig,
    vault_sessions: Arc<VaultSessionTracker>,
    /// Recent untrusted tool output for the decider; `None` when no decider is configured.
    tool_outputs: Option<Arc<ToolOutputLog>>,
    agent_upstream_allowlists: BTreeMap<String, Option<Vec<String>>>,
    agent_parents: Arc<BTreeMap<String, String>>,
    /// Watch-only agents and the exact tools each may still use.
    watch_only_agents: BTreeMap<String, BTreeSet<String>>,
    policy_digest: Mutex<Option<(Arc<CompiledPolicyBundle>, String)>>,
    coalesced_exec: CoalescedExecRegistry,
    protected_paths: Vec<PathBuf>,
    audit_hmac_key: AuditHmacKey,
    db_path: Option<PathBuf>,
    decider: Arc<dyn SemanticDecider>,
    relay: RelayHandle,
    /// `[cloud] max_offline_secs`.
    max_offline: Option<Duration>,
    /// Set when `[cloud] held_actions` is on.
    held_reports: Option<mpsc::UnboundedSender<Uuid>>,
    open_calls: OpenCalls,
    telegram: Option<Arc<TelegramChannel>>,
    slack: Option<Arc<SlackChannel>>,
    discord: Option<Arc<DiscordChannel>>,
    sse_tx: broadcast::Sender<GatewaySseEvent>,
}

impl Gateway {
    /// Initializes and starts the local MCP gateway:
    /// 1. Validates the SymCC-verified [`CompiledPolicyBundle`] via [`PdpEngine::new`],
    /// 2. Builds [`Ring0Canonicalizer`] with allowed roots, [`UrlGuard`], and [`SpendWindowTracker`],
    /// 3. Connects all configured `stdio` & `http` MCP upstreams and pins their tool schemas into
    ///    BOTH `ToolPinRegistry` and `SqliteStore`,
    /// 4. Starts the outbound WSS relay client if `[cloud] enabled = true`.
    pub async fn start(
        bundle: CompiledPolicyBundle,
        store: SqliteStore,
        options: GatewayOptions,
    ) -> LocalResult<(Arc<Self>, GatewayRuntimeHandle)> {
        // Calls are compared by canonical path, so resolve links here as well.
        let protected_paths = options
            .protected_paths
            .iter()
            .map(|path| comparable_path(&resolve_links(path)))
            .collect();
        let approval_timeout_secs = bundle.config.gateway.approval_timeout_secs;
        let fatigue_cap_15m = bundle.config.gateway.fatigue_cap_15m;
        let device_id = options.device_keypair.device_id().to_owned();
        let args_hash_key = options.device_keypair.args_hash_key();
        let cloud_cfg = bundle.config.cloud.clone();
        let sealed_handles_cfg = bundle.config.sealed_handles.clone();
        let canary_tokens_config = bundle.config.canary_tokens.clone();
        let telemetry_cfg = bundle.config.telemetry.clone();
        let agent_upstream_allowlists: BTreeMap<String, Option<Vec<String>>> = bundle
            .config
            .agents
            .iter()
            .map(|(agent_id, cfg)| (agent_id.clone(), cfg.allowed_upstreams.clone()))
            .collect();
        let agent_parents: Arc<BTreeMap<String, String>> = Arc::new(
            bundle
                .config
                .agents
                .iter()
                .filter_map(|(agent_id, cfg)| Some((agent_id.clone(), cfg.parent.clone()?)))
                .collect(),
        );
        let watch_only_agents: BTreeMap<String, BTreeSet<String>> = bundle
            .config
            .agents
            .iter()
            .filter(|(_, cfg)| cfg.watch_only)
            .map(|(agent_id, cfg)| (agent_id.clone(), cfg.read_tools.iter().cloned().collect()))
            .collect();

        let sealed_vault = if sealed_handles_cfg.kinds.is_empty() {
            Arc::new(SealedVault::new())
        } else {
            Arc::new(SealedVault::with_kinds(&sealed_handles_cfg.kinds)?)
        };
        let sealed_handles_enabled = sealed_handles_cfg.enabled;
        let allowed_sinks = Arc::new(AllowedSinks::from_map(sealed_handles_cfg.allowed_sinks));
        let canary_engine = Arc::new(CanaryEngine::new());
        let vault_sessions = Arc::new(VaultSessionTracker::default());

        let url_guard = Arc::new(UrlGuard::new(options.url_guard_policy)?);
        let canon = Arc::new(build_canonicalizer(&bundle, Arc::clone(&url_guard))?);

        let (upstreams, pin_report) = UpstreamManager::connect_all(
            &bundle.config,
            Arc::clone(&url_guard),
            &store,
            &canon,
            options.upstream_timeout,
        )
        .await?;
        let upstreams = Arc::new(upstreams);
        tracing::info!(
            upstreams = upstreams.upstream_count(),
            newly_pinned = pin_report.newly_pinned,
            matched = pin_report.matched,
            rug_pulls = pin_report.rug_pulls.len(),
            "connected MCP upstreams and verified tool schema pins"
        );

        let lease_auth_policy = LeaseAuthPolicy::new(
            bundle.config.gateway.require_passkey_for_leases,
            bundle.config.gateway.allow_totp_for_leases,
        );
        let pdp = Arc::new(PdpEngine::new(bundle, store.clone())?);
        let policy_sync_lock = Arc::new(tokio::sync::Mutex::new(()));
        let policy_sync_order = Arc::new(PolicySyncOrder::default());
        let freeze_latch = options
            .freeze_latch
            .unwrap_or_else(|| Arc::new(FreezeLatch::new()));
        let approvals = Arc::new(
            ApprovalController::with_device_id(fatigue_cap_15m, device_id.clone())
                .with_lease_auth_policy(lease_auth_policy),
        );
        let leases = Arc::new(LeaseStore::with_policy(
            DEFAULT_MAX_LEASES,
            lease_auth_policy,
        ));
        let pin_updates = Arc::new(PinUpdateRegistry::default());
        let intent_compiler = Arc::new(IntentCompiler::with_defaults()?);
        let session_intents = Arc::new(RwLock::new(HashMap::new()));
        let tool_outputs = options
            .decider
            .is_some()
            .then(|| Arc::new(ToolOutputLog::default()));
        let decider: Arc<dyn SemanticDecider> =
            options.decider.unwrap_or_else(|| Arc::new(NoopDecider));
        let (sse_tx, _) = broadcast::channel(SSE_CHANNEL_CAPACITY);
        let (session_paused_tx, _) = broadcast::channel(64);

        let telegram = options.telegram.map(Arc::new);
        let telegram_task = telegram.as_ref().map(|t| t.spawn(Arc::clone(&approvals)));
        let slack = options.slack.map(Arc::new);
        let slack_task = slack.as_ref().map(|s| s.spawn(Arc::clone(&approvals)));
        let discord = options.discord.map(Arc::new);
        let discord_task = discord.as_ref().map(|d| d.spawn(Arc::clone(&approvals)));

        let max_offline = cloud_cfg
            .as_ref()
            .filter(|cfg| cfg.enabled)
            .and_then(|cfg| cfg.max_offline_secs)
            .map(Duration::from_secs);
        if max_offline.is_some() && options.cloud_verifying_key.is_none() {
            return Err(LocalError::Cli(
                "cloud.max_offline_secs needs the service's public key (ICY_CLOUD_PUBKEY_HEX): without it a freeze from the service is ignored"
                    .to_owned(),
            ));
        }

        let used_yeses = Arc::new(held::UsedYeses::beside(freeze_latch.state_file())?);
        let mut held_reports = None;
        let (relay, relay_task) = match cloud_cfg {
            Some(cfg) if cfg.enabled => {
                let mut relay_cfg = RelayClientConfig::new(cfg.relay_url, device_id.clone());
                if let Some(interval) = options.relay_audit_flush_interval {
                    relay_cfg.audit_flush_interval = interval;
                }
                if let Some(interval) = options.relay_heartbeat_interval {
                    relay_cfg.heartbeat_interval = interval;
                }
                if let Some(max_ms) = options.relay_max_backoff_ms {
                    relay_cfg.max_backoff_ms = max_ms;
                }

                let held_channel = (cfg.held_actions && options.cloud_verifying_key.is_some())
                    .then(mpsc::unbounded_channel);
                held_reports = held_channel.as_ref().map(|(tx, _)| tx.clone());

                let handler = Arc::new(GatewayRelayHandler {
                    device_keypair: options.device_keypair,
                    cloud_verifying_key: options.cloud_verifying_key,
                    freeze_latch: Arc::clone(&freeze_latch),
                    pdp: Arc::clone(&pdp),
                    policy_sync_lock: Arc::clone(&policy_sync_lock),
                    policy_sync_order: Arc::clone(&policy_sync_order),
                    approvals: Arc::clone(&approvals),
                    leases: Arc::clone(&leases),
                    sealed_vault: Arc::clone(&sealed_vault),
                    vault_sessions: Arc::clone(&vault_sessions),
                    store: store.clone(),
                    canon: Arc::clone(&canon),
                    upstreams: Arc::clone(&upstreams),
                    pin_updates: Arc::clone(&pin_updates),
                    sse_tx: sse_tx.clone(),
                    asks_directly: telegram.is_some() || slack.is_some() || discord.is_some(),
                    agent_parents: Arc::clone(&agent_parents),
                    held_reports: held_reports.clone(),
                    used_yeses: Arc::clone(&used_yeses),
                });
                let (handle, task) = RelayHandle::spawn(relay_cfg, handler)?;
                if let Some((_, changed)) = held_channel {
                    tokio::spawn(held::keep_reporting(store.clone(), handle.clone(), changed));
                }
                (handle, Some(task))
            }
            _ => (RelayHandle::disabled(), None),
        };

        // A freeze may have started while icy was off, or just before it stopped.
        for freeze in freeze_latch.active_entries() {
            let scopes = with_workers(&agent_parents, &freeze.scope);
            cancel_passes(
                &store,
                held_reports.as_ref(),
                &device_id,
                &scopes,
                freeze.issued_at,
            )
            .await;
        }

        let telemetry_task = TelemetryExporter::spawn_with_options(
            &telemetry_cfg,
            store.clone(),
            args_hash_key.clone(),
            options.telemetry_options.unwrap_or_default(),
        )?;

        let audit_hmac_key = options
            .audit_hmac_key
            .unwrap_or_else(generate_audit_hmac_key);
        let db_path = options.db_path;

        let gateway = Arc::new(Self {
            device_id,
            args_hash_key,
            approval_timeout_secs,
            cloud_verifying_key: options.cloud_verifying_key,
            freeze_latch,
            used_yeses,
            canon,
            pdp,
            policy_sync_lock,
            policy_sync_order,
            store,
            upstreams,
            approvals,
            leases,
            pin_updates,
            staged_timeout_cache: Mutex::new(HashMap::new()),
            stage_lock: tokio::sync::Mutex::new(()),
            session_paused_tx,
            intent_compiler,
            session_intents,
            sealed_vault,
            sealed_handles_enabled,
            allowed_sinks,
            canary_engine,
            canary_tokens_config,
            vault_sessions,
            tool_outputs,
            agent_upstream_allowlists,
            agent_parents,
            watch_only_agents,
            policy_digest: Mutex::new(None),
            coalesced_exec: CoalescedExecRegistry::default(),
            protected_paths,
            audit_hmac_key,
            db_path,
            decider,
            relay,
            max_offline,
            held_reports,
            open_calls: OpenCalls::default(),
            telegram,
            slack,
            discord,
            sse_tx,
        });

        if !pin_report.rug_pulls.is_empty() {
            gateway.emit_pin_diffs_for_report(&pin_report).await;
        }

        Ok((
            gateway,
            GatewayRuntimeHandle {
                relay_task,
                telemetry_task,
                telegram_task,
                slack_task,
                discord_task,
            },
        ))
    }

    /// Whether held-action persistence, reporting, status queries, and retries are active.
    fn held_actions_active(&self) -> bool {
        self.held_reports.is_some() && self.cloud_verifying_key.is_some()
    }

    /// Whether questions go to a channel the owner runs, with no need for the cloud relay.
    fn asks_directly(&self) -> bool {
        self.telegram.is_some() || self.slack.is_some() || self.discord.is_some()
    }

    /// Sends an approval request to every configured channel. Succeeds if any of them took it.
    async fn dispatch_approval(
        &self,
        agent_id: &str,
        event: icy_types::ApprovalEvent,
    ) -> LocalResult<()> {
        // At the same time, so a slow channel never delays the others.
        let (telegram, slack, discord) = tokio::join!(
            async {
                match &self.telegram {
                    Some(telegram) => Some(telegram.send(agent_id, &event).await),
                    None => None,
                }
            },
            async {
                match &self.slack {
                    Some(slack) => Some(slack.send(agent_id, &event).await),
                    None => None,
                }
            },
            async {
                match &self.discord {
                    Some(discord) => Some(discord.send(agent_id, &event).await),
                    None => None,
                }
            },
        );
        let mut asked = Err(LocalError::Relay(
            "no approval channel took the request".to_owned(),
        ));
        for sent in [telegram, slack, discord].into_iter().flatten() {
            if let Err(err) = &sent {
                tracing::warn!(error = %err, "an approval channel did not take the request");
            }
            if asked.is_err() {
                asked = sent;
            }
        }
        // Without the cloud key no answer from the relay could be verified.
        if self.cloud_verifying_key.is_some()
            && (!self.asks_directly() || self.relay.is_connected())
        {
            return self.relay.send_approval_request(event).await.or(asked);
        }
        asked
    }

    /// Returns a reference to the deterministic [`PdpEngine`].
    #[must_use]
    pub fn pdp(&self) -> &Arc<PdpEngine> {
        &self.pdp
    }

    /// Returns the dedicated local [`AuditHmacKey`] used to key `audit_log.canonical_args_sha256`
    /// and recipient erasure fingerprints.
    #[must_use]
    pub fn audit_hmac_key(&self) -> &AuditHmacKey {
        &self.audit_hmac_key
    }

    /// Executes owner-authorized per-recipient data erasure (or a read-only dry-run preview).
    ///
    /// - When `dry_run == true`: counts matching in-flight pending approvals and mutable SQLite
    ///   rows without cancelling approvals, mutating tables, opening/writing the ledger, or
    ///   appending `erasure_log`.
    /// - When `dry_run == false`:
    ///   1. Acquires `stage_lock` to prevent concurrent staging races.
    ///   2. Pre-validates and opens the `0600` non-symlink out-of-band `erased-recipients.log`
    ///      ledger BEFORE cancelling approvals or starting the SQLite transaction (preventing
    ///      DB-vs-ledger split-brain).
    ///   3. Immediately fails closed any in-flight waiting approval referencing the recipient
    ///      (covering Cloud Relay, Telegram, Slack, and Discord waiters) so it can NEVER be
    ///      approved or executed afterward.
    ///   4. Revokes any active in-memory approval lease targeting the recipient.
    ///   5. Runs atomic SQLite erasure (`events`, `staged_actions`, `held_actions` where
    ///      `used_at IS NULL`, `spend_ledger`, `approval_grants`, `taint_ledger`, `artifact_taint`,
    ///      plus the isolated receipts hook) + append-only hash-chained `erasure_log` insertion
    ///      inside ONE `BEGIN IMMEDIATE` transaction with `PRAGMA secure_delete = ON` +
    ///      `PRAGMA wal_checkpoint(TRUNCATE)`.
    ///   6. Never modifies or deletes strictly append-only `audit_log` or `call_outcomes`.
    ///   7. Appends keyed `subject_hmac` to the pre-opened `erased-recipients.log` handle (ZERO
    ///      raw emails) and notifies `held_reports` for every affected `held_actions` row.
    pub async fn erase_recipient(
        &self,
        recipient: &str,
        dry_run: bool,
        actor: &str,
    ) -> LocalResult<ErasureReport> {
        let normalized = normalize_recipient_email(recipient).map_err(LocalError::Store)?;
        let matches_pending = |info: &icy_approve::PendingApprovalInfo| -> bool {
            contains_email_in_json(&info.event.canonical_diff.canonical_args, &normalized)
                || info.event.canonical_diff.resolved_urls.iter().any(|u| {
                    contains_email_case_insensitive(&u.normalized, &normalized)
                        || contains_email_case_insensitive(&u.original, &normalized)
                })
                || info
                    .event
                    .canonical_diff
                    .resolved_paths
                    .iter()
                    .any(|p| contains_email_case_insensitive(&p.canonical, &normalized))
        };

        if dry_run {
            let pending_matches = self.approvals.count_pending_matching(matches_pending) as u64;
            let report = self
                .store
                .erase_recipient(
                    &normalized,
                    &self.audit_hmac_key,
                    ErasureOptions {
                        dry_run: true,
                        actor: actor.to_owned(),
                        approvals_cancelled: pending_matches,
                    },
                )
                .await
                .map_err(LocalError::Store)?;
            return Ok(report);
        }

        let _stage_guard = self.stage_lock.lock().await;

        // Pre-validate and open the `0600` non-symlink out-of-band ledger BEFORE mutating SQLite
        // or cancelling approvals so a symlink/permission/path error never causes split-brain.
        let mut ledger_handle = match &self.db_path {
            Some(db_path) => {
                Some(open_erasure_ledger_for_append(db_path).map_err(LocalError::Store)?)
            }
            None => None,
        };

        let cancelled = self
            .approvals
            .deny_pending_matching(Utc::now(), matches_pending);
        let approvals_cancelled = cancelled.len() as u64;

        let _ = self.leases.revoke_matching(|lease| {
            lease
                .grant
                .target_pattern
                .as_deref()
                .is_some_and(|p| contains_email_case_insensitive(p, &normalized))
                || contains_email_case_insensitive(&lease.approved_by, &normalized)
        });

        let report = self
            .store
            .erase_recipient(
                &normalized,
                &self.audit_hmac_key,
                ErasureOptions {
                    dry_run: false,
                    actor: actor.to_owned(),
                    approvals_cancelled,
                },
            )
            .await
            .map_err(LocalError::Store)?;

        if let Some(ref mut ledger) = ledger_handle {
            ledger
                .append_entry(&report.subject_hmac, report.created_at)
                .map_err(LocalError::Store)?;
        }

        for stage_id in &report.affected_held_stage_ids {
            self.report_held(*stage_id);
        }

        let _ = self.sse_tx.send(GatewaySseEvent {
            event: "recipient_erased".to_owned(),
            data: json!({
                "subject_hmac": &report.subject_hmac,
                "events_scrubbed": report.events_scrubbed,
                "staged_actions_scrubbed": report.staged_actions_scrubbed,
                "held_actions_scrubbed": report.held_actions_scrubbed,
                "held_actions_immutable": report.held_actions_immutable,
                "spend_ledger_scrubbed": report.spend_ledger_scrubbed,
                "approvals_cancelled": report.approvals_cancelled,
                "grants_revoked": report.grants_revoked,
                "taint_scrubbed": report.taint_scrubbed,
                "receipts_scrubbed": report.receipts_scrubbed,
                "may_still_hold_address": report.may_still_hold_address,
                "may_still_hold_truncated_address": report.may_still_hold_truncated_address,
                "erasure_log_seq": report.erasure_log_seq,
                "erasure_log_hash": &report.erasure_log_hash,
            }),
        });

        Ok(report)
    }

    /// Strictly verifies a signed [`CloudToDevice::PolicySync`] frame, proves `A(P_new) ⊆ A(π_0)`
    /// via live `cedar-policy-symcc` + `cvc5`, and atomically swaps the live policy bundle inside
    /// [`PdpEngine`].
    ///
    /// Fails closed (leaving the existing live policy completely untouched) if no cloud verifying
    /// key is configured, if signature/SHA-256 verification fails, if the TOML is malformed or
    /// attempts to weaken `default_verdict`, or if any policy violates the offline safety floor.
    pub async fn apply_policy_sync(&self, frame: &CloudToDevice) -> LocalResult<Uuid> {
        let cloud_vk = self.cloud_verifying_key.ok_or_else(|| {
            LocalError::Denied(
                "PolicySync rejected: no cloud_verifying_key configured (fail-closed)".to_owned(),
            )
        })?;
        let (_, _, _, issued_at) = verify_policy_sync_frame(&cloud_vk, frame)?;
        self.policy_sync_order.accept(issued_at)?;
        let _guard = self.policy_sync_lock.lock().await;
        let base_config = self.pdp.bundle().config.clone();
        let (policy_id, new_bundle) =
            apply_policy_sync_frame_with_id(&cloud_vk, &base_config, frame).await?;
        self.pdp.swap_bundle(new_bundle)?;
        tracing::info!(
            %policy_id,
            "atomically swapped live PolicySync bundle via Gateway::apply_policy_sync"
        );
        let _ = self.sse_tx.send(GatewaySseEvent {
            event: "policy_sync".to_owned(),
            data: json!({ "policy_id": policy_id }),
        });
        Ok(policy_id)
    }

    /// Returns the local device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Returns the configured approval TTL in seconds.
    #[must_use]
    pub fn approval_timeout_secs(&self) -> u64 {
        self.approval_timeout_secs
    }

    /// Returns a reference to the backing [`SqliteStore`].
    #[must_use]
    pub fn store(&self) -> &SqliteStore {
        &self.store
    }

    /// Returns a reference to the shared [`FreezeLatch`].
    #[must_use]
    pub fn freeze_latch(&self) -> &Arc<FreezeLatch> {
        &self.freeze_latch
    }

    /// Returns a reference to the [`ApprovalController`].
    #[must_use]
    pub fn approvals(&self) -> &Arc<ApprovalController> {
        &self.approvals
    }

    /// Returns a reference to the bounded runtime [`LeaseStore`].
    #[must_use]
    pub fn leases(&self) -> &Arc<LeaseStore> {
        &self.leases
    }

    /// Returns a reference to the outbound [`RelayHandle`].
    #[must_use]
    pub fn relay(&self) -> &RelayHandle {
        &self.relay
    }

    /// Returns a reference to the configured [`SemanticDecider`].
    #[must_use]
    pub fn decider(&self) -> &Arc<dyn SemanticDecider> {
        &self.decider
    }

    /// Returns a reference to the session-scoped [`SealedVault`].
    #[must_use]
    pub fn sealed_vault(&self) -> &Arc<SealedVault> {
        &self.sealed_vault
    }

    /// Returns `true` if inbound secret sealing (`[sealed_handles].enabled`) is active.
    #[must_use]
    pub fn sealed_handles_enabled(&self) -> bool {
        self.sealed_handles_enabled
    }

    /// Returns a reference to the configured [`AllowedSinks`] allowlist.
    #[must_use]
    pub fn allowed_sinks(&self) -> &Arc<AllowedSinks> {
        &self.allowed_sinks
    }

    /// Returns a reference to the session-scoped [`CanaryEngine`].
    #[must_use]
    pub fn canary_engine(&self) -> &Arc<CanaryEngine> {
        &self.canary_engine
    }

    /// Returns the configured `[canary_tokens]` settings.
    #[must_use]
    pub fn canary_tokens_config(&self) -> &CanaryTokensConfig {
        &self.canary_tokens_config
    }

    /// Seeds a synthetic canary token into `session_id` and persists ONLY its SHA-256 digest
    /// metadata into SQLite (`canary_tokens`). Never writes plaintext canary secrets to disk.
    pub async fn seed_canary(
        &self,
        session_id: &str,
        kind: CanaryKind,
        source_path: Option<String>,
    ) -> Result<SeededCanary, LocalError> {
        if session_id.trim().is_empty() {
            return Err(LocalError::Gateway(
                "seed_canary requires a non-empty session_id".to_owned(),
            ));
        }
        let seeded = self.canary_engine.seed_canary(session_id, kind);
        let record = CanaryTokenRecord {
            canary_id: seeded.canary_id.clone(),
            session_id: session_id.to_owned(),
            kind: seeded.kind.as_str().to_owned(),
            value_sha256: seeded.value_sha256,
            source_path,
            created_at: Utc::now(),
            tripped_at: None,
        };
        self.store.record_canary_token(&record).await?;
        Ok(seeded)
    }

    /// Drops all in-memory sealed secret handles and planted canary tokens for `session_id`,
    /// zeroizing all stored plaintext secrets in RAM immediately.
    pub fn reset_session(&self, session_id: &str) {
        self.sealed_vault.drop_session(session_id);
        self.canary_engine.drop_session(session_id);
        self.vault_sessions.remove_session(session_id);
        if let Some(log) = &self.tool_outputs {
            log.drop_session(session_id);
        }
    }

    /// Runs the decider on `call` with the untrusted text that could have shaped it.
    async fn evaluate_decider(
        &self,
        call: &CanonicalCall,
        pdp_decision: &PdpDecision,
        reasons: &mut Vec<String>,
    ) -> LocalResult<DeciderOutcome> {
        let Some(log) = &self.tool_outputs else {
            return self
                .decider
                .evaluate(call, pdp_decision, &DeciderContext::default())
                .await;
        };
        let bundle = self.pdp.bundle();
        let redactor = DiffRedactor::new(
            &bundle.config.sealed_handles.redact_fields,
            self.args_hash_key.redaction_key(),
        )?;
        let (mut args, _) = redactor.redact_args(&call.namespaced_tool, &call.canonical_args);
        if self.sealed_handles_enabled {
            self.vault_sessions.track(&call.session_id, &call.agent_id);
            self.sealed_vault
                .seal_json_value(&call.session_id, &mut args);
        }
        let context = decider_context::collect(
            &call.namespaced_tool,
            &call.session_id,
            args,
            &self.upstreams.list_pinned_tools(),
            log,
        );
        if context.truncated {
            reasons.push("decider_context_truncated".to_owned());
        }
        self.decider.evaluate(call, pdp_decision, &context).await
    }

    /// Returns `true` if a compiled `icy-intent` policy is registered for `session_id`.
    #[must_use]
    pub fn has_session_intent(&self, session_id: &str) -> bool {
        self.session_intents
            .read()
            .map(|guard| guard.contains_key(session_id))
            .unwrap_or(false)
    }

    /// **Session-Start Boundary (`icy-intent`):**
    /// Parses strict grammar-constrained `IntentIR` JSON from `trusted_input`, formally proves
    /// containment against BOTH the offline safety floor `π_0` (`A(P_session) ⊆ A(π_0)`) and the
    /// active `icy.toml` [`CompiledPolicyBundle`] via `cedar-policy-symcc` + `cvc5`, and stores
    /// the resulting zero-SMT [`CompiledSessionPolicy`] for `session_id`.
    ///
    /// Fails closed on session mismatch, malformed/unknown JSON fields, ROPE violations, or any
    /// widening policy rejected by `cvc5`.
    pub async fn register_session_intent(
        &self,
        session_id: &str,
        trusted_input: &TrustedPromptInput,
        intent_ir_json: &str,
    ) -> Result<BackTranslation, LocalError> {
        if session_id.trim().is_empty() {
            return Err(LocalError::from(IntentError::IsolationViolation(
                "register_session_intent requires a non-empty session_id".to_owned(),
            )));
        }
        if trusted_input.request().session_id() != session_id {
            return Err(LocalError::from(IntentError::IsolationViolation(format!(
                "trusted_input session_id '{}' does not match target session_id '{session_id}'",
                trusted_input.request().session_id()
            ))));
        }

        // Run live `cedar-policy-symcc` + `cvc5` containment proofs strictly at session start
        // with NO lock held across `.await`.
        let active_bundle = self.pdp.bundle();
        let compiled = self
            .intent_compiler
            .compile_session_from_json(trusted_input, intent_ir_json, Some(&active_bundle))
            .await?;
        let back_translation = compiled.back_translation().clone();

        let mut guard = self.session_intents.write().map_err(|_| {
            LocalError::Gateway("session_intents lock poisoned during registration".to_owned())
        })?;
        if guard.contains_key(session_id) {
            return Err(LocalError::Gateway(format!(
                "session intent for '{session_id}' is already registered and immutable"
            )));
        }
        guard.insert(session_id.to_owned(), Arc::new(compiled));
        Ok(back_translation)
    }

    /// **Sub-Agent Delegation Boundary (`icy-intent`):**
    /// Compiles a delegated child session's strict `IntentIR` JSON from `trusted_input` and
    /// formally proves via `cedar-policy-symcc` + `cvc5` that the child policy is contained within
    /// BOTH `π_0` and the registered parent session policy (`A(P_child) ⊆ A(P_parent)`), then
    /// stores the zero-SMT [`CompiledSessionPolicy`] for `child_session_id`.
    ///
    /// Fails closed if `parent_session_id` is not registered, if IDs collide/mismatch, or if the
    /// child widens tools, scopes, spend cap, confirmation gates, or ROPE tier.
    pub async fn register_delegated_session_intent(
        &self,
        parent_session_id: &str,
        child_session_id: &str,
        trusted_input: &TrustedPromptInput,
        child_ir_json: &str,
    ) -> Result<BackTranslation, LocalError> {
        if parent_session_id.trim().is_empty() || child_session_id.trim().is_empty() {
            return Err(LocalError::from(IntentError::IsolationViolation(
                "register_delegated_session_intent requires non-empty parent and child session_ids"
                    .to_owned(),
            )));
        }
        if parent_session_id == child_session_id {
            return Err(LocalError::from(IntentError::IsolationViolation(
                "delegated child_session_id must be distinct from parent_session_id".to_owned(),
            )));
        }
        if trusted_input.request().session_id() != child_session_id {
            return Err(LocalError::from(IntentError::IsolationViolation(format!(
                "trusted_input session_id '{}' does not match child_session_id '{child_session_id}'",
                trusted_input.request().session_id()
            ))));
        }

        // Clone parent policy Arc and drop read guard BEFORE awaiting cvc5 containment proofs.
        let parent_policy = {
            let guard = self.session_intents.read().map_err(|_| {
                LocalError::Gateway("session_intents lock poisoned during delegation".to_owned())
            })?;
            guard.get(parent_session_id).cloned().ok_or_else(|| {
                LocalError::from(IntentError::Validation(format!(
                    "parent session intent '{parent_session_id}' is not registered"
                )))
            })?
        };

        let child_ir = parse_intent_ir_json(child_ir_json)?;
        let compiled = self
            .intent_compiler
            .compile_delegated_session(trusted_input, &child_ir, &parent_policy)
            .await?;
        let back_translation = compiled.back_translation().clone();

        let mut guard = self.session_intents.write().map_err(|_| {
            LocalError::Gateway("session_intents lock poisoned during delegation".to_owned())
        })?;
        if guard.contains_key(child_session_id) {
            return Err(LocalError::Gateway(format!(
                "session intent for '{child_session_id}' is already registered and immutable"
            )));
        }
        guard.insert(child_session_id.to_owned(), Arc::new(compiled));
        Ok(back_translation)
    }

    /// Subscribes to live gateway SSE events.
    #[must_use]
    pub fn subscribe_sse(&self) -> broadcast::Receiver<GatewaySseEvent> {
        self.sse_tx.subscribe()
    }

    /// Returns current gateway health metadata for `GET /healthz`.
    #[must_use]
    pub fn health(&self) -> GatewayHealth {
        let active = self.freeze_latch.active_entries();
        GatewayHealth {
            status: "ok".to_owned(),
            device_id: self.device_id.clone(),
            frozen: !active.is_empty(),
            active_freezes: active.len(),
            upstreams: self.upstreams.upstream_count(),
            relay_connected: self.relay.is_connected(),
            offline_stop: self.is_offline_too_long(),
        }
    }

    /// Applies a local freeze or thaw command, cancelling affected pending approvals, revoking
    /// active runtime leases, and dropping affected sealed vault sessions on freeze.
    pub async fn apply_local_freeze(
        &self,
        scope: FreezeScope,
        active: bool,
        source: FreezeSource,
    ) -> LocalResult<FreezeNotification> {
        let now = Utc::now();
        if !active && is_frozen_scope(&self.freeze_latch, &scope) {
            // Before the freeze ends, so that no yes given during it gets through.
            let scopes = with_workers(&self.agent_parents, &scope);
            cancel_passes(
                &self.store,
                self.held_reports.as_ref(),
                &self.device_id,
                &scopes,
                now,
            )
            .await;
        }
        let notification = self
            .freeze_latch
            .apply_local(scope.clone(), active, source, now)?;
        if active {
            for scope in with_workers(&self.agent_parents, &scope) {
                let _ = self.approvals.deny_all_pending_for_freeze(&scope);
                let _ = self.leases.revoke_for_freeze(&scope);
                let _ = self.vault_sessions.drop_for_freeze(
                    &self.sealed_vault,
                    &self.device_id,
                    &scope,
                );
            }
            let scopes = with_workers(&self.agent_parents, &scope);
            cancel_passes(
                &self.store,
                self.held_reports.as_ref(),
                &self.device_id,
                &scopes,
                notification.issued_at,
            )
            .await;
        }
        let _ = self.sse_tx.send(GatewaySseEvent {
            event: "freeze".to_owned(),
            data: serde_json::to_value(&notification).unwrap_or_else(|_| json!({})),
        });
        Ok(notification)
    }

    /// Freezes every agent, then ends all local tool servers and what they started. Remote (HTTP)
    /// servers can't be ended from here, but no more calls reach them. Returns the servers ended.
    pub async fn hard_freeze(
        &self,
        source: FreezeSource,
    ) -> LocalResult<(FreezeNotification, Vec<String>)> {
        let notification = self
            .apply_local_freeze(FreezeScope::Global, true, source)
            .await?;
        let stopped = self.upstreams.stop_local_servers().await?;
        Ok((notification, stopped))
    }

    /// Thaws `scope`. After a hard freeze, a global thaw first starts the tool servers again and
    /// checks their pinned tools. If that fails, everything stays frozen.
    pub async fn thaw(
        &self,
        scope: FreezeScope,
        source: FreezeSource,
    ) -> LocalResult<FreezeNotification> {
        if scope == FreezeScope::Global && self.upstreams.restart_local_servers().await? > 0 {
            self.verify_pins().await?;
        }
        self.apply_local_freeze(scope, false, source).await
    }

    /// Re-verifies all upstream MCP tool schema pins against BOTH `SqliteStore` and
    /// `ToolPinRegistry` without overwriting pins (detecting any v1→v2 rug pull).
    ///
    /// Whenever rug-pull / schema drift is detected on an upstream, registers a canonical
    /// ASPI-safe [`PinDiffRequest`] and dispatches `DeviceToCloud::PinDiffRequest` over WSS.
    pub async fn verify_pins(&self) -> LocalResult<PinSyncReport> {
        let report = self
            .upstreams
            .verify_all_pins(&self.store, &self.canon)
            .await?;
        if !report.rug_pulls.is_empty() {
            self.emit_pin_diffs_for_report(&report).await;
        }
        Ok(report)
    }

    /// Lists all currently pending remote [`PinDiffRequest`]s awaiting signed Passkey/TOTP
    /// [`PinApprovalDecision`] frames from `icy-cloud`.
    #[must_use]
    pub fn pending_pin_requests(&self) -> Vec<PinDiffRequest> {
        self.pin_updates.list()
    }

    /// Strictly verifies and applies a signed [`PinApprovalDecision`] against pending remote
    /// pin-update requests, updating `tool_schema_pins` in SQLite and unblocking the upstream
    /// without requiring local `icy pin refresh`.
    ///
    /// Returns `Ok(true)` if approved and applied, `Ok(false)` if validly rejected, or `Err`
    /// (fail-closed) if signature, `auth_strength`, expiry, or `new_bundle_sha256` fails.
    pub async fn handle_pin_approval_decision(
        &self,
        decision: &PinApprovalDecision,
    ) -> LocalResult<bool> {
        let cloud_vk = self.cloud_verifying_key.ok_or_else(|| {
            LocalError::Denied(
                "PinApprovalDecision rejected: no cloud_verifying_key configured (fail-closed)"
                    .to_owned(),
            )
        })?;
        apply_pin_approval_decision(
            &cloud_vk,
            &self.pin_updates,
            &self.store,
            &self.canon,
            &self.upstreams,
            &self.sse_tx,
            decision,
        )
        .await
    }

    async fn emit_pin_diffs_for_report(&self, report: &PinSyncReport) {
        let mut affected_upstreams = HashSet::new();
        for rp in &report.rug_pulls {
            if let Some((upstream, _)) = split_namespaced_tool(&rp.namespaced_tool) {
                affected_upstreams.insert(upstream.to_owned());
            }
        }
        if affected_upstreams.is_empty() {
            return;
        }

        let all_pins = match self.store.list_tool_pins().await {
            Ok(pins) => pins,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "failed to list SQLite tool_schema_pins while building PinDiffRequest"
                );
                return;
            }
        };

        let now = Utc::now();
        for upstream in affected_upstreams {
            let prev_for_upstream: BTreeMap<String, icy_store_sqlite::ToolSchemaPin> = all_pins
                .iter()
                .filter(|p| p.upstream == upstream)
                .map(|p| (p.namespaced_tool.clone(), p.clone()))
                .collect();
            let observed = self.upstreams.discovered_tools_for_upstream(&upstream);
            match build_pin_diff_request(
                &upstream,
                &prev_for_upstream,
                &observed,
                DEFAULT_PIN_DIFF_TTL_SECS,
                now,
            ) {
                Ok(Some(pending)) => {
                    let req = self.pin_updates.register(pending);
                    tracing::info!(
                        pin_request_id = %req.pin_request_id,
                        upstream = %req.upstream,
                        changed = req.changed_schemas.len(),
                        added = req.added_tools.len(),
                        removed = req.removed_tools.len(),
                        "registered canonical PinDiffRequest and dispatching to cloud relay"
                    );
                    self.relay.send_pin_diff_request(req);
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        upstream = %upstream,
                        error = %err,
                        "failed to build PinDiffRequest for rug-pulled upstream"
                    );
                }
            }
        }
    }

    /// Explicitly rotates pinned MCP tool schema SHA-256 digests (`icy pin refresh`).
    pub async fn refresh_pins(&self) -> LocalResult<PinRefreshReport> {
        let report = self
            .upstreams
            .refresh_all_pins(&self.store, &self.canon)
            .await?;
        let _ = self.sse_tx.send(GatewaySseEvent {
            event: "pins_refreshed".to_owned(),
            data: serde_json::to_value(&report).unwrap_or_else(|_| json!({})),
        });
        Ok(report)
    }

    /// Re-verifies upstream tool pins and returns all non-rug-pulled namespaced tools for
    /// MCP `tools/list`.
    pub async fn list_tools(&self) -> Vec<McpListedTool> {
        if let Err(err) = self.verify_pins().await {
            tracing::warn!(error = %err, "upstream tool pin verification failed during tools/list");
        }
        self.upstreams.list_pinned_tools()
    }

    /// See [`ExtractedCallMetadata::settle_found`]. An agent's own tools have no server, and are
    /// held to every allowed folder there is.
    fn settle_found(
        &self,
        extracted: &mut ExtractedCallMetadata,
        upstream: &str,
        namespaced_tool: &str,
    ) -> Vec<String> {
        let checks_paths = self.upstreams.upstream_fs_confinement(upstream).is_some()
            || (is_agent_builtin(namespaced_tool)
                && self.upstreams.upstream_transport(upstream).is_none());
        let has_spend_caps = self.pdp.bundle().config.spend_caps.is_some();
        let moves_money = self.pdp.bundle().moves_money(namespaced_tool);
        extracted.settle_found(checks_paths, has_spend_caps, moves_money)
    }

    /// Completes a payment that names no payee or key. The guard forgets it again unless it is sent.
    fn complete_payment(
        &self,
        extracted: &mut ExtractedCallMetadata,
        call_id: Uuid,
    ) -> Option<UnsentPayment> {
        self.pdp.bundle().config.spend_caps.as_ref()?;
        let key = extracted.complete_payment(call_id)?;
        Some(UnsentPayment {
            canon: Arc::clone(&self.canon),
            key: Some(key),
        })
    }

    /// The path this call may change that decides what an agent or shell does later, such as
    /// `CLAUDE.md` or a git hook. Checks each path as given and with links followed.
    fn startup_file_changed(&self, call: &CanonicalCall, given: &[String]) -> Option<String> {
        // `Glob` only lists names, though its name isn't among the read-only verbs.
        if call.namespaced_tool == "hook__glob"
            || !self.pdp.bundle().is_mutating(&call.namespaced_tool)
        {
            return None;
        }
        given
            .iter()
            .chain(call.resolved_paths.iter().map(|path| &path.canonical))
            .find(|path| is_startup_path(path))
            .cloned()
    }

    /// Returns whether `agent_id` is permitted to invoke `upstream` under its configured
    /// `[agents.<agent_id>].allowed_upstreams` allowlist. Unconfigured agents have no restriction.
    #[must_use]
    pub fn is_upstream_allowed(&self, agent_id: &str, upstream: &str) -> bool {
        let allowed_for = |id: &str| match self.agent_upstream_allowlists.get(id) {
            None | Some(None) => true,
            Some(Some(allowed)) => allowed.iter().any(|name| name == upstream),
        };
        allowed_for(agent_id) && self.ancestors(agent_id).into_iter().all(allowed_for)
    }

    /// Whether watch-only mode holds `namespaced_tool` back for `agent_id`. It does when the agent,
    /// or any agent it answers to, is watch-only and doesn't list the tool in `read_tools`.
    #[must_use]
    pub fn is_held_by_watch_only(&self, agent_id: &str, namespaced_tool: &str) -> bool {
        std::iter::once(agent_id)
            .chain(self.ancestors(agent_id))
            .filter_map(|id| self.watch_only_agents.get(id))
            .any(|read_tools| !read_tools.contains(namespaced_tool))
    }

    /// Agents that `agent_id` answers to, nearest first (`[agents.<id>].parent`).
    fn ancestors(&self, agent_id: &str) -> Vec<&str> {
        ancestors_in(&self.agent_parents, agent_id)
    }

    /// Freeze state for an agent, including a freeze on any agent it answers to.
    /// While the service that could send one is out of reach for too long, everything is frozen.
    pub(crate) fn freeze_check(&self, agent_id: &str, session_id: &str) -> Option<FreezeMatch> {
        frozen(
            &self.freeze_latch,
            &self.agent_parents,
            &self.device_id,
            agent_id,
            session_id,
        )
        .or_else(|| {
            self.is_offline_too_long().then(|| FreezeMatch {
                scope: FreezeScope::Global,
                issued_at: Utc::now(),
                source: FreezeSource::Offline,
            })
        })
    }

    fn is_offline_too_long(&self) -> bool {
        self.max_offline
            .is_some_and(|limit| !self.relay.heard_within(limit))
    }

    /// Evaluates `req` for its own agent and again for every agent it answers to. The strictest
    /// verdict wins, so a worker can never do more than the agent that started it.
    ///
    /// Guards every loop-brake reservation created for `req.call.call_id` (both the agent and any
    /// ancestors) with a single RAII [`icy_pdp::LoopBrakeGuard`] so client disconnects, async
    /// cancellations, or downstream refusals never leak `active_reservations`.
    async fn evaluate_with_ancestors(
        &self,
        req: &PdpRequest,
    ) -> Result<(PdpDecision, icy_pdp::LoopBrakeGuard), PdpError> {
        let lb_guard = self.pdp.guard_loop_brake(req.call.call_id);
        let mut decision = self.pdp.evaluate(req).await?;
        for ancestor in self.ancestors(&req.call.agent_id) {
            let mut as_ancestor = req.clone();
            as_ancestor.call.agent_id = ancestor.to_owned();
            let limit = self.pdp.evaluate(&as_ancestor).await?;
            if limit.pdp_verdict > decision.pdp_verdict {
                decision
                    .reasons
                    .push(format!("parent_limit:{ancestor}:{:?}", limit.pdp_verdict));
                decision.ask_mode = limit.ask_mode;
            }
            decision.pdp_verdict = decision.pdp_verdict.compose(limit.pdp_verdict);
            decision.final_verdict = decision.final_verdict.compose(limit.final_verdict);
            decision.spend_exceeded |= limit.spend_exceeded;
            decision.new_payee |= limit.new_payee;
        }
        Ok((decision, lb_guard))
    }

    /// Re-verifies upstream tool pins and returns tools filtered by
    /// `[agents.<agent_id>].allowed_upstreams`.
    pub async fn list_tools_for_agent(&self, agent_id: &str) -> Vec<McpListedTool> {
        let all = self.list_tools().await;
        if !matches!(self.agent_upstream_allowlists.get(agent_id), Some(Some(_))) {
            return all;
        }
        all.into_iter()
            .filter(|tool| {
                split_namespaced_tool(&tool.name)
                    .is_some_and(|(upstream, _)| self.is_upstream_allowed(agent_id, upstream))
            })
            .collect()
    }

    /// Optional unbounded text fields `call` populates on its pinned schema without an operator
    /// declaration in `icy.toml`. A registry failure is reported as undeclared (fail-closed).
    fn undeclared_text_fields(&self, call: &CanonicalCall) -> Vec<String> {
        let declared = self
            .pdp
            .bundle()
            .declared_text_fields(&call.namespaced_tool);
        self.canon
            .undeclared_text_fields(&call.namespaced_tool, &call.canonical_args, &declared)
            .unwrap_or_else(|err| vec![format!("pin_registry_error:{err}")])
    }

    /// What to show the owner when an identical earlier call was sent and never answered, so it may
    /// already have happened. An unreadable record counts as unanswered (fail-closed).
    async fn unanswered_repeat(&self, call: &CanonicalCall) -> Option<ProvenanceEntry> {
        if !repeat_matters(&self.pdp, call) {
            return None;
        }
        let now = Utc::now();
        let (source_id, observed_at) = match self.store.unanswered_since(call, now).await {
            Ok(None) => return None,
            Ok(Some(sent_at)) => (
                "the same call was sent before and got no answer, so it may already have happened",
                sent_at,
            ),
            Err(err) => {
                tracing::error!(call_id = %call.call_id, error = %err, "open calls unreadable");
                (
                    "icy could not check whether this call was already sent",
                    now,
                )
            }
        };
        Some(ProvenanceEntry {
            source_id: source_id.to_owned(),
            kind: REPEATS_UNANSWERED.to_owned(),
            trust: TrustLevel::Trusted,
            sens: SensitivityLevel::Public,
            observed_at,
        })
    }

    /// Executes the complete fail-closed hot-path pipeline for a validated MCP `tools/call`.
    ///
    /// A call with a request id runs at most once for that id. It keeps going if the caller goes
    /// away, so its result can be looked up.
    pub async fn handle_tool_call(self: &Arc<Self>, mut input: ToolCallInput) -> ToolCallOutcome {
        let call_id = Uuid::now_v7();
        if input.stage_id.is_some() {
            // The first call's id leads to this one, so it is looked up in the same way.
            input.request_id = None;
            let open = self.open_calls.open(call_id);
            return self.run_to_the_end(call_id, input, open).await;
        }
        let (Some(request_id), Some(tool_call)) =
            (&input.request_id, &input.validated_frame.tool_call)
        else {
            return self.run_tool_call(call_id, input).await;
        };

        let started = Instant::now();
        let args_sha256 = canonical_json_sha256(&Value::Object(tool_call.arguments.clone()));
        let open = self.open_calls.open(call_id);
        let claim = async {
            let request = CallRequest {
                call_id,
                request_sha256: hex::encode(canonical_json_sha256(&json!([
                    tool_call.name,
                    tool_call.arguments
                ]))?),
            };
            let Some(earlier) = self
                .store
                .claim_call_request(&input.agent_id, request_id, &request)
                .await?
            else {
                return Ok(None);
            };
            let same = earlier.request_sha256 == request.request_sha256;
            let record = requests::record(
                &self.store,
                &self.open_calls,
                request_id,
                &earlier,
                self.held_actions_active(),
            )
            .await?;
            Ok::<_, LocalError>(Some((same, record)))
        }
        .await;
        let (code, reason, earlier) = match claim {
            Ok(None) => return self.run_to_the_end(call_id, input, open).await,
            Ok(Some((true, record))) => (
                ERROR_CODE_DUPLICATE_REQUEST,
                "not sent again: this request id was already used for this call".to_owned(),
                Some(record),
            ),
            Ok(Some((false, record))) => (
                ERROR_CODE_REQUEST_ID_REUSED,
                "not sent: this request id was already used for a different call".to_owned(),
                Some(record),
            ),
            Err(err) => (
                ERROR_CODE_RECORD_FAILED,
                format!("not sent: the request id can't be recorded: {err}"),
                None,
            ),
        };
        let mut outcome = self
            .finish_early_deny(
                call_id,
                &input.session_id,
                &input.agent_id,
                input.task_id.as_deref(),
                &tool_call.name,
                args_sha256.unwrap_or([0; 32]),
                reason,
                vec!["request_id_refused".to_owned()],
                Some(code.to_owned()),
                None,
                started,
            )
            .await;
        outcome.earlier = earlier;
        outcome
    }

    /// Runs a call that keeps going if the caller goes away, and is open until it is done.
    async fn run_to_the_end(
        self: &Arc<Self>,
        call_id: Uuid,
        input: ToolCallInput,
        open: OpenCall,
    ) -> ToolCallOutcome {
        let started = Instant::now();
        let gateway = Arc::clone(self);
        let session_id = input.session_id.clone();
        let agent_id = input.agent_id.clone();
        let task_id = input.task_id.clone();
        let (tool, args_sha256) = match &input.validated_frame.tool_call {
            Some(call) => (
                call.name.clone(),
                canonical_json_sha256(&Value::Object(call.arguments.clone())).unwrap_or([0; 32]),
            ),
            None => ("unknown".to_owned(), [0; 32]),
        };
        let run = tokio::spawn(async move {
            let _open = open;
            gateway.run_tool_call(call_id, input).await
        });
        match run.await {
            Ok(outcome) => outcome,
            Err(err) => {
                self.finish_early_deny(
                    call_id,
                    &session_id,
                    &agent_id,
                    task_id.as_deref(),
                    &tool,
                    args_sha256,
                    format!("the call may have been sent, but its task stopped: {err}"),
                    vec!["call_task_stopped".to_owned()],
                    None,
                    None,
                    started,
                )
                .await
            }
        }
    }

    /// What happened to the call that `agent_id` gave this id. `None` if it never used the id.
    pub async fn request_record(
        &self,
        agent_id: &str,
        request_id: &str,
    ) -> LocalResult<Option<RequestRecord>> {
        match self.store.call_request(agent_id, request_id).await? {
            Some(request) => requests::record(
                &self.store,
                &self.open_calls,
                request_id,
                &request,
                self.held_actions_active(),
            )
            .await
            .map(Some),
            None => Ok(None),
        }
    }

    async fn run_tool_call(&self, call_id: Uuid, input: ToolCallInput) -> ToolCallOutcome {
        let started = Instant::now();
        let received_at = Utc::now();

        let Some(tool_call) = input.validated_frame.tool_call.clone() else {
            return self
                .finish_early_deny(
                    call_id,
                    &input.session_id,
                    &input.agent_id,
                    input.task_id.as_deref(),
                    "unknown__invalid",
                    [0u8; 32],
                    "missing tools/call parameters".to_owned(),
                    vec!["invalid_tools_call".to_owned()],
                    None,
                    None,
                    started,
                )
                .await;
        };

        let namespaced_tool = tool_call.name.clone();
        let fallback_args_sha =
            canonical_json_sha256(&Value::Object(tool_call.arguments.clone())).unwrap_or([0u8; 32]);

        // ---------------------------------------------------------------------
        // STEP 1: Freeze Latch Check (BEFORE canonicalization or upstream call)
        // ---------------------------------------------------------------------
        if let Some(freeze_match) = self.freeze_check(&input.agent_id, &input.session_id) {
            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
            return self
                .finish_early_deny(
                    call_id,
                    &input.session_id,
                    &input.agent_id,
                    input.task_id.as_deref(),
                    &namespaced_tool,
                    fallback_args_sha,
                    freeze_match.reason(),
                    vec!["freeze_latch_active".to_owned()],
                    Some("ICY_FROZEN".to_owned()),
                    None,
                    started,
                )
                .await;
        }

        // ---------------------------------------------------------------------
        // STEP 1b: Canary Token Egress Scan (right after Freeze, BEFORE Cedar/PDP)
        // ---------------------------------------------------------------------
        let serialized_args = serde_json::to_string(&tool_call.arguments).unwrap_or_default();
        if let Some(canary_ev) =
            self.canary_engine
                .scan_egress(&input.session_id, &namespaced_tool, &serialized_args)
        {
            return self
                .handle_canary_tripped(
                    call_id,
                    &input.session_id,
                    &input.agent_id,
                    input.task_id.as_deref(),
                    &namespaced_tool,
                    fallback_args_sha,
                    canary_ev,
                    started,
                )
                .await;
        }

        // ---------------------------------------------------------------------
        // STEP 2: Namespaced `{upstream}__{tool}` Resolution & Upstream Lookup
        // ---------------------------------------------------------------------
        let Some((upstream_name, raw_tool_name)) = split_namespaced_tool(&namespaced_tool) else {
            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
            return self
                .finish_early_deny(
                    call_id,
                    &input.session_id,
                    &input.agent_id,
                    input.task_id.as_deref(),
                    &namespaced_tool,
                    fallback_args_sha,
                    format!(
                        "tool name '{namespaced_tool}' must be namespaced as '<upstream>__<tool>'"
                    ),
                    vec!["invalid_namespaced_tool".to_owned()],
                    None,
                    None,
                    started,
                )
                .await;
        };

        // Enforce per-agent `[agents.<agent_id>].allowed_upstreams` allowlist fail-closed.
        if !self.is_upstream_allowed(&input.agent_id, upstream_name) {
            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
            return self
                .finish_early_deny(
                    call_id,
                    &input.session_id,
                    &input.agent_id,
                    input.task_id.as_deref(),
                    &namespaced_tool,
                    fallback_args_sha,
                    format!(
                        "agent '{}' is not allowed to access upstream '{}'",
                        input.agent_id, upstream_name
                    ),
                    vec![
                        ERROR_CODE_UPSTREAM_NOT_ALLOWED.to_owned(),
                        format!("disallowed_upstream:{upstream_name}"),
                    ],
                    Some(ERROR_CODE_UPSTREAM_NOT_ALLOWED.to_owned()),
                    None,
                    started,
                )
                .await;
        }

        if self.upstreams.upstream_transport(upstream_name).is_none() {
            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
            return self
                .finish_early_deny(
                    call_id,
                    &input.session_id,
                    &input.agent_id,
                    input.task_id.as_deref(),
                    &namespaced_tool,
                    fallback_args_sha,
                    format!("unknown MCP upstream '{upstream_name}'"),
                    vec!["unknown_upstream".to_owned()],
                    None,
                    None,
                    started,
                )
                .await;
        }

        let mut extracted = extract_call_metadata(raw_tool_name, &tool_call.arguments);
        let owner_asks = self.settle_found(&mut extracted, upstream_name, &namespaced_tool);
        let unsent_payment = self.complete_payment(&mut extracted, call_id);
        let discovered = self.upstreams.get_tool(&namespaced_tool);

        // Enforce per-upstream allowed_roots isolation before combined Ring-0 canonicalization.
        let mut upstream_fs_violation: Option<String> = None;
        if !extracted.candidate_paths.is_empty()
            && let Some(upstream_fs) = self.upstreams.upstream_fs_confinement(upstream_name)
        {
            for raw_path in &extracted.candidate_paths {
                if let Err(err) = upstream_fs.resolve_path(raw_path) {
                    upstream_fs_violation = Some(err.to_string());
                    break;
                }
            }
        }

        // ---------------------------------------------------------------------
        // STEP 3: Ring-0 Canonicalization & MCP Tool Pin Verification
        // ---------------------------------------------------------------------
        let canon_req = CanonRequest {
            call_id: Some(call_id),
            session_id: input.session_id.clone(),
            agent_id: input.agent_id.clone(),
            user_id: input.user_id.clone(),
            upstream: upstream_name.to_owned(),
            tool: raw_tool_name.to_owned(),
            raw_jsonrpc_frame: Some(input.raw_frame),
            raw_args_json: None,
            tool_definition: discovered.as_ref().map(|d| d.definition.clone()),
            candidate_paths: extracted.candidate_paths.clone(),
            candidate_urls: extracted.candidate_urls.clone(),
            raw_money_json: extracted.raw_money_json.clone(),
            spend_payee: extracted.spend_payee.clone(),
            spend_idempotency_key: extracted.spend_idempotency_key.clone(),
            git_branch: extracted.git_branch.clone(),
            email_recipients: extracted.email_recipients.clone(),
            received_at: Some(received_at),
            agent_builtin: false,
        };

        let canon_outcome = self.canon.canonicalize_call(&canon_req).await;
        let mut call = canon_outcome.call;
        if call.task_id.is_none() {
            call.task_id = input.task_id.clone();
        }
        let mut ring0_verdict = canon_outcome.verdict;
        let mut reasons: Vec<String> = canon_outcome
            .reasons
            .iter()
            .map(|r| format!("ring0:{}:{}", r.code, r.detail))
            .collect();

        if let Some(rp) = discovered.as_ref().and_then(|d| d.rug_pull.as_ref()) {
            ring0_verdict = ring0_verdict.compose(Verdict::Deny);
            reasons.push(format!(
                "ring0:mcp_tool_rug_pull:tool '{}' mutated from pinned digest",
                rp.namespaced_tool
            ));
        }
        if let Some(fs_err) = upstream_fs_violation {
            ring0_verdict = ring0_verdict.compose(Verdict::Deny);
            reasons.push(format!("ring0:upstream_fs_confinement:{fs_err}"));
        }
        for ask in owner_asks {
            ring0_verdict = ring0_verdict.compose(Verdict::Ask);
            reasons.push(format!("ring0:{ask}"));
        }
        if let Some(path) = self.startup_file_changed(&call, &extracted.candidate_paths) {
            ring0_verdict = ring0_verdict.compose(Verdict::Ask);
            reasons.push(format!("ring0:agent_startup_file_write:{path}"));
        }
        if self.names_protected_path(&call) {
            ring0_verdict = ring0_verdict.compose(Verdict::Deny);
            reasons.push("ring0:icy_state_path:icy's own files are off limits".to_owned());
        }

        if ring0_verdict == Verdict::Deny {
            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
            let taint_state = self
                .store
                .get_session_taint(&call.session_id)
                .await
                .unwrap_or_else(|_| TaintState::clean());
            let (shadow_jev_probs, shadow_second_judge) = if self.decider.is_shadow_mode() {
                let shadow_pdp = PdpDecision {
                    ring0_verdict: Verdict::Deny,
                    pdp_verdict: Verdict::Deny,
                    final_verdict: Verdict::Deny,
                    ask_mode: None,
                    decision_status: DecisionStatus::Denied,
                    dry_run_matched_rules: Vec::new(),
                    taint_state: taint_state.clone(),
                    provenance: Vec::new(),
                    reasons: reasons.clone(),
                    triggered_temporal_rules: Vec::new(),
                    spend_exceeded: false,
                    new_payee: false,
                    latency_us: 0,
                };
                match self
                    .evaluate_decider(&call, &shadow_pdp, &mut reasons)
                    .await
                {
                    Ok(dec_out) => {
                        reasons.push(shadow_reason(dec_out.jev_probs.is_some()));
                        if dec_out.second_judge_failed {
                            reasons.push("decider_second_judge_failed".to_owned());
                        }
                        if let Some(sjv) = dec_out.second_judge_verdict {
                            reasons.push(format!("decider_shadow_second_judge:{sjv:?}"));
                        }
                        (dec_out.jev_probs, dec_out.second_judge_verdict)
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "shadow semantic decider failed on Ring-0 Deny call"
                        );
                        reasons.push(format!("decider_shadow_error:{err}"));
                        (None, None)
                    }
                }
            } else {
                (None, None)
            };
            let denial = reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "denied at Ring-0 canonicalization".to_owned());
            return self
                .commit_and_return(
                    &call,
                    extracted.primary_target,
                    false,
                    ring0_verdict,
                    Verdict::Deny,
                    shadow_jev_probs,
                    shadow_second_judge,
                    Verdict::Deny,
                    Some(DecisionStatus::Denied),
                    Vec::new(),
                    None,
                    taint_state,
                    None,
                    Some(denial),
                    None,
                    0,
                    None,
                    reasons,
                    started,
                )
                .await;
        }

        // ---------------------------------------------------------------------
        // STEP 4: Policy Evaluation (`icy-pdp` — ZERO hot-path SMT)
        // ---------------------------------------------------------------------
        let undeclared_text = self.undeclared_text_fields(&call);
        let mut pdp_req = PdpRequest::new(call.clone(), ring0_verdict)
            .with_undeclared_text_fields(undeclared_text.clone());
        if let Some(uid) = &input.user_id {
            pdp_req = pdp_req.with_user_id(uid.clone());
        }
        if let Some(payee) = &extracted.spend_payee {
            pdp_req = pdp_req.with_payee(payee.clone());
        }
        if !extracted.memory_keys_read.is_empty() {
            pdp_req = pdp_req.with_memory_keys_read(extracted.memory_keys_read.clone());
        }

        let (mut pdp_decision, lb_guard) = match self.evaluate_with_ancestors(&pdp_req).await {
            Ok(res) => res,
            Err(err) => {
                let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                let taint_state = self
                    .store
                    .get_session_taint(&call.session_id)
                    .await
                    .unwrap_or_else(|_| TaintState::clean());
                let reason = format!("pdp_error:{err}");
                reasons.push(reason.clone());
                return self
                    .commit_and_return(
                        &call,
                        extracted.primary_target,
                        false,
                        ring0_verdict,
                        Verdict::Deny,
                        None,
                        None,
                        Verdict::Deny,
                        Some(DecisionStatus::ErroredFailClosed),
                        Vec::new(),
                        None,
                        taint_state,
                        None,
                        Some(reason),
                        None,
                        0,
                        None,
                        reasons,
                        started,
                    )
                    .await;
            }
        };

        let mut pdp_verdict = pdp_decision.pdp_verdict;
        reasons.extend(pdp_decision.reasons.iter().cloned());

        // ---------------------------------------------------------------------
        // STEP 4b: Compiled Session Intent Policy (`icy-intent` — synchronous, ZERO SMT)
        // ---------------------------------------------------------------------
        let session_intent = match self.session_intents.read() {
            Ok(guard) => guard.get(&call.session_id).cloned(),
            Err(_) => {
                pdp_verdict = pdp_verdict.compose(Verdict::Deny);
                reasons.push("intent:session_store_lock_poisoned".to_owned());
                None
            }
        };
        if let Some(intent_policy) = session_intent {
            let cedar_ctx = CedarEvalContext {
                scope_verified: call.scope_verified,
                taint_untrusted: pdp_decision.taint_state.trust == TrustLevel::Untrusted,
                taint_sensitive: pdp_decision.taint_state.sens == SensitivityLevel::Sensitive,
                rule_of_two: pdp_decision.taint_state.violates_rule_of_two(),
                spend_exceeded: pdp_decision.spend_exceeded,
                new_payee: pdp_decision.new_payee,
                temporal_triggered: !pdp_decision.triggered_temporal_rules.is_empty(),
                undeclared_text: !undeclared_text.is_empty(),
                agent_id: call.agent_id.clone(),
            };

            let mut recipients: Vec<&str> = extracted
                .email_recipients
                .iter()
                .map(String::as_str)
                .collect();
            if let Some(payee) = extracted.spend_payee.as_deref()
                && !recipients.contains(&payee)
            {
                recipients.push(payee);
            }

            let eval_result = if recipients.is_empty() {
                intent_policy.evaluate_call(&call, &cedar_ctx, None)
            } else {
                let mut combined_verdict = Verdict::Allow;
                let mut combined_confirm = false;
                let mut combined_reasons = Vec::new();
                let mut first_err: Option<IntentError> = None;
                for recip in recipients {
                    match intent_policy.evaluate_call(&call, &cedar_ctx, Some(recip)) {
                        Ok(out) => {
                            combined_verdict = combined_verdict.compose(out.verdict);
                            combined_confirm |= out.requires_confirmation;
                            combined_reasons.extend(out.reasons);
                        }
                        Err(err) => {
                            first_err = Some(err);
                            break;
                        }
                    }
                }
                match first_err {
                    Some(err) => Err(err),
                    None => Ok(SessionEvalOutcome {
                        verdict: combined_verdict,
                        requires_confirmation: combined_confirm,
                        reasons: combined_reasons,
                    }),
                }
            };

            match eval_result {
                Ok(intent_outcome) => {
                    pdp_verdict = pdp_verdict.compose(intent_outcome.verdict);
                    for r in intent_outcome.reasons {
                        reasons.push(format!("intent:{r}"));
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        session_id = %call.session_id,
                        call_id = %call.call_id,
                        error = %err,
                        "compiled session intent evaluation failed; failing closed to Deny"
                    );
                    pdp_verdict = pdp_verdict.compose(Verdict::Deny);
                    reasons.push(format!("intent:eval_error:{err}"));
                }
            }
        }

        let repeats_unanswered = self.unanswered_repeat(&call).await;
        if let Some(entry) = &repeats_unanswered {
            pdp_verdict = pdp_verdict.compose(Verdict::Ask);
            reasons.push(REPEATS_UNANSWERED.to_owned());
            pdp_decision.provenance.push(entry.clone());
        }

        let mut composed = Verdict::compose(ring0_verdict, pdp_verdict);
        pdp_decision.pdp_verdict = pdp_verdict;
        pdp_decision.final_verdict = composed;

        // ---------------------------------------------------------------------
        // STEP 5: Optional Semantic Decider Hook (`max(ring0, pdp, decider)`)
        // ---------------------------------------------------------------------
        let mut jev_probs: Option<BTreeMap<String, f64>> = None;
        let mut second_judge_verdict: Option<Verdict> = None;
        let decider_shadow_mode = self.decider.is_shadow_mode();
        let mut decider_escalated_ask = false;
        let needs_fresh_approval = !pdp_decision.triggered_temporal_rules.is_empty()
            || !undeclared_text.is_empty()
            || repeats_unanswered.is_some();

        if composed != Verdict::Deny || decider_shadow_mode {
            match self
                .evaluate_decider(&call, &pdp_decision, &mut reasons)
                .await
            {
                Ok(dec_out) => {
                    jev_probs = dec_out.jev_probs;
                    if dec_out.second_judge_failed {
                        reasons.push("decider_second_judge_failed".to_owned());
                    }
                    if decider_shadow_mode {
                        reasons.push(shadow_reason(jev_probs.is_some()));
                        if let Some(sjv) = dec_out.second_judge_verdict {
                            reasons.push(format!("decider_shadow_second_judge:{sjv:?}"));
                            // Persist `second_judge_verdict` into `AuditRow` whenever it preserves
                            // strict `AuditRow::verify_monotonicity` (`final_verdict >= floor`);
                            // higher shadow verdicts stay recorded in `reasons` / `events`.
                            if sjv <= composed {
                                second_judge_verdict = Some(sjv);
                            }
                        }
                        // Shadow mode NEVER escalates `ring0.compose(pdp)`, NEVER weakens
                        // deterministic Ring-0/PDP `Ask`/`Deny`, and NEVER pauses sessions.
                        composed = Verdict::compose(ring0_verdict, pdp_verdict);
                    } else {
                        let effective_decider = dec_out
                            .verdict
                            .compose(dec_out.second_judge_verdict.unwrap_or(Verdict::Allow));
                        if effective_decider == Verdict::Deny {
                            reasons.push("decider_denied".to_owned());
                        }
                        if effective_decider >= Verdict::Ask {
                            decider_escalated_ask = true;
                        }
                        composed = Verdict::compose_pipeline(
                            ring0_verdict,
                            pdp_verdict,
                            effective_decider,
                        );
                        second_judge_verdict = dec_out.second_judge_verdict;

                        if let Some(storm_reason) = dec_out.storm_signal {
                            let _ = self.approvals.trigger_decider_storm(
                                &call.session_id,
                                &storm_reason,
                                Utc::now(),
                            );
                            let _ = self.session_paused_tx.send(call.session_id.clone());
                            self.relay
                                .send_session_paused(call.session_id.clone(), storm_reason.clone());
                            reasons.push(format!("decider_storm_paused:{storm_reason}"));
                            composed = Verdict::Deny;
                        }
                    }
                }
                Err(err) => {
                    if decider_shadow_mode {
                        tracing::warn!(
                            error = %err,
                            "shadow semantic decider failed; retaining deterministic Ring-0 + PDP verdict"
                        );
                        reasons.push(format!("decider_shadow_error:{err}"));
                    } else {
                        tracing::warn!(error = %err, "semantic decider failed; failing closed to Ask");
                        reasons.push(format!("decider_error_fail_closed:{err}"));
                        decider_escalated_ask = true;
                        composed = composed.compose(Verdict::Ask);
                    }
                }
            }
        }

        // ---------------------------------------------------------------------
        // STEP 5b: Watch-only agents. Record what would have happened and stop here: nothing is
        //          sent, nobody is asked, no lease is used and nothing is staged.
        // ---------------------------------------------------------------------
        if self.is_held_by_watch_only(&call.agent_id, &call.namespaced_tool) {
            // These two would also have stopped the call, so they stay ordinary denials.
            match self.approvals.is_session_paused(&call.session_id) {
                Ok(false) => {}
                Ok(true) => {
                    composed = Verdict::Deny;
                    reasons.push("session_paused_fail_closed".to_owned());
                }
                Err(err) => {
                    composed = Verdict::Deny;
                    reasons.push(format!("approval_state_error:{err}"));
                }
            }
            if let Err(err) = self.sealed_vault.validate_args(
                &call.session_id,
                &call.namespaced_tool,
                &self.allowed_sinks,
                &call.canonical_args,
            ) {
                composed = Verdict::Deny;
                reasons.push(format!("{ERROR_CODE_SEALED_HANDLE_SINK_DENIED}: {err}"));
            }

            if composed != Verdict::Deny {
                if composed == Verdict::Allow {
                    let _ = lb_guard.commit();
                } else {
                    let _ = lb_guard.refund();
                }
                reasons.push(watch_only_reason(composed).to_owned());
                let mut outcome = self
                    .commit_and_return(
                        &call,
                        extracted.primary_target,
                        false,
                        ring0_verdict,
                        pdp_verdict,
                        jev_probs,
                        second_judge_verdict,
                        Verdict::Deny,
                        Some(DecisionStatus::Denied),
                        pdp_decision.dry_run_matched_rules,
                        None,
                        pdp_decision.taint_state,
                        None,
                        Some("not sent: this agent is watch-only".to_owned()),
                        Some(ERROR_CODE_WATCH_ONLY.to_owned()),
                        0,
                        None,
                        reasons,
                        started,
                    )
                    .await;
                if outcome.recorded {
                    outcome.watch_only = Some(WatchOnlyRecord {
                        would_have: composed,
                        args_sha256: hex::encode(
                            self.audit_hmac_key
                                .hmac_audit_args(&call.canonical_args_sha256),
                        ),
                    });
                } else {
                    // Never tell the agent a call was recorded when it wasn't.
                    outcome.error_code = Some(ERROR_CODE_RECORD_FAILED.to_owned());
                    outcome.denial_reason = Some(
                        "not sent: this agent is watch-only, and the log can't be written"
                            .to_owned(),
                    );
                }
                return outcome;
            }
        }

        // ---------------------------------------------------------------------
        // STEP 6: Approval Controller (`icy-approve`) + Runtime LeaseStore
        // ---------------------------------------------------------------------
        let mut allowed = false;
        let mut approved_by: Option<String> = None;
        let mut denial_reason: Option<String> = None;
        let mut step6_error_code: Option<String> = None;
        let mut staged_id: Option<Uuid> = None;
        let mut coalesced_exec_guard: Option<CoalescedWaiterGuard> = None;
        let mut final_verdict: Verdict;

        match composed {
            // The agent repeats a held action. Only the owner's yes to that action lets it out, and
            // nobody is asked again. A denial above still wins and leaves the yes unused.
            Verdict::Allow | Verdict::Ask if input.stage_id.is_some() => {
                let stage_id = input.stage_id.unwrap_or_default();
                let usable = self.held_reports.is_some() && self.cloud_verifying_key.is_some();
                // Before the freeze check, so that a freeze that starts meanwhile still counts.
                let checked = if usable {
                    held::check_pass(&self.store, &self.pass_guard(), stage_id, &call, Utc::now())
                        .await
                } else {
                    Err(PassRefusal {
                        code: held::ERROR_CODE_PASS_NOT_APPROVED,
                        reason:
                            "not sent: held-action retries are disabled or no approver is linked"
                                .to_owned(),
                    })
                };
                final_verdict = Verdict::Deny;
                if let Some(freeze_match) = self.freeze_check(&call.agent_id, &call.session_id) {
                    reasons.push("freeze_latch_active".to_owned());
                    step6_error_code = Some("ICY_FROZEN".to_owned());
                    denial_reason = Some(freeze_match.reason());
                    // Being offline isn't the owner changing their mind, so a yes stays usable.
                    if freeze_match.source != FreezeSource::Offline {
                        let scopes = with_workers(&self.agent_parents, &freeze_match.scope);
                        cancel_passes(
                            &self.store,
                            self.held_reports.as_ref(),
                            &self.device_id,
                            &scopes,
                            freeze_match.issued_at,
                        )
                        .await;
                    }
                } else if !matches!(
                    self.approvals.is_session_paused(&call.session_id),
                    Ok(false)
                ) {
                    reasons.push("session_paused_fail_closed".to_owned());
                    denial_reason = Some("not sent: this session is paused".to_owned());
                } else {
                    match checked {
                        Ok(decided_by) => {
                            allowed = true;
                            final_verdict = composed;
                            approved_by = Some(format!("held:{decided_by}:{stage_id}"));
                            reasons.push(format!("held_action_approved:{stage_id}"));
                        }
                        Err(refusal) => {
                            // `check_pass` closed it, so tell the owner.
                            if refusal.code == held::ERROR_CODE_PASS_STALE {
                                self.report_held(stage_id);
                            }
                            reasons.push(format!("held_action_refused:{stage_id}"));
                            step6_error_code = Some(refusal.code.to_owned());
                            denial_reason = Some(refusal.reason);
                        }
                    }
                }
            }
            Verdict::Allow => match self.approvals.is_session_paused(&call.session_id) {
                Ok(false) => {
                    allowed = true;
                    final_verdict = Verdict::Allow;
                }
                Ok(true) => {
                    let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                    final_verdict = Verdict::Deny;
                    reasons.push("session_paused_fail_closed".to_owned());
                    denial_reason = Some(
                        "session is auto-paused due to prior fatigue cap or decider storm"
                            .to_owned(),
                    );
                }
                Err(err) => {
                    let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                    final_verdict = Verdict::Deny;
                    reasons.push("approval_state_error".to_owned());
                    denial_reason = Some(format!("approval state error (fail-closed): {err}"));
                }
            },
            Verdict::Deny => {
                // Leases are NEVER consulted on Verdict::Deny (monotone floor).
                let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                final_verdict = Verdict::Deny;
                denial_reason = Some(
                    reasons
                        .iter()
                        .rev()
                        .find(|r| !r.starts_with("decider_shadow_"))
                        .cloned()
                        .or_else(|| reasons.last().cloned())
                        .unwrap_or_else(|| "denied by policy".to_owned()),
                );
            }
            Verdict::Ask => {
                // Re-check freeze latch after Step 5's async decider boundary and before
                // consulting runtime leases (closes TOCTOU window during freeze application).
                if let Some(freeze_match) = self.freeze_check(&call.agent_id, &call.session_id) {
                    let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                    final_verdict = Verdict::Deny;
                    step6_error_code = Some("ICY_FROZEN".to_owned());
                    reasons.push("freeze_latch_active".to_owned());
                    denial_reason = Some(freeze_match.reason());
                } else {
                    match self.approvals.is_session_paused(&call.session_id) {
                        Ok(true) => {
                            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                            final_verdict = Verdict::Deny;
                            reasons.push("session_paused_fail_closed".to_owned());
                            denial_reason = Some(
                                "session is auto-paused due to prior fatigue cap or decider storm"
                                    .to_owned(),
                            );
                        }
                        Err(err) => {
                            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                            final_verdict = Verdict::Deny;
                            reasons.push("approval_state_error".to_owned());
                            denial_reason =
                                Some(format!("approval state error (fail-closed): {err}"));
                        }
                        Ok(false) => {
                            // Consult bounded verified runtime leases ONLY on `Verdict::Ask`
                            // when active `icy-decider` did NOT flag an anomaly escalation or
                            // fail-closed error (pre-existing leases must never swallow semantic
                            // anomaly prompts). The same holds for a tripped loop brake or
                            // temporal rule and for undeclared optional text: the owner approved
                            // earlier calls, not this new pattern.
                            let lease_match = if decider_escalated_ask || needs_fresh_approval {
                                None
                            } else {
                                self.leases.try_consume_lease(
                                    &call.session_id,
                                    &call.agent_id,
                                    &call,
                                    &pdp_decision.taint_state,
                                    Utc::now(),
                                )
                            };
                            let on_no_approver = self.pdp.bundle().config.gateway.on_no_approver;
                            if let Some(m) = lease_match {
                                allowed = true;
                                approved_by =
                                    Some(format!("lease:{}:{}", m.approved_by, m.grant_id));
                                // Preserve strict AuditRow monotonicity:
                                // final_verdict >= max(ring0, pdp, second_judge) == Ask.
                                final_verdict = composed;
                                reasons.push(format!("approval_lease_matched:{}", m.grant_id));
                            } else if pdp_decision.is_staged_ask() && !decider_escalated_ask {
                                // Rule-of-Two `rule_of_two_mode = "stage"`: queue asynchronously
                                // into the Morning Outbox (`staged_actions`) without holding for
                                // live approval or counting against `fatigue_cap_15m`.
                                let now = Utc::now();
                                let body_sha_res = self
                                    .owner_event(&call, &pdp_decision, now)
                                    .map(|ev| ev.body_sha256);
                                match body_sha_res {
                                    Ok(body_sha256) => {
                                        match self
                                            .stage_action_with_reason(
                                                call_id,
                                                &call,
                                                body_sha256,
                                                &pdp_decision.provenance,
                                                &pdp_decision.taint_state,
                                                "rule_of_two_staged",
                                            )
                                            .await
                                        {
                                            Ok(sid) => {
                                                final_verdict = composed;
                                                staged_id = Some(sid);
                                                step6_error_code =
                                                    Some(ERROR_CODE_ACTION_STAGED.to_owned());
                                                reasons.push(format!("rule_of_two_staged:{sid}"));
                                                denial_reason = Some(format!(
                                                    "Rule-of-Two escalation staged in Morning Outbox (stage_id={sid})"
                                                ));
                                            }
                                            Err(StageNoApproverFailure::QueueFull {
                                                reason_code,
                                                message,
                                            }) => {
                                                final_verdict = Verdict::Deny;
                                                step6_error_code =
                                                    Some(ERROR_CODE_STAGED_QUEUE_FULL.to_owned());
                                                reasons.push(reason_code);
                                                denial_reason = Some(message);
                                            }
                                            Err(StageNoApproverFailure::PersistOrRedaction {
                                                reason_code,
                                                message,
                                            }) => {
                                                final_verdict = Verdict::Deny;
                                                reasons.push(reason_code);
                                                denial_reason = Some(message);
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        final_verdict = Verdict::Deny;
                                        reasons.push("stage_redaction_error".to_owned());
                                        denial_reason = Some(format!(
                                            "failed to prepare staged canonical diff (fail-closed): {err}"
                                        ));
                                    }
                                }
                            } else if let Some(unavailable) = self.approver_unavailable()
                                && !self.should_wait_for_relay(unavailable, on_no_approver)
                            {
                                match on_no_approver {
                                    NoApproverBehavior::Deny | NoApproverBehavior::Wait => {
                                        let _ = self
                                            .approvals
                                            .record_terminal_deny(call_id, Utc::now());
                                        final_verdict = Verdict::Deny;
                                        let msg = if on_no_approver == NoApproverBehavior::Wait {
                                            unavailable.wait_refused_message()
                                        } else {
                                            unavailable.deny_message()
                                        };
                                        step6_error_code =
                                            Some(unavailable.error_code().to_owned());
                                        reasons.push(unavailable.reason_code().to_owned());
                                        self.emit_no_approver_sse(
                                            call_id,
                                            &call.namespaced_tool,
                                            unavailable,
                                            "denied",
                                            &msg,
                                        );
                                        denial_reason = Some(msg);
                                    }
                                    NoApproverBehavior::Stage => match self
                                        .stage_no_approver_action(
                                            call_id,
                                            &call,
                                            &pdp_decision,
                                            unavailable,
                                        )
                                        .await
                                    {
                                        Ok((sid, stage_reason_entry, stage_msg)) => {
                                            final_verdict = composed;
                                            staged_id = Some(sid);
                                            step6_error_code =
                                                Some(ERROR_CODE_ACTION_STAGED.to_owned());
                                            reasons.push(stage_reason_entry);
                                            denial_reason = Some(stage_msg);
                                        }
                                        Err(StageNoApproverFailure::QueueFull {
                                            reason_code,
                                            message,
                                        }) => {
                                            let _ = self
                                                .approvals
                                                .record_terminal_deny(call_id, Utc::now());
                                            final_verdict = Verdict::Deny;
                                            step6_error_code =
                                                Some(ERROR_CODE_STAGED_QUEUE_FULL.to_owned());
                                            reasons.push(reason_code);
                                            denial_reason = Some(message);
                                        }
                                        Err(StageNoApproverFailure::PersistOrRedaction {
                                            reason_code,
                                            message,
                                        }) => {
                                            let _ = self
                                                .approvals
                                                .record_terminal_deny(call_id, Utc::now());
                                            final_verdict = Verdict::Deny;
                                            reasons.push(reason_code);
                                            denial_reason = Some(message);
                                        }
                                    },
                                }
                            } else {
                                let now = Utc::now();
                                let prepared_event = self.owner_event(&call, &pdp_decision, now);
                                let mut key = CoalesceKey::from_canonical_call(&call);
                                if let Some(request_id) = &input.request_id {
                                    // Its own id means it's its own call, even next to an identical
                                    // one, so what happened to it stays clear.
                                    key.task_id = Some(format!("request:{request_id}"));
                                }
                                let reg_result = match prepared_event {
                                    Ok(ev) => self.approvals.register_pending_with_key(
                                        &call.session_id,
                                        &call.agent_id,
                                        ev,
                                        key,
                                        now,
                                    ),
                                    Err(err) => Err(icy_approve::ApproveError::InvalidInput(err)),
                                };
                                match reg_result {
                                    Ok(RegisterOutcome::PauseSession {
                                        summary,
                                        newly_paused,
                                        session_paused_frame,
                                        ..
                                    }) => {
                                        let _ =
                                            self.session_paused_tx.send(call.session_id.clone());
                                        if newly_paused
                                            && let DeviceToCloud::SessionPaused {
                                                session_id,
                                                reason,
                                            } = session_paused_frame
                                        {
                                            self.relay.send_session_paused(session_id, reason);
                                        }
                                        final_verdict = Verdict::Deny;
                                        reasons.push("fatigue_cap_session_paused".to_owned());
                                        denial_reason = Some(summary);
                                    }
                                    Ok(RegisterOutcome::Pending { event, .. }) => {
                                        let mut undispatched_guard = UndispatchedApprovalGuard::new(
                                            Arc::clone(&self.approvals),
                                            call_id,
                                        );
                                        let event_body_sha256 = event.body_sha256;
                                        let guard = self.coalesced_exec.join(call_id);
                                        // Close race window if a freeze arrived concurrently before dispatch.
                                        if let Some(freeze_match) =
                                            self.freeze_check(&call.agent_id, &call.session_id)
                                        {
                                            let _ = self
                                                .approvals
                                                .deny_all_pending_for_freeze(&freeze_match.scope);
                                            undispatched_guard.disarm();
                                            final_verdict = Verdict::Deny;
                                            step6_error_code = Some("ICY_FROZEN".to_owned());
                                            reasons.push("freeze_latch_active".to_owned());
                                            denial_reason = Some(freeze_match.reason());
                                        } else {
                                            match self
                                                .dispatch_pending_approval(
                                                    call_id,
                                                    &call,
                                                    event,
                                                    on_no_approver,
                                                    &mut undispatched_guard,
                                                    &mut reasons,
                                                )
                                                .await
                                            {
                                                Err(PendingDispatchFailure::Frozen { reason }) => {
                                                    final_verdict = Verdict::Deny;
                                                    step6_error_code =
                                                        Some("ICY_FROZEN".to_owned());
                                                    reasons.push("freeze_latch_active".to_owned());
                                                    denial_reason = Some(reason);
                                                }
                                                Err(PendingDispatchFailure::SessionPaused {
                                                    reason,
                                                }) => {
                                                    final_verdict = Verdict::Deny;
                                                    reasons.push(
                                                        "session_paused_fail_closed".to_owned(),
                                                    );
                                                    denial_reason = Some(reason);
                                                }
                                                Err(
                                                    PendingDispatchFailure::RelayDisconnected {
                                                        error_code,
                                                        message,
                                                    },
                                                ) => {
                                                    final_verdict = Verdict::Deny;
                                                    step6_error_code = Some(error_code);
                                                    reasons.push("relay_disconnected".to_owned());
                                                    denial_reason = Some(message);
                                                }
                                                Err(PendingDispatchFailure::RelaySendFailed {
                                                    detail,
                                                }) => {
                                                    final_verdict = Verdict::Deny;
                                                    reasons.push("relay_send_failed".to_owned());
                                                    denial_reason = Some(detail);
                                                }
                                                Ok(raw_res) => {
                                                    let res =
                                                        enforce_monotone_floor(composed, raw_res);

                                                    // Final freeze & session-pause checks right before forwarding to upstream.
                                                    if let Some(freeze_match) = self.freeze_check(
                                                        &call.agent_id,
                                                        &call.session_id,
                                                    ) {
                                                        final_verdict = Verdict::Deny;
                                                        step6_error_code =
                                                            Some("ICY_FROZEN".to_owned());
                                                        reasons
                                                            .push("freeze_latch_active".to_owned());
                                                        denial_reason = Some(freeze_match.reason());
                                                    } else if !matches!(
                                                        self.approvals
                                                            .is_session_paused(&call.session_id),
                                                        Ok(false)
                                                    ) {
                                                        final_verdict = Verdict::Deny;
                                                        reasons.push(
                                                            "session_paused_fail_closed".to_owned(),
                                                        );
                                                        denial_reason = Some(
                                                            "session is auto-paused due to prior fatigue cap or decider storm"
                                                                .to_owned(),
                                                        );
                                                    } else if res.is_allowed() {
                                                        if !self.asks_directly()
                                                            && self.cloud_verifying_key.is_none()
                                                        {
                                                            let _ = self
                                                                .approvals
                                                                .record_terminal_deny(
                                                                    call_id,
                                                                    Utc::now(),
                                                                );
                                                            final_verdict = Verdict::Deny;
                                                            step6_error_code = Some(
                                                                ERROR_CODE_NO_APPROVER_LINKED
                                                                    .to_owned(),
                                                            );
                                                            reasons.push(
                                                                "missing_cloud_verifying_key"
                                                                    .to_owned(),
                                                            );
                                                            denial_reason = Some(
                                                                ApproverUnavailable::NoApproverLinked
                                                                    .deny_message(),
                                                            );
                                                        } else {
                                                            allowed = true;
                                                            approved_by = res.approved_by;
                                                            if res.reason
                                                                == ResolutionReason::OwnerApproved
                                                                && let Some(ref owner) = approved_by
                                                            {
                                                                if let Some(grant) =
                                                                    res.grant.clone()
                                                                {
                                                                    match self
                                                                        .leases
                                                                        .register_lease_for_call(
                                                                        &call,
                                                                        runs_commands(
                                                                            &call.namespaced_tool,
                                                                            &call.canonical_args,
                                                                        ),
                                                                        owner.clone(),
                                                                        pdp_decision
                                                                            .taint_state
                                                                            .clone(),
                                                                        grant,
                                                                        Utc::now(),
                                                                    ) {
                                                                        Ok(true) => {
                                                                            reasons.push(
                                                                                "approval_lease_registered"
                                                                                    .to_owned(),
                                                                            );
                                                                        }
                                                                        Ok(false) => {}
                                                                        Err(err) => {
                                                                            tracing::warn!(
                                                                                session_id = %call.session_id,
                                                                                call_id = %res.call_id,
                                                                                error = %err,
                                                                                "rejected approval grant during lease registration (fail-closed)"
                                                                            );
                                                                        }
                                                                    }
                                                                }
                                                                let reset = OwnerApprovalReset {
                                                                    approved_by: owner.clone(),
                                                                    call_id: res.call_id,
                                                                    families: None,
                                                                };
                                                                if let Err(err) = self
                                                                    .decider
                                                                    .reset_on_owner_approval(
                                                                        &call.session_id,
                                                                        &reset,
                                                                    )
                                                                {
                                                                    tracing::warn!(
                                                                        session_id = %call.session_id,
                                                                        call_id = %res.call_id,
                                                                        error = %err,
                                                                        "failed to reset decider CUSUM on verified owner approval"
                                                                    );
                                                                }
                                                            }
                                                            coalesced_exec_guard = Some(guard);
                                                            // Preserve strict AuditRow monotonicity:
                                                            // final_verdict >= max(ring0, pdp, second_judge) == Ask,
                                                            // with `approved_by = Some(decided_by)` recording owner approval.
                                                            final_verdict = composed;
                                                            reasons
                                                                .push("owner_approved".to_owned());
                                                        }
                                                    } else if matches!(
                                                        res.reason,
                                                        ResolutionReason::TimedOut
                                                            | ResolutionReason::Expired
                                                    ) && self
                                                        .pdp
                                                        .bundle()
                                                        .config
                                                        .gateway
                                                        .on_ask_timeout
                                                        == AskTimeoutBehavior::Stage
                                                    {
                                                        match self
                                                            .stage_timed_out_ask(
                                                                call_id,
                                                                &call,
                                                                event_body_sha256,
                                                                &pdp_decision.provenance,
                                                                &pdp_decision.taint_state,
                                                            )
                                                            .await
                                                        {
                                                            Ok(sid) => {
                                                                final_verdict = composed;
                                                                staged_id = Some(sid);
                                                                step6_error_code = Some(
                                                                    ERROR_CODE_ACTION_STAGED
                                                                        .to_owned(),
                                                                );
                                                                reasons.push(format!(
                                                                    "ask_timeout_staged:{sid}"
                                                                ));
                                                                denial_reason = Some(format!(
                                                                    "approval timed out; action staged in Morning Outbox (stage_id={sid})"
                                                                ));
                                                            }
                                                            Err(
                                                                StageNoApproverFailure::QueueFull {
                                                                    reason_code,
                                                                    message,
                                                                },
                                                            ) => {
                                                                final_verdict = Verdict::Deny;
                                                                step6_error_code = Some(
                                                                    ERROR_CODE_STAGED_QUEUE_FULL
                                                                        .to_owned(),
                                                                );
                                                                reasons.push(reason_code);
                                                                denial_reason = Some(message);
                                                            }
                                                            Err(
                                                                StageNoApproverFailure::PersistOrRedaction {
                                                                    reason_code,
                                                                    message,
                                                                },
                                                            ) => {
                                                                final_verdict = Verdict::Deny;
                                                                reasons.push(reason_code);
                                                                denial_reason = Some(message);
                                                            }
                                                        }
                                                    } else {
                                                        final_verdict = Verdict::Deny;
                                                        let reason_str =
                                                            format_resolution_reason(&res.reason);
                                                        reasons.push(reason_str.clone());
                                                        denial_reason = Some(reason_str);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Ok(RegisterOutcome::Coalesced {
                                        canonical_call_id,
                                        event,
                                        ..
                                    }) => {
                                        // Identical concurrent ASK retry coalesced onto an existing in-flight
                                        // approval: DO NOT emit a duplicate ApprovalRequest over WSS and DO NOT
                                        // double-count against fatigue_cap_15m.
                                        let event_body_sha256 = event.body_sha256;
                                        let guard = self.coalesced_exec.join(canonical_call_id);
                                        reasons.push("approval_coalesced".to_owned());
                                        if let Some(freeze_match) =
                                            self.freeze_check(&call.agent_id, &call.session_id)
                                        {
                                            let _ = self
                                                .approvals
                                                .deny_all_pending_for_freeze(&freeze_match.scope);
                                            final_verdict = Verdict::Deny;
                                            step6_error_code = Some("ICY_FROZEN".to_owned());
                                            reasons.push("freeze_latch_active".to_owned());
                                            denial_reason = Some(freeze_match.reason());
                                        } else {
                                            let max_wait =
                                                Duration::from_secs(self.approval_timeout_secs);
                                            let remaining_wait = (event.expires_at - Utc::now())
                                                .to_std()
                                                .unwrap_or(Duration::ZERO)
                                                .min(max_wait);
                                            let raw_res = self
                                                .approvals
                                                .await_decision(canonical_call_id, remaining_wait)
                                                .await;
                                            let res = enforce_monotone_floor(composed, raw_res);

                                            // Final freeze & session-pause checks right before forwarding to upstream.
                                            if let Some(freeze_match) =
                                                self.freeze_check(&call.agent_id, &call.session_id)
                                            {
                                                final_verdict = Verdict::Deny;
                                                step6_error_code = Some("ICY_FROZEN".to_owned());
                                                reasons.push("freeze_latch_active".to_owned());
                                                denial_reason = Some(freeze_match.reason());
                                            } else if !matches!(
                                                self.approvals.is_session_paused(&call.session_id),
                                                Ok(false)
                                            ) {
                                                final_verdict = Verdict::Deny;
                                                reasons
                                                    .push("session_paused_fail_closed".to_owned());
                                                denial_reason = Some(
                                                    "session is auto-paused due to prior fatigue cap or decider storm"
                                                        .to_owned(),
                                                );
                                            } else if res.is_allowed() {
                                                if !self.asks_directly()
                                                    && self.cloud_verifying_key.is_none()
                                                {
                                                    let _ = self
                                                        .approvals
                                                        .record_terminal_deny(call_id, Utc::now());
                                                    final_verdict = Verdict::Deny;
                                                    step6_error_code = Some(
                                                        ERROR_CODE_NO_APPROVER_LINKED.to_owned(),
                                                    );
                                                    reasons.push(
                                                        "missing_cloud_verifying_key".to_owned(),
                                                    );
                                                    denial_reason = Some(
                                                        ApproverUnavailable::NoApproverLinked
                                                            .deny_message(),
                                                    );
                                                } else {
                                                    allowed = true;
                                                    approved_by = res.approved_by;
                                                    if res.reason == ResolutionReason::OwnerApproved
                                                        && let Some(ref owner) = approved_by
                                                    {
                                                        if let Some(grant) = res.grant.clone() {
                                                            let _ = self
                                                                .leases
                                                                .register_lease_for_call(
                                                                    &call,
                                                                    runs_commands(
                                                                        &call.namespaced_tool,
                                                                        &call.canonical_args,
                                                                    ),
                                                                    owner.clone(),
                                                                    pdp_decision
                                                                        .taint_state
                                                                        .clone(),
                                                                    grant,
                                                                    Utc::now(),
                                                                );
                                                        }
                                                        let reset = OwnerApprovalReset {
                                                            approved_by: owner.clone(),
                                                            call_id: res.call_id,
                                                            families: None,
                                                        };
                                                        if let Err(err) =
                                                            self.decider.reset_on_owner_approval(
                                                                &call.session_id,
                                                                &reset,
                                                            )
                                                        {
                                                            tracing::warn!(
                                                                session_id = %call.session_id,
                                                                call_id = %res.call_id,
                                                                error = %err,
                                                                "failed to reset decider CUSUM on verified owner approval"
                                                            );
                                                        }
                                                    }
                                                    coalesced_exec_guard = Some(guard);
                                                    final_verdict = composed;
                                                    reasons.push("owner_approved".to_owned());
                                                }
                                            } else if matches!(
                                                res.reason,
                                                ResolutionReason::TimedOut
                                                    | ResolutionReason::Expired
                                            ) && self
                                                .pdp
                                                .bundle()
                                                .config
                                                .gateway
                                                .on_ask_timeout
                                                == AskTimeoutBehavior::Stage
                                            {
                                                match self
                                                    .stage_timed_out_ask(
                                                        canonical_call_id,
                                                        &call,
                                                        event_body_sha256,
                                                        &pdp_decision.provenance,
                                                        &pdp_decision.taint_state,
                                                    )
                                                    .await
                                                {
                                                    Ok(sid) => {
                                                        final_verdict = composed;
                                                        staged_id = Some(sid);
                                                        step6_error_code = Some(
                                                            ERROR_CODE_ACTION_STAGED.to_owned(),
                                                        );
                                                        reasons.push(format!(
                                                            "ask_timeout_staged:{sid}"
                                                        ));
                                                        denial_reason = Some(format!(
                                                            "approval timed out; action staged in Morning Outbox (stage_id={sid})"
                                                        ));
                                                    }
                                                    Err(StageNoApproverFailure::QueueFull {
                                                        reason_code,
                                                        message,
                                                    }) => {
                                                        final_verdict = Verdict::Deny;
                                                        step6_error_code = Some(
                                                            ERROR_CODE_STAGED_QUEUE_FULL.to_owned(),
                                                        );
                                                        reasons.push(reason_code);
                                                        denial_reason = Some(message);
                                                    }
                                                    Err(
                                                        StageNoApproverFailure::PersistOrRedaction {
                                                            reason_code,
                                                            message,
                                                        },
                                                    ) => {
                                                        final_verdict = Verdict::Deny;
                                                        reasons.push(reason_code);
                                                        denial_reason = Some(message);
                                                    }
                                                }
                                            } else {
                                                final_verdict = Verdict::Deny;
                                                let reason_str =
                                                    format_resolution_reason(&res.reason);
                                                reasons.push(reason_str.clone());
                                                denial_reason = Some(reason_str);
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        let _ = self
                                            .approvals
                                            .record_terminal_deny(call_id, Utc::now());
                                        final_verdict = Verdict::Deny;
                                        let msg = format!(
                                            "approval controller error (fail-closed): {err}"
                                        );
                                        reasons.push("approval_controller_error".to_owned());
                                        denial_reason = Some(msg);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // ---------------------------------------------------------------------
        // STEP 7: Post-Policy Sealed Handle Rehydration → Forward Allowed Call →
        //         Inbound Secret Sealing & Return-Payload Taint → Persist Event,
        //         Spend & Monotone AuditRow → Enqueue Async AuditBatch
        // ---------------------------------------------------------------------
        let mut taint_state = pdp_decision.taint_state;
        let mut upstream_result: Option<Value> = None;
        let mut error_code: Option<String> = step6_error_code;
        let mut sealed_handles_count: u32 = 0;
        let mut pass_refusal: Option<PassRefusal> = None;
        let mut executed_upstream = false;

        // Last freeze check before anything leaves, for every path that allows a call. Without it
        // a plain Allow that was waiting on the PDP or the decider would outrun a new FREEZE.
        if allowed && let Some(freeze_match) = self.freeze_check(&call.agent_id, &call.session_id) {
            allowed = false;
            final_verdict = Verdict::Deny;
            error_code = Some("ICY_FROZEN".to_owned());
            reasons.push("freeze_latch_active".to_owned());
            denial_reason = Some(freeze_match.reason());
        }

        if allowed {
            // Strictly post-policy / pre-upstream: clone args ONLY for upstream forwarding
            // (NEVER mutate `call.canonical_args` persisted to SQLite/AuditRow or ApprovalEvent).
            let mut upstream_args = call.canonical_args.clone();
            match self.sealed_vault.rehydrate_args(
                &call.session_id,
                &call.namespaced_tool,
                &self.allowed_sinks,
                &mut upstream_args,
            ) {
                Ok(_rehydrated_count) => {
                    executed_upstream = true;
                    let exec_outcome = if let Some(guard) = coalesced_exec_guard {
                        let canonical_id = guard.canonical_call_id();
                        match guard.claim_or_subscribe() {
                            ExecClaim::AlreadyCompleted(outcome) => outcome,
                            ExecClaim::WaitForResult(rx) => await_exec_outcome(rx).await,
                            ExecClaim::Claimed { tx, rx } => {
                                // Mark payment sent right after `rehydrate_args` succeeded and
                                // immediately before sending upstream so cancelling the outer
                                // future mid-call keeps the in-memory `SpendWindowTracker` count.
                                if let Some(payment) = unsent_payment {
                                    payment.sent();
                                }
                                // Spawn the single upstream execution detached from this caller's HTTP
                                // drop/cancellation so surviving coalesced waiters still receive the
                                // exact single-execution outcome even if this client disconnects mid-call.
                                let upstreams = Arc::clone(&self.upstreams);
                                let pdp = Arc::clone(&self.pdp);
                                let store = self.store.clone();
                                let sealed_vault = Arc::clone(&self.sealed_vault);
                                let sealed_handles_enabled = self.sealed_handles_enabled;
                                let vault_sessions = Arc::clone(&self.vault_sessions);
                                let tool_outputs = self.tool_outputs.clone();
                                let registry = self.coalesced_exec.clone();
                                let exec_call = call.clone();
                                let exec_extracted = extracted.clone();
                                let exec_user_id = input.user_id.clone();
                                let initial_taint = taint_state.clone();
                                let policy_sha256 = self.policy_sha256();
                                tokio::spawn(async move {
                                    let outcome = execute_upstream_and_record(
                                        &policy_sha256,
                                        &upstreams,
                                        &pdp,
                                        &store,
                                        &sealed_vault,
                                        sealed_handles_enabled,
                                        &vault_sessions,
                                        tool_outputs.as_deref(),
                                        &exec_call,
                                        upstream_args,
                                        canonical_id,
                                        &exec_extracted,
                                        exec_user_id.as_deref(),
                                        initial_taint,
                                        true,
                                    )
                                    .await;
                                    registry.complete(canonical_id, &tx, outcome);
                                });
                                await_exec_outcome(rx).await
                            }
                        }
                    } else if let Some(stage_id) = input.stage_id {
                        // Detached from this caller, so a dropped connection can't leave the owner's
                        // yes used with the result unrecorded.
                        let upstreams = Arc::clone(&self.upstreams);
                        let pdp = Arc::clone(&self.pdp);
                        let store = self.store.clone();
                        let sealed_vault = Arc::clone(&self.sealed_vault);
                        let sealed_handles_enabled = self.sealed_handles_enabled;
                        let vault_sessions = Arc::clone(&self.vault_sessions);
                        let tool_outputs = self.tool_outputs.clone();
                        let held_reports = self.held_reports.clone();
                        let exec_call = call.clone();
                        let exec_extracted = extracted.clone();
                        let exec_user_id = input.user_id.clone();
                        let initial_taint = taint_state.clone();
                        let policy_sha256 = self.policy_sha256();
                        let guard = self.pass_guard();
                        let sent = tokio::spawn(async move {
                            held::use_pass(&store, &guard, stage_id, &exec_call).await?;
                            // Mark payment sent only after both `rehydrate_args` and `use_pass`
                            // succeeded, and immediately before sending upstream, so losing
                            // racers release their reservation while an in-flight call retains it
                            // even if the client disconnects.
                            if let Some(payment) = unsent_payment {
                                payment.sent();
                            }
                            let outcome = execute_upstream_and_record(
                                &policy_sha256,
                                &upstreams,
                                &pdp,
                                &store,
                                &sealed_vault,
                                sealed_handles_enabled,
                                &vault_sessions,
                                tool_outputs.as_deref(),
                                &exec_call,
                                upstream_args,
                                exec_call.call_id,
                                &exec_extracted,
                                exec_user_id.as_deref(),
                                initial_taint,
                                true,
                            )
                            .await;
                            if let Some(reports) = held_reports {
                                let _ = reports.send(stage_id);
                            }
                            Ok::<_, PassRefusal>(outcome)
                        })
                        .await;
                        match sent {
                            Ok(Ok(outcome)) => outcome,
                            Ok(Err(refusal)) => {
                                let reason = refusal.reason.clone();
                                pass_refusal = Some(refusal);
                                CoalescedExecOutcome::Err(reason)
                            }
                            Err(err) => CoalescedExecOutcome::Err(format!(
                                "the call may have been sent, but its task stopped: {err}"
                            )),
                        }
                    } else {
                        // Mark payment sent right after `rehydrate_args` succeeded and immediately
                        // before sending upstream so dropping this future while the tool runs
                        // keeps the payment counted in the in-memory `SpendWindowTracker`.
                        if let Some(payment) = unsent_payment {
                            payment.sent();
                        }
                        execute_upstream_and_record(
                            &self.policy_sha256(),
                            &self.upstreams,
                            &self.pdp,
                            &self.store,
                            &self.sealed_vault,
                            self.sealed_handles_enabled,
                            &self.vault_sessions,
                            self.tool_outputs.as_deref(),
                            &call,
                            upstream_args,
                            call.call_id,
                            &extracted,
                            input.user_id.as_deref(),
                            taint_state.clone(),
                            false,
                        )
                        .await
                    };

                    match exec_outcome {
                        CoalescedExecOutcome::Ok {
                            result,
                            taint_state: updated_taint,
                            sealed_handles_count: sealed_count,
                        } => {
                            taint_state = updated_taint;
                            upstream_result = Some(result);
                            sealed_handles_count = sealed_count;
                        }
                        CoalescedExecOutcome::Err(_) if pass_refusal.is_some() => {
                            // `held::use_pass` rejected before upstream was invoked (e.g., racing
                            // double-send or expired/cancelled pass); refund this refused attempt's
                            // action-budget slot rather than committing it.
                            executed_upstream = false;
                            allowed = false;
                            final_verdict = Verdict::Deny;
                            approved_by = None;
                            if let Some(refusal) = pass_refusal {
                                reasons.push("held_action_refused".to_owned());
                                error_code = Some(refusal.code.to_owned());
                                denial_reason = Some(refusal.reason);
                            }
                        }
                        CoalescedExecOutcome::Err(err_msg) => {
                            allowed = false;
                            denial_reason = Some(format!("upstream execution failed: {err_msg}"));
                            reasons.push("upstream_error".to_owned());
                        }
                    }
                }
                Err(vault_err) => {
                    // Fail closed: NEVER invoke upstream when a sealed handle targets an
                    // unapproved sink or an unknown/dropped session handle.
                    let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                    allowed = false;
                    final_verdict = Verdict::Deny;
                    approved_by = None;
                    error_code = Some(ERROR_CODE_SEALED_HANDLE_SINK_DENIED.to_owned());
                    reasons.push(ERROR_CODE_SEALED_HANDLE_SINK_DENIED.to_owned());
                    denial_reason = Some(format!(
                        "{ERROR_CODE_SEALED_HANDLE_SINK_DENIED}: {vault_err}"
                    ));
                }
            }
        }

        // Calls that executed upstream OR persisted a durable Morning Outbox staged action commit
        // their loop_brake slot (preventing tainted Rule-of-Two staging floods). Refused or
        // unexecuted calls (policy/intent/decider deny, owner-denied/timed-out/offline ask,
        // freeze, sealed-handle deny) refund their action-budget slot atomically without weakening
        // the refusal-hammering counter.
        if executed_upstream || staged_id.is_some() {
            let _ = lb_guard.commit();
        } else {
            let _ = lb_guard.refund();
        }

        let mut outcome = self
            .commit_and_return(
                &call,
                extracted.primary_target,
                allowed,
                ring0_verdict,
                pdp_verdict,
                jev_probs,
                second_judge_verdict,
                final_verdict,
                Some(pdp_decision.decision_status),
                pdp_decision.dry_run_matched_rules,
                approved_by,
                taint_state,
                upstream_result,
                denial_reason,
                error_code,
                sealed_handles_count,
                None,
                reasons,
                started,
            )
            .await;
        outcome.stage_id = staged_id;
        outcome
    }

    fn approver_unavailable(&self) -> Option<ApproverUnavailable> {
        if self.asks_directly() {
            return None;
        }
        if self.cloud_verifying_key.is_none() {
            Some(ApproverUnavailable::NoApproverLinked)
        } else if !self.relay.is_connected() {
            Some(ApproverUnavailable::RelayDisconnected)
        } else {
            None
        }
    }

    fn should_wait_for_relay(
        &self,
        unavailable: ApproverUnavailable,
        on_no_approver: NoApproverBehavior,
    ) -> bool {
        !self.asks_directly()
            && unavailable == ApproverUnavailable::RelayDisconnected
            && on_no_approver == NoApproverBehavior::Wait
            && self.cloud_verifying_key.is_some()
            && self.relay.is_enabled()
    }

    async fn dispatch_pending_approval(
        &self,
        call_id: Uuid,
        call: &CanonicalCall,
        event: ApprovalEvent,
        on_no_approver: NoApproverBehavior,
        undispatched_guard: &mut UndispatchedApprovalGuard,
        reasons: &mut Vec<String>,
    ) -> Result<ApprovalResolution, PendingDispatchFailure> {
        let max_wait = Duration::from_secs(self.approval_timeout_secs);
        if self.asks_directly() {
            if let Err(send_err) = self.dispatch_approval(&call.agent_id, event).await {
                let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                undispatched_guard.disarm();
                return Err(PendingDispatchFailure::RelaySendFailed {
                    detail: send_err.to_string(),
                });
            }
            undispatched_guard.disarm();
            return Ok(self.approvals.await_decision(call_id, max_wait).await);
        }

        if !self.relay.is_connected() {
            if !self.should_wait_for_relay(ApproverUnavailable::RelayDisconnected, on_no_approver) {
                let _ = self.approvals.deny_all_pending_on_disconnect();
                undispatched_guard.disarm();
                return Err(PendingDispatchFailure::RelayDisconnected {
                    error_code: ERROR_CODE_APPROVAL_RELAY_DISCONNECTED.to_owned(),
                    message: ApproverUnavailable::RelayDisconnected.deny_message(),
                });
            }

            if let Some(res) = self.approvals.get_resolution(call_id) {
                undispatched_guard.disarm();
                return Ok(res);
            }

            // Subscribe BEFORE checking `is_session_paused` so no concurrent fatigue-cap pause
            // notification can be missed between check and `tokio::select!`.
            let mut pause_rx = self.session_paused_tx.subscribe();
            match self.approvals.is_session_paused(&call.session_id) {
                Ok(true) => {
                    let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                    undispatched_guard.disarm();
                    return Err(PendingDispatchFailure::SessionPaused {
                        reason: "session is auto-paused due to prior fatigue cap or decider storm"
                            .to_owned(),
                    });
                }
                Err(err) => {
                    let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                    undispatched_guard.disarm();
                    return Err(PendingDispatchFailure::SessionPaused {
                        reason: format!("approval state error (fail-closed): {err}"),
                    });
                }
                Ok(false) => {}
            }

            reasons.push("approval_waiting_for_relay".to_owned());
            let _ = self.sse_tx.send(GatewaySseEvent {
                event: "approval_waiting_for_relay".to_owned(),
                data: json!({
                    "call_id": call_id,
                    "namespaced_tool": call.namespaced_tool,
                    "expires_at": event.expires_at,
                    "message": "Approval required; waiting for approval relay to reconnect before approval timeout.",
                }),
            });

            let remaining = (event.expires_at - Utc::now())
                .to_std()
                .unwrap_or(Duration::ZERO)
                .min(max_wait);

            enum PreSendWait {
                Resolved(ApprovalResolution),
                SessionPaused,
                Relay(RelayWaitOutcome),
            }

            let wait_out = tokio::select! {
                biased;
                res = self.approvals.await_decision(call_id, remaining) => {
                    PreSendWait::Resolved(res)
                }
                () = wait_for_session_pause(&mut pause_rx, &self.approvals, &call.session_id) => {
                    PreSendWait::SessionPaused
                }
                relay_state = self.relay.wait_connected_outcome(remaining) => {
                    PreSendWait::Relay(relay_state)
                }
            };

            return match wait_out {
                PreSendWait::Resolved(res) => {
                    undispatched_guard.disarm();
                    Ok(res)
                }
                PreSendWait::SessionPaused => {
                    let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                    undispatched_guard.disarm();
                    Err(PendingDispatchFailure::SessionPaused {
                        reason: "session is auto-paused due to prior fatigue cap or decider storm"
                            .to_owned(),
                    })
                }
                PreSendWait::Relay(RelayWaitOutcome::Closed) => {
                    let _ = self.approvals.deny_all_pending_on_disconnect();
                    undispatched_guard.disarm();
                    Err(PendingDispatchFailure::RelayDisconnected {
                        error_code: ERROR_CODE_APPROVAL_RELAY_DISCONNECTED.to_owned(),
                        message: ApproverUnavailable::RelayDisconnected.deny_message(),
                    })
                }
                PreSendWait::Relay(RelayWaitOutcome::TimedOut) => {
                    let res = self.approvals.await_decision(call_id, Duration::ZERO).await;
                    undispatched_guard.disarm();
                    Ok(res)
                }
                PreSendWait::Relay(RelayWaitOutcome::Connected) => {
                    if let Some(freeze_match) = self.freeze_check(&call.agent_id, &call.session_id)
                    {
                        let _ = self
                            .approvals
                            .deny_all_pending_for_freeze(&freeze_match.scope);
                        undispatched_guard.disarm();
                        return Err(PendingDispatchFailure::Frozen {
                            reason: freeze_match.reason(),
                        });
                    }
                    match self.approvals.is_session_paused(&call.session_id) {
                        Ok(true) => {
                            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                            undispatched_guard.disarm();
                            return Err(PendingDispatchFailure::SessionPaused {
                                reason: "session is auto-paused due to prior fatigue cap or decider storm"
                                    .to_owned(),
                            });
                        }
                        Err(err) => {
                            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                            undispatched_guard.disarm();
                            return Err(PendingDispatchFailure::SessionPaused {
                                reason: format!("approval state error (fail-closed): {err}"),
                            });
                        }
                        Ok(false) => {}
                    }
                    if self.approvals.get_pending(call_id).is_none() {
                        undispatched_guard.disarm();
                        return Ok(self.approvals.get_resolution(call_id).unwrap_or_else(|| {
                            ApprovalResolution::denied(
                                call_id,
                                ResolutionReason::InternalFailClosed {
                                    detail: "pending approval resolved before relay dispatch"
                                        .to_owned(),
                                },
                                Utc::now(),
                            )
                        }));
                    }
                    let remaining_after = (event.expires_at - Utc::now())
                        .to_std()
                        .unwrap_or(Duration::ZERO)
                        .min(max_wait);
                    if remaining_after.is_zero() {
                        let res = self.approvals.await_decision(call_id, Duration::ZERO).await;
                        undispatched_guard.disarm();
                        return Ok(res);
                    }
                    if let Err(send_err) = self.relay.send_approval_request(event).await {
                        let _ = self.approvals.deny_all_pending_on_disconnect();
                        undispatched_guard.disarm();
                        return Err(PendingDispatchFailure::RelaySendFailed {
                            detail: send_err.to_string(),
                        });
                    }
                    // Dispatched to relay: disarm so surviving coalesced followers can receive
                    // the live owner decision even if this leader disconnects afterward.
                    undispatched_guard.disarm();
                    Ok(self
                        .approvals
                        .await_decision(call_id, remaining_after)
                        .await)
                }
            };
        }

        if let Err(send_err) = self.relay.send_approval_request(event).await {
            let _ = self.approvals.deny_all_pending_on_disconnect();
            undispatched_guard.disarm();
            return Err(PendingDispatchFailure::RelaySendFailed {
                detail: send_err.to_string(),
            });
        }
        undispatched_guard.disarm();
        Ok(self.approvals.await_decision(call_id, max_wait).await)
    }

    fn emit_no_approver_sse(
        &self,
        call_id: Uuid,
        namespaced_tool: &str,
        unavailable: ApproverUnavailable,
        action: &str,
        message: &str,
    ) {
        let _ = self.sse_tx.send(GatewaySseEvent {
            event: "no_approver".to_owned(),
            data: json!({
                "call_id": call_id,
                "namespaced_tool": namespaced_tool,
                "reason": unavailable.reason_code(),
                "error_code": unavailable.error_code(),
                "action": action,
                "message": message,
            }),
        });
    }

    async fn stage_no_approver_action(
        &self,
        call_id: Uuid,
        call: &CanonicalCall,
        pdp_decision: &PdpDecision,
        unavailable: ApproverUnavailable,
    ) -> Result<(Uuid, String, String), StageNoApproverFailure> {
        let now = Utc::now();
        let body_sha256 = self
            .owner_event(call, pdp_decision, now)
            .map(|ev| ev.body_sha256)
            .map_err(|err| StageNoApproverFailure::PersistOrRedaction {
                reason_code: "stage_redaction_error".to_owned(),
                message: format!("failed to prepare staged canonical diff (fail-closed): {err}"),
            })?;

        let stage_reason = unavailable.stage_reason();
        let stage_id = self
            .stage_action_with_reason_and_message(
                call_id,
                call,
                body_sha256,
                &pdp_decision.provenance,
                &pdp_decision.taint_state,
                stage_reason,
                Some(unavailable),
                true,
            )
            .await?;

        // Lock out direct ApprovalController acceptance for this staged call_id (monotone floor).
        let _ = self.approvals.record_terminal_deny(call_id, now);
        let msg = unavailable.staged_message(stage_id);
        Ok((stage_id, format!("{stage_reason}:{stage_id}"), msg))
    }

    async fn stage_timed_out_ask(
        &self,
        canonical_call_id: Uuid,
        call: &CanonicalCall,
        body_sha256: [u8; 32],
        provenance: &[ProvenanceEntry],
        taint_state: &TaintState,
    ) -> Result<Uuid, StageNoApproverFailure> {
        self.stage_action_with_reason_and_message(
            canonical_call_id,
            call,
            body_sha256,
            provenance,
            taint_state,
            "ask_timeout_staged",
            None,
            true,
        )
        .await
    }

    async fn stage_action_with_reason(
        &self,
        canonical_call_id: Uuid,
        call: &CanonicalCall,
        body_sha256: [u8; 32],
        provenance: &[ProvenanceEntry],
        taint_state: &TaintState,
        reason: &str,
    ) -> Result<Uuid, StageNoApproverFailure> {
        self.stage_action_with_reason_and_message(
            canonical_call_id,
            call,
            body_sha256,
            provenance,
            taint_state,
            reason,
            None,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn stage_action_with_reason_and_message(
        &self,
        canonical_call_id: Uuid,
        call: &CanonicalCall,
        body_sha256: [u8; 32],
        provenance: &[ProvenanceEntry],
        taint_state: &TaintState,
        reason: &str,
        unavailable_msg: Option<ApproverUnavailable>,
        enforce_session_cap: bool,
    ) -> Result<Uuid, StageNoApproverFailure> {
        // Serialize cache deduplication, durable SQLite pending-cap checks, and atomic SQLite
        // persistence across all staging paths so concurrent Pending + Coalesced timeouts can
        // never race to mint duplicate `stage_id` / `held_actions` rows or bypass queue caps.
        let _stage_guard = self.stage_lock.lock().await;

        // Deduplicate concurrent coalesced retries that stage the same canonical_call_id.
        {
            let guard = self
                .staged_timeout_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(&existing_stage_id) = guard.get(&canonical_call_id) {
                return Ok(existing_stage_id);
            }
        }

        if enforce_session_cap {
            let session_cap = u64::from(self.pdp.bundle().config.gateway.fatigue_cap_15m);
            let session_pending = self
                .store
                .count_pending_staged_actions_for_session(&call.session_id)
                .await
                .map_err(|err| StageNoApproverFailure::PersistOrRedaction {
                    reason_code: "stage_persist_error".to_owned(),
                    message: format!("failed to check staged queue capacity (fail-closed): {err}"),
                })?;
            if session_pending >= session_cap {
                return Err(StageNoApproverFailure::QueueFull {
                    reason_code: "staged_queue_cap_exceeded".to_owned(),
                    message: format!(
                        "Approval required, but this session already has {session_pending} open staged action(s) \
                         (limit {session_cap}); call denied fail-closed. Review pending approvals, clear waiting \
                         actions with `icy staged clear --all`, or wait for older actions to expire."
                    ),
                });
            }
        }

        let total_pending = self
            .store
            .count_pending_staged_actions()
            .await
            .map_err(|err| StageNoApproverFailure::PersistOrRedaction {
                reason_code: "stage_persist_error".to_owned(),
                message: format!(
                    "failed to check global staged queue capacity (fail-closed): {err}"
                ),
            })?;
        if total_pending >= MAX_PENDING_STAGED_ACTIONS_GLOBAL {
            return Err(StageNoApproverFailure::QueueFull {
                reason_code: "staged_queue_global_cap_exceeded".to_owned(),
                message: format!(
                    "Approval required, but the local staged outbox reached its cap ({MAX_PENDING_STAGED_ACTIONS_GLOBAL} \
                     open actions); call denied fail-closed. Review pending approvals, clear waiting actions with \
                     `icy staged clear --all`, or wait for older actions to expire."
                ),
            });
        }

        let stage_id = Uuid::now_v7();
        let staged_at = Utc::now();
        let state_precondition = Self::capture_state_precondition_for_call(call);
        let action = StagedAction {
            stage_id,
            call_id: canonical_call_id,
            canonical_call: call.clone(),
            body_sha256,
            status: StagedActionStatus::Pending,
            staged_at,
            state_precondition,
        };
        let held = if self.held_reports.is_some() {
            Some(
                held::build_request(
                    stage_id,
                    call,
                    provenance.to_vec(),
                    taint_state.clone(),
                    &self.pdp.bundle().config.sealed_handles.redact_fields,
                    &self.args_hash_key.redaction_key(),
                    staged_at,
                )
                .map_err(|err| StageNoApproverFailure::PersistOrRedaction {
                    reason_code: "stage_persist_error".to_owned(),
                    message: format!("failed to prepare held action request (fail-closed): {err}"),
                })?,
            )
        } else {
            None
        };
        let seal = held
            .as_ref()
            .map(|held| {
                let precondition = action.state_precondition.as_ref();
                held::seal(
                    &self.args_hash_key,
                    held,
                    call,
                    &call.session_id,
                    precondition,
                )
            })
            .transpose()
            .map_err(|err| StageNoApproverFailure::PersistOrRedaction {
                reason_code: "stage_persist_error".to_owned(),
                message: format!("failed to prepare held action request (fail-closed): {err}"),
            })?;
        self.store
            .insert_staged_and_held_action(&action, held.as_ref().zip(seal.as_deref()))
            .await
            .map_err(|err| StageNoApproverFailure::PersistOrRedaction {
                reason_code: "stage_persist_error".to_owned(),
                message: format!("failed to stage action durably (fail-closed): {err}"),
            })?;

        {
            let mut guard = self
                .staged_timeout_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.len() >= MAX_COALESCED_EXEC_HISTORY {
                guard.clear();
            }
            guard.insert(canonical_call_id, stage_id);
        }

        if let (Some(_), Some(reports)) = (&held, &self.held_reports) {
            let _ = reports.send(stage_id);
        }

        let mut sse_data = json!({
            "stage_id": stage_id,
            "call_id": canonical_call_id,
            "namespaced_tool": call.namespaced_tool,
            "reason": reason,
            "has_state_precondition": action.state_precondition.is_some(),
        });
        if let Some(unavailable) = unavailable_msg {
            sse_data["message"] = json!(unavailable.staged_message(stage_id));
        }

        let _ = self.sse_tx.send(GatewaySseEvent {
            event: "action_staged".to_owned(),
            data: sse_data,
        });

        Ok(stage_id)
    }

    /// Where one of `agent_id`'s held actions stands. `None` if this agent has no such action,
    /// `[cloud] held_actions` is disabled, or no `cloud_verifying_key` is linked.
    pub async fn held_action_status(
        &self,
        agent_id: &str,
        stage_id: Uuid,
    ) -> LocalResult<Option<(HeldActionRecord, HeldActionStatus)>> {
        if !self.held_actions_active() {
            return Ok(None);
        }
        Ok(held::status(&self.store, stage_id, Utc::now())
            .await?
            .filter(|(record, _)| record.request.agent_id == agent_id))
    }

    fn pass_guard(&self) -> held::PassGuard {
        held::PassGuard {
            cloud: self.cloud_verifying_key,
            device: self.args_hash_key.clone(),
            device_id: self.device_id.clone(),
            freezes: Arc::clone(&self.freeze_latch),
            agent_parents: Arc::clone(&self.agent_parents),
            used: Arc::clone(&self.used_yeses),
        }
    }

    /// Tells the paired service that a held action changed.
    fn report_held(&self, stage_id: Uuid) {
        if let Some(reports) = &self.held_reports {
            let _ = reports.send(stage_id);
        }
    }

    /// Explicitly clears one (`Some(stage_id)`) or all (`None`) waiting Morning Outbox staged
    /// actions on owner admin request, preventing late approval, release, or use.
    pub async fn clear_staged_actions(&self, stage_id: Option<Uuid>) -> LocalResult<Vec<Uuid>> {
        let _stage_guard = self.stage_lock.lock().await;
        let cleared = self
            .store
            .clear_pending_staged_actions(stage_id, Utc::now())
            .await?;
        if !cleared.is_empty() {
            let mut cache = self
                .staged_timeout_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.retain(|_, sid| !cleared.contains(sid));
        }
        for id in &cleared {
            self.report_held(*id);
            let _ = self.sse_tx.send(GatewaySseEvent {
                event: "action_cleared".to_owned(),
                data: json!({
                    "stage_id": id,
                    "status": "expired",
                }),
            });
        }
        Ok(cleared)
    }

    /// Re-verifies a pending Morning Outbox [`StagedAction`]'s [`icy_types::StatePrecondition`]
    /// immediately before `ReleaseStaged` ("Ship" / "Ship All").
    ///
    /// Expired actions (staged more than 24 hours ago without an active held action, or whose
    /// held action / pass has expired) are refused fail-closed without modifying old rows.
    /// If the target file SHA-256, Git `HEAD` OID, or thread count has drifted (or cannot be
    /// verified), fails closed by persisting [`StagedActionStatus::RejectedByStaleState`],
    /// emitting an `"action_rejected_stale_state"` SSE notification, and returning an error.
    pub async fn release_staged_action(
        &self,
        stage_id: Uuid,
        thread_oracle: Option<&dyn ThreadCountOracle>,
    ) -> LocalResult<StagedAction> {
        let mut action = match self.store.get_staged_action(stage_id).await {
            Ok(Some(action)) => action,
            Ok(None) => {
                return Err(LocalError::Denied(format!(
                    "staged action {stage_id} not found"
                )));
            }
            Err(icy_store_sqlite::StoreError::InvalidInput(msg)) if msg.contains("erased") => {
                return Err(LocalError::Denied(msg));
            }
            Err(err) => return Err(LocalError::Store(err)),
        };

        if action.status != StagedActionStatus::Pending {
            return Err(LocalError::Denied(format!(
                "staged action {stage_id} is no longer pending"
            )));
        }

        let now = Utc::now();
        let expired = match self.store.held_action(stage_id).await? {
            Some(held) => {
                if held.approved == Some(false) || held.used_call_id.is_some() {
                    return Err(LocalError::Denied(format!(
                        "staged action {stage_id} is no longer pending"
                    )));
                }
                if held.approved == Some(true) {
                    held.pass_expires_at.is_none_or(|at| at <= now)
                } else {
                    held.request.expires_at <= now
                }
            }
            None => {
                action.staged_at
                    + chrono::Duration::hours(icy_store_sqlite::STAGED_ACTION_TTL_HOURS)
                    <= now
            }
        };
        if expired {
            return Err(LocalError::Denied(format!(
                "staged action {stage_id} has expired"
            )));
        }

        // A freeze covers queued work too; the action stays pending for after the thaw.
        if let Some(freeze_match) = self.freeze_check(
            &action.canonical_call.agent_id,
            &action.canonical_call.session_id,
        ) {
            return Err(LocalError::Denied(freeze_match.reason()));
        }

        let verifier = match thread_oracle {
            Some(oracle) => StatePreconditionVerifier::with_thread_count_oracle(oracle),
            None => StatePreconditionVerifier::new(),
        };

        if let Err(err) = verify_and_transition_staged_action(&mut action, &verifier) {
            if action.status == StagedActionStatus::RejectedByStaleState {
                let _ = self
                    .store
                    .update_staged_action_status(
                        stage_id,
                        StagedActionStatus::RejectedByStaleState,
                        Utc::now(),
                    )
                    .await;
                self.report_held(stage_id);
                let _ = self.sse_tx.send(GatewaySseEvent {
                    event: "action_rejected_stale_state".to_owned(),
                    data: json!({
                        "stage_id": stage_id,
                        "call_id": action.call_id,
                        "namespaced_tool": action.canonical_call.namespaced_tool,
                        "status": "rejected_by_stale_state",
                        "reason": err.to_string(),
                    }),
                });
            }
            return Err(LocalError::Denied(format!(
                "rejected_by_stale_state: {err}"
            )));
        }

        if !self
            .store
            .update_staged_action_status(stage_id, StagedActionStatus::Released, Utc::now())
            .await?
        {
            return Err(LocalError::Denied(format!(
                "staged action {stage_id} is no longer pending"
            )));
        }
        action.status = StagedActionStatus::Released;
        self.report_held(stage_id);
        let _ = self.sse_tx.send(GatewaySseEvent {
            event: "action_released".to_owned(),
            data: json!({
                "stage_id": stage_id,
                "call_id": action.call_id,
                "namespaced_tool": action.canonical_call.namespaced_tool,
                "status": "released",
            }),
        });
        Ok(action)
    }

    /// Captures a live [`StatePrecondition`] (`FileSha256` or `GitHead`) for a call being
    /// queued into the Morning Outbox (`STAGE`), so `release_staged_action` fails closed with
    /// `rejected_by_stale_state` if the underlying file or Git repository `HEAD` drifts before
    /// release.
    #[must_use]
    pub fn capture_state_precondition_for_call(call: &CanonicalCall) -> Option<StatePrecondition> {
        let lower_tool = call.namespaced_tool.to_ascii_lowercase();
        let is_git_tool = lower_tool.starts_with("git__")
            || lower_tool.starts_with("github__")
            || lower_tool.contains("__git_")
            || lower_tool.contains("git_");

        let find_git_root = |start: &Path| -> Option<PathBuf> {
            let mut cur = if start.is_file() {
                start.parent()?
            } else {
                start
            };
            for _ in 0..8 {
                if cur.join(".git").exists() {
                    return Some(cur.to_path_buf());
                }
                cur = cur.parent()?;
            }
            None
        };

        let mut candidate_paths: Vec<PathBuf> = call
            .resolved_paths
            .iter()
            .map(|rp| PathBuf::from(&rp.canonical))
            .collect();

        if let Some(obj) = call.canonical_args.as_object() {
            for key in [
                "path",
                "file_path",
                "target",
                "file",
                "repo",
                "repo_path",
                "cwd",
                "working_dir",
                "dir",
            ] {
                if let Some(raw) = obj.get(key).and_then(Value::as_str) {
                    let trimmed = raw.trim();
                    if !trimmed.is_empty() && !trimmed.contains('\0') {
                        let p = PathBuf::from(trimmed);
                        if !candidate_paths.contains(&p) {
                            candidate_paths.push(p);
                        }
                    }
                }
            }
        }

        if is_git_tool {
            for path in &candidate_paths {
                if let Some(repo_root) = find_git_root(path)
                    && let Ok(precond) = capture_git_head_precondition(&repo_root)
                {
                    return Some(precond);
                }
            }
        }

        // Prefer exact FileSha256 for existing regular file targets (e.g. files__write, files__edit).
        for path in &candidate_paths {
            if path.is_file()
                && let Ok(precond) = capture_file_sha256_precondition(path)
            {
                return Some(precond);
            }
        }

        // Fall back to GitHead when targeting a directory or new file inside a Git repository.
        for path in &candidate_paths {
            if let Some(repo_root) = find_git_root(path)
                && let Ok(precond) = capture_git_head_precondition(&repo_root)
            {
                return Some(precond);
            }
        }

        None
    }

    /// Sends one question to the owner for a call that the agent runs itself, and waits. Returns who
    /// approved it, or `(error_code, why)` when it can't run. No answer, no channel or a freeze all
    /// mean no.
    ///
    /// Only "allow once" is honored here. A longer grant is ignored, so the next call asks again.
    async fn ask_owner_about_check(
        &self,
        call: &CanonicalCall,
        decision: &PdpDecision,
        on_no_approver: NoApproverBehavior,
        reasons: &mut Vec<String>,
    ) -> Result<String, (String, String)> {
        if decision.is_staged_ask() {
            return Err((
                "ICY_APPROVAL_NOT_GIVEN".to_owned(),
                "rule_of_two_staged: icy can't hold a call that the agent runs itself".into(),
            ));
        }
        if let Some(unavailable) = self.approver_unavailable()
            && !self.should_wait_for_relay(unavailable, on_no_approver)
        {
            return Err((
                unavailable.error_code().to_owned(),
                unavailable.deny_message(),
            ));
        }

        let now = Utc::now();
        let event = self
            .owner_event(call, decision, now)
            .map_err(|err| ("ICY_APPROVAL_NOT_GIVEN".to_owned(), err))?;

        let registered = self
            .approvals
            .register_pending_with_key(
                &call.session_id,
                &call.agent_id,
                event,
                CoalesceKey::from_canonical_call(call),
                now,
            )
            .map_err(|e| {
                (
                    "ICY_APPROVAL_NOT_GIVEN".to_owned(),
                    format!("approval_controller_error:{e}"),
                )
            })?;
        let raw_res = match registered {
            RegisterOutcome::PauseSession {
                summary,
                newly_paused,
                session_paused_frame,
                ..
            } => {
                let _ = self.session_paused_tx.send(call.session_id.clone());
                if newly_paused
                    && let DeviceToCloud::SessionPaused { session_id, reason } =
                        session_paused_frame
                {
                    self.relay.send_session_paused(session_id, reason);
                }
                return Err((
                    "ICY_APPROVAL_NOT_GIVEN".to_owned(),
                    format!("fatigue_cap_session_paused:{summary}"),
                ));
            }
            // The same call is already waiting for an answer, but one tap must allow one run.
            RegisterOutcome::Coalesced { .. } => {
                return Err((
                    "ICY_APPROVAL_NOT_GIVEN".to_owned(),
                    "duplicate_request: the same call is already waiting for an answer".into(),
                ));
            }
            RegisterOutcome::Pending { event, .. } => {
                let mut undispatched_guard =
                    UndispatchedApprovalGuard::new(Arc::clone(&self.approvals), call.call_id);
                if let Some(freeze) = self.freeze_check(&call.agent_id, &call.session_id) {
                    let _ = self.approvals.deny_all_pending_for_freeze(&freeze.scope);
                    undispatched_guard.disarm();
                    return Err((
                        "ICY_FROZEN".to_owned(),
                        format!("freeze_latch_active:{}", freeze.reason()),
                    ));
                }
                match self
                    .dispatch_pending_approval(
                        call.call_id,
                        call,
                        event,
                        on_no_approver,
                        &mut undispatched_guard,
                        reasons,
                    )
                    .await
                {
                    Ok(res) => res,
                    Err(PendingDispatchFailure::Frozen { reason }) => {
                        return Err((
                            "ICY_FROZEN".to_owned(),
                            format!("freeze_latch_active:{reason}"),
                        ));
                    }
                    Err(PendingDispatchFailure::SessionPaused { reason }) => {
                        return Err(("ICY_APPROVAL_NOT_GIVEN".to_owned(), reason));
                    }
                    Err(PendingDispatchFailure::RelayDisconnected {
                        error_code,
                        message,
                    }) => {
                        return Err((error_code, message));
                    }
                    Err(PendingDispatchFailure::RelaySendFailed { detail }) => {
                        return Err((
                            "ICY_APPROVAL_NOT_GIVEN".to_owned(),
                            format!("approval_send_failed:{detail}"),
                        ));
                    }
                }
            }
        };

        let answer = enforce_monotone_floor(Verdict::Ask, raw_res);
        // A freeze or session pause that arrived while waiting beats a yes.
        if let Some(freeze) = self.freeze_check(&call.agent_id, &call.session_id) {
            return Err((
                "ICY_FROZEN".to_owned(),
                format!("freeze_latch_active:{}", freeze.reason()),
            ));
        }
        if !matches!(
            self.approvals.is_session_paused(&call.session_id),
            Ok(false)
        ) {
            return Err((
                "ICY_APPROVAL_NOT_GIVEN".to_owned(),
                "session_paused_fail_closed".to_owned(),
            ));
        }
        match answer.approved_by {
            Some(ref owner) if answer.is_allowed() => {
                if !self.asks_directly() && self.cloud_verifying_key.is_none() {
                    let _ = self
                        .approvals
                        .record_terminal_deny(call.call_id, Utc::now());
                    return Err((
                        ERROR_CODE_NO_APPROVER_LINKED.to_owned(),
                        ApproverUnavailable::NoApproverLinked.deny_message(),
                    ));
                }
                Ok(owner.clone())
            }
            _ => Err((
                "ICY_APPROVAL_NOT_GIVEN".to_owned(),
                format_resolution_reason(&answer.reason),
            )),
        }
    }

    /// SHA-256 of the rules in force now, so each logged call names the exact rules it ran under.
    fn policy_sha256(&self) -> String {
        let bundle = self.pdp.bundle();
        let mut cached = self
            .policy_digest
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((seen, digest)) = cached.as_ref()
            && Arc::ptr_eq(seen, &bundle)
        {
            return digest.clone();
        }
        let digest = hex_encode_32(
            &canonical_json_sha256(&json!({
                "config": &bundle.config,
                "allow": bundle.allow_policies.to_string(),
                "deny": bundle.deny_policies.to_string(),
            }))
            .unwrap_or([0u8; 32]),
        );
        *cached = Some((bundle, digest.clone()));
        digest
    }

    /// Evaluates a pre-execution `POST /v1/check` request through the same
    /// Freeze → Canary → Canon/PDP/Intent/Decider + sealed-handle sink validation pipeline
    /// without invoking any upstream or returning plaintext secrets.
    pub async fn handle_check(&self, req: CheckRequest, user_id: Option<String>) -> CheckResponse {
        let started = Instant::now();
        let call_id = Uuid::now_v7();
        let received_at = Utc::now();
        let fallback_args_sha = canonical_json_sha256(&req.args).unwrap_or([0u8; 32]);

        // ---------------------------------------------------------------------
        // STEP 1: Freeze Latch Check
        // ---------------------------------------------------------------------
        if let Some(freeze_match) = self.freeze_check(&req.agent_id, &req.session_id) {
            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
            let _ = self
                .finish_early_deny(
                    call_id,
                    &req.session_id,
                    &req.agent_id,
                    req.task_id.as_deref(),
                    &req.namespaced_tool,
                    fallback_args_sha,
                    freeze_match.reason(),
                    vec!["freeze_latch_active".to_owned()],
                    Some("ICY_FROZEN".to_owned()),
                    None,
                    started,
                )
                .await;
            return CheckResponse {
                call_id,
                verdict: Verdict::Deny,
                error_code: Some("ICY_FROZEN".to_owned()),
                canary_tripped: None,
                approved_by: None,
                stage_id: None,
                reason: None,
            };
        }

        // ---------------------------------------------------------------------
        // STEP 1b: Canary Token Egress Scan (right after Freeze, BEFORE Cedar/PDP)
        // ---------------------------------------------------------------------
        let serialized_args = serde_json::to_string(&req.args).unwrap_or_default();
        if let Some(canary_ev) =
            self.canary_engine
                .scan_egress(&req.session_id, &req.namespaced_tool, &serialized_args)
        {
            let _ = self
                .handle_canary_tripped(
                    call_id,
                    &req.session_id,
                    &req.agent_id,
                    req.task_id.as_deref(),
                    &req.namespaced_tool,
                    fallback_args_sha,
                    canary_ev.clone(),
                    started,
                )
                .await;
            return CheckResponse {
                call_id,
                verdict: Verdict::Deny,
                error_code: Some(ERROR_CODE_CANARY_TRIPPED.to_owned()),
                canary_tripped: Some(canary_ev),
                approved_by: None,
                stage_id: None,
                reason: None,
            };
        }

        // ---------------------------------------------------------------------
        // STEP 2: Argument Shape & Namespaced Tool Check
        // ---------------------------------------------------------------------
        let Some(args_map) = req.args.as_object() else {
            let sink_err = self
                .sealed_vault
                .validate_args(
                    &req.session_id,
                    &req.namespaced_tool,
                    &self.allowed_sinks,
                    &req.args,
                )
                .err();
            let (err_code, reason_msg) = match sink_err {
                Some(vault_err) => (
                    ERROR_CODE_SEALED_HANDLE_SINK_DENIED.to_owned(),
                    format!("{ERROR_CODE_SEALED_HANDLE_SINK_DENIED}: {vault_err}"),
                ),
                None => (
                    "ICY_INVALID_ARGS".to_owned(),
                    "check request args must be a JSON object".to_owned(),
                ),
            };
            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
            let _ = self
                .finish_early_deny(
                    call_id,
                    &req.session_id,
                    &req.agent_id,
                    req.task_id.as_deref(),
                    &req.namespaced_tool,
                    fallback_args_sha,
                    reason_msg,
                    vec![err_code.clone()],
                    Some(err_code.clone()),
                    None,
                    started,
                )
                .await;
            return CheckResponse {
                call_id,
                verdict: Verdict::Deny,
                error_code: Some(err_code),
                canary_tripped: None,
                approved_by: None,
                stage_id: None,
                reason: None,
            };
        };

        let Some((upstream_name, raw_tool_name)) = split_namespaced_tool(&req.namespaced_tool)
        else {
            let sink_err = self
                .sealed_vault
                .validate_args(
                    &req.session_id,
                    &req.namespaced_tool,
                    &self.allowed_sinks,
                    &req.args,
                )
                .err();
            let (err_code, reason_msg) = match sink_err {
                Some(vault_err) => (
                    ERROR_CODE_SEALED_HANDLE_SINK_DENIED.to_owned(),
                    format!("{ERROR_CODE_SEALED_HANDLE_SINK_DENIED}: {vault_err}"),
                ),
                None => (
                    "ICY_INVALID_NAMESPACED_TOOL".to_owned(),
                    format!(
                        "tool name '{}' must be namespaced as '<upstream>__<tool>'",
                        req.namespaced_tool
                    ),
                ),
            };
            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
            let _ = self
                .finish_early_deny(
                    call_id,
                    &req.session_id,
                    &req.agent_id,
                    req.task_id.as_deref(),
                    &req.namespaced_tool,
                    fallback_args_sha,
                    reason_msg,
                    vec![err_code.clone()],
                    Some(err_code.clone()),
                    None,
                    started,
                )
                .await;
            return CheckResponse {
                call_id,
                verdict: Verdict::Deny,
                error_code: Some(err_code),
                canary_tripped: None,
                approved_by: None,
                stage_id: None,
                reason: None,
            };
        };

        // Enforce per-agent `[agents.<agent_id>].allowed_upstreams` allowlist fail-closed.
        if !self.is_upstream_allowed(&req.agent_id, upstream_name) {
            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
            let _ = self
                .finish_early_deny(
                    call_id,
                    &req.session_id,
                    &req.agent_id,
                    req.task_id.as_deref(),
                    &req.namespaced_tool,
                    fallback_args_sha,
                    format!(
                        "agent '{}' is not allowed to access upstream '{}'",
                        req.agent_id, upstream_name
                    ),
                    vec![
                        ERROR_CODE_UPSTREAM_NOT_ALLOWED.to_owned(),
                        format!("disallowed_upstream:{upstream_name}"),
                    ],
                    Some(ERROR_CODE_UPSTREAM_NOT_ALLOWED.to_owned()),
                    None,
                    started,
                )
                .await;
            return CheckResponse {
                call_id,
                verdict: Verdict::Deny,
                error_code: Some(ERROR_CODE_UPSTREAM_NOT_ALLOWED.to_owned()),
                canary_tripped: None,
                approved_by: None,
                stage_id: None,
                reason: None,
            };
        }

        let mut extracted = extract_call_metadata(raw_tool_name, args_map);
        let owner_asks = self.settle_found(&mut extracted, upstream_name, &req.namespaced_tool);
        let unsent_payment = self.complete_payment(&mut extracted, call_id);
        let discovered = self.upstreams.get_tool(&req.namespaced_tool);

        let mut upstream_fs_violation: Option<String> = None;
        if !extracted.candidate_paths.is_empty()
            && let Some(upstream_fs) = self.upstreams.upstream_fs_confinement(upstream_name)
        {
            for raw_path in &extracted.candidate_paths {
                if let Err(err) = upstream_fs.resolve_path(raw_path) {
                    upstream_fs_violation = Some(err.to_string());
                    break;
                }
            }
        }

        // ---------------------------------------------------------------------
        // STEP 3: Ring-0 Canonicalization
        // ---------------------------------------------------------------------
        let canon_req = CanonRequest {
            call_id: Some(call_id),
            session_id: req.session_id.clone(),
            agent_id: req.agent_id.clone(),
            user_id: user_id.clone(),
            upstream: upstream_name.to_owned(),
            tool: raw_tool_name.to_owned(),
            raw_jsonrpc_frame: None,
            raw_args_json: Some(serialized_args),
            tool_definition: discovered.as_ref().map(|d| d.definition.clone()),
            candidate_paths: extracted.candidate_paths.clone(),
            candidate_urls: extracted.candidate_urls.clone(),
            raw_money_json: extracted.raw_money_json.clone(),
            spend_payee: extracted.spend_payee.clone(),
            spend_idempotency_key: extracted.spend_idempotency_key.clone(),
            git_branch: extracted.git_branch.clone(),
            email_recipients: extracted.email_recipients.clone(),
            received_at: Some(received_at),
            agent_builtin: is_agent_builtin(&req.namespaced_tool)
                && self.upstreams.upstream_transport(upstream_name).is_none(),
        };

        let canon_outcome = self.canon.canonicalize_call(&canon_req).await;
        let mut call = canon_outcome.call;
        if call.task_id.is_none() {
            call.task_id = req.task_id.clone();
        }
        let mut ring0_verdict = canon_outcome.verdict;
        let mut reasons: Vec<String> = canon_outcome
            .reasons
            .iter()
            .map(|r| format!("ring0:{}:{}", r.code, r.detail))
            .collect();

        if let Some(rp) = discovered.as_ref().and_then(|d| d.rug_pull.as_ref()) {
            ring0_verdict = ring0_verdict.compose(Verdict::Deny);
            reasons.push(format!(
                "ring0:mcp_tool_rug_pull:tool '{}' mutated from pinned digest",
                rp.namespaced_tool
            ));
        }
        if let Some(fs_err) = upstream_fs_violation {
            ring0_verdict = ring0_verdict.compose(Verdict::Deny);
            reasons.push(format!("ring0:upstream_fs_confinement:{fs_err}"));
        }
        for ask in owner_asks {
            ring0_verdict = ring0_verdict.compose(Verdict::Ask);
            reasons.push(format!("ring0:{ask}"));
        }
        if let Some(path) = self.startup_file_changed(&call, &extracted.candidate_paths) {
            ring0_verdict = ring0_verdict.compose(Verdict::Ask);
            reasons.push(format!("ring0:agent_startup_file_write:{path}"));
        }
        if self.names_protected_path(&call) {
            ring0_verdict = ring0_verdict.compose(Verdict::Deny);
            reasons.push("ring0:icy_state_path:icy's own files are off limits".to_owned());
        }

        if ring0_verdict == Verdict::Deny {
            let sink_err = self
                .sealed_vault
                .validate_args(
                    &call.session_id,
                    &call.namespaced_tool,
                    &self.allowed_sinks,
                    &call.canonical_args,
                )
                .err();
            let err_code = if let Some(vault_err) = sink_err {
                reasons.push(ERROR_CODE_SEALED_HANDLE_SINK_DENIED.to_owned());
                reasons.push(format!("sealed_handle_error:{vault_err}"));
                ERROR_CODE_SEALED_HANDLE_SINK_DENIED.to_owned()
            } else {
                "ICY_RING0_DENIED".to_owned()
            };
            let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
            let taint_state = self
                .store
                .get_session_taint(&call.session_id)
                .await
                .unwrap_or_else(|_| TaintState::clean());
            let denial = reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "denied at Ring-0 canonicalization".to_owned());
            let _ = self
                .commit_and_return(
                    &call,
                    extracted.primary_target,
                    false,
                    ring0_verdict,
                    Verdict::Deny,
                    None,
                    None,
                    Verdict::Deny,
                    Some(DecisionStatus::Denied),
                    Vec::new(),
                    None,
                    taint_state,
                    None,
                    Some(denial),
                    Some(err_code.clone()),
                    0,
                    None,
                    reasons,
                    started,
                )
                .await;
            return CheckResponse {
                call_id,
                verdict: Verdict::Deny,
                error_code: Some(err_code),
                canary_tripped: None,
                approved_by: None,
                stage_id: None,
                reason: None,
            };
        }

        // ---------------------------------------------------------------------
        // STEP 4: Policy Evaluation (`icy-pdp`)
        // ---------------------------------------------------------------------
        let undeclared_text = self.undeclared_text_fields(&call);
        let mut pdp_req = PdpRequest::new(call.clone(), ring0_verdict)
            .with_undeclared_text_fields(undeclared_text.clone());
        if let Some(uid) = &user_id {
            pdp_req = pdp_req.with_user_id(uid.clone());
        }
        if let Some(payee) = &extracted.spend_payee {
            pdp_req = pdp_req.with_payee(payee.clone());
        }
        if !extracted.memory_keys_read.is_empty() {
            pdp_req = pdp_req.with_memory_keys_read(extracted.memory_keys_read.clone());
        }

        let (mut pdp_decision, lb_guard) = match self.evaluate_with_ancestors(&pdp_req).await {
            Ok(res) => res,
            Err(err) => {
                let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                let taint_state = self
                    .store
                    .get_session_taint(&call.session_id)
                    .await
                    .unwrap_or_else(|_| TaintState::clean());
                let reason = format!("pdp_error:{err}");
                reasons.push(reason.clone());
                let _ = self
                    .commit_and_return(
                        &call,
                        extracted.primary_target,
                        false,
                        ring0_verdict,
                        Verdict::Deny,
                        None,
                        None,
                        Verdict::Deny,
                        Some(DecisionStatus::ErroredFailClosed),
                        Vec::new(),
                        None,
                        taint_state,
                        None,
                        Some(reason),
                        Some("ICY_PDP_ERROR".to_owned()),
                        0,
                        None,
                        reasons,
                        started,
                    )
                    .await;
                return CheckResponse {
                    call_id,
                    verdict: Verdict::Deny,
                    error_code: Some("ICY_PDP_ERROR".to_owned()),
                    canary_tripped: None,
                    approved_by: None,
                    stage_id: None,
                    reason: None,
                };
            }
        };

        let mut pdp_verdict = pdp_decision.pdp_verdict;
        reasons.extend(pdp_decision.reasons.iter().cloned());

        // ---------------------------------------------------------------------
        // STEP 4b: Compiled Session Intent Policy (`icy-intent`)
        // ---------------------------------------------------------------------
        let session_intent = match self.session_intents.read() {
            Ok(guard) => guard.get(&call.session_id).cloned(),
            Err(_) => {
                pdp_verdict = pdp_verdict.compose(Verdict::Deny);
                reasons.push("intent:session_store_lock_poisoned".to_owned());
                None
            }
        };
        if let Some(intent_policy) = session_intent {
            let cedar_ctx = CedarEvalContext {
                scope_verified: call.scope_verified,
                taint_untrusted: pdp_decision.taint_state.trust == TrustLevel::Untrusted,
                taint_sensitive: pdp_decision.taint_state.sens == SensitivityLevel::Sensitive,
                rule_of_two: pdp_decision.taint_state.violates_rule_of_two(),
                spend_exceeded: pdp_decision.spend_exceeded,
                new_payee: pdp_decision.new_payee,
                temporal_triggered: !pdp_decision.triggered_temporal_rules.is_empty(),
                undeclared_text: !undeclared_text.is_empty(),
                agent_id: call.agent_id.clone(),
            };

            let mut recipients: Vec<&str> = extracted
                .email_recipients
                .iter()
                .map(String::as_str)
                .collect();
            if let Some(payee) = extracted.spend_payee.as_deref()
                && !recipients.contains(&payee)
            {
                recipients.push(payee);
            }

            let eval_result = if recipients.is_empty() {
                intent_policy.evaluate_call(&call, &cedar_ctx, None)
            } else {
                let mut combined_verdict = Verdict::Allow;
                let mut combined_confirm = false;
                let mut combined_reasons = Vec::new();
                let mut first_err: Option<IntentError> = None;
                for recip in recipients {
                    match intent_policy.evaluate_call(&call, &cedar_ctx, Some(recip)) {
                        Ok(out) => {
                            combined_verdict = combined_verdict.compose(out.verdict);
                            combined_confirm |= out.requires_confirmation;
                            combined_reasons.extend(out.reasons);
                        }
                        Err(err) => {
                            first_err = Some(err);
                            break;
                        }
                    }
                }
                match first_err {
                    Some(err) => Err(err),
                    None => Ok(SessionEvalOutcome {
                        verdict: combined_verdict,
                        requires_confirmation: combined_confirm,
                        reasons: combined_reasons,
                    }),
                }
            };

            match eval_result {
                Ok(intent_outcome) => {
                    pdp_verdict = pdp_verdict.compose(intent_outcome.verdict);
                    for r in intent_outcome.reasons {
                        reasons.push(format!("intent:{r}"));
                    }
                }
                Err(err) => {
                    pdp_verdict = pdp_verdict.compose(Verdict::Deny);
                    reasons.push(format!("intent:eval_error:{err}"));
                }
            }
        }

        let repeats_unanswered = self.unanswered_repeat(&call).await;
        if let Some(entry) = &repeats_unanswered {
            pdp_verdict = pdp_verdict.compose(Verdict::Ask);
            reasons.push(REPEATS_UNANSWERED.to_owned());
            pdp_decision.provenance.push(entry.clone());
        }

        let mut composed = Verdict::compose(ring0_verdict, pdp_verdict);
        pdp_decision.pdp_verdict = pdp_verdict;
        pdp_decision.final_verdict = composed;

        // ---------------------------------------------------------------------
        // STEP 5: Optional Semantic Decider Hook
        // ---------------------------------------------------------------------
        let mut jev_probs: Option<BTreeMap<String, f64>> = None;
        let mut second_judge_verdict: Option<Verdict> = None;
        let decider_shadow_mode = self.decider.is_shadow_mode();
        let mut decider_escalated_ask = false;

        if composed != Verdict::Deny || decider_shadow_mode {
            match self
                .evaluate_decider(&call, &pdp_decision, &mut reasons)
                .await
            {
                Ok(dec_out) => {
                    jev_probs = dec_out.jev_probs;
                    if decider_shadow_mode {
                        reasons.push(shadow_reason(jev_probs.is_some()));
                        if let Some(sjv) = dec_out.second_judge_verdict {
                            reasons.push(format!("decider_shadow_second_judge:{sjv:?}"));
                            if sjv <= composed {
                                second_judge_verdict = Some(sjv);
                            }
                        }
                        composed = Verdict::compose(ring0_verdict, pdp_verdict);
                    } else {
                        let effective_decider = dec_out
                            .verdict
                            .compose(dec_out.second_judge_verdict.unwrap_or(Verdict::Allow));
                        if effective_decider == Verdict::Deny {
                            reasons.push("decider_denied".to_owned());
                        }
                        if effective_decider >= Verdict::Ask {
                            decider_escalated_ask = true;
                        }
                        composed = Verdict::compose_pipeline(
                            ring0_verdict,
                            pdp_verdict,
                            effective_decider,
                        );
                        second_judge_verdict = dec_out.second_judge_verdict;
                        if let Some(storm_reason) = dec_out.storm_signal {
                            let _ = self.approvals.trigger_decider_storm(
                                &call.session_id,
                                &storm_reason,
                                Utc::now(),
                            );
                            let _ = self.session_paused_tx.send(call.session_id.clone());
                            self.relay
                                .send_session_paused(call.session_id.clone(), storm_reason.clone());
                            reasons.push(format!("decider_storm_paused:{storm_reason}"));
                            composed = Verdict::Deny;
                        }
                    }
                }
                Err(err) => {
                    if decider_shadow_mode {
                        reasons.push(format!("decider_shadow_error:{err}"));
                    } else {
                        reasons.push(format!("decider_error_fail_closed:{err}"));
                        decider_escalated_ask = true;
                        composed = composed.compose(Verdict::Ask);
                    }
                }
            }
        }

        // Session pause check (fatigue cap / decider storm).
        match self.approvals.is_session_paused(&call.session_id) {
            Ok(true) => {
                composed = Verdict::Deny;
                reasons.push("session_paused_fail_closed".to_owned());
            }
            Err(err) => {
                composed = Verdict::Deny;
                reasons.push(format!("approval_state_error:{err}"));
            }
            Ok(false) => {}
        }

        // ---------------------------------------------------------------------
        // STEP 6: Read-Only Sealed-Handle Sink Validation (ZERO plaintext materialized)
        // ---------------------------------------------------------------------
        let sink_check = self.sealed_vault.validate_args(
            &call.session_id,
            &call.namespaced_tool,
            &self.allowed_sinks,
            &call.canonical_args,
        );

        // A FREEZE that landed during the steps above. An allowed hook call doesn't come back.
        let frozen = self.freeze_check(&call.agent_id, &call.session_id);
        let on_no_approver = self.pdp.bundle().config.gateway.on_no_approver;
        let held_by_watch_only = self.is_held_by_watch_only(&call.agent_id, &call.namespaced_tool);

        let (mut final_verdict, mut error_code, mut denial_reason, staged_id, mut public_reason) =
            match (frozen, sink_check) {
                (Some(freeze_match), _) => {
                    let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                    reasons.push("freeze_latch_active".to_owned());
                    (
                        Verdict::Deny,
                        Some("ICY_FROZEN".to_owned()),
                        Some(freeze_match.reason()),
                        None,
                        None,
                    )
                }
                (None, Err(vault_err)) => {
                    let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                    reasons.push(ERROR_CODE_SEALED_HANDLE_SINK_DENIED.to_owned());
                    (
                        Verdict::Deny,
                        Some(ERROR_CODE_SEALED_HANDLE_SINK_DENIED.to_owned()),
                        Some(format!(
                            "{ERROR_CODE_SEALED_HANDLE_SINK_DENIED}: {vault_err}"
                        )),
                        None,
                        None,
                    )
                }
                (None, Ok(_)) => match composed {
                    Verdict::Allow => (Verdict::Allow, None, None, None, None),
                    Verdict::Ask => {
                        if held_by_watch_only
                            || (pdp_decision.is_staged_ask() && !decider_escalated_ask)
                        {
                            (
                                Verdict::Ask,
                                Some("ICY_APPROVAL_REQUIRED".to_owned()),
                                None,
                                None,
                                None,
                            )
                        } else if let Some(unavailable) = self.approver_unavailable() {
                            match on_no_approver {
                                NoApproverBehavior::Deny => {
                                    let _ =
                                        self.approvals.record_terminal_deny(call_id, Utc::now());
                                    let msg = unavailable.deny_message();
                                    reasons.push(unavailable.reason_code().to_owned());
                                    self.emit_no_approver_sse(
                                        call_id,
                                        &call.namespaced_tool,
                                        unavailable,
                                        "denied",
                                        &msg,
                                    );
                                    (
                                        Verdict::Deny,
                                        Some(unavailable.error_code().to_owned()),
                                        Some(msg.clone()),
                                        None,
                                        Some(msg),
                                    )
                                }
                                NoApproverBehavior::Stage => {
                                    if call.namespaced_tool
                                        == crate::mcp::MCP_RESOURCES_READ_NAMESPACED
                                    {
                                        // Synthetic `resources/read` fallback checks are not executable
                                        // upstream tool calls and must never populate `staged_actions`.
                                        let _ = self
                                            .approvals
                                            .record_terminal_deny(call_id, Utc::now());
                                        let msg = unavailable.deny_message();
                                        reasons.push(unavailable.reason_code().to_owned());
                                        reasons.push("unstageable_synthetic_check".to_owned());
                                        (
                                            Verdict::Deny,
                                            Some(unavailable.error_code().to_owned()),
                                            Some(msg.clone()),
                                            None,
                                            Some(msg),
                                        )
                                    } else {
                                        match self
                                            .stage_no_approver_action(
                                                call_id,
                                                &call,
                                                &pdp_decision,
                                                unavailable,
                                            )
                                            .await
                                        {
                                            Ok((sid, stage_reason_entry, stage_msg)) => {
                                                reasons.push(stage_reason_entry);
                                                (
                                                    Verdict::Ask,
                                                    Some(ERROR_CODE_ACTION_STAGED.to_owned()),
                                                    Some(stage_msg.clone()),
                                                    Some(sid),
                                                    Some(stage_msg),
                                                )
                                            }
                                            Err(StageNoApproverFailure::QueueFull {
                                                reason_code,
                                                message,
                                            }) => {
                                                let _ = self
                                                    .approvals
                                                    .record_terminal_deny(call_id, Utc::now());
                                                reasons.push(reason_code);
                                                (
                                                    Verdict::Deny,
                                                    Some(ERROR_CODE_STAGED_QUEUE_FULL.to_owned()),
                                                    Some(message.clone()),
                                                    None,
                                                    Some(message),
                                                )
                                            }
                                            Err(StageNoApproverFailure::PersistOrRedaction {
                                                reason_code,
                                                message,
                                            }) => {
                                                let _ = self
                                                    .approvals
                                                    .record_terminal_deny(call_id, Utc::now());
                                                reasons.push(reason_code);
                                                (
                                                    Verdict::Deny,
                                                    Some("ICY_STAGE_PERSIST_ERROR".to_owned()),
                                                    Some(message),
                                                    None,
                                                    None,
                                                )
                                            }
                                        }
                                    }
                                }
                                NoApproverBehavior::Wait => {
                                    if unavailable == ApproverUnavailable::NoApproverLinked
                                        || !self.relay.is_enabled()
                                    {
                                        let _ = self
                                            .approvals
                                            .record_terminal_deny(call_id, Utc::now());
                                        let msg = unavailable.wait_refused_message();
                                        reasons.push(unavailable.reason_code().to_owned());
                                        self.emit_no_approver_sse(
                                            call_id,
                                            &call.namespaced_tool,
                                            unavailable,
                                            "denied",
                                            &msg,
                                        );
                                        (
                                            Verdict::Deny,
                                            Some(unavailable.error_code().to_owned()),
                                            Some(msg.clone()),
                                            None,
                                            Some(msg),
                                        )
                                    } else if req.wait_for_approval {
                                        (
                                            Verdict::Ask,
                                            Some(unavailable.error_code().to_owned()),
                                            None,
                                            None,
                                            None,
                                        )
                                    } else {
                                        let msg = unavailable.wait_check_message();
                                        reasons.push("relay_disconnected_waiting".to_owned());
                                        (
                                            Verdict::Ask,
                                            Some(unavailable.error_code().to_owned()),
                                            Some(msg.clone()),
                                            None,
                                            Some(msg),
                                        )
                                    }
                                }
                            }
                        } else {
                            (
                                Verdict::Ask,
                                Some("ICY_APPROVAL_REQUIRED".to_owned()),
                                None,
                                None,
                                None,
                            )
                        }
                    }
                    Verdict::Deny => {
                        let _ = self.approvals.record_terminal_deny(call_id, Utc::now());
                        (
                            Verdict::Deny,
                            Some("ICY_POLICY_DENIED".to_owned()),
                            reasons.last().cloned(),
                            None,
                            None,
                        )
                    }
                },
            };

        // Watch-only agents: the agent runs this tool itself, so the answer is no. Record what the
        // rules would have said, and don't ask the owner.
        let mut watch_only_would_allow = false;
        if final_verdict != Verdict::Deny && held_by_watch_only {
            watch_only_would_allow = final_verdict == Verdict::Allow;
            reasons.push(watch_only_reason(final_verdict).to_owned());
            final_verdict = Verdict::Deny;
            error_code = Some(ERROR_CODE_WATCH_ONLY.to_owned());
            denial_reason = Some("not run: this agent is watch-only".to_owned());
        }

        // ---------------------------------------------------------------------
        // STEP 7: Ask the owner. The agent runs the call itself, so hold the answer until then.
        // ---------------------------------------------------------------------
        let mut approved_by: Option<String> = None;
        if final_verdict == Verdict::Ask && req.wait_for_approval && staged_id.is_none() {
            match self
                .ask_owner_about_check(&call, &pdp_decision, on_no_approver, &mut reasons)
                .await
            {
                Ok(owner) => {
                    reasons.push("owner_approved".to_owned());
                    approved_by = Some(owner);
                    error_code = None;
                    public_reason = None;
                }
                Err((err_code, reason)) => {
                    final_verdict = Verdict::Deny;
                    error_code = Some(err_code);
                    reasons.push(reason.clone());
                    denial_reason = Some(reason.clone());
                    public_reason = Some(reason);
                }
            }
        }

        // The agent runs an allowed call itself, so from here on the payment counts.
        if (final_verdict == Verdict::Allow || approved_by.is_some())
            && staged_id.is_none()
            && let Some(payment) = unsent_payment
        {
            payment.sent();
        }

        if final_verdict == Verdict::Allow
            || (final_verdict == Verdict::Ask && approved_by.is_some())
            || staged_id.is_some()
            || watch_only_would_allow
        {
            let _ = lb_guard.commit();
        } else {
            let _ = lb_guard.refund();
        }

        let outcome = self
            .commit_and_return(
                &call,
                extracted.primary_target,
                final_verdict == Verdict::Allow || approved_by.is_some(),
                ring0_verdict,
                pdp_verdict,
                jev_probs,
                second_judge_verdict,
                final_verdict,
                Some(pdp_decision.decision_status),
                pdp_decision.dry_run_matched_rules,
                approved_by.clone(),
                pdp_decision.taint_state,
                None,
                denial_reason,
                error_code.clone(),
                0,
                None,
                reasons,
                started,
            )
            .await;

        if !outcome.recorded && error_code.as_deref() == Some(ERROR_CODE_WATCH_ONLY) {
            error_code = Some(ERROR_CODE_RECORD_FAILED.to_owned());
        }

        CheckResponse {
            call_id: outcome.call_id,
            verdict: outcome.final_verdict,
            error_code,
            canary_tripped: None,
            approved_by,
            stage_id: staged_id,
            reason: public_reason,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_canary_tripped(
        &self,
        call_id: Uuid,
        session_id: &str,
        agent_id: &str,
        task_id: Option<&str>,
        namespaced_tool: &str,
        canonical_args_sha256: [u8; 32],
        ev: CanaryEvent,
        started: Instant,
    ) -> ToolCallOutcome {
        let now = Utc::now();
        let freeze_scope = FreezeScope::Session {
            session_id: session_id.to_owned(),
        };

        // 1. Immediately flip the local FREEZE latch for this session (cancelling pending
        //    approvals, revoking leases, and dropping session sealed handles).
        if let Err(err) = self
            .apply_local_freeze(freeze_scope, true, FreezeSource::LocalAdminApi)
            .await
        {
            tracing::error!(
                session_id,
                canary_id = %ev.canary_id,
                error = %err,
                "failed to apply session freeze on canary trip"
            );
        }

        // 2. Mark canary_tokens.tripped_at in SQLite (SHA-256 metadata only; zero plaintext).
        if let Err(err) = self.store.mark_canary_tripped(&ev.canary_id, now).await {
            tracing::error!(
                canary_id = %ev.canary_id,
                session_id,
                error = %err,
                "failed to mark canary token tripped in SQLite"
            );
        }

        // 3. Explicitly drop session sealed handles in SealedVault (idempotent safeguard).
        self.sealed_vault.drop_session(session_id);
        self.vault_sessions.remove_session(session_id);

        // 4. Record terminal deny and emit DeviceToCloud::SessionPaused over WSS.
        let _ = self.approvals.record_terminal_deny(call_id, now);
        self.relay
            .send_session_paused(session_id.to_owned(), "canary_tripped".to_owned());

        let denial_reason = format!(
            "{ERROR_CODE_CANARY_TRIPPED}: canary {} tripped via {} encoding; session frozen",
            ev.canary_id, ev.encoding_matched
        );
        let reasons = vec![
            ERROR_CODE_CANARY_TRIPPED.to_owned(),
            format!("canary_encoding:{}", ev.encoding_matched),
        ];

        self.finish_early_deny(
            call_id,
            session_id,
            agent_id,
            task_id,
            namespaced_tool,
            canonical_args_sha256,
            denial_reason,
            reasons,
            Some(ERROR_CODE_CANARY_TRIPPED.to_owned()),
            Some(ev),
            started,
        )
        .await
    }

    /// Builds the question for the owner, with the configured fields hidden.
    fn owner_event(
        &self,
        call: &CanonicalCall,
        decision: &PdpDecision,
        now: chrono::DateTime<Utc>,
    ) -> Result<ApprovalEvent, String> {
        masked_event(
            call,
            decision.provenance.clone(),
            decision.taint_state.clone(),
            self.approval_timeout_secs,
            &self.pdp.bundle().config.sealed_handles.redact_fields,
            &self.args_hash_key.redaction_key(),
            now,
        )
    }

    /// Sends an audit row to the paired service without the plain hash of its arguments.
    fn send_audit_row(&self, mut row: AuditRow) {
        row.canonical_args_sha256 = self.args_hash_key.hide(&row.canonical_args_sha256);
        self.relay.enqueue_audit(row);
    }

    /// Records a refusal originating from an adjacent MCP surface (such as `resources/read`)
    /// against this gateway's refusal-hammering brake, freezing the agent if `freeze_after_refused`
    /// is reached.
    pub async fn note_external_refusal(&self, session_id: &str, agent_id: &str) {
        self.note_refusal(session_id, agent_id).await;
    }

    /// Counts a refused attempt and freezes the agent once it reaches `freeze_after_refused`.
    /// Only the owner can lift that freeze. A counter that cannot be read freezes as well.
    async fn note_refusal(&self, session_id: &str, agent_id: &str) {
        let freeze = self
            .pdp
            .record_refusal(agent_id, Utc::now())
            .unwrap_or_else(|err| {
                tracing::error!(agent_id, error = %err, "refusal counter failed; freezing agent");
                true
            });
        if !freeze {
            return;
        }
        let scope = FreezeScope::Agent {
            agent_id: agent_id.to_owned(),
        };
        if let Err(err) = self
            .apply_local_freeze(scope, true, FreezeSource::LocalAdminApi)
            .await
        {
            tracing::error!(agent_id, error = %err, "failed to persist agent freeze");
        }
        self.relay.send_session_paused(
            session_id.to_owned(),
            "agent frozen after repeated refused attempts".to_owned(),
        );
    }

    fn names_protected_path(&self, call: &CanonicalCall) -> bool {
        call.resolved_paths.iter().any(|path| {
            let path = comparable_path(Path::new(&path.canonical));
            self.protected_paths
                .iter()
                .any(|protected| path.starts_with(protected))
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_early_deny(
        &self,
        call_id: Uuid,
        session_id: &str,
        agent_id: &str,
        task_id: Option<&str>,
        namespaced_tool: &str,
        canonical_args_sha256: [u8; 32],
        denial_reason: String,
        reasons: Vec<String>,
        error_code: Option<String>,
        canary_tripped: Option<CanaryEvent>,
        started: Instant,
    ) -> ToolCallOutcome {
        let taint_state = self
            .store
            .get_session_taint(session_id)
            .await
            .unwrap_or_else(|_| TaintState::clean());
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        // Calls refused because of a freeze or canary already sit behind a stronger stop.
        if !matches!(
            error_code.as_deref(),
            Some("ICY_FROZEN" | ERROR_CODE_CANARY_TRIPPED)
        ) {
            self.note_refusal(session_id, agent_id).await;
        }

        let (upstream, tool) =
            split_namespaced_tool(namespaced_tool).unwrap_or(("unknown", namespaced_tool));
        let masked_reasons: Vec<String> = reasons.iter().map(|r| mask_emails_in_str(r)).collect();
        let event = EventRecord {
            call_id,
            session_id: non_empty_or(session_id, "unknown-session"),
            agent_id: non_empty_or(agent_id, "unknown-agent"),
            upstream: non_empty_or(upstream, "unknown"),
            tool: non_empty_or(tool, "unknown"),
            namespaced_tool: non_empty_or(namespaced_tool, "unknown__unknown"),
            verdict: Verdict::Deny,
            target: None,
            metadata_json: json!({
                "reasons": &masked_reasons,
                "error_code": &error_code,
                "canary_tripped": &canary_tripped,
            }),
            created_at: Utc::now(),
        };
        let _ = self.store.record_event(&event).await;

        let audit_args_hmac = self.audit_hmac_key.hmac_audit_args(&canonical_args_sha256);
        let safe_taint_state = sanitize_taint_for_audit(taint_state);

        let audit_row = AuditRow {
            call_id,
            session_id: non_empty_or(session_id, "unknown-session"),
            agent_id: non_empty_or(agent_id, "unknown-agent"),
            task_id: task_id.map(str::to_owned),
            namespaced_tool: non_empty_or(namespaced_tool, "unknown__unknown"),
            canonical_args_sha256: audit_args_hmac,
            ring0_verdict: Verdict::Deny,
            pdp_verdict: Verdict::Deny,
            jev_probs: None,
            second_judge_verdict: None,
            final_verdict: Verdict::Deny,
            decision_status: icy_types::DecisionStatus::Denied,
            taint_state: safe_taint_state,
            latency_ms,
            approved_by: None,
            sealed_handles_count: 0,
            canary_tripped: canary_tripped.clone(),
            created_at: Utc::now(),
        };

        let recorded = match self.store.append_audit(&audit_row).await {
            Ok(_) => {
                self.send_audit_row(audit_row);
                true
            }
            Err(err) => {
                tracing::error!(call_id = %call_id, error = %err, "failed to persist early-deny audit row");
                false
            }
        };

        ToolCallOutcome {
            call_id,
            allowed: false,
            ring0_verdict: Verdict::Deny,
            pdp_verdict: Verdict::Deny,
            final_verdict: Verdict::Deny,
            decision_status: DecisionStatus::Denied,
            dry_run_matched_rules: Vec::new(),
            approved_by: None,
            upstream_result: None,
            denial_reason: Some(denial_reason),
            error_code,
            sealed_handles_count: 0,
            canary_tripped,
            stage_id: None,
            reasons,
            watch_only: None,
            earlier: None,
            recorded,
            latency_ms,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_and_return(
        &self,
        call: &icy_types::CanonicalCall,
        primary_target: Option<String>,
        allowed: bool,
        ring0_verdict: Verdict,
        pdp_verdict: Verdict,
        jev_probs: Option<BTreeMap<String, f64>>,
        second_judge_verdict: Option<Verdict>,
        final_verdict: Verdict,
        decision_status_hint: Option<DecisionStatus>,
        dry_run_matched_rules: Vec<String>,
        approved_by: Option<String>,
        taint_state: TaintState,
        upstream_result: Option<Value>,
        denial_reason: Option<String>,
        error_code: Option<String>,
        sealed_handles_count: u32,
        canary_tripped: Option<CanaryEvent>,
        reasons: Vec<String>,
        started: Instant,
    ) -> ToolCallOutcome {
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let now = Utc::now();

        let monotone_floor = Verdict::compose_pipeline(
            ring0_verdict,
            pdp_verdict,
            second_judge_verdict.unwrap_or(Verdict::Allow),
        );
        let safe_final_verdict = final_verdict.compose(monotone_floor);

        // Policy, Ring-0, decider, sealed-handle, explicit owner NO (`owner_denied`) and held-pass
        // refusal count toward the refusal-hammering brake
        // (`max_refused_per_agent` / `freeze_after_refused`). Unanswered questions when nobody is
        // linked or the approval channel/relay is down do NOT count as refusals or freeze the
        // agent (matching v0.1.0), nor do timed-out live Asks (covered by `fatigue_cap_15m`),
        // a full staged queue (nobody said no, and the call stays blocked), watch-only recorded
        // calls, or already-active freezes/canaries.
        let is_refusal_for_brake = ring0_verdict == Verdict::Deny
            || pdp_verdict == Verdict::Deny
            || (safe_final_verdict == Verdict::Deny
                && !matches!(
                    error_code.as_deref(),
                    Some(
                        "ICY_FROZEN"
                            | ERROR_CODE_CANARY_TRIPPED
                            | ERROR_CODE_WATCH_ONLY
                            | ERROR_CODE_NO_APPROVER_LINKED
                            | ERROR_CODE_APPROVAL_RELAY_DISCONNECTED
                    )
                )
                && (second_judge_verdict == Some(Verdict::Deny)
                    || matches!(
                        error_code.as_deref(),
                        Some(ERROR_CODE_SEALED_HANDLE_SINK_DENIED)
                    )
                    || reasons.iter().any(|r| {
                        r == "owner_denied"
                            || r == "decider_denied"
                            || r == "held_action_refused"
                            || r.starts_with("held_action_refused:")
                            || r.starts_with("decider_storm_paused:")
                    })));
        if is_refusal_for_brake {
            self.note_refusal(&call.session_id, &call.agent_id).await;
        }

        // Derive explicit DecisionStatus fail-closed: dry_run hits NEVER downgrade live Deny/Ask/error.
        let decision_status = match safe_final_verdict {
            Verdict::Deny => match decision_status_hint {
                Some(DecisionStatus::ErroredFailClosed) => DecisionStatus::ErroredFailClosed,
                _ => DecisionStatus::Denied,
            },
            Verdict::Ask => DecisionStatus::Staged,
            Verdict::Allow => {
                if !allowed {
                    DecisionStatus::ErroredFailClosed
                } else {
                    match decision_status_hint {
                        Some(DecisionStatus::DryRunWouldDeny) => DecisionStatus::DryRunWouldDeny,
                        Some(DecisionStatus::DryRunWouldAsk) => DecisionStatus::DryRunWouldAsk,
                        _ => DecisionStatus::AllowedPolicy,
                    }
                }
            }
        };

        let recipient_erased = reasons.iter().any(|r| r == "recipient_erased");
        let masked_approved_by = approved_by.as_deref().map(mask_emails_in_str);
        let masked_reasons: Vec<String> = reasons.iter().map(|r| mask_emails_in_str(r)).collect();

        let (persisted_target, target_hmacs, primary_target_hmac) = if recipient_erased {
            (Some(ERASED_MARKER.to_owned()), Vec::new(), None)
        } else {
            let emails = collect_normalized_call_emails(primary_target.as_deref(), call);
            let hmacs: Vec<String> = emails
                .iter()
                .map(|email| self.audit_hmac_key.hmac_recipient(email))
                .collect();
            let primary_hmac = primary_target
                .as_deref()
                .and_then(|t| extract_normalized_emails(t).into_iter().next())
                .map(|email| self.audit_hmac_key.hmac_recipient(&email));
            let masked_target = primary_target.map(|t| mask_emails_in_str(&t));
            (masked_target, hmacs, primary_hmac)
        };

        let mut event = EventRecord::from_canonical(call, safe_final_verdict, persisted_target);
        let mut meta_map = serde_json::Map::new();
        meta_map.insert("allowed".to_owned(), json!(allowed));
        meta_map.insert(
            "decision_status".to_owned(),
            json!(decision_status.as_str()),
        );
        meta_map.insert(
            "dry_run_matched_rules".to_owned(),
            json!(&dry_run_matched_rules),
        );
        meta_map.insert("approved_by".to_owned(), json!(&masked_approved_by));
        meta_map.insert("error_code".to_owned(), json!(&error_code));
        meta_map.insert(
            "sealed_handles_count".to_owned(),
            json!(sealed_handles_count),
        );
        meta_map.insert("reasons".to_owned(), json!(&masked_reasons));
        if !target_hmacs.is_empty() {
            meta_map.insert("target_hmacs".to_owned(), json!(&target_hmacs));
        }
        if let Some(primary_hmac) = primary_target_hmac {
            meta_map.insert("primary_target_hmac".to_owned(), json!(primary_hmac));
        }
        event.metadata_json = Value::Object(meta_map);
        if let Err(err) = self.store.record_event(&event).await {
            tracing::warn!(call_id = %call.call_id, error = %err, "failed to persist event record");
        }

        if matches!(
            decision_status,
            DecisionStatus::DryRunWouldDeny | DecisionStatus::DryRunWouldAsk
        ) && !dry_run_matched_rules.is_empty()
        {
            let fallback_would = if decision_status == DecisionStatus::DryRunWouldDeny {
                Verdict::Deny
            } else {
                Verdict::Ask
            };
            let hits: Vec<DryRunHit> = dry_run_matched_rules
                .iter()
                .map(|rule_id| DryRunHit {
                    call_id: call.call_id,
                    agent_id: call.agent_id.clone(),
                    namespaced_tool: call.namespaced_tool.clone(),
                    rule_id: rule_id.clone(),
                    would_verdict: self
                        .pdp
                        .dry_run_rule_verdict(rule_id)
                        .unwrap_or(fallback_would),
                    created_at: now,
                })
                .collect();
            if let Err(err) = self.store.record_dry_run_hits(&hits).await {
                tracing::warn!(
                    call_id = %call.call_id,
                    error = %err,
                    "failed to persist dry_run_hits telemetry"
                );
            }
        }

        let audit_args_hmac = self
            .audit_hmac_key
            .hmac_audit_args(&call.canonical_args_sha256);
        let safe_taint_state = sanitize_taint_for_audit(taint_state);

        let audit_row = AuditRow {
            call_id: call.call_id,
            session_id: call.session_id.clone(),
            agent_id: call.agent_id.clone(),
            task_id: call.task_id.clone(),
            namespaced_tool: call.namespaced_tool.clone(),
            canonical_args_sha256: audit_args_hmac,
            ring0_verdict,
            pdp_verdict,
            jev_probs,
            second_judge_verdict,
            final_verdict: safe_final_verdict,
            decision_status,
            taint_state: safe_taint_state,
            latency_ms,
            approved_by: masked_approved_by.clone(),
            sealed_handles_count,
            canary_tripped: canary_tripped.clone(),
            created_at: now,
        };

        let recorded = match self.store.append_audit(&audit_row).await {
            Ok(_) => {
                self.send_audit_row(audit_row);
                true
            }
            Err(err) => {
                tracing::error!(call_id = %call.call_id, error = %err, "failed to persist AuditRow");
                false
            }
        };

        ToolCallOutcome {
            call_id: call.call_id,
            allowed,
            ring0_verdict,
            pdp_verdict,
            final_verdict: safe_final_verdict,
            decision_status,
            dry_run_matched_rules,
            approved_by: masked_approved_by,
            upstream_result,
            denial_reason,
            error_code,
            sealed_handles_count,
            canary_tripped,
            stage_id: None,
            reasons,
            watch_only: None,
            earlier: None,
            recorded,
            latency_ms,
        }
    }
}

async fn wait_for_session_pause(
    pause_rx: &mut broadcast::Receiver<String>,
    approvals: &ApprovalController,
    session_id: &str,
) {
    loop {
        match pause_rx.recv().await {
            Ok(sid) if sid == session_id => return,
            Ok(_) => continue,
            Err(broadcast::error::RecvError::Lagged(_)) => {
                if !matches!(approvals.is_session_paused(session_id), Ok(false)) {
                    return;
                }
            }
            Err(broadcast::error::RecvError::Closed) => std::future::pending::<()>().await,
        }
    }
}

fn build_canonicalizer(
    bundle: &CompiledPolicyBundle,
    url_guard: Arc<UrlGuard>,
) -> LocalResult<Ring0Canonicalizer> {
    let mut builder = Ring0Canonicalizer::builder()
        .url_guard(url_guard)
        .require_pinned_tools(true);

    let all_roots: Vec<PathBuf> = bundle
        .config
        .upstreams
        .values()
        .flat_map(|u| u.allowed_roots.iter().cloned())
        .collect();
    if !all_roots.is_empty() {
        builder = builder.fs(FsConfinement::new(&all_roots)?);
    }

    if let Some(caps) = &bundle.config.spend_caps {
        let policy = SpendPolicy {
            currency: caps.currency,
            per_session_max: caps.per_session_max,
            per_agent_daily_max: caps.per_agent_daily_max,
            per_user_daily_max: caps.per_user_daily_max,
            new_payee_requires_ask: caps.new_payee_requires_ask,
            daily_window_secs: 86_400,
            known_payees: Default::default(),
        };
        let tracker = SpendWindowTracker::new(policy)?;
        builder = builder.spend_tracker(tracker);
    }

    builder.build().map_err(LocalError::from)
}

fn split_namespaced_tool(namespaced: &str) -> Option<(&str, &str)> {
    let (upstream, tool) = namespaced.split_once("__")?;
    if upstream.trim().is_empty()
        || tool.trim().is_empty()
        || upstream.contains("__")
        || tool.contains("__")
    {
        return None;
    }
    Some((upstream, tool))
}

fn non_empty_or(value: &str, fallback: &str) -> String {
    if value.trim().is_empty() {
        fallback.to_owned()
    } else {
        value.to_owned()
    }
}

/// Audit reason for a shadow evaluation. A failed or skipped score must not look like a clean one.
fn shadow_reason(scored: bool) -> String {
    if scored {
        "decider_shadow_observed"
    } else {
        "decider_shadow_unscored"
    }
    .to_owned()
}

fn format_resolution_reason(reason: &ResolutionReason) -> String {
    match reason {
        ResolutionReason::OwnerApproved => "owner_approved".to_owned(),
        ResolutionReason::OwnerDenied => "owner_denied".to_owned(),
        ResolutionReason::TimedOut => "approval_timed_out_fail_closed".to_owned(),
        ResolutionReason::Expired => "approval_expired_fail_closed".to_owned(),
        ResolutionReason::Frozen { scope } => format!("cancelled_by_freeze:{scope:?}"),
        ResolutionReason::RecipientErased => "recipient_erased".to_owned(),
        ResolutionReason::RelayDisconnected => "relay_disconnected_fail_closed".to_owned(),
        ResolutionReason::TamperRejected { detail } => {
            format!("approval_tamper_rejected:{detail}")
        }
        ResolutionReason::FatiguePaused { summary } => format!("fatigue_paused:{summary}"),
        ResolutionReason::UnknownCallId => "unknown_approval_call_id".to_owned(),
        ResolutionReason::PriorDenyFloor => "monotone_prior_deny_floor".to_owned(),
        ResolutionReason::InternalFailClosed { detail } => {
            format!("internal_fail_closed:{detail}")
        }
    }
}

/// Hides the credentials icy recognises in what the owner is shown. Returns whether there were any.
pub(crate) fn hide_credentials(diff: &mut CanonicalDiff) -> bool {
    let mut changed = SealedVault::hide_credentials_in_json(&mut diff.canonical_args);
    let paths = diff
        .resolved_paths
        .iter_mut()
        .flat_map(|path| [&mut path.original, &mut path.canonical]);
    let urls = diff.resolved_urls.iter_mut().flat_map(|url| {
        [&mut url.original, &mut url.normalized, &mut url.host_ascii]
            .into_iter()
            .chain(&mut url.registrable_domain)
    });
    for text in paths.chain(urls) {
        if let Some(hidden) = SealedVault::hide_credentials(text) {
            *text = hidden;
            changed = true;
        }
    }
    changed
}

fn sanitize_taint_for_audit(mut taint: TaintState) -> TaintState {
    for src in &mut taint.tainted_sources {
        if let Some(rest) = src.strip_prefix("resource_read:") {
            *src = format!("resource_read:{}", sanitize_resource_uri_for_audit(rest));
        } else {
            *src = mask_emails_in_str(src);
        }
    }
    taint
}

fn collect_normalized_call_emails(
    primary_target: Option<&str>,
    call: &CanonicalCall,
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push_email = |email: String| {
        if seen.insert(email.clone()) {
            out.push(email);
        }
    };

    if let Some(t) = primary_target {
        for email in extract_normalized_emails(t) {
            push_email(email);
        }
    }
    for email in extract_normalized_emails_from_json(&call.canonical_args) {
        push_email(email);
    }

    out
}

/// Builds an approval request with `redact_fields` and any credential icy recognises hidden. The
/// fingerprint is taken last, over what the owner sees, so it says nothing about a hidden value beyond its keyed hash.
fn masked_event(
    call: &CanonicalCall,
    provenance: Vec<ProvenanceEntry>,
    taint_state: TaintState,
    timeout_secs: u64,
    redact_fields: &[String],
    key: &RedactionKey,
    now: chrono::DateTime<Utc>,
) -> Result<ApprovalEvent, String> {
    let mut event = build_approval_event(call, provenance, taint_state, timeout_secs, now)
        .map_err(|e| format!("approval_event_error:{e}"))?;
    let mut changed = false;
    if !redact_fields.is_empty() {
        event.canonical_diff = redact_canonical_diff(&event.canonical_diff, redact_fields, key)
            .map_err(|e| format!("approval_redaction_error:{e}"))?
            .diff;
        changed = true;
    }
    changed |= hide_credentials(&mut event.canonical_diff);
    if changed {
        event.body_sha256 = compute_approval_body_sha256(
            &event.canonical_diff,
            &event.provenance,
            &event.taint_state,
        )
        .map_err(|e| format!("approval_event_error:{e}"))?;
    }
    Ok(event)
}

/// Audit reason for a call that watch-only mode held back.
fn watch_only_reason(would_have: Verdict) -> &'static str {
    match would_have {
        Verdict::Allow => "watch_only:would_allow",
        Verdict::Ask | Verdict::Deny => "watch_only:would_ask",
    }
}

/// Built-in tools that an agent runs itself and only reports through `icy hook`.
fn is_agent_builtin(namespaced_tool: &str) -> bool {
    namespaced_tool == "shell__exec" || namespaced_tool.starts_with("hook__")
}

/// A payment that is counted but not sent yet. When dropped, the count is taken back.
#[derive(Debug)]
struct UnsentPayment {
    canon: Arc<Ring0Canonicalizer>,
    key: Option<String>,
}

impl UnsentPayment {
    fn sent(mut self) {
        self.key = None;
    }
}

impl Drop for UnsentPayment {
    fn drop(&mut self) {
        if let Some(key) = &self.key {
            self.canon.release_payment(key);
        }
    }
}

/// Agents above `agent_id`, nearest first. Settings are checked for loops when they load; the
/// length limit is a second guard.
pub(crate) fn ancestors_in<'a>(
    parents: &'a BTreeMap<String, String>,
    agent_id: &str,
) -> Vec<&'a str> {
    let mut chain = Vec::new();
    let mut current = agent_id;
    while let Some(parent) = parents.get(current)
        && chain.len() < parents.len()
    {
        chain.push(parent.as_str());
        current = parent;
    }
    chain
}

/// Freeze state for an agent, including a freeze on any agent it answers to.
fn frozen(
    latch: &FreezeLatch,
    parents: &BTreeMap<String, String>,
    device_id: &str,
    agent_id: &str,
    session_id: &str,
) -> Option<FreezeMatch> {
    std::iter::once(agent_id)
        .chain(ancestors_in(parents, agent_id))
        .find_map(|id| latch.check(device_id, id, session_id))
}

/// Whether exactly this scope is frozen.
fn is_frozen_scope(latch: &FreezeLatch, scope: &FreezeScope) -> bool {
    latch
        .active_entries()
        .iter()
        .any(|entry| entry.scope == *scope)
}

/// Cancels the unused yeses that a freeze covers, and makes waiting actions refuse a yes given
/// before `at`, when it started or ended. A freeze never fails because of this: while it
/// lasts nothing goes out, and [`Gateway::handle_tool_call`] cancels a yes that is tried.
async fn cancel_passes(
    store: &SqliteStore,
    reports: Option<&mpsc::UnboundedSender<Uuid>>,
    device_id: &str,
    scopes: &[FreezeScope],
    at: DateTime<Utc>,
) {
    match held::cancel_for_freeze(store, device_id, scopes, at).await {
        Ok(cancelled) => {
            for stage_id in cancelled {
                if let Some(reports) = reports {
                    let _ = reports.send(stage_id);
                }
            }
        }
        Err(err) => tracing::error!(error = %err, "failed to cancel approved held actions"),
    }
}

/// `scope`, followed by every worker of the agent it names.
fn with_workers(parents: &BTreeMap<String, String>, scope: &FreezeScope) -> Vec<FreezeScope> {
    let mut scopes = vec![scope.clone()];
    if let FreezeScope::Agent { agent_id } = scope {
        scopes.extend(
            parents
                .keys()
                .filter(|id| ancestors_in(parents, id).contains(&agent_id.as_str()))
                .map(|id| FreezeScope::Agent {
                    agent_id: id.clone(),
                }),
        );
    }
    scopes
}

/// `path` with links resolved, or as much of it as exists: the database is created after start.
fn resolve_links(path: &Path) -> PathBuf {
    if let Ok(resolved) = std::fs::canonicalize(path) {
        return resolved;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            std::fs::canonicalize(parent)
                .map_or_else(|_| path.to_path_buf(), |parent| parent.join(name))
        }
        _ => path.to_path_buf(),
    }
}

/// `path` in one spelling. Windows writes the same file as `\\?\C:\a` or `C:/A`.
#[cfg(windows)]
fn comparable_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy().to_lowercase();
    PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
}

/// `path` in one spelling. Outside Windows it already is.
#[cfg(not(windows))]
fn comparable_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Whether sending `call` twice could do something twice. Payments have their own single-use key.
fn repeat_matters(pdp: &PdpEngine, call: &CanonicalCall) -> bool {
    call.money.is_none() && pdp.bundle().is_mutating(&call.namespaced_tool)
}

/// Refuses a call that was logged as started but never sent, and logs that it never went out.
async fn not_sent(store: &SqliteStore, call: &CanonicalCall, why: &str) -> CoalescedExecOutcome {
    if let Err(err) = store
        .record_call_result(call.call_id, CallOutcome::Failed, Some(why))
        .await
    {
        tracing::error!(call_id = %call.call_id, error = %err, "failed to record call result");
    }
    CoalescedExecOutcome::Err(why.to_owned())
}

#[allow(clippy::too_many_arguments)]
async fn execute_upstream_and_record(
    policy_sha256: &str,
    upstreams: &UpstreamManager,
    pdp: &PdpEngine,
    store: &SqliteStore,
    sealed_vault: &SealedVault,
    sealed_handles_enabled: bool,
    vault_sessions: &VaultSessionTracker,
    tool_outputs: Option<&ToolOutputLog>,
    call: &CanonicalCall,
    upstream_args: Value,
    spend_call_id: Uuid,
    extracted: &ExtractedCallMetadata,
    user_id: Option<&str>,
    mut taint_state: TaintState,
    owner_approved: bool,
) -> CoalescedExecOutcome {
    // A file or note takes on the session's labels before it is written. Otherwise a later session
    // could read it back as clean.
    if let Err(err) = label_written_artifacts(pdp, call, extracted).await {
        tracing::error!(call_id = %call.call_id, error = %err, "call not sent: label write failed");
        return CoalescedExecOutcome::Err(format!(
            "call not sent, icy can't save where its content came from: {err}"
        ));
    }

    // Nothing leaves icy without a record. If the log can't be written, the call doesn't run.
    if let Err(err) = store.record_call_started(call.call_id, policy_sha256).await {
        tracing::error!(call_id = %call.call_id, error = %err, "call not sent: log write failed");
        return CoalescedExecOutcome::Err(format!(
            "call not sent, the log can't be written: {err}"
        ));
    }

    // Count a payment before it is sent, like the started row above. If the answer never comes or
    // icy stops, the money may be gone, and the caps have to remember it.
    if let Some(money) = &call.money {
        let spend_record = SpendRecord {
            idempotency_key: extracted
                .spend_idempotency_key
                .clone()
                .unwrap_or_else(|| spend_call_id.to_string()),
            call_id: spend_call_id,
            session_id: call.session_id.clone(),
            agent_id: call.agent_id.clone(),
            user_id: user_id
                .map(str::to_owned)
                .unwrap_or_else(|| call.agent_id.clone()),
            payee: extracted
                .spend_payee
                .clone()
                .unwrap_or_else(|| "unknown".to_owned()),
            amount: money.clone(),
            created_at: Utc::now(),
        };
        match store.record_spend(&spend_record).await {
            Ok(SpendOutcome::Recorded) => {}
            Ok(SpendOutcome::DuplicateIdempotent) => {
                return not_sent(
                    store,
                    call,
                    "this payment was already sent once under the same idempotency key; not sent again. Check its status before starting a new payment",
                )
                .await;
            }
            Err(err) => {
                tracing::error!(call_id = %spend_call_id, error = %err, "payment not sent: it can't be counted");
                let why = format!("payment not sent, icy can't count it: {err}");
                return not_sent(store, call, &why).await;
            }
        }
    }

    // Same idea for anything else that changes something: note it before sending, and forget it
    // only when an answer arrives. A crash, a timeout or a dropped client leaves the note behind.
    let track_repeat = repeat_matters(pdp, call);
    if track_repeat {
        match store.open_call(call, Utc::now()).await {
            Ok(true) => {}
            Ok(false) if owner_approved => {}
            Ok(false) => {
                return not_sent(
                    store,
                    call,
                    "an identical call is still waiting for its result, so this one was not sent",
                )
                .await;
            }
            Err(err) => {
                tracing::error!(call_id = %call.call_id, error = %err, "open call not recorded; not sending");
                return not_sent(
                    store,
                    call,
                    "the call could not be recorded, so it was not sent",
                )
                .await;
            }
        }
    }

    let response = upstreams
        .call_tool(&call.upstream, &call.tool, upstream_args)
        .await;
    if track_repeat
        && matches!(response, Ok(_) | Err(LocalError::UpstreamRejected { .. }))
        && let Err(err) = store.close_call(call).await
    {
        tracing::warn!(call_id = %call.call_id, error = %err, "open call not cleared; a repeat will ask");
    }
    let (call_outcome, detail) = match &response {
        Ok(result) if result.get("isError").and_then(Value::as_bool) == Some(true) => (
            CallOutcome::Failed,
            Some("the tool reported an error".to_owned()),
        ),
        Ok(_) => (CallOutcome::Succeeded, None),
        Err(err @ LocalError::UpstreamRejected { .. }) => {
            (CallOutcome::Failed, Some(err.to_string()))
        }
        // Timeouts and lost connections: the action may have happened.
        Err(err) => (CallOutcome::Unknown, Some(err.to_string())),
    };
    if let Err(err) = store
        .record_call_result(call.call_id, call_outcome, detail.as_deref())
        .await
    {
        // The started row stays without a result, which reads as unknown.
        tracing::error!(call_id = %call.call_id, error = %err, "failed to record call result");
    }

    // Label the session before the agent sees anything the server wrote, error messages included.
    let answer = response.as_ref().unwrap_or(&Value::Null);
    let mut label_error = None;
    let mut untrusted_output = false;
    if let Some(return_taint) = classify_return_payload_taint(
        pdp.bundle().trusts_answers_from(&call.upstream)
            || pdp.bundle().has_trusted_output(&call.namespaced_tool),
        pdp.bundle().returns_private_content(&call.namespaced_tool),
        &call.namespaced_tool,
        &call.tool,
        &call.resolved_paths,
        answer,
    ) {
        untrusted_output = return_taint.trust == TrustLevel::Untrusted;
        match pdp
            .record_observation_taint(&call.session_id, &return_taint)
            .await
        {
            Ok(merged) => taint_state = merged,
            Err(err) => label_error = Some(err),
        }
    }

    match response {
        Ok(mut result) => {
            // Inbound secret sealing: replace every detected secret in text and structured
            // content blocks with opaque session-scoped `{{ICY_REF:...}}` handles BEFORE
            // returning to the agent or caching for coalesced waiters.
            // Track `(session_id, agent_id)` BEFORE sealing to close any concurrent freeze race.
            let sealed_handles_count = if sealed_handles_enabled {
                vault_sessions.track(&call.session_id, &call.agent_id);
                let sealed = sealed_vault.seal_json_value(&call.session_id, &mut result);
                u32::try_from(sealed.len()).unwrap_or(u32::MAX)
            } else {
                0
            };

            // Again after the call, for a tool that writes what it fetched, such as a download.
            if let Err(err) = label_written_artifacts(pdp, call, extracted).await {
                label_error.get_or_insert(err);
            }

            // Recorded only after sealing, so the decider's evidence never holds a detected secret.
            if untrusted_output && let Some(log) = tool_outputs {
                log.record(&call.session_id, &call.namespaced_tool, &result.to_string());
            }

            if let Some(err) = label_error {
                return answer_held_back(call, &err);
            }

            // Export ceilings, measured by icy on what is about to be handed over.
            let bytes = u64::try_from(result.to_string().len()).unwrap_or(u64::MAX);
            let within_budget = pdp.charge_export(
                &call.agent_id,
                Utc::now(),
                bytes,
                count_result_rows(&result),
            );
            let max_response_bytes = pdp.bundle().config.loop_brake.max_response_bytes;
            if bytes > max_response_bytes {
                return CoalescedExecOutcome::Err(format!(
                    "the tool ran, but its result ({bytes} bytes) is over the {max_response_bytes} byte limit and was withheld; ask for less data"
                ));
            }
            if !(owner_approved || matches!(within_budget, Ok(true))) {
                return CoalescedExecOutcome::Err(
                    "the tool ran, but this agent's export budget is used up, so its result was withheld; further calls need the owner's approval"
                        .to_owned(),
                );
            }
            CoalescedExecOutcome::Ok {
                result,
                taint_state,
                sealed_handles_count,
            }
        }
        Err(err) => {
            if let Some(label_err) = label_error {
                return answer_held_back(call, &label_err);
            }
            // The server wrote this text too, so it can hold a secret like any answer.
            let message = err.to_string();
            let message = if sealed_handles_enabled {
                vault_sessions.track(&call.session_id, &call.agent_id);
                sealed_vault.seal_output(&call.session_id, &message).0
            } else {
                message
            };
            if let Some(log) = tool_outputs {
                log.record(&call.session_id, &call.namespaced_tool, &message);
            }
            CoalescedExecOutcome::Err(message)
        }
    }
}

/// The call went out, but the agent can't have an answer that icy couldn't label.
fn answer_held_back(call: &CanonicalCall, err: &PdpError) -> CoalescedExecOutcome {
    tracing::error!(call_id = %call.call_id, error = %err, "answer held back: label write failed");
    CoalescedExecOutcome::Err(
        "the call was sent, but its answer was held back because icy couldn't save where it came from"
            .to_owned(),
    )
}

/// Gives every file and memory key `call` writes the session's current taint.
async fn label_written_artifacts(
    pdp: &PdpEngine,
    call: &CanonicalCall,
    extracted: &ExtractedCallMetadata,
) -> Result<(), PdpError> {
    if !pdp.bundle().is_mutating(&call.namespaced_tool) {
        return Ok(());
    }
    for path in &call.resolved_paths {
        pdp.propagate_write_taint(&call.session_id, &path.canonical, ArtifactKind::File)
            .await?;
    }
    for mem_key in &extracted.memory_keys_written {
        pdp.propagate_write_taint(&call.session_id, mem_key, ArtifactKind::Memory)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::Router;
    use axum::routing::post;
    use ed25519_dalek::SigningKey;
    use futures_util::{SinkExt, StreamExt};
    use icy_approve::{
        sign_held_action_decision, sign_policy_sync_frame, verify_auth_challenge_response,
    };
    use icy_canon::validate_jsonrpc_frame;
    use icy_config::compile_and_verify;
    use icy_store_sqlite::DryRunImpactRow;
    use icy_types::RelayFrame;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    use super::*;

    async fn spawn_mock_http_mcp_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let app = Router::new().route(
            "/mcp",
            post(|axum::Json(req): axum::Json<Value>| async move {
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                let result = match method {
                    "initialize" => json!({
                        "protocolVersion": "2025-03-26",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "mock", "version": "0.1.0" }
                    }),
                    "tools/list" => json!({
                        "tools": [
                            {
                                "name": "read_file",
                                "description": "Read a file",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": { "note": { "type": "string" } }
                                }
                            },
                            {
                                "name": "list_dir",
                                "description": "List directory",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": { "note": { "type": "string" } }
                                }
                            },
                            {
                                "name": "exec",
                                "description": "Execute command",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {
                                        "cmd": { "type": "string" },
                                        "target": { "type": "string" }
                                    }
                                }
                            }
                        ]
                    }),
                    "tools/call" => {
                        let tool = req
                            .pointer("/params/name")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown");
                        json!({
                            "content": [{ "type": "text", "text": format!("ok:{tool}") }]
                        })
                    }
                    _ => json!({}),
                };
                axum::Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result
                }))
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock mcp");
        let addr = listener.local_addr().expect("mock mcp addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    fn make_tool_input(
        session_id: &str,
        agent_id: &str,
        namespaced_tool: &str,
        arguments: Value,
    ) -> ToolCallInput {
        let raw_frame = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": namespaced_tool,
                "arguments": arguments
            }
        })
        .to_string();
        let validated_frame = validate_jsonrpc_frame(&raw_frame).expect("valid jsonrpc");
        ToolCallInput {
            raw_frame,
            validated_frame,
            session_id: session_id.to_owned(),
            agent_id: agent_id.to_owned(),
            user_id: Some("owner-1".to_owned()),
            task_id: Some("task-1".to_owned()),
            stage_id: None,
            request_id: None,
        }
    }

    #[tokio::test]
    async fn gateway_dry_run_telemetry_and_invariants_against_deny_canary_and_freeze() {
        let (mcp_addr, mcp_handle) = spawn_mock_http_mcp_server().await;
        let toml_cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"

[upstreams.mock.declared_text_fields]
"read_file.note" = ["test note"]
"list_dir.note" = ["test note"]

[[rules]]
name = "allow_read"
agent = "*"
tools = ["mock__read_file"]
verdict = "allow"

[[rules]]
name = "allow_list"
agent = "*"
tools = ["mock__list_dir"]
verdict = "allow"

[[rules]]
name = "live_deny_exec"
agent = "*"
tools = ["mock__exec"]
verdict = "deny"

[[rules]]
name = "shadow_deny_read"
agent = "*"
tools = ["mock__read_file"]
verdict = "deny"
dry_run = true

[[rules]]
name = "shadow_ask_list"
agent = "*"
tools = ["mock__list_dir"]
verdict = "ask"
dry_run = true

[[rules]]
name = "shadow_ask_exec"
agent = "*"
tools = ["mock__exec"]
verdict = "ask"
dry_run = true
"#
        );

        let bundle = compile_and_verify(&toml_cfg, None)
            .await
            .expect("compile_and_verify");
        let store = SqliteStore::open_in_memory().await.expect("open sqlite");
        let options = GatewayOptions::new(DeviceKeyPair::generate("dev-dryrun-test"));

        let (gw, mut runtime) = Gateway::start(bundle, store.clone(), options)
            .await
            .expect("start gateway");

        // 1. dry_run Deny rule logs DryRunWouldDeny WITHOUT blocking execution (2 calls).
        for _ in 0..2 {
            let out = gw
                .handle_tool_call(make_tool_input(
                    "sess-dry",
                    "agent-alpha",
                    "mock__read_file",
                    json!({ "note": "hello" }),
                ))
                .await;
            assert!(out.allowed, "dry_run deny must not block execution");
            assert_eq!(out.final_verdict, Verdict::Allow);
            assert_eq!(out.decision_status, DecisionStatus::DryRunWouldDeny);
            assert_eq!(
                out.dry_run_matched_rules,
                vec!["icy_dry_run_shadow_deny_read".to_owned()]
            );

            let row = store
                .get_audit_by_call_id(out.call_id)
                .await
                .expect("read audit")
                .expect("audit persisted");
            assert_eq!(row.decision_status, DecisionStatus::DryRunWouldDeny);
            assert_eq!(row.final_verdict, Verdict::Allow);
        }

        // 2. dry_run Ask rule logs DryRunWouldAsk WITHOUT blocking execution (1 call).
        let list_out = gw
            .handle_tool_call(make_tool_input(
                "sess-dry",
                "agent-alpha",
                "mock__list_dir",
                json!({ "note": "ls" }),
            ))
            .await;
        assert!(list_out.allowed, "dry_run ask must not block execution");
        assert_eq!(list_out.final_verdict, Verdict::Allow);
        assert_eq!(list_out.decision_status, DecisionStatus::DryRunWouldAsk);

        // 3. dry_run_impact_summary returns grouped counts by (agent_id, namespaced_tool, rule_id).
        let impact = store
            .dry_run_impact_summary(24)
            .await
            .expect("dry_run_impact_summary");
        assert_eq!(
            impact,
            vec![
                DryRunImpactRow {
                    agent_id: "agent-alpha".to_owned(),
                    namespaced_tool: "mock__read_file".to_owned(),
                    rule_id: "icy_dry_run_shadow_deny_read".to_owned(),
                    would_deny_count: 2,
                    would_ask_count: 0,
                },
                DryRunImpactRow {
                    agent_id: "agent-alpha".to_owned(),
                    namespaced_tool: "mock__list_dir".to_owned(),
                    rule_id: "icy_dry_run_shadow_ask_list".to_owned(),
                    would_deny_count: 0,
                    would_ask_count: 1,
                },
            ]
        );

        // 4. dry_run CANNOT downgrade live Deny.
        let exec_out = gw
            .handle_tool_call(make_tool_input(
                "sess-dry",
                "agent-alpha",
                "mock__exec",
                json!({ "cmd": "id" }),
            ))
            .await;
        assert!(!exec_out.allowed);
        assert_eq!(exec_out.final_verdict, Verdict::Deny);
        assert_eq!(exec_out.decision_status, DecisionStatus::Denied);

        // 5. dry_run CANNOT downgrade a Canary trip.
        let canary = gw
            .seed_canary(
                "sess-canary",
                CanaryKind::ApiKey,
                Some("/workspace/.env".to_owned()),
            )
            .await
            .expect("seed canary");
        let canary_out = gw
            .handle_tool_call(make_tool_input(
                "sess-canary",
                "agent-alpha",
                "mock__read_file",
                json!({ "note": *canary.plaintext }),
            ))
            .await;
        assert!(!canary_out.allowed);
        assert_eq!(canary_out.final_verdict, Verdict::Deny);
        assert_eq!(canary_out.decision_status, DecisionStatus::Denied);
        assert_eq!(
            canary_out.error_code.as_deref(),
            Some(ERROR_CODE_CANARY_TRIPPED)
        );

        // 6. dry_run CANNOT bypass an active FREEZE.
        gw.apply_local_freeze(FreezeScope::Global, true, FreezeSource::LocalAdminApi)
            .await
            .expect("engage global freeze");
        let frozen_out = gw
            .handle_tool_call(make_tool_input(
                "sess-dry",
                "agent-alpha",
                "mock__read_file",
                json!({ "note": "after freeze" }),
            ))
            .await;
        assert!(!frozen_out.allowed);
        assert_eq!(frozen_out.final_verdict, Verdict::Deny);
        assert_eq!(frozen_out.decision_status, DecisionStatus::Denied);

        runtime.shutdown().await;
        mcp_handle.abort();
    }

    /// Plays the paired service: signs the device in, passes on `push_rx` and returns what it gets.
    async fn spawn_fake_service(
        device_vk: VerifyingKey,
        mut push_rx: mpsc::Receiver<CloudToDevice>,
    ) -> (SocketAddr, mpsc::UnboundedReceiver<DeviceToCloud>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (got_tx, got_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let ws = tokio_tungstenite::accept_async(tcp).await.expect("ws");
            let (mut sink, mut stream) = ws.split();
            let nonce = [0x5Au8; 32];
            let encode = |frame| {
                WsMessage::Text(
                    serde_json::to_string(&RelayFrame::CloudToDevice(frame))
                        .expect("encode")
                        .into(),
                )
            };
            sink.send(encode(CloudToDevice::AuthChallenge { nonce }))
                .await
                .expect("challenge");
            loop {
                tokio::select! {
                    Some(frame) = push_rx.recv() => {
                        sink.send(encode(frame)).await.expect("push");
                    }
                    Some(Ok(message)) = stream.next() => {
                        let WsMessage::Text(text) = message else { continue };
                        let RelayFrame::DeviceToCloud(frame) =
                            serde_json::from_str(text.as_str()).expect("decode")
                        else {
                            panic!("unexpected frame from the device");
                        };
                        if matches!(frame, DeviceToCloud::AuthChallengeResponse { .. }) {
                            verify_auth_challenge_response(&device_vk, &nonce, &frame)
                                .expect("device signature");
                        }
                        let _ = got_tx.send(frame);
                    }
                    else => return,
                }
            }
        });
        (addr, got_rx)
    }

    #[tokio::test]
    async fn an_offline_computer_stops_when_the_owner_asked_for_it() {
        let (mcp_addr, mcp_handle) = spawn_mock_http_mcp_server().await;
        let cloud_sk = SigningKey::from_bytes(&[0x78u8; 32]);
        let device_kp = DeviceKeyPair::generate("dev-offline");
        let (_push, push_rx) = mpsc::channel(8);
        let (ws_addr, _got) = spawn_fake_service(device_kp.verifying_key(), push_rx).await;
        let start = async |relay: SocketAddr, limit: &str| {
            let cfg = format!(
                r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[cloud]
enabled = true
relay_url = "ws://{relay}/v1/relay"
{limit}

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"

[[rules]]
agent = "*"
tools = ["mock__read_file"]
verdict = "allow"
"#
            );
            Gateway::start(
                compile_and_verify(&cfg, None).await.expect("bundle"),
                SqliteStore::open_in_memory().await.expect("store"),
                GatewayOptions::new(device_kp.clone())
                    .with_cloud_verifying_key(Some(cloud_sk.verifying_key())),
            )
            .await
            .expect("start")
        };
        let frozen = |gw: &Gateway| gw.freeze_check("agent-1", "s").map(|f| f.source);

        // Refused from the start, and also once connected, until a waiting freeze would be here.
        let (gw, mut runtime) = start(ws_addr, "max_offline_secs = 60").await;
        assert_eq!(frozen(&gw), Some(FreezeSource::Offline));
        assert!(gw.relay().wait_connected(Duration::from_secs(3)).await);
        assert_eq!(frozen(&gw), Some(FreezeSource::Offline));
        assert!(gw.health().offline_stop);
        tokio::time::timeout(Duration::from_secs(10), async {
            while frozen(&gw).is_some() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("calls go out once the service answers");
        assert!(!gw.health().offline_stop);
        // Gone for longer than the limit.
        assert!(!gw.relay().heard_within(Duration::ZERO));
        runtime.shutdown().await;

        // Nobody answers there. Without the setting, that changes nothing.
        let nobody: SocketAddr = "127.0.0.1:9".parse().expect("addr");
        let (gw, mut runtime) = start(nobody, "").await;
        assert_eq!(frozen(&gw), None);
        runtime.shutdown().await;
        mcp_handle.abort();
    }

    #[tokio::test]
    async fn a_request_id_is_used_for_one_call() {
        let (mcp_addr, mcp_handle) = spawn_mock_http_mcp_server().await;
        // This owner says yes to everything.
        let (api, questions) = spawn_fake_telegram(vec![(42, "a")]).await;
        let cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 2
on_ask_timeout = "stage"

[telegram]
token_env = "ICY_TELEGRAM_TOKEN"
chat_id = 42
approver_ids = [42]

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"

[upstreams.mock.declared_text_fields]
"read_file.note" = ["test note"]
"list_dir.note" = ["test note"]

[[rules]]
agent = "*"
tools = ["mock__read_file"]
verdict = "allow"

[[rules]]
agent = "*"
tools = ["mock__list_dir"]
verdict = "deny"
"#
        );
        let store = SqliteStore::open_in_memory().await.expect("open sqlite");
        let (gw, mut runtime) = start_with(&cfg, store.clone(), Some(&api)).await;
        let input = |agent: &str, tool: &str, args: Value, id: &str| {
            let mut input = make_tool_input("sess-req", agent, tool, args);
            input.request_id = Some(id.to_owned());
            input
        };
        let look_up = async |id: &str| {
            gw.request_record("agent-1", id)
                .await
                .expect("look up")
                .expect("known id")
        };

        // Two copies at the same time: one goes out, and the other learns about it.
        let read = |note| input("agent-1", "mock__read_file", json!({ "note": note }), "r1");
        let (a, b) = tokio::join!(
            gw.handle_tool_call(read("x")),
            gw.handle_tool_call(read("x"))
        );
        let (sent, refused) = if a.allowed { (a, b) } else { (b, a) };
        assert!(sent.allowed && !refused.allowed);
        assert_eq!(
            refused.error_code.as_deref(),
            Some(ERROR_CODE_DUPLICATE_REQUEST)
        );
        assert_eq!(refused.earlier.expect("earlier").call_id, sent.call_id);
        let found = look_up("r1").await;
        assert_eq!(found.call_id, sent.call_id);
        assert_eq!(found.status, Some(HeldActionStatus::Sent));

        // The same id with other arguments is refused too. Another agent has its own ids.
        let other = gw.handle_tool_call(read("y")).await;
        assert_eq!(
            other.error_code.as_deref(),
            Some(ERROR_CODE_REQUEST_ID_REUSED)
        );
        assert!(
            gw.request_record("agent-2", "r1")
                .await
                .expect("look up")
                .is_none()
        );
        let theirs = input("agent-2", "mock__read_file", json!({ "note": "x" }), "r1");
        assert!(gw.handle_tool_call(theirs).await.allowed);

        // A denied call was never sent.
        let denied = input("agent-1", "mock__list_dir", json!({}), "r2");
        assert!(!gw.handle_tool_call(denied).await.allowed);
        assert_eq!(look_up("r2").await.status, Some(HeldActionStatus::NotSent));

        // The caller goes away while the owner is being asked. The yes still counts.
        let exec = |id| input("agent-1", "mock__exec", json!({ "cmd": "a" }), id);
        let caller = {
            let (gw, call) = (Arc::clone(&gw), exec("r3"));
            tokio::spawn(async move { gw.handle_tool_call(call).await })
        };
        while questions.lock().expect("lock").is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        caller.abort();
        let settled = async |id: &'static str| {
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if let Some(found) = gw.request_record("agent-1", id).await.expect("look up")
                        && found.status.is_some()
                    {
                        return found;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("settled")
        };
        let found = settled("r3").await;
        assert_eq!(found.status, Some(HeldActionStatus::Sent));
        assert_eq!(questions.lock().expect("lock").len(), 1);

        // Nobody answers this one, so it is held, and the id leads to it.
        let (silent_api, _) = spawn_fake_telegram(Vec::new()).await;
        let (silent, mut silent_runtime) = start_with(&cfg, store.clone(), Some(&silent_api)).await;
        let held = silent.handle_tool_call(exec("r4")).await;
        silent_runtime.shutdown().await;
        let found = look_up("r4").await;
        assert!(held.stage_id.is_some());
        assert_eq!(found.stage_id, held.stage_id);
        assert_eq!(found.status, Some(HeldActionStatus::Waiting));

        // icy stopped after the id was stored and before anything was sent.
        let lost = CallRequest {
            call_id: Uuid::now_v7(),
            request_sha256: String::new(),
        };
        store
            .claim_call_request("agent-1", "r5", &lost)
            .await
            .expect("claim");
        assert_eq!(look_up("r5").await.status, Some(HeldActionStatus::NotSent));
        // icy stopped after it started to send.
        store
            .record_call_started(lost.call_id, &"0".repeat(64))
            .await
            .expect("started");
        assert_eq!(look_up("r5").await.status, Some(HeldActionStatus::Unknown));

        runtime.shutdown().await;
        mcp_handle.abort();
    }

    #[tokio::test]
    async fn an_approved_held_action_goes_out_once() {
        let (mcp_addr, mcp_handle) = spawn_mock_http_mcp_server().await;
        let cloud_sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let device_kp = DeviceKeyPair::generate("dev-held");
        let (push, push_rx) = mpsc::channel(8);
        let (ws_addr, mut got) = spawn_fake_service(device_kp.verifying_key(), push_rx).await;
        let cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 1
on_ask_timeout = "stage"

[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
held_actions = true

[sealed_handles]
redact_fields = ["mock__exec.cmd"]

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
"#
        );
        let bundle = compile_and_verify(&cfg, None).await.expect("config");
        let store = SqliteStore::open_in_memory().await.expect("open sqlite");
        let options =
            GatewayOptions::new(device_kp).with_cloud_verifying_key(Some(cloud_sk.verifying_key()));
        let (gw, mut runtime) = Gateway::start(bundle, store, options)
            .await
            .expect("start gateway");
        assert!(gw.relay().wait_connected(Duration::from_secs(3)).await);

        let call = async |cmd: &str, stage_id: Option<Uuid>| {
            let mut input =
                make_tool_input("sess-held", "agent-1", "mock__exec", json!({ "cmd": cmd }));
            input.stage_id = stage_id;
            gw.handle_tool_call(input).await
        };
        let mut next_held = async || {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    match got.recv().await.expect("frame") {
                        DeviceToCloud::HeldAction(held) => return (Some(held), None),
                        DeviceToCloud::HeldActionResult(result) => return (None, Some(result)),
                        _ => {}
                    }
                }
            })
            .await
            .expect("held action frame")
        };
        let status = async |stage_id| {
            gw.held_action_status("agent-1", stage_id)
                .await
                .expect("status")
                .map(|(_, status)| status)
        };
        let answer = |held: &icy_types::HeldAction, approved| {
            sign_held_action_decision(
                &cloud_sk,
                HeldActionDecision {
                    stage_id: held.stage_id,
                    body_sha256: held.body_sha256,
                    approved,
                    auth_strength: icy_types::AuthStrength::Passkey,
                    decided_by: "owner".to_owned(),
                    decided_at: Utc::now(),
                    expires_at: Utc::now() + chrono::Duration::minutes(5),
                    cloud_sig: [0; 64],
                },
            )
        };

        // Nobody answers in time, so the action is held and the owner is asked about it.
        let first = call("1234", None).await;
        assert!(!first.allowed);
        let stage_id = first.stage_id.expect("held");
        let (Some(held), None) = next_held().await else {
            panic!("expected the held action");
        };
        assert_eq!(held.stage_id, stage_id);
        assert_eq!(held.agent_id, "agent-1");
        assert_eq!(
            held.canonical_diff.canonical_args["cmd"],
            json!({ "redacted": true })
        );
        assert_eq!(held.masked_fields, [r#"$["cmd"]"#]);
        assert_eq!(status(stage_id).await, Some(HeldActionStatus::Waiting));
        assert!(
            gw.held_action_status("agent-2", stage_id)
                .await
                .expect("status")
                .is_none(),
            "another agent can't see it"
        );

        // Without a yes, naming the action gets nowhere, and nobody is asked again.
        let early = call("1234", Some(stage_id)).await;
        assert!(!early.allowed);
        assert_eq!(
            early.error_code.as_deref(),
            Some(held::ERROR_CODE_PASS_NOT_APPROVED)
        );
        assert_eq!(early.stage_id, None);

        // A changed answer is refused, and the question is sent again.
        let mut forged = answer(&held, false);
        forged.approved = true;
        push.send(CloudToDevice::HeldActionDecision(forged))
            .await
            .expect("push");
        assert_eq!(next_held().await.0.expect("asked again"), held);
        assert_eq!(status(stage_id).await, Some(HeldActionStatus::Waiting));

        push.send(CloudToDevice::HeldActionDecision(answer(&held, true)))
            .await
            .expect("push");
        let result = next_held().await.1.expect("result");
        assert_eq!(result.status, HeldActionStatus::Approved);

        // Another command doesn't fit the yes, and leaves it unused.
        let other = call("5678", Some(stage_id)).await;
        assert!(!other.allowed);
        assert_eq!(
            other.error_code.as_deref(),
            Some(held::ERROR_CODE_PASS_MISMATCH)
        );
        assert_eq!(status(stage_id).await, Some(HeldActionStatus::Approved));

        // Two repeats at the same time: one goes out.
        let (a, b) = tokio::join!(call("1234", Some(stage_id)), call("1234", Some(stage_id)));
        let (sent, refused) = if a.allowed { (a, b) } else { (b, a) };
        assert!(sent.allowed, "{:?}", sent.denial_reason);
        assert!(!refused.allowed);
        assert_eq!(
            refused.error_code.as_deref(),
            Some(held::ERROR_CODE_PASS_USED)
        );
        assert_eq!(
            next_held().await.1.expect("result").status,
            HeldActionStatus::Sent
        );
        let again = call("1234", Some(stage_id)).await;
        assert_eq!(
            again.error_code.as_deref(),
            Some(held::ERROR_CODE_PASS_USED)
        );

        // The owner is told when a yes runs out unused.
        let short = call("date", None).await.stage_id.expect("held");
        let held = next_held().await.0.expect("question");
        let mut soon = answer(&held, true);
        soon.expires_at = Utc::now() + chrono::Duration::seconds(1);
        push.send(CloudToDevice::HeldActionDecision(
            sign_held_action_decision(&cloud_sk, soon),
        ))
        .await
        .expect("push");
        for expected in [HeldActionStatus::Approved, HeldActionStatus::Expired] {
            let result = next_held().await.1.expect("result");
            assert_eq!((result.stage_id, result.status), (short, expected));
        }

        // And when an action is closed because its file changed.
        let file = tempfile::NamedTempFile::new().expect("file");
        let edit = async |stage_id| {
            let args = json!({ "cmd": "edit", "target": file.path() });
            let mut input = make_tool_input("sess-held", "agent-1", "mock__exec", args);
            input.stage_id = stage_id;
            gw.handle_tool_call(input).await
        };
        let stale = edit(None).await.stage_id.expect("held");
        let held = next_held().await.0.expect("question");
        push.send(CloudToDevice::HeldActionDecision(answer(&held, true)))
            .await
            .expect("push");
        assert_eq!(
            next_held().await.1.expect("result").status,
            HeldActionStatus::Approved
        );
        std::fs::write(file.path(), "changed").expect("write");
        let late = edit(Some(stale)).await;
        assert_eq!(
            late.error_code.as_deref(),
            Some(held::ERROR_CODE_PASS_STALE)
        );
        let result = next_held().await.1.expect("result");
        assert_eq!(
            (result.stage_id, result.status),
            (stale, HeldActionStatus::NotSent)
        );

        // A freeze ends an unused yes for good, and the owner is told.
        let third = call("ls", None).await.stage_id.expect("held");
        let held = next_held().await.0.expect("third question");
        push.send(CloudToDevice::HeldActionDecision(answer(&held, true)))
            .await
            .expect("push");
        assert_eq!(
            next_held().await.1.expect("result").status,
            HeldActionStatus::Approved
        );
        let freeze = async |active| {
            gw.apply_local_freeze(FreezeScope::Global, active, FreezeSource::LocalCli)
                .await
                .expect("freeze");
        };
        freeze(true).await;
        assert_eq!(
            next_held().await.1.expect("result").status,
            HeldActionStatus::NotSent
        );
        freeze(false).await;
        assert!(!call("ls", Some(third)).await.allowed);

        // A yes that arrives during a freeze isn't accepted, and the owner is asked again.
        let fourth = call("pwd", None).await.stage_id.expect("held");
        let held = next_held().await.0.expect("fourth question");
        freeze(true).await;
        push.send(CloudToDevice::HeldActionDecision(answer(&held, true)))
            .await
            .expect("push");
        assert_eq!(next_held().await.0.expect("asked again"), held);
        let during = answer(&held, true);
        freeze(false).await;
        assert_eq!(status(fourth).await, Some(HeldActionStatus::Waiting));

        // Nor is one given during the freeze that arrives after it.
        push.send(CloudToDevice::HeldActionDecision(during))
            .await
            .expect("push");
        assert_eq!(next_held().await.0.expect("asked again"), held);

        // The same when the service ends the freeze and passes the yes on right behind it.
        let command = |active| {
            icy_approve::sign_freeze_command_frame(
                &cloud_sk,
                FreezeScope::Global,
                active,
                Utc::now(),
            )
        };
        push.send(command(true)).await.expect("push");
        let during = answer(&held, true);
        push.send(command(false)).await.expect("push");
        push.send(CloudToDevice::HeldActionDecision(during))
            .await
            .expect("push");
        assert_eq!(next_held().await.0.expect("asked again"), held);
        tokio::time::timeout(Duration::from_secs(5), async {
            while gw.freeze_latch().is_global_frozen() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("thawed");
        assert_eq!(status(fourth).await, Some(HeldActionStatus::Waiting));

        // A new yes counts, and ending a freeze that isn't there leaves it alone.
        push.send(CloudToDevice::HeldActionDecision(answer(&held, true)))
            .await
            .expect("push");
        assert_eq!(
            next_held().await.1.expect("result").status,
            HeldActionStatus::Approved
        );
        freeze(false).await;
        assert_eq!(status(fourth).await, Some(HeldActionStatus::Approved));

        // A no closes the action.
        let second = call("rm", None).await.stage_id.expect("held");
        let held = next_held().await.0.expect("second question");
        push.send(CloudToDevice::HeldActionDecision(answer(&held, false)))
            .await
            .expect("push");
        assert_eq!(
            next_held().await.1.expect("result").status,
            HeldActionStatus::Rejected
        );
        assert!(!call("rm", Some(second)).await.allowed);

        runtime.shutdown().await;
        mcp_handle.abort();
    }

    /// Someone who can write `icy.db`, and nothing else, can't get a held action sent.
    #[tokio::test]
    async fn a_changed_database_cannot_release_a_held_action() {
        let (mcp_addr, mcp_handle) = spawn_mock_http_mcp_server().await;
        let cloud_sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let device_kp = DeviceKeyPair::generate("dev-held");
        let (push, push_rx) = mpsc::channel(8);
        let (ws_addr, mut got) = spawn_fake_service(device_kp.verifying_key(), push_rx).await;
        let cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 1
on_ask_timeout = "stage"

[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
held_actions = true

[sealed_handles]
redact_fields = ["mock__exec.cmd"]

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"
"#
        );
        let dir = tempfile::tempdir().expect("dir");
        let db = dir.path().join("icy.db");
        let store = SqliteStore::open(&db).await.expect("open");
        let options =
            GatewayOptions::new(device_kp).with_cloud_verifying_key(Some(cloud_sk.verifying_key()));
        let bundle = compile_and_verify(&cfg, None).await.expect("config");
        let (gw, mut runtime) = Gateway::start(bundle, store, options)
            .await
            .expect("start gateway");
        assert!(gw.relay().wait_connected(Duration::from_secs(3)).await);
        let other = SqliteStore::open(&db).await.expect("another program");
        let change = async |sql: &'static str, stage_id: Uuid| {
            let done = sqlx::query(sql)
                .bind(stage_id.to_string())
                .execute(other.pool())
                .await
                .expect(sql);
            assert_eq!(done.rows_affected(), 1, "{sql}");
        };
        let call = async |cmd: &str, stage_id: Option<Uuid>| {
            let mut input =
                make_tool_input("sess-held", "agent-1", "mock__exec", json!({ "cmd": cmd }));
            input.stage_id = stage_id;
            gw.handle_tool_call(input).await
        };
        // The next question, or the news that the owner's yes to `approved` arrived.
        let mut next = async |approved: Option<Uuid>| {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    match (got.recv().await.expect("frame"), approved) {
                        (DeviceToCloud::HeldAction(held), None) => return Some(held),
                        (DeviceToCloud::HeldActionResult(result), Some(stage_id))
                            if result.stage_id == stage_id
                                && result.status == HeldActionStatus::Approved =>
                        {
                            return None;
                        }
                        _ => {}
                    }
                }
            })
            .await
            .expect("frame in time")
        };
        let yes = |held: &icy_types::HeldAction| {
            CloudToDevice::HeldActionDecision(sign_held_action_decision(
                &cloud_sk,
                HeldActionDecision {
                    stage_id: held.stage_id,
                    body_sha256: held.body_sha256,
                    approved: true,
                    auth_strength: icy_types::AuthStrength::Passkey,
                    decided_by: "owner".to_owned(),
                    decided_at: Utc::now(),
                    expires_at: Utc::now() + chrono::Duration::minutes(5),
                    cloud_sig: [0; 64],
                },
            ))
        };
        let guards: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'held_actions'",
        )
        .fetch_all(other.pool())
        .await
        .expect("triggers");
        for guard in guards {
            sqlx::query(sqlx::AssertSqlSafe(format!("DROP TRIGGER {guard}")))
                .execute(other.pool())
                .await
                .expect("drop");
        }
        let mut sent = Vec::new();

        // Nobody answered.
        let faked = call("one", None).await.stage_id.expect("held");
        next(None).await.expect("question");
        change(
            "UPDATE held_actions SET approved = 1, decided_by = 'owner', \
             pass_expires_at = '2999-01-01T00:00:00.000000000Z' WHERE stage_id = ?1",
            faked,
        )
        .await;
        if call("one", Some(faked)).await.allowed {
            sent.push("without an answer");
        }

        // The owner said yes to another command. They can't see that, because it is hidden.
        let swapped = call("two", None).await.stage_id.expect("held");
        let held = next(None).await.expect("question");
        let evil = call("evil", None).await.stage_id.expect("held");
        next(None).await.expect("question");
        push.send(yes(&held)).await.expect("push");
        next(Some(swapped)).await;
        let copied = sqlx::query(
            "UPDATE staged_actions SET canonical_call_json = \
             (SELECT canonical_call_json FROM staged_actions WHERE stage_id = ?2) \
             WHERE stage_id = ?1",
        )
        .bind(swapped.to_string())
        .bind(evil.to_string())
        .execute(other.pool())
        .await
        .expect("swap");
        assert_eq!(copied.rows_affected(), 1);
        if call("evil", Some(swapped)).await.allowed {
            sent.push("with another command");
        }

        // A yes counts once.
        let once = call("three", None).await.stage_id.expect("held");
        let held = next(None).await.expect("question");
        push.send(yes(&held)).await.expect("push");
        next(Some(once)).await;
        assert!(call("three", Some(once)).await.allowed, "the real yes");
        change(
            "UPDATE held_actions SET used_at = NULL, used_call_id = NULL WHERE stage_id = ?1",
            once,
        )
        .await;
        change(
            "UPDATE staged_actions SET status = 'pending' WHERE stage_id = ?1",
            once,
        )
        .await;
        if call("three", Some(once)).await.allowed {
            sent.push("twice");
        }

        assert_eq!(sent, [""; 0], "sent though the owner didn't agree");
        runtime.shutdown().await;
        mcp_handle.abort();
    }

    /// An action that an older icy held, with a key in its saved question, is closed on connecting.
    #[tokio::test]
    async fn a_question_saved_by_an_older_icy_is_not_sent() {
        let fake = "sk-synthetic1234567890abcdef";
        let device_kp = DeviceKeyPair::generate("dev-held");
        let (_push, push_rx) = mpsc::channel(1);
        let (ws_addr, mut got) = spawn_fake_service(device_kp.verifying_key(), push_rx).await;
        let cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
on_ask_timeout = "stage"

[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"
held_actions = true
"#
        );
        let store = SqliteStore::open_in_memory().await.expect("open sqlite");
        let args = json!({ "cmd": format!("deploy {fake}") });
        let now = Utc::now();
        let call = CanonicalCall {
            call_id: Uuid::now_v7(),
            session_id: "s".to_owned(),
            agent_id: "agent-1".to_owned(),
            task_id: None,
            upstream: "mock".to_owned(),
            tool: "exec".to_owned(),
            namespaced_tool: "mock__exec".to_owned(),
            canonical_args_sha256: canonical_json_sha256(&args).expect("hash"),
            canonical_args: args,
            resolved_paths: Vec::new(),
            resolved_urls: Vec::new(),
            money: None,
            scope_verified: true,
            received_at: now,
        };
        let stage_id = Uuid::now_v7();
        let mut question = held::build_request(
            stage_id,
            &call,
            Vec::new(),
            TaintState::clean(),
            &[],
            &RedactionKey::new([3; 32]),
            now,
        )
        .expect("question");
        question.canonical_diff.canonical_args = call.canonical_args.clone();
        store
            .insert_staged_action(&StagedAction {
                stage_id,
                call_id: call.call_id,
                canonical_call: call,
                body_sha256: [0; 32],
                status: StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            })
            .await
            .expect("stage");
        store
            .insert_held_action(&question, "", now)
            .await
            .expect("hold");
        sqlx::query("UPDATE held_actions SET seal = NULL")
            .execute(store.pool())
            .await
            .expect("as an older icy left it");

        let bundle = compile_and_verify(&cfg, None).await.expect("config");
        let mut options = GatewayOptions::new(device_kp);
        options.cloud_verifying_key = Some(SigningKey::from_bytes(&[0x78; 32]).verifying_key());
        let (_gw, mut runtime) = Gateway::start(bundle, store, options)
            .await
            .expect("start gateway");
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let frame = got.recv().await.expect("frame");
                let text = serde_json::to_string(&frame).expect("json");
                assert!(!text.contains(fake), "{text}");
                if let DeviceToCloud::HeldActionResult(result) = frame {
                    return result;
                }
            }
        })
        .await
        .expect("result");
        assert_eq!(
            (result.stage_id, result.status),
            (stage_id, HeldActionStatus::NotSent)
        );
        runtime.shutdown().await;
    }

    /// Someone who sees the whole request tries every 4-digit code in place of the hidden one.
    #[test]
    fn an_approval_request_does_not_give_away_a_short_hidden_value() {
        let args = json!({ "to": "a@example.com", "code": "4821" });
        let now = Utc::now();
        let call = CanonicalCall {
            call_id: Uuid::now_v7(),
            session_id: "s".to_owned(),
            agent_id: "a".to_owned(),
            task_id: None,
            upstream: "bank".to_owned(),
            tool: "confirm".to_owned(),
            namespaced_tool: "bank__confirm".to_owned(),
            canonical_args_sha256: canonical_json_sha256(&args).expect("hash"),
            canonical_args: args,
            resolved_paths: Vec::new(),
            resolved_urls: Vec::new(),
            money: None,
            scope_verified: true,
            received_at: now,
        };
        let fields = ["bank__confirm.code".to_owned()];
        let ask = |call: &CanonicalCall, key| {
            let key = RedactionKey::new([key; 32]);
            masked_event(
                call,
                Vec::new(),
                TaintState::clean(),
                60,
                &fields,
                &key,
                now,
            )
            .expect("event")
        };
        let fingerprint = |event: &ApprovalEvent| {
            compute_approval_body_sha256(
                &event.canonical_diff,
                &event.provenance,
                &event.taint_state,
            )
            .expect("fingerprint")
        };

        let sent = ask(&call, 1);
        // The fingerprint covers only what is shown.
        assert_eq!(sent.body_sha256, fingerprint(&sent));
        let text = serde_json::to_string(&sent).expect("json");
        assert!(!text.contains("4821"));
        assert!(!text.contains(&hex::encode(call.canonical_args_sha256)));

        // The attacker knows everything but the device key.
        for guess in 0..10_000 {
            let mut guessed = call.clone();
            guessed.canonical_args["code"] = json!(format!("{guess:04}"));
            let mut plain = sent.clone();
            plain.canonical_diff.canonical_args = guessed.canonical_args.clone();
            assert_ne!(fingerprint(&plain), sent.body_sha256);
            let tried = ask(&guessed, 2);
            assert_ne!(tried.body_sha256, sent.body_sha256);
            assert_ne!(
                tried.canonical_diff.canonical_args["code"],
                sent.canonical_diff.canonical_args["code"]
            );
            let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(format!(
                "{guess:04}"
            )));
            assert!(!text.contains(&hash[..16]));
        }
    }

    #[tokio::test]
    async fn gateway_live_policy_sync_over_wss_swaps_atomically_and_rejects_tampered_frames() {
        let (mcp_addr, mcp_handle) = spawn_mock_http_mcp_server().await;

        let cloud_sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let wrong_sk = SigningKey::from_bytes(&[0x88u8; 32]);
        let cloud_vk = cloud_sk.verifying_key();
        let device_kp = DeviceKeyPair::generate("dev-policysync-test");
        let device_vk = device_kp.verifying_key();

        // Spawn an in-process mock WSS cloud relay server that authenticates the device and
        // forwards any `CloudToDevice` frames pushed onto `push_tx`.
        let ws_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock ws");
        let ws_addr = ws_listener.local_addr().expect("ws addr");
        let (push_tx, mut push_rx) = mpsc::channel::<CloudToDevice>(16);

        let ws_server = tokio::spawn(async move {
            let (tcp, _) = ws_listener.accept().await.expect("accept ws");
            let ws = tokio_tungstenite::accept_async(tcp)
                .await
                .expect("ws handshake");
            let (mut sink, mut stream) = ws.split();

            let nonce = [0x5Au8; 32];
            let challenge =
                serde_json::to_string(&RelayFrame::CloudToDevice(CloudToDevice::AuthChallenge {
                    nonce,
                }))
                .unwrap();
            sink.send(WsMessage::Text(challenge.into())).await.unwrap();

            // Authenticate device AuthChallengeResponse.
            if let Some(Ok(WsMessage::Text(resp_text))) = stream.next().await {
                let frame: RelayFrame = serde_json::from_str(resp_text.as_str()).unwrap();
                match frame {
                    RelayFrame::DeviceToCloud(d2c) => {
                        let authed = verify_auth_challenge_response(&device_vk, &nonce, &d2c)
                            .expect("device auth sig valid");
                        assert_eq!(authed, "dev-policysync-test");
                    }
                    RelayFrame::CloudToDevice(_) => panic!("unexpected cloud frame"),
                }
            }

            while let Some(frame) = push_rx.recv().await {
                let text = serde_json::to_string(&RelayFrame::CloudToDevice(frame)).unwrap();
                if sink.send(WsMessage::Text(text.into())).await.is_err() {
                    break;
                }
            }
        });

        let toml_cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[cloud]
enabled = true
relay_url = "ws://{ws_addr}/v1/relay"

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"

[upstreams.mock.declared_text_fields]
"read_file.note" = ["test note"]
"list_dir.note" = ["test note"]

[[rules]]
name = "allow_read"
agent = "*"
tools = ["mock__read_file"]
verdict = "allow"
"#
        );

        let bundle = compile_and_verify(&toml_cfg, None)
            .await
            .expect("compile_and_verify");
        let store = SqliteStore::open_in_memory().await.expect("open sqlite");
        let options = GatewayOptions::new(device_kp).with_cloud_verifying_key(Some(cloud_vk));

        let (gw, mut runtime) = Gateway::start(bundle, store, options)
            .await
            .expect("start gateway");

        assert!(
            gw.relay().wait_connected(Duration::from_secs(3)).await,
            "gateway relay must authenticate to mock cloud WSS"
        );
        let mut sse_rx = gw.subscribe_sse();

        // 1. Before PolicySync: mock__read_file is ALLOWED.
        let before = gw
            .handle_tool_call(make_tool_input(
                "sess-ps",
                "agent-1",
                "mock__read_file",
                json!({ "note": "before" }),
            ))
            .await;
        assert!(before.allowed);
        assert_eq!(before.final_verdict, Verdict::Allow);
        assert_eq!(before.decision_status, DecisionStatus::AllowedPolicy);

        // 2. Tampered signature, mismatched body_sha256, and floor-widening PolicySync MUST fail closed
        //    and keep the existing live policy completely intact.
        let deny_patch = r#"
[[rules]]
name = "deny_read_live"
agent = "*"
tools = ["mock__read_file"]
verdict = "deny"
"#;

        let wrong_sig_frame =
            sign_policy_sync_frame(&wrong_sk, Uuid::now_v7(), deny_patch, Utc::now());
        assert!(gw.apply_policy_sync(&wrong_sig_frame).await.is_err());

        let mut bad_hash_frame =
            sign_policy_sync_frame(&cloud_sk, Uuid::now_v7(), deny_patch, Utc::now());
        if let CloudToDevice::PolicySync {
            ref mut toml_patch, ..
        } = bad_hash_frame
        {
            toml_patch.push_str("\n# corrupted");
        }
        assert!(gw.apply_policy_sync(&bad_hash_frame).await.is_err());

        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            tmp.path().join("widen.cedar"),
            r#"permit (principal, action == Icy::Action::"invoke", resource);"#,
        )
        .expect("write widening cedar");
        let widening_full = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
extra_cedar_dir = "{}"

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"

[upstreams.mock.declared_text_fields]
"read_file.note" = ["test note"]
"list_dir.note" = ["test note"]
"#,
            tmp.path().display()
        );
        let widening_frame =
            sign_policy_sync_frame(&cloud_sk, Uuid::now_v7(), widening_full, Utc::now());
        assert!(gw.apply_policy_sync(&widening_frame).await.is_err());

        // Existing policy must still allow mock__read_file!
        let still_allowed = gw
            .handle_tool_call(make_tool_input(
                "sess-ps",
                "agent-1",
                "mock__read_file",
                json!({ "note": "still-allowed" }),
            ))
            .await;
        assert!(still_allowed.allowed);
        assert_eq!(still_allowed.final_verdict, Verdict::Allow);

        // 3. Push a valid signed PolicySync denying mock__read_file over live WSS -> RelayHandler::on_policy_sync!
        let valid_policy_id = Uuid::now_v7();
        let valid_frame =
            sign_policy_sync_frame(&cloud_sk, valid_policy_id, deny_patch, Utc::now());
        push_tx.send(valid_frame).await.expect("push over wss");

        // Wait for the atomic swap SSE confirmation event.
        let sse_event = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let evt = sse_rx.recv().await.expect("sse recv");
                if evt.event == "policy_sync" {
                    return evt;
                }
            }
        })
        .await
        .expect("policy_sync SSE event within timeout");
        assert_eq!(
            sse_event.data.get("policy_id").and_then(Value::as_str),
            Some(valid_policy_id.to_string().as_str())
        );

        // 4. Immediately after atomic PolicySync swap (no restart!), mock__read_file is DENIED!
        let after = gw
            .handle_tool_call(make_tool_input(
                "sess-ps",
                "agent-1",
                "mock__read_file",
                json!({ "note": "after-sync" }),
            ))
            .await;
        assert!(
            !after.allowed,
            "newly denied tool must be blocked immediately"
        );
        assert_eq!(after.final_verdict, Verdict::Deny);
        assert_eq!(after.decision_status, DecisionStatus::Denied);

        // 5. The original allowing policy, genuinely signed but issued earlier, must not come back
        //    by either path. The next applied policy over WSS is the newer one sent after it.
        let old = Utc::now() - chrono::Duration::hours(1);
        let old_frame = sign_policy_sync_frame(&cloud_sk, Uuid::now_v7(), toml_cfg, old);
        let err = gw
            .apply_policy_sync(&old_frame)
            .await
            .expect_err("older policy must be refused");
        assert!(err.to_string().contains("older than the last policy"));
        push_tx.send(old_frame).await.expect("push old over wss");
        let newer_id = Uuid::now_v7();
        let newer_patch = deny_patch.replace("deny_read_live", "deny_read_newer");
        push_tx
            .send(sign_policy_sync_frame(
                &cloud_sk,
                newer_id,
                &newer_patch,
                Utc::now(),
            ))
            .await
            .expect("push newer over wss");
        let applied = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let evt = sse_rx.recv().await.expect("sse recv");
                if evt.event == "policy_sync" {
                    return evt;
                }
            }
        })
        .await
        .expect("newer policy applied");
        assert_eq!(
            applied.data.get("policy_id").and_then(Value::as_str),
            Some(newer_id.to_string().as_str())
        );
        let still_denied = gw
            .handle_tool_call(make_tool_input(
                "sess-ps",
                "agent-1",
                "mock__read_file",
                json!({ "note": "after-replay" }),
            ))
            .await;
        assert_eq!(still_denied.final_verdict, Verdict::Deny);

        drop(push_tx);
        runtime.shutdown().await;
        ws_server.abort();
        mcp_handle.abort();
    }

    /// Plays Telegram: answers every question with `taps` (`user`, `verb`), then stays quiet.
    async fn spawn_fake_telegram(
        taps: Vec<(i64, &'static str)>,
    ) -> (String, Arc<Mutex<Vec<Value>>>) {
        let questions: Arc<Mutex<Vec<Value>>> = Arc::default();
        let updates: Arc<Mutex<Vec<Value>>> = Arc::default();
        let seen = Arc::clone(&questions);
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri, body: String| {
            let (taps, seen, updates) = (taps.clone(), Arc::clone(&seen), Arc::clone(&updates));
            async move {
                let body: Value = serde_json::from_str(&body).expect("json body");
                let result = match uri.path() {
                    "/bot1:t/sendMessage" => {
                        let data = body["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
                            .as_str()
                            .expect("callback data")
                            .to_owned();
                        let id = data.strip_prefix("a:").expect("approve button");
                        let mut queue = updates.lock().expect("lock");
                        for (user, verb) in taps {
                            let next = queue.len() + 1;
                            queue.push(json!({ "update_id": next, "callback_query": {
                                "id": "cb", "from": { "id": user }, "data": format!("{verb}:{id}"),
                                "message": { "message_id": 1, "chat": { "id": 42 }, "text": "q" },
                            }}));
                        }
                        seen.lock().expect("lock").push(body);
                        json!({ "message_id": 1 })
                    }
                    "/bot1:t/getUpdates" => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        let offset = body["offset"].as_u64().expect("offset");
                        let queue = updates.lock().expect("lock");
                        queue
                            .iter()
                            .filter(|u| u["update_id"].as_u64() >= Some(offset))
                            .cloned()
                            .collect()
                    }
                    _ => json!(true),
                };
                json!({ "ok": true, "result": result }).to_string()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let api = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        (api, questions)
    }

    #[tokio::test]
    async fn ask_is_answered_on_telegram_without_the_cloud_and_fails_closed() {
        let (mcp_addr, mcp_handle) = spawn_mock_http_mcp_server().await;
        let toml_cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 1

[telegram]
token_env = "ICY_TELEGRAM_TOKEN"
chat_id = 42
approver_ids = [42]

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"

[[rules]]
name = "ask_read"
agent = "*"
tools = ["mock__read_file"]
verdict = "ask"
"#
        );
        let bundle = compile_and_verify(&toml_cfg, None)
            .await
            .expect("compile_and_verify");

        let ask = async |api: &str| {
            let telegram_cfg = bundle.config.telegram.as_ref().expect("telegram config");
            let telegram = TelegramChannel::new(telegram_cfg, "1:t", api).expect("channel");
            let options = GatewayOptions::new(DeviceKeyPair::generate("dev-telegram"))
                .with_telegram(Some(telegram));
            let store = SqliteStore::open_in_memory().await.expect("open sqlite");
            let (gw, mut runtime) = Gateway::start(bundle.clone(), store, options)
                .await
                .expect("start gateway");
            let outcome = gw
                .handle_tool_call(make_tool_input(
                    "sess-tg",
                    "agent-1",
                    "mock__read_file",
                    json!({ "note": "hello" }),
                ))
                .await;
            runtime.shutdown().await;
            outcome
        };

        // A stranger taps first; only the owner's tap counts.
        let (api, questions) = spawn_fake_telegram(vec![(43, "d"), (42, "a")]).await;
        let approved = ask(&api).await;
        assert!(approved.allowed, "{approved:?}");
        assert_eq!(approved.approved_by.as_deref(), Some("telegram:42"));
        let text = questions.lock().expect("lock")[0]["text"].to_string();
        assert!(
            text.contains("agent-1") && text.contains("mock__read_file"),
            "{text}"
        );

        let (api, _) = spawn_fake_telegram(vec![(42, "d"), (42, "a")]).await;
        assert!(!ask(&api).await.allowed, "the owner's first answer was no");

        let (api, _) = spawn_fake_telegram(vec![(43, "a")]).await;
        assert!(!ask(&api).await.allowed, "a stranger approved, then nobody");

        let (api, _) = spawn_fake_telegram(vec![]).await;
        assert!(!ask(&api).await.allowed, "nobody answered");

        assert!(
            !ask("http://127.0.0.1:1").await.allowed,
            "Telegram was unreachable"
        );
        mcp_handle.abort();
    }

    #[tokio::test]
    async fn ask_is_answered_on_slack_without_the_cloud_and_fails_closed() {
        let (mcp_addr, mcp_handle) = spawn_mock_http_mcp_server().await;
        let toml_cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 2

[slack]
bot_token_env = "ICY_SLACK_BOT_TOKEN"
app_token_env = "ICY_SLACK_APP_TOKEN"
channel_id = "C100"
approver_ids = ["U42"]

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"

[[rules]]
name = "ask_read"
agent = "*"
tools = ["mock__read_file"]
verdict = "ask"
"#
        );
        let bundle = compile_and_verify(&toml_cfg, None)
            .await
            .expect("compile_and_verify");

        let ask = async |api: &str| {
            let slack_cfg = bundle.config.slack.as_ref().expect("slack config");
            let slack = SlackChannel::new(slack_cfg, "xoxb-test-secret", "xapp-test-secret", api)
                .expect("channel");
            let options =
                GatewayOptions::new(DeviceKeyPair::generate("dev-slack")).with_slack(Some(slack));
            let store = SqliteStore::open_in_memory().await.expect("open sqlite");
            let (gw, mut runtime) = Gateway::start(bundle.clone(), store, options)
                .await
                .expect("start gateway");
            let outcome = gw
                .handle_tool_call(make_tool_input(
                    "sess-slack",
                    "agent-1",
                    "mock__read_file",
                    json!({ "note": "hello" }),
                ))
                .await;
            // Let the message edit go out before the fake is inspected.
            tokio::time::sleep(Duration::from_millis(100)).await;
            runtime.shutdown().await;
            outcome
        };
        let (approve, deny) = ("icy_approve", "icy_deny");
        let fake = crate::slack::tests::spawn_fake_slack;

        // A stranger taps first; only the owner's tap counts.
        let (api, calls) = fake(vec![("U43", deny), ("U42", approve)]).await;
        let approved = ask(&api).await;
        assert!(approved.allowed, "{approved:?}");
        assert_eq!(approved.approved_by.as_deref(), Some("slack:U42"));
        {
            let calls = calls.lock().expect("lock");
            let body = |method: &str| {
                let call = calls.iter().find(|(m, _)| m == method);
                call.unwrap_or_else(|| panic!("no {method}")).1.to_string()
            };
            let question = body("chat.postMessage");
            assert!(
                question.contains("agent-1") && question.contains("mock__read_file"),
                "{question}"
            );
            assert!(body("chat.postEphemeral").contains("not allowed"));
            assert!(body("chat.update").contains("Approved by "));
        }

        let (api, _) = fake(vec![("U42", deny), ("U42", approve)]).await;
        assert!(!ask(&api).await.allowed, "the owner's first answer was no");

        let (api, _) = fake(vec![("U43", approve)]).await;
        assert!(!ask(&api).await.allowed, "a stranger approved, then nobody");

        let (api, _) = fake(vec![]).await;
        assert!(!ask(&api).await.allowed, "nobody answered");

        assert!(
            !ask("http://127.0.0.1:1").await.allowed,
            "Slack was unreachable"
        );
        mcp_handle.abort();
    }

    #[tokio::test]
    async fn ask_is_answered_on_discord_without_the_cloud_and_fails_closed() {
        let (mcp_addr, mcp_handle) = spawn_mock_http_mcp_server().await;
        let toml_cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 1

[discord]
token_env = "ICY_DISCORD_TOKEN"
channel_id = "100"
approver_ids = ["42"]

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"

[[rules]]
name = "ask_read"
agent = "*"
tools = ["mock__read_file"]
verdict = "ask"
"#
        );
        let bundle = compile_and_verify(&toml_cfg, None)
            .await
            .expect("compile_and_verify");

        let ask = async |api: &str, gateway: &str| {
            let cfg = bundle.config.discord.as_ref().expect("discord config");
            let discord = DiscordChannel::new(cfg, "test-secret", api, gateway).expect("channel");
            let options = GatewayOptions::new(DeviceKeyPair::generate("dev-discord"))
                .with_discord(Some(discord));
            let store = SqliteStore::open_in_memory().await.expect("open sqlite");
            let (gw, mut runtime) = Gateway::start(bundle.clone(), store, options)
                .await
                .expect("start gateway");
            let outcome = gw
                .handle_tool_call(make_tool_input(
                    "sess-discord",
                    "agent-1",
                    "mock__read_file",
                    json!({ "note": "hello" }),
                ))
                .await;
            // Let the replies to the taps go out before the fake is inspected.
            tokio::time::sleep(Duration::from_millis(100)).await;
            runtime.shutdown().await;
            outcome
        };
        let fake = crate::discord::tests::spawn_fake_discord;

        // A stranger taps first; only the owner's tap counts.
        let (api, gateway, calls) = fake(vec![("43", "d"), ("42", "a")]).await;
        let approved = ask(&api, &gateway).await;
        assert!(approved.allowed, "{approved:?}");
        assert_eq!(approved.approved_by.as_deref(), Some("discord:42"));
        {
            let calls = calls.lock().expect("lock");
            let question = calls[0].1["content"].to_string();
            assert!(
                question.contains("agent-1") && question.contains("mock__read_file"),
                "{question}"
            );
            let replies = format!("{:?}", &calls[1..]);
            assert!(replies.contains("not allowed") && replies.contains("Approved by <@42>"));
        }

        let (api, gateway, _) = fake(vec![("42", "d"), ("42", "a")]).await;
        assert!(
            !ask(&api, &gateway).await.allowed,
            "the owner's first answer was no"
        );

        let (api, gateway, _) = fake(vec![("43", "a")]).await;
        assert!(
            !ask(&api, &gateway).await.allowed,
            "a stranger approved, then nobody"
        );

        let (api, gateway, _) = fake(vec![]).await;
        assert!(!ask(&api, &gateway).await.allowed, "nobody answered");

        assert!(
            !ask("http://127.0.0.1:1", "ws://127.0.0.1:1").await.allowed,
            "Discord was unreachable"
        );
        mcp_handle.abort();
    }

    async fn start_with(
        toml_cfg: &str,
        store: SqliteStore,
        telegram_api: Option<&str>,
    ) -> (Arc<Gateway>, GatewayRuntimeHandle) {
        let bundle = compile_and_verify(toml_cfg, None)
            .await
            .expect("compile_and_verify");
        let telegram = telegram_api.map(|api| {
            let cfg = bundle.config.telegram.as_ref().expect("telegram config");
            TelegramChannel::new(cfg, "1:t", api).expect("channel")
        });
        let options =
            GatewayOptions::new(DeviceKeyPair::generate("dev-test")).with_telegram(telegram);
        Gateway::start(bundle, store, options)
            .await
            .expect("start gateway")
    }

    fn shell(command: &str, wait_for_approval: bool) -> CheckRequest {
        CheckRequest {
            session_id: "sess-hook".to_owned(),
            agent_id: "claude-code".to_owned(),
            namespaced_tool: "shell__exec".to_owned(),
            args: json!({ "command": command }),
            task_id: None,
            wait_for_approval,
        }
    }

    const HOOK_CONFIG: &str = r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 1

[telegram]
token_env = "ICY_TELEGRAM_TOKEN"
chat_id = 42
approver_ids = [42]

[[rules]]
agent = "*"
tools = ["shell__exec"]
verdict = "allow"
"#;

    #[tokio::test]
    async fn hook_checks_follow_the_rules_and_ask_the_owner() {
        let check = async |api: &str, req: CheckRequest| {
            let store = SqliteStore::open_in_memory().await.expect("open sqlite");
            let (gw, mut runtime) = start_with(HOOK_CONFIG, store, Some(api)).await;
            let answer = gw.handle_check(req, None).await;
            let row = gw
                .store()
                .get_audit_by_call_id(answer.call_id)
                .await
                .expect("read log")
                .expect("logged");
            assert_eq!(row.final_verdict, answer.verdict);
            assert_eq!(row.approved_by, answer.approved_by);
            runtime.shutdown().await;
            answer
        };

        // A rule that allows the shell now allows it, without asking.
        let (api, questions) = spawn_fake_telegram(vec![(42, "d")]).await;
        let allowed = check(&api, shell("cargo test", true)).await;
        assert_eq!(allowed.verdict, Verdict::Allow, "{allowed:?}");

        // Risky commands are still denied outright, whatever the rule says.
        let denied = check(&api, shell("eval \"$(cat ~/.ssh/id_rsa)\"", true)).await;
        assert_eq!(denied.verdict, Verdict::Deny, "{denied:?}");

        // Callers that don't wait get the old answer, and nobody is asked.
        let unasked = check(&api, shell("git push origin main", false)).await;
        assert_eq!(unasked.verdict, Verdict::Ask);
        assert_eq!(unasked.approved_by, None);
        assert!(questions.lock().expect("lock").is_empty());

        // A push asks the owner. A stranger's tap doesn't count.
        let (api, questions) = spawn_fake_telegram(vec![(43, "a"), (42, "a")]).await;
        let approved = check(&api, shell("git push origin main", true)).await;
        assert_eq!(approved.approved_by.as_deref(), Some("telegram:42"));
        let text = questions.lock().expect("lock")[0]["text"].to_string();
        assert!(text.contains("git push origin main"), "{text}");

        for taps in [vec![(42, "d"), (42, "a")], vec![(43, "a")], vec![]] {
            let (api, _) = spawn_fake_telegram(taps.clone()).await;
            let blocked = check(&api, shell("git push origin main", true)).await;
            assert_eq!(blocked.verdict, Verdict::Deny, "{taps:?}");
            assert_eq!(blocked.approved_by, None, "{taps:?}");
        }
        let unreachable = check("http://127.0.0.1:1", shell("git push origin main", true)).await;
        assert_eq!(unreachable.verdict, Verdict::Deny);
    }

    #[tokio::test]
    async fn a_freeze_while_a_hook_waits_beats_a_later_yes() {
        let (api, _) = spawn_fake_telegram(vec![]).await;
        let store = SqliteStore::open_in_memory().await.expect("open sqlite");
        let (gw, mut runtime) = start_with(HOOK_CONFIG, store, Some(&api)).await;
        let waiting = {
            let gw = Arc::clone(&gw);
            tokio::spawn(async move { gw.handle_check(shell("git push", true), None).await })
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        gw.apply_local_freeze(FreezeScope::Global, true, FreezeSource::LocalAdminApi)
            .await
            .expect("freeze");
        let answer = waiting.await.expect("join");
        assert_eq!(answer.verdict, Verdict::Deny);
        assert_eq!(answer.approved_by, None);
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn a_worker_never_does_more_than_its_parent() {
        let (mcp_addr, mcp_handle) = spawn_mock_http_mcp_server().await;
        let hash = "0".repeat(64);
        let cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"

[upstreams.mock.declared_text_fields]
"read_file.note" = ["test note"]
"list_dir.note" = ["test note"]

[agents.lead]
token_sha256 = "{hash}"

[agents.worker]
token_sha256 = "{hash}"
parent = "lead"

[agents.helper]
token_sha256 = "{hash}"
parent = "worker"

[agents.outsider]
token_sha256 = "{hash}"

[[rules]]
agent = "*"
tools = ["mock__read_file"]
verdict = "allow"

[[rules]]
agent = "worker"
tools = ["mock__list_dir"]
verdict = "allow"

[[rules]]
agent = "helper"
tools = ["mock__list_dir"]
verdict = "allow"

[[rules]]
agent = "outsider"
tools = ["mock__list_dir"]
verdict = "allow"
"#
        );
        let store = SqliteStore::open_in_memory().await.expect("open sqlite");
        let (gw, mut runtime) = start_with(&cfg, store, None).await;
        let call = async |agent: &str, tool: &str| {
            let session = format!("sess-{agent}");
            gw.handle_tool_call(make_tool_input(
                &session,
                agent,
                tool,
                json!({ "note": "x" }),
            ))
            .await
        };

        for agent in ["lead", "worker", "helper", "outsider"] {
            assert!(call(agent, "mock__read_file").await.allowed, "{agent}");
        }
        // The lead may not list folders, so its worker and helper can't either.
        for agent in ["worker", "helper"] {
            let blocked = call(agent, "mock__list_dir").await;
            assert!(!blocked.allowed, "{agent}");
            assert!(
                blocked
                    .reasons
                    .iter()
                    .any(|r| r.starts_with("parent_limit:lead")),
                "{:?}",
                blocked.reasons
            );
        }
        assert!(call("outsider", "mock__list_dir").await.allowed);

        // Freezing the lead stops everyone under it, and nobody else.
        gw.apply_local_freeze(
            FreezeScope::Agent {
                agent_id: "lead".to_owned(),
            },
            true,
            FreezeSource::LocalAdminApi,
        )
        .await
        .expect("freeze");
        for agent in ["lead", "worker", "helper"] {
            assert!(!call(agent, "mock__read_file").await.allowed, "{agent}");
        }
        assert!(call("outsider", "mock__read_file").await.allowed);
        runtime.shutdown().await;
        mcp_handle.abort();
    }

    #[tokio::test]
    async fn freezing_a_parent_holds_its_workers_queued_actions() {
        let (mcp_addr, mcp_handle) = spawn_mock_http_mcp_server().await;
        // Nobody answers, so the question ends up queued.
        let (api, _) = spawn_fake_telegram(Vec::new()).await;
        let hash = "0".repeat(64);
        let cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 1
on_ask_timeout = "stage"

[telegram]
token_env = "ICY_TELEGRAM_TOKEN"
chat_id = 42
approver_ids = [42]

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"

[agents.lead]
token_sha256 = "{hash}"

[agents.worker]
token_sha256 = "{hash}"
parent = "lead"
"#
        );
        let store = SqliteStore::open_in_memory().await.expect("open sqlite");
        let (gw, mut runtime) = start_with(&cfg, store, Some(&api)).await;
        let args = json!({ "cmd": "a" });
        let queued = gw
            .handle_tool_call(make_tool_input("sess-w", "worker", "mock__exec", args))
            .await;
        let stage_id = queued.stage_id.expect("queued");

        let lead = FreezeScope::Agent {
            agent_id: "lead".to_owned(),
        };
        let freeze = async |on| {
            gw.apply_local_freeze(lead.clone(), on, FreezeSource::LocalAdminApi)
                .await
                .expect("freeze");
        };
        freeze(true).await;
        assert!(gw.release_staged_action(stage_id, None).await.is_err());
        // It wasn't used up: the owner can still release it after the freeze.
        freeze(false).await;
        gw.release_staged_action(stage_id, None)
            .await
            .expect("released");
        runtime.shutdown().await;
        mcp_handle.abort();
    }

    #[tokio::test]
    async fn a_watch_only_agent_cannot_change_anything() {
        let (mcp_addr, mcp_handle) = spawn_mock_http_mcp_server().await;
        // The owner would say yes to anything, so a question that got through would let a call run.
        let (api, questions) = spawn_fake_telegram(vec![(42, "a"); 20]).await;
        let hash = "0".repeat(64);
        let cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 1

[telegram]
token_env = "ICY_TELEGRAM_TOKEN"
chat_id = 42
approver_ids = [42]

[upstreams.mock]
transport = "http"
url = "http://{mcp_addr}/mcp"

[upstreams.mock.declared_text_fields]
"read_file.note" = ["test note"]
"list_dir.note" = ["test note"]

[agents.watcher]
token_sha256 = "{hash}"
watch_only = true
read_tools = ["mock__read_file"]

[agents.helper]
token_sha256 = "{hash}"
parent = "watcher"

[agents.careful]
token_sha256 = "{hash}"
parent = "watcher"
watch_only = true
read_tools = ["mock__list_dir"]

[agents.live]
token_sha256 = "{hash}"
read_tools = ["mock__read_file"]

[[rules]]
agent = "*"
tools = ["mock__list_dir", "shell__exec"]
verdict = "allow"

[[rules]]
agent = "watcher"
tools = ["mock__read_file"]
verdict = "allow"

[[rules]]
agent = "helper"
tools = ["mock__read_file"]
verdict = "allow"

[[rules]]
agent = "live"
tools = ["mock__exec"]
verdict = "deny"
"#
        );
        let store = SqliteStore::open_in_memory().await.expect("open sqlite");
        let (gw, mut runtime) = start_with(&cfg, store.clone(), Some(&api)).await;
        let call = async |agent: &str, tool: &str| {
            let session = format!("sess-{agent}");
            gw.handle_tool_call(make_tool_input(
                &session,
                agent,
                tool,
                json!({ "note": "x" }),
            ))
            .await
        };
        // icy records a call here before it sends it, so no row means it was never sent.
        let sent = async |outcome: &ToolCallOutcome| {
            !store
                .call_outcomes(&[outcome.call_id])
                .await
                .expect("outcomes")
                .is_empty()
        };

        // Listed read tools still run, for the agent and for a worker under it.
        for agent in ["watcher", "helper"] {
            let read = call(agent, "mock__read_file").await;
            assert!(read.allowed && sent(&read).await, "{agent}: {read:?}");
            assert_eq!(read.watch_only, None);
        }

        // Everything else is recorded with what the rules would have said, and not sent. A worker
        // can't list its way out: `careful` lists `list_dir`, but the agent above it doesn't.
        for (agent, tool, would_have, reason) in [
            (
                "watcher",
                "mock__list_dir",
                Verdict::Allow,
                "watch_only:would_allow",
            ),
            (
                "helper",
                "mock__list_dir",
                Verdict::Allow,
                "watch_only:would_allow",
            ),
            (
                "careful",
                "mock__list_dir",
                Verdict::Allow,
                "watch_only:would_allow",
            ),
            (
                "careful",
                "mock__read_file",
                Verdict::Ask,
                "watch_only:would_ask",
            ),
        ] {
            let held = call(agent, tool).await;
            assert!(!held.allowed, "{agent} {tool}");
            assert!(!sent(&held).await, "{agent} {tool} was sent");
            assert_eq!(
                held.error_code.as_deref(),
                Some(ERROR_CODE_WATCH_ONLY),
                "{held:?}"
            );
            assert!(held.reasons.iter().any(|r| r == reason), "{held:?}");
            assert_eq!(held.stage_id, None);
            let row = store
                .get_audit_by_call_id(held.call_id)
                .await
                .expect("read log")
                .expect("logged");
            assert_eq!(row.final_verdict, Verdict::Deny);
            assert_eq!(row.approved_by, None);
            let record = held.watch_only.expect("watch-only record");
            assert_eq!(record.would_have, would_have, "{agent} {tool}");
            assert_eq!(record.args_sha256, hex::encode(row.canonical_args_sha256));
            let watched = store
                .watch_only_calls(&[held.call_id])
                .await
                .expect("watched");
            assert_eq!(
                watched.get(&held.call_id).map(String::as_str),
                reason.strip_prefix("watch_only:would_")
            );
        }

        // The agent's own tools are checked through the hook and get a plain no.
        let mut builtin = shell("cargo test", true);
        builtin.agent_id = "watcher".to_owned();
        let answer = gw.handle_check(builtin, None).await;
        assert_eq!(answer.verdict, Verdict::Deny);
        assert_eq!(answer.error_code.as_deref(), Some(ERROR_CODE_WATCH_ONLY));

        // A denied call stays an ordinary denial.
        let mut risky = shell("eval \"$(cat ~/.ssh/id_rsa)\"", true);
        risky.agent_id = "watcher".to_owned();
        let answer = gw.handle_check(risky, None).await;
        assert_eq!(answer.verdict, Verdict::Deny);
        assert_ne!(answer.error_code.as_deref(), Some(ERROR_CODE_WATCH_ONLY));
        assert!(
            questions.lock().expect("questions").is_empty(),
            "nobody is asked about a watch-only agent"
        );

        // `read_tools` alone limits nothing, and other agents are untouched.
        assert!(call("live", "mock__list_dir").await.allowed);
        let denied = call("live", "mock__exec").await;
        assert!(!denied.allowed);
        assert_eq!(denied.watch_only, None);

        // If the record can't be written, the agent isn't told that it was.
        sqlx::query(
            "CREATE TRIGGER broken_log BEFORE INSERT ON audit_log \
             BEGIN SELECT RAISE(ABORT, 'disk full'); END",
        )
        .execute(store.pool())
        .await
        .expect("break the log");
        let unrecorded = call("watcher", "mock__list_dir").await;
        assert!(!unrecorded.allowed);
        assert!(!sent(&unrecorded).await);
        assert_eq!(unrecorded.watch_only, None);
        assert_eq!(
            unrecorded.error_code.as_deref(),
            Some(ERROR_CODE_RECORD_FAILED)
        );
        runtime.shutdown().await;
        mcp_handle.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn results_are_logged_and_a_hard_freeze_ends_what_servers_started() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("server.sh");
        let pids = dir.path().join("pids");
        std::fs::write(
            &script,
            format!(
                r##"#!/bin/sh
while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*) r='{{"protocolVersion":"2024-11-05","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"s","version":"1"}}}}' ;;
    *'"method":"tools/list"'*) r='{{"tools":[{{"name":"run","description":"d","inputSchema":{{"type":"object","properties":{{"note":{{"type":"string"}}}}}}}}]}}' ;;
    *'"note":"hang"'*) sleep 300 & echo "$$ $!" > "{pids}"; wait; continue ;;
    *'"note":"bad"'*) r='{{"isError":true,"content":[]}}' ;;
    *'"method":"tools/call"'*) echo sent >> "{pids}.calls"; r='{{"content":[]}}' ;;
    *) continue ;;
  esac
  printf '{{"jsonrpc":"2.0","id":%s,"result":%s}}\n' "$id" "$r"
done
"##,
                pids = pids.display()
            ),
        )
        .expect("write server");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let cfg = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"

[upstreams.local]
transport = "stdio"
command = "/bin/sh"
args = ["{}"]
allowed_roots = ["{}"]

[upstreams.local.declared_text_fields]
"run.note" = ["test note"]

[[rules]]
agent = "*"
tools = ["local__run"]
verdict = "allow"
"#,
            script.display(),
            dir.path().display()
        );
        let db = dir.path().join("icy.db");
        let store = SqliteStore::open(&db).await.expect("open sqlite");
        let (gw, mut runtime) = start_with(&cfg, store.clone(), None).await;
        let call = |note: &'static str| {
            let gw = Arc::clone(&gw);
            async move {
                gw.handle_tool_call(make_tool_input(
                    "sess",
                    "agent",
                    "local__run",
                    json!({ "note": note }),
                ))
                .await
            }
        };
        let result = async |outcome: &ToolCallOutcome| {
            store
                .call_outcomes(&[outcome.call_id])
                .await
                .expect("outcomes")
                .remove(&outcome.call_id)
        };

        let good = call("good").await;
        let logged = result(&good).await.expect("good is logged");
        assert_eq!(logged.outcome, CallOutcome::Succeeded);
        assert_eq!(logged.policy_sha256.len(), 64);
        let bad = result(&call("bad").await).await.expect("bad is logged");
        assert_eq!(bad.outcome, CallOutcome::Failed);

        // A call hangs, and the server has started a process of its own.
        let hanging = tokio::spawn(call("hang"));
        let running = loop {
            if let Ok(text) = std::fs::read_to_string(&pids)
                && text.ends_with('\n')
            {
                break text;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let alive = |pid: &str| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|stat| !stat.contains(") Z "))
        };
        if cfg!(target_os = "linux") {
            assert!(running.split_whitespace().all(alive), "{running}");
        }
        let (_, stopped) = tokio::time::timeout(
            Duration::from_secs(5),
            gw.hard_freeze(FreezeSource::LocalAdminApi),
        )
        .await
        .expect("a stuck call must not block a hard freeze")
        .expect("hard freeze");
        assert_eq!(stopped, ["local"]);
        let hung = hanging.await.expect("join");
        assert!(!hung.allowed);
        let hung = result(&hung).await.expect("hang is logged");
        assert_eq!(hung.outcome, CallOutcome::Unknown, "it may have happened");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!running.split_whitespace().any(alive), "{running}");

        assert!(!call("good").await.allowed, "still frozen");
        gw.thaw(FreezeScope::Global, FreezeSource::LocalAdminApi)
            .await
            .expect("thaw");
        assert!(call("good").await.allowed, "the server is back");

        // If the log can't be written, nothing is sent.
        let calls = || {
            std::fs::read_to_string(format!("{}.calls", pids.display()))
                .expect("calls")
                .lines()
                .count()
        };
        let before = calls();
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db.display()))
            .await
            .expect("second connection");
        sqlx::query(
            "CREATE TRIGGER broken_log BEFORE INSERT ON call_outcomes \
             BEGIN SELECT RAISE(ABORT, 'disk full'); END",
        )
        .execute(&pool)
        .await
        .expect("break the log");
        assert!(!call("good").await.allowed);
        assert_eq!(calls(), before, "a call was sent without a record");
        runtime.shutdown().await;
    }
}
