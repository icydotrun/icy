//! `icy.toml` v0.1 configuration schema, strict parser, fail-closed validator,
//! and optional `extra_cedar_dir` `.cedar` policy loader.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::LazyLock;

use cedar_policy::{PolicyId, PolicySet};
use icy_types::{MoneyAmount, Verdict};
use iso_currency::Currency;
use regex::Regex;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::receipts::ReceiptsConfig;

/// Supported `icy.toml` schema version.
pub const SUPPORTED_CONFIG_VERSION: u32 = 1;

/// Default local gateway bind address (strictly loopback).
pub const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8737";

/// Default approval timeout in seconds (timeout transitions fail-closed to `Deny`).
pub const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 120;

/// Default 15-minute escalation fatigue cap before auto-pausing a session.
pub const DEFAULT_FATIGUE_CAP_15M: u32 = 10;

/// Default batch size for out-of-band OTLP / SIEM audit log export.
pub const DEFAULT_TELEMETRY_BATCH_SIZE: usize = 100;

/// Default polling/flush interval in seconds for out-of-band OTLP / SIEM audit log export.
pub const DEFAULT_TELEMETRY_FLUSH_INTERVAL_SECS: u64 = 5;

/// Maximum permitted sliding-window duration for `[[temporal_rules]]` (365 days in seconds),
/// ensuring millisecond timestamps never overflow `i64`.
pub const MAX_TEMPORAL_WINDOW_SECS: u64 = 365 * 86_400;

/// Largest `[loop_brake].max_calls_per_tool`; higher values would amount to switching it off.
const MAX_LOOP_BRAKE_CALLS: u32 = 1_000;

/// Largest `[loop_brake].window_secs` (one hour).
const MAX_LOOP_BRAKE_WINDOW_SECS: u64 = 3_600;

/// Largest `[loop_brake].max_response_bytes`, and the most icy buffers from one upstream reply.
pub const MAX_UPSTREAM_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;

/// Largest `[loop_brake].max_export_bytes` per window.
const MAX_EXPORT_BYTES: u64 = 1024 * 1024 * 1024;

/// Largest `[loop_brake].max_export_rows` per window.
const MAX_EXPORT_ROWS: u64 = 1_000_000;

static UPSTREAM_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9_-]*$").expect("valid upstream regex"));

static TOOL_PART_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$").expect("valid tool part regex"));

static AGENT_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._:@/-]*$").expect("valid agent regex"));

static RULE_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9_-]*$").expect("valid rule name regex"));

pub(crate) static ENV_VAR_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").expect("valid env var regex"));

static HTTP_HEADER_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_-]*$").expect("valid http header name regex")
});

/// Supported secret kinds for `[sealed_handles].kinds`.
pub const SUPPORTED_SEALED_HANDLE_KINDS: &[&str] = &[
    "api_key",
    "aws_key",
    "bearer_token",
    "private_key",
    "email",
    "credit_card",
    "ssn",
];

static SEALED_SINK_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A\$(?:\.[A-Za-z0-9_-]+)+\z").expect("valid sealed sink JSONPath regex")
});

static REDACT_FIELD_SEG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9_-]+\z").expect("valid redact field segment regex"));

const FORBIDDEN_SHELL_EXACT_TOOLS: &[&str] = &[
    "bash",
    "sh",
    "zsh",
    "cmd",
    "powershell",
    "pwsh",
    "fish",
    "ksh",
    "csh",
    "dash",
    "shell",
    "terminal",
    "exec",
    "execute",
    "eval",
    "command",
    "run_command",
    "run",
];

const FORBIDDEN_SHELL_TOOL_PREFIXES: &[&str] = &[
    "shell__",
    "bash__",
    "sh__",
    "zsh__",
    "cmd__",
    "powershell__",
    "pwsh__",
    "terminal__",
    "exec__",
    "eval__",
    "process__",
];

const FORBIDDEN_SHELL_TOOL_SUFFIXES: &[&str] = &[
    "__exec",
    "__execute",
    "__shell",
    "__bash",
    "__sh",
    "__zsh",
    "__cmd",
    "__powershell",
    "__pwsh",
    "__run_command",
    "__runcommand",
    "__run",
    "__eval",
    "__command",
    "__terminal",
    "__exec_command",
    "__run_shell",
    "__shell_exec",
];

const FORBIDDEN_COMMAND_PATH_SEGMENTS: &[&str] = &[
    "cmd",
    "command",
    "commands",
    "script",
    "shell",
    "args",
    "argv",
    "code",
    "eval",
    "exec",
    "stdin",
    "raw_command",
];

const FORBIDDEN_BODY_PATH_SEGMENTS: &[&str] = &[
    "body",
    "message",
    "messages",
    "text",
    "content",
    "contents",
    "html",
    "markdown",
    "prompt",
    "note",
    "notes",
    "description",
    "comment",
    "comments",
    "chat",
    "reply",
    "subject",
    "raw",
];

fn default_listen() -> String {
    DEFAULT_LISTEN_ADDR.to_string()
}

const fn default_approval_timeout_secs() -> u64 {
    DEFAULT_APPROVAL_TIMEOUT_SECS
}

const fn default_fatigue_cap_15m() -> u32 {
    DEFAULT_FATIGUE_CAP_15M
}

const fn default_true() -> bool {
    true
}

const fn default_telemetry_batch_size() -> usize {
    DEFAULT_TELEMETRY_BATCH_SIZE
}

const fn default_telemetry_flush_interval_secs() -> u64 {
    DEFAULT_TELEMETRY_FLUSH_INTERVAL_SECS
}

fn default_wildcard() -> String {
    "*".to_string()
}

/// Top-level `icy.toml` v0.1 configuration document.
///
/// Every configuration struct enforces `#[serde(deny_unknown_fields)]` so typos or adversarial
/// fields (such as `bypass_check = true`) fail closed at load time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IcyConfig {
    /// Configuration schema version (must equal `1`).
    pub version: u32,
    /// Local gateway listener, fail-closed defaults, and optional `extra_cedar_dir`.
    #[serde(default)]
    pub gateway: GatewayConfig,
    /// Optional managed mobile-approval relay (`app.icy.run`) settings.
    #[serde(default)]
    pub cloud: Option<CloudConfig>,
    /// Optional approvals through the owner's own Telegram bot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram: Option<TelegramConfig>,
    /// Optional approvals through the owner's own Slack app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slack: Option<SlackConfig>,
    /// Optional approvals through the owner's own Discord bot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discord: Option<DiscordConfig>,
    /// Optional copies of the newest receipt outside this computer (`[receipts]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipts: Option<ReceiptsConfig>,
    /// Named upstream MCP servers (`[upstreams.<name>]`).
    #[serde(default)]
    pub upstreams: BTreeMap<String, UpstreamConfig>,
    /// Optional per-agent authentication credentials (`[agents.<id>]`).
    #[serde(default)]
    pub agents: BTreeMap<String, AgentAuthConfig>,
    /// Optional monetary spend caps with exact `Decimal` amounts and ISO-4217 currency.
    #[serde(default)]
    pub spend_caps: Option<SpendCapsConfig>,
    /// Static access rules (`[[rules]]`) compiled to Cedar v4.16.0 policies.
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
    /// Optional sliding-window temporal rules (`[[temporal_rules]]`) compiled to parameterized SQL.
    #[serde(default)]
    pub temporal_rules: Vec<TemporalRule>,
    /// Per-tool Action Budget & Loop Brake (`[loop_brake]`), enforced even when omitted.
    #[serde(default)]
    pub loop_brake: LoopBrakeConfig,
    /// Optional semantic decider (`[decider]`), off by default.
    #[serde(default)]
    pub decider: DeciderSettings,
    /// Optional `[sealed_handles]` secret sealing and allowlisted sink rehydration settings.
    #[serde(default)]
    pub sealed_handles: SealedHandlesConfig,
    /// Optional `[canary_tokens]` honeytoken seeding and egress tripwire settings.
    #[serde(default)]
    pub canary_tokens: CanaryTokensConfig,
    /// Optional `[telemetry]` out-of-band OTLP/HTTP and SIEM webhook audit log exporter settings.
    #[serde(default)]
    pub telemetry: TelemetryConfig,
}

/// `[agents.<id>]` cryptographic identity and local peer-credential binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentAuthConfig {
    /// Lowercase 64-character hex SHA-256 digest of the agent's bearer token.
    pub token_sha256: String,
    /// Optional Unix UID permitted to authenticate as this agent via `SO_PEERCRED` / `LOCAL_PEERCRED`.
    #[serde(default)]
    pub allowed_uid: Option<u32>,
    /// Whether this caller is a verified harness permitted to rotate `X-Icy-Task` (defaults to `false`).
    #[serde(default)]
    pub trusted_harness: bool,
    /// Optional allowlist of upstream MCP server names this agent is permitted to invoke.
    /// When `Some`, calls targeting any upstream outside this list fail closed.
    #[serde(default)]
    pub allowed_upstreams: Option<Vec<String>>,
    /// Agent that starts this one, such as the lead of a swarm. This agent can then never do more
    /// than its parent: each call is checked against both sets of rules and the stricter answer
    /// wins. Freezing the parent also stops this agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Watch-only mode: icy runs its checks on each call and records it, but only sends the tools
    /// in `read_tools`. Agents under this one (`parent`) are held to the same limit.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub watch_only: bool,
    /// Exact tools (`<upstream>__<tool>`) that may still run while `watch_only` is on. List only
    /// tools that change nothing: icy can't tell whether a tool server is honest about that.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_tools: Vec<String>,
    /// Person this agent acts for, used by `per_user_daily_max` and the known-payee check. When set,
    /// a request naming anyone else is refused.
    #[serde(default)]
    pub user_id: Option<String>,
    /// Agents with the same `team` share what they have read: once one of them holds labels, all of
    /// them do. Set it for agents that pass work to each other.
    #[serde(default)]
    pub team: Option<String>,
}

impl AgentAuthConfig {
    /// Decodes `token_sha256` into its 32-byte digest after strict lowercase hex validation.
    pub fn token_sha256_bytes(&self) -> Result<[u8; 32], ConfigError> {
        decode_hex32_lower(&self.token_sha256).map_err(|msg| {
            ConfigError::Validation(format!("agents token_sha256 is invalid: {msg}"))
        })
    }
}

/// `[telemetry]` configuration section for async out-of-band OTLP/HTTP and SIEM webhook export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    /// Whether background `audit_log` telemetry export is enabled (defaults to `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Maximum number of `audit_log` rows exported per batch (must be > 0, defaults to `100`).
    #[serde(default = "default_telemetry_batch_size")]
    pub batch_size: usize,
    /// Polling/flush interval in seconds (must be > 0, defaults to `5`).
    #[serde(default = "default_telemetry_flush_interval_secs")]
    pub flush_interval_secs: u64,
    /// Optional OpenTelemetry OTLP/HTTP JSON (`/v1/logs`) sink configuration.
    #[serde(default)]
    pub otlp: Option<OtlpConfig>,
    /// Optional HMAC-SHA256 signed SIEM webhook (NDJSON) sink configuration.
    #[serde(default)]
    pub webhook: Option<WebhookConfig>,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            batch_size: DEFAULT_TELEMETRY_BATCH_SIZE,
            flush_interval_secs: DEFAULT_TELEMETRY_FLUSH_INTERVAL_SECS,
            otlp: None,
            webhook: None,
        }
    }
}

/// `[telemetry.otlp]` OpenTelemetry OTLP/HTTP JSON sink configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtlpConfig {
    /// OTLP/HTTP logs endpoint URL (e.g. `"http://127.0.0.1:4318/v1/logs"`).
    pub endpoint: String,
    /// Map of HTTP header name to environment variable name holding the header value.
    /// Plaintext auth secrets are forbidden in `icy.toml`.
    #[serde(default)]
    pub headers_env: BTreeMap<String, String>,
}

/// `[telemetry.webhook]` SIEM webhook sink configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    /// SIEM ingestion HTTP/HTTPS endpoint URL.
    pub url: String,
    /// Optional environment variable name holding the HMAC-SHA256 signing secret
    /// (`X-Icy-Signature-256`). Plaintext secrets are forbidden in `icy.toml`.
    #[serde(default)]
    pub secret_env: Option<String>,
}

/// Action taken when a live `ASK` cannot reach an approver (no direct channel such as
/// Telegram/Slack/Discord is configured, and either no `cloud_verifying_key` is linked or the
/// outbound approval relay is disconnected).
///
/// Defaults fail-closed to [`NoApproverBehavior::Deny`]; never permits allowing a call.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoApproverBehavior {
    /// Fail closed immediately with a clear, actionable owner-facing reason (strict default).
    #[default]
    Deny,
    /// Hold the call durably in the Morning Outbox (`staged_actions`) and notify the owner;
    /// never executes until explicitly released.
    Stage,
    /// When `[cloud] enabled = true` and a cloud verifying key is linked at runtime, queue the
    /// pending approval locally up to `approval_timeout_secs` and dispatch it on relay reconnect.
    /// Fails closed if no cloud verifying key is configured at runtime, on expiry, on freeze,
    /// or on disconnect after delivery.
    Wait,
}

/// `[gateway]` configuration section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// Socket address to bind (must be loopback unless `allow_non_loopback = true`).
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Fail-closed default verdict for unmatched calls (`ask` or `deny`; never `allow`).
    #[serde(default)]
    pub default_verdict: Verdict,
    /// Approval wait TTL in seconds before failing closed to `Deny` (must be > 0).
    #[serde(default = "default_approval_timeout_secs")]
    pub approval_timeout_secs: u64,
    /// Maximum escalations in a rolling 15-minute window before auto-pausing (must be > 0).
    #[serde(default = "default_fatigue_cap_15m")]
    pub fatigue_cap_15m: u32,
    /// Optional directory containing additional `.cedar` policy files (all checked by Cedar
    /// strict validator and `cedar-policy-symcc` floor containment).
    #[serde(default)]
    pub extra_cedar_dir: Option<PathBuf>,
    /// Explicit opt-in required to bind a non-loopback `listen` address (defaults to `false`).
    #[serde(default)]
    pub allow_non_loopback: bool,
    /// Delivery mode for Rule-of-Two escalations (`"stage"` default, or `"ask"`).
    #[serde(default)]
    pub rule_of_two_mode: icy_types::RuleOfTwoMode,
    /// Action taken when a synchronous `ASK` hits `approval_timeout_secs` (`"deny"` default, or `"stage"`).
    #[serde(default)]
    pub on_ask_timeout: icy_types::AskTimeoutBehavior,
    /// Action taken when a live `ASK` has no reachable approver (`"deny"` default, `"stage"`, or `"wait"`).
    #[serde(default)]
    pub on_no_approver: NoApproverBehavior,
    /// Require WebAuthn Passkey (`AuthStrength::Passkey`) to mint multi-use scoped leases (defaults to `true`).
    #[serde(default = "default_true")]
    pub require_passkey_for_leases: bool,
    /// Explicitly permit TOTP (`AuthStrength::Totp`) to mint multi-use scoped leases (defaults to `false`).
    #[serde(default)]
    pub allow_totp_for_leases: bool,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            default_verdict: Verdict::default(),
            approval_timeout_secs: default_approval_timeout_secs(),
            fatigue_cap_15m: default_fatigue_cap_15m(),
            extra_cedar_dir: None,
            allow_non_loopback: false,
            rule_of_two_mode: icy_types::RuleOfTwoMode::default(),
            on_ask_timeout: icy_types::AskTimeoutBehavior::default(),
            on_no_approver: NoApproverBehavior::default(),
            require_passkey_for_leases: true,
            allow_totp_for_leases: false,
        }
    }
}

impl GatewayConfig {
    /// Returns `true` iff `auth` is permitted to mint multi-use scoped leases under this
    /// gateway's `require_passkey_for_leases` / `allow_totp_for_leases` policy.
    ///
    /// `AuthStrength::Sms` is unconditionally rejected.
    #[inline]
    #[must_use]
    pub const fn allows_lease_auth_strength(&self, auth: icy_types::AuthStrength) -> bool {
        let allow_discord = !self.require_passkey_for_leases;
        let allow_totp = !self.require_passkey_for_leases || self.allow_totp_for_leases;
        auth.can_mint_lease(allow_totp, allow_discord)
    }
}

/// `[cloud]` configuration section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudConfig {
    /// WebSocket relay URL (must use `wss://`, or loopback `ws://` for local testing).
    pub relay_url: String,
    /// Whether outbound cloud relay is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Whether to send held actions to the service, so the owner can answer them later. Turn it on
    /// only for a service that knows these messages.
    #[serde(default)]
    pub held_actions: bool,
    /// Refuse every call once icy hasn't heard from the service for this many seconds, and until it
    /// does after a start. A freeze pressed there can't reach this computer while it is offline, so
    /// this is what limits how long agents go on. Off when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_offline_secs: Option<u64>,
}

/// `[telegram]` configuration section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramConfig {
    /// Environment variable name holding the bot token. Plaintext tokens are forbidden in `icy.toml`.
    pub token_env: String,
    /// Chat the bot asks in: a user ID, or a group's negative ID.
    pub chat_id: i64,
    /// Telegram user IDs allowed to answer.
    pub approver_ids: Vec<i64>,
}

/// `[discord]` configuration section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscordConfig {
    /// Environment variable name holding the bot token. Plaintext tokens are forbidden in
    /// `icy.toml`.
    pub token_env: String,
    /// Channel the bot asks in, by ID.
    pub channel_id: String,
    /// Discord user IDs allowed to answer.
    pub approver_ids: Vec<String>,
}

/// `[slack]` configuration section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlackConfig {
    /// Environment variable name holding the bot token (`xoxb-...`). Plaintext tokens are
    /// forbidden in `icy.toml`.
    pub bot_token_env: String,
    /// Environment variable name holding the app-level token (`xapp-...`) for Socket Mode.
    pub app_token_env: String,
    /// Channel the app asks in, by ID (`C...`), not by name.
    pub channel_id: String,
    /// Slack member IDs (`U...`) allowed to answer.
    pub approver_ids: Vec<String>,
}

/// Supported MCP upstream transport kinds.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamTransport {
    /// Local child process speaking MCP over stdin/stdout.
    Stdio,
    /// Streamable HTTP / SSE MCP server.
    Http,
}

/// `[upstreams.<name>]` configuration entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Upstream transport (`"stdio"` or `"http"`).
    pub transport: UpstreamTransport,
    /// Executable path or command name (required for `stdio`, forbidden for `http`).
    #[serde(default)]
    pub command: Option<String>,
    /// Command arguments (only permitted for `stdio`).
    #[serde(default)]
    pub args: Vec<String>,
    /// Names of environment variables that icy hands on to this server (only for `stdio`). Without
    /// this it gets a few ordinary ones, such as `PATH` and `HOME`, and none that may hold a secret.
    #[serde(default)]
    pub env_allow: Vec<String>,
    /// Remote MCP endpoint URL (required for `http`, forbidden for `stdio`).
    #[serde(default)]
    pub url: Option<String>,
    /// Allowed filesystem roots for this upstream (each must be absolute without `..`).
    #[serde(default)]
    pub allowed_roots: Vec<PathBuf>,
    /// Optional additive list of tool names on this upstream explicitly classified as egress.
    #[serde(default)]
    pub egress_tools: Vec<String>,
    /// Optional additive list of tool names on this upstream explicitly classified as mutating.
    #[serde(default)]
    pub mutating_tools: Vec<String>,
    /// Optional text fields the operator accepts on this upstream, keyed `"tool.field"`, with the
    /// data scopes each may carry. Populating any other optional unbounded text field asks first.
    #[serde(default)]
    pub declared_text_fields: BTreeMap<String, Vec<String>>,
    /// Tools on this upstream whose output the operator trusts not to carry outside text (for
    /// example a fixed "sent" receipt). Exact tool names only. To trust every tool on it, set
    /// `answers` instead.
    #[serde(default)]
    pub trusted_output_tools: Vec<String>,
    /// Tools on this upstream whose answers hold private content, such as an inbox. `"*"` means
    /// all of them. Paths that look secret count as private without being listed.
    #[serde(default)]
    pub private_tools: Vec<String>,
    /// Tools on this upstream that ask first once the agent, or its team, has read outside text,
    /// even if a rule allows them. `"*"` means all of them.
    #[serde(default)]
    pub ask_after_outside_text: Vec<String>,
    /// Whether this server's answers count as text from outside. `untrusted` unless you say
    /// otherwise: set `trusted` only if nobody else can write what it returns.
    #[serde(default)]
    pub answers: AnswerTrust,
}

/// How far to trust what a tool server returns.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerTrust {
    /// Anyone could have written the answer, such as a web page, an email or an issue.
    #[default]
    Untrusted,
    /// Only the owner's own systems write the answer.
    Trusted,
}

/// How icy-local uses the semantic decider.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeciderMode {
    /// No model is contacted.
    #[default]
    Off,
    /// Scores calls and records the result without changing any verdict.
    Shadow,
    /// Scores calls and may raise a verdict. It can never lower one.
    Enforce,
}

/// `[decider]`: the semantic decider. Laya scores every call on this machine; unclear calls go to a
/// second judge at `base_url`.
///
/// An unclear call sends its arguments, tool descriptions and recent untrusted tool output to
/// `base_url`, so this needs `[sealed_handles] enabled = true` to replace secrets first. The
/// judge's model is fixed in `icy-decider`. Read once when the gateway starts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DeciderSettings {
    /// `"off"`, `"shadow"` or `"enforce"`.
    pub mode: DeciderMode,
    /// Address of `laya-serve` on this machine, such as `http://127.0.0.1:8000`.
    pub laya_url: Option<String>,
    /// Laya checkpoint to use, by the name `laya-serve` knows it.
    pub laya_model: Option<String>,
    /// Absolute path of the file that holds `laya-serve`'s `LAYA_API_KEY`, if it has one.
    pub laya_key_file: Option<PathBuf>,
    /// Second judge's address; `https://`, or `http://` on this machine only.
    pub base_url: Option<String>,
    /// Absolute path of the file that holds the second judge's API key. Never the key itself.
    pub api_key_file: Option<PathBuf>,
}

/// `[loop_brake]`: per-tool and per-agent Action Budgets over a short sliding window, on by
/// default.
///
/// `max_calls_per_tool` and `max_calls_per_agent` count non-refused calls (refused calls and
/// unapproved/timed-out asks are refunded so refusals cannot exhaust the action budget and lock
/// out subsequent allowed calls). `max_refused_per_agent` and `freeze_after_refused` separately
/// count refused calls so an agent hammering a refused rule still escalates and freezes. It
/// limits actions only and has nothing to do with tokens or money.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LoopBrakeConfig {
    /// Non-refused calls of the same tool allowed per session inside `window_secs`.
    pub max_calls_per_tool: u32,
    /// Sliding window in seconds.
    pub window_secs: u64,
    /// Verdict once the budget is exceeded (`"ask"` or `"deny"`).
    pub verdict: Verdict,
    /// Non-refused calls allowed per agent inside `window_secs`, across every tool and session, so
    /// opening new sessions or rotating tools does not reset the budget.
    pub max_calls_per_agent: u32,
    /// Refused attempts per agent inside `refused_window_secs` before every call escalates.
    pub max_refused_per_agent: u32,
    /// Refused attempts per agent inside `refused_window_secs` that freeze the agent.
    pub freeze_after_refused: u32,
    /// Sliding window for refused attempts, in seconds.
    pub refused_window_secs: u64,
    /// Largest single tool result handed to an agent, in bytes. Approval does not lift it.
    pub max_response_bytes: u64,
    /// Result bytes an agent may receive inside `export_window_secs` before approval is needed.
    pub max_export_bytes: u64,
    /// Result rows (as counted by icy) allowed inside `export_window_secs`.
    pub max_export_rows: u64,
    /// Sliding window for the two export ceilings, in seconds.
    pub export_window_secs: u64,
}

impl Default for LoopBrakeConfig {
    fn default() -> Self {
        Self {
            max_calls_per_tool: 30,
            window_secs: 60,
            verdict: Verdict::Ask,
            max_calls_per_agent: 120,
            max_refused_per_agent: 20,
            freeze_after_refused: 100,
            refused_window_secs: 600,
            max_response_bytes: 8 * 1024 * 1024,
            max_export_bytes: 32 * 1024 * 1024,
            max_export_rows: 50_000,
            export_window_secs: 600,
        }
    }
}

/// `[spend_caps]` configuration section with exact base-10 `Decimal` caps and ISO-4217 currency.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendCapsConfig {
    /// Strict uppercase ISO-4217 3-letter currency code (e.g., `"USD"`, `"EUR"`).
    pub currency: Currency,
    /// Maximum cumulative spend per session (strictly deserialized from a base-10 decimal string).
    #[serde(
        serialize_with = "rust_decimal::serde::str::serialize",
        deserialize_with = "deserialize_strict_decimal_str"
    )]
    pub per_session_max: Decimal,
    /// Maximum cumulative spend per agent in a rolling 24h window (strict base-10 decimal string).
    #[serde(
        serialize_with = "rust_decimal::serde::str::serialize",
        deserialize_with = "deserialize_strict_decimal_str"
    )]
    pub per_agent_daily_max: Decimal,
    /// Optional maximum cumulative spend per user in a rolling 24h window (strict base-10 decimal string).
    #[serde(
        default,
        serialize_with = "rust_decimal::serde::str_option::serialize",
        deserialize_with = "deserialize_strict_decimal_str_option"
    )]
    pub per_user_daily_max: Option<Decimal>,
    /// Whether transfers to an unseen payee escalate to `Ask` (defaults to `true`).
    #[serde(default = "default_true")]
    pub new_payee_requires_ask: bool,
}

fn deserialize_strict_decimal_str<'de, D>(deserializer: D) -> Result<Decimal, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct StrictDecimalVisitor;

    impl serde::de::Visitor<'_> for StrictDecimalVisitor {
        type Value = Decimal;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an exact base-10 decimal string such as \"100.00\"")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if value.is_empty() || value.trim() != value {
                return Err(E::custom(
                    "decimal string must be non-empty without surrounding whitespace",
                ));
            }
            Decimal::from_str_exact(value).map_err(E::custom)
        }
    }

    deserializer.deserialize_str(StrictDecimalVisitor)
}

fn deserialize_strict_decimal_str_option<'de, D>(
    deserializer: D,
) -> Result<Option<Decimal>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct OptVisitor;

    impl<'de> serde::de::Visitor<'de> for OptVisitor {
        type Value = Option<Decimal>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an optional exact base-10 decimal string")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            deserialize_strict_decimal_str(deserializer).map(Some)
        }
    }

    deserializer.deserialize_option(OptVisitor)
}

impl SpendCapsConfig {
    /// Returns `per_session_max` wrapped as an [`icy_types::MoneyAmount`].
    pub fn per_session_money(&self) -> MoneyAmount {
        MoneyAmount {
            amount: self.per_session_max,
            currency: self.currency,
        }
    }

    /// Returns `per_agent_daily_max` wrapped as an [`icy_types::MoneyAmount`].
    pub fn per_agent_daily_money(&self) -> MoneyAmount {
        MoneyAmount {
            amount: self.per_agent_daily_max,
            currency: self.currency,
        }
    }

    /// Returns `per_user_daily_max` wrapped as an [`icy_types::MoneyAmount`], if configured.
    pub fn per_user_daily_money(&self) -> Option<MoneyAmount> {
        self.per_user_daily_max.map(|amount| MoneyAmount {
            amount,
            currency: self.currency,
        })
    }
}

/// Static policy rule entry (`[[rules]]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    /// Agent identifier or `"*"` wildcard.
    pub agent: String,
    /// Non-empty list of target tool patterns (`"upstream__tool"`, `"upstream__*"`, or `"*"`).
    pub tools: Vec<String>,
    /// Verdict to apply when this rule matches (`"allow"`, `"ask"`, or `"deny"`).
    pub verdict: Verdict,
    /// Optional human-readable unique rule label.
    #[serde(default)]
    pub name: Option<String>,
    /// When `true`, evaluates this rule in shadow mode without blocking execution.
    ///
    /// Dry-run rules can only specify `verdict = "ask"` or `verdict = "deny"` and may never
    /// relax or override the offline safety floor `π_0`.
    #[serde(default)]
    pub dry_run: bool,
}

/// Grouping scope for sliding-window `[[temporal_rules]]` queries.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemporalScope {
    /// Count matching events within the same `session_id`.
    #[default]
    Session,
    /// Count matching events across all sessions of the same `agent_id`.
    Agent,
}

/// Sliding-window temporal rule entry (`[[temporal_rules]]`) lowered to parameterized SQLite SQL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemporalRule {
    /// Unique identifier for this temporal rule (`^[a-zA-Z][a-zA-Z0-9_-]*$`).
    pub name: String,
    /// Target agent identifier or `"*"` wildcard (defaults to `"*"`).
    #[serde(default = "default_wildcard")]
    pub agent: String,
    /// Non-empty list of target tools gated when this temporal rule triggers.
    pub tools: Vec<String>,
    /// Optional historical tools to count in `events` within `window_secs`.
    /// Defaults to `tools` when omitted; must be non-empty if specified.
    #[serde(default)]
    pub watch_tools: Option<Vec<String>>,
    /// Sliding window size in seconds (must be in `1..=MAX_TEMPORAL_WINDOW_SECS`).
    pub window_secs: u64,
    /// Event count threshold: rule triggers when `count >= threshold` (must be >= 1).
    pub threshold: u64,
    /// Window partitioning scope (`"session"` or `"agent"`).
    #[serde(default)]
    pub scope: TemporalScope,
    /// Escalation verdict when triggered (`"ask"` or `"deny"`; never `"allow"`).
    pub verdict: Verdict,
    /// Optional filter on historical `events.verdict` values (must be non-empty if specified).
    /// When omitted (`None`), refused (`"deny"`) events are excluded by default so refusals do
    /// not exhaust rate-limit budgets and lock out subsequent allowed calls; set
    /// `watch_verdicts = ["deny"]` (or include `"deny"` explicitly) to count refusals.
    #[serde(default)]
    pub watch_verdicts: Option<Vec<Verdict>>,
}

/// `[sealed_handles]` configuration section controlling opaque secret handle sealing and
/// allowlisted sink rehydration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SealedHandlesConfig {
    /// Whether tool-output secret sealing and allowlisted sink rehydration are enabled
    /// (defaults to `false`).
    pub enabled: bool,
    /// Secret kinds sealed into `{{ICY_REF:<kind>_<nn>}}` handles.
    ///
    /// Defaults to empty when `[sealed_handles]` is omitted or disabled; defaults to all
    /// [`SUPPORTED_SEALED_HANDLE_KINDS`] when `enabled = true` and `kinds` is omitted in TOML.
    /// Explicitly setting `kinds = []` when `enabled = true` fails closed during validation.
    pub kinds: Vec<String>,
    /// Allowlisted concrete JSONPath fields per tool where sealed handles may be rehydrated.
    pub allowed_sinks: BTreeMap<String, Vec<String>>,
    /// Tool argument fields (e.g., `"gmail__send.body"`, `"files__write.content"`) masked or
    /// replaced with `{{ICY_REF:...}}` previews before `ApprovalRequest` leaves `icy-local`.
    pub redact_fields: Vec<String>,
}

impl<'de> Deserialize<'de> for SealedHandlesConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawSealedHandlesConfig {
            #[serde(default)]
            enabled: bool,
            #[serde(default)]
            kinds: Option<Vec<String>>,
            #[serde(default)]
            allowed_sinks: BTreeMap<String, Vec<String>>,
            #[serde(default)]
            redact_fields: Vec<String>,
        }

        let raw = RawSealedHandlesConfig::deserialize(deserializer)?;
        let kinds = match raw.kinds {
            Some(explicit) => explicit,
            None if raw.enabled => SUPPORTED_SEALED_HANDLE_KINDS
                .iter()
                .map(|kind| (*kind).to_string())
                .collect(),
            None => Vec::new(),
        };

        Ok(Self {
            enabled: raw.enabled,
            kinds,
            allowed_sinks: raw.allowed_sinks,
            redact_fields: raw.redact_fields,
        })
    }
}

/// `[canary_tokens]` configuration section controlling synthetic honeytoken seeding and
/// egress tripwire scanning.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryTokensConfig {
    /// Whether canary token egress scanning is enabled (defaults to `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Whether synthetic canary tokens are automatically seeded into session environment
    /// variables (defaults to `false`).
    #[serde(default)]
    pub auto_seed_env: bool,
}

/// Parses and validates an `icy.toml` v0.1 configuration string fail-closed.
pub fn parse_config(toml_str: &str) -> Result<IcyConfig, ConfigError> {
    tracing::trace!(bytes = toml_str.len(), "parsing icy.toml");
    let config: IcyConfig = toml::from_str(toml_str).map_err(|err| {
        if is_old_format(toml_str) {
            ConfigError::OldFormat(err)
        } else {
            ConfigError::Toml(err)
        }
    })?;
    config.validate()?;
    Ok(config)
}

/// Whether this has parts that only an icy from before 0.1.0 knew: rules under
/// `[agents.<name>.tools]`, or `[approvals]` with its `adapters`.
fn is_old_format(toml_str: &str) -> bool {
    let Ok(table) = toml_str.parse::<toml::Table>() else {
        return false;
    };
    let has = |value: Option<&toml::Value>, key: &str| value.is_some_and(|v| v.get(key).is_some());
    let agents = table.get("agents").and_then(toml::Value::as_table);
    has(table.get("approvals"), "adapters")
        || agents.is_some_and(|agents| agents.values().any(|agent| has(Some(agent), "tools")))
}

impl IcyConfig {
    /// Enforces all fail-closed semantic invariants on the parsed configuration.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version != SUPPORTED_CONFIG_VERSION {
            return Err(ConfigError::Validation(format!(
                "unsupported icy.toml version {}; only version {} is supported",
                self.version, SUPPORTED_CONFIG_VERSION
            )));
        }

        self.validate_gateway()?;
        self.validate_cloud()?;
        self.validate_telegram()?;
        self.validate_slack()?;
        self.validate_discord()?;
        if let Some(receipts) = &self.receipts {
            receipts.validate()?;
        }
        self.validate_upstreams()?;
        self.validate_agents()?;
        self.validate_spend_caps()?;
        self.validate_rules()?;
        self.validate_temporal_rules()?;
        self.validate_loop_brake()?;
        self.validate_decider()?;
        self.validate_sealed_handles()?;
        self.validate_telemetry()?;

        Ok(())
    }

    /// Returns whether new payees require `Ask` escalation under `[spend_caps]`.
    pub fn new_payee_requires_ask(&self) -> bool {
        self.spend_caps
            .as_ref()
            .is_some_and(|caps| caps.new_payee_requires_ask)
    }

    /// Resolves `gateway.extra_cedar_dir` against `base_dir` fail-closed.
    ///
    /// Returns `Ok(None)` when `extra_cedar_dir` is not configured.
    /// Returns an error if `extra_cedar_dir` is relative and `base_dir` is `None`.
    pub fn resolve_extra_cedar_dir(
        &self,
        base_dir: Option<&Path>,
    ) -> Result<Option<PathBuf>, ConfigError> {
        let Some(raw) = &self.gateway.extra_cedar_dir else {
            return Ok(None);
        };
        if raw.is_absolute() {
            Ok(Some(raw.clone()))
        } else {
            let base = base_dir.ok_or_else(|| {
                ConfigError::Validation(format!(
                    "gateway.extra_cedar_dir ({}) is relative but no base_dir was provided",
                    raw.display()
                ))
            })?;
            Ok(Some(base.join(raw)))
        }
    }

    fn validate_gateway(&self) -> Result<(), ConfigError> {
        if self.gateway.default_verdict == Verdict::Allow {
            return Err(ConfigError::Validation(
                "gateway.default_verdict must be fail-closed ('ask' or 'deny'), never 'allow'"
                    .to_string(),
            ));
        }

        if self.gateway.approval_timeout_secs == 0 {
            return Err(ConfigError::Validation(
                "gateway.approval_timeout_secs must be greater than 0".to_string(),
            ));
        }

        if self.gateway.fatigue_cap_15m == 0 {
            return Err(ConfigError::Validation(
                "gateway.fatigue_cap_15m must be greater than 0".to_string(),
            ));
        }

        let listen_addr: SocketAddr = self.gateway.listen.parse().map_err(|err| {
            ConfigError::Validation(format!(
                "gateway.listen '{}' is not a valid IP:port socket address: {}",
                self.gateway.listen, err
            ))
        })?;

        if !listen_addr.ip().is_loopback() && !self.gateway.allow_non_loopback {
            return Err(ConfigError::Validation(format!(
                "gateway.listen '{}' is non-loopback; bind a loopback address (e.g. 127.0.0.1:8737) \
                 or explicitly set gateway.allow_non_loopback = true",
                self.gateway.listen
            )));
        }

        if self.gateway.on_no_approver == NoApproverBehavior::Wait
            && !self.cloud.as_ref().is_some_and(|c| c.enabled)
        {
            return Err(ConfigError::Validation(
                "gateway.on_no_approver = 'wait' requires [cloud] enabled = true \
                 (use 'deny' or 'stage' when no approval relay is enabled)"
                    .to_string(),
            ));
        }

        if let Some(dir) = &self.gateway.extra_cedar_dir {
            let raw = dir.to_string_lossy();
            if raw.trim().is_empty() || raw.contains('\0') {
                return Err(ConfigError::Validation(
                    "gateway.extra_cedar_dir must be a non-empty path without NUL bytes"
                        .to_string(),
                ));
            }
            if dir.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(ConfigError::Validation(format!(
                    "gateway.extra_cedar_dir '{}' must not contain '..' parent traversal",
                    dir.display()
                )));
            }
        }

        Ok(())
    }

    fn validate_cloud(&self) -> Result<(), ConfigError> {
        let Some(cloud) = &self.cloud else {
            return Ok(());
        };

        if cloud.relay_url.is_empty()
            || cloud
                .relay_url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ConfigError::Validation(
                "cloud.relay_url must be a non-empty URL without whitespace or control characters"
                    .to_string(),
            ));
        }

        if let Some(secs) = cloud.max_offline_secs {
            if !cloud.enabled {
                return Err(ConfigError::Validation(
                    "cloud.max_offline_secs needs cloud.enabled = true".to_string(),
                ));
            }
            // Contact is renewed every 15 seconds, so anything shorter would stop a healthy icy.
            if !(60..=86_400).contains(&secs) {
                return Err(ConfigError::Validation(format!(
                    "cloud.max_offline_secs must be between 60 and 86400, not {secs}"
                )));
            }
        }

        if cloud.enabled {
            let is_wss = cloud.relay_url.starts_with("wss://");
            let is_loopback_ws = cloud.relay_url.starts_with("ws://127.0.0.1:")
                || cloud.relay_url.starts_with("ws://[::1]:");
            if !is_wss && !is_loopback_ws {
                return Err(ConfigError::Validation(format!(
                    "cloud.relay_url '{}' must use wss:// (or loopback ws:// for local testing) when cloud.enabled = true",
                    cloud.relay_url
                )));
            }
        }

        Ok(())
    }

    fn validate_telegram(&self) -> Result<(), ConfigError> {
        let Some(telegram) = &self.telegram else {
            return Ok(());
        };
        if !ENV_VAR_NAME_RE.is_match(&telegram.token_env) {
            // The value is not echoed: it may be the token itself, pasted by mistake.
            return Err(ConfigError::Validation(
                "telegram.token_env must be an environment variable name, never the token itself"
                    .to_string(),
            ));
        }
        if telegram.chat_id == 0 {
            return Err(ConfigError::Validation(
                "telegram.chat_id must be a Telegram user or group ID".to_string(),
            ));
        }
        if telegram.approver_ids.is_empty() || telegram.approver_ids.iter().any(|id| *id <= 0) {
            return Err(ConfigError::Validation(
                "telegram.approver_ids must list at least one Telegram user ID (a positive number)"
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn validate_discord(&self) -> Result<(), ConfigError> {
        let Some(discord) = &self.discord else {
            return Ok(());
        };
        if !ENV_VAR_NAME_RE.is_match(&discord.token_env) {
            // The value is not echoed: it may be the token itself, pasted by mistake.
            return Err(ConfigError::Validation(
                "discord.token_env must be an environment variable name, never the token itself"
                    .to_string(),
            ));
        }
        let is_id =
            |id: &String| (1..=20).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit());
        if !is_id(&discord.channel_id) {
            return Err(ConfigError::Validation(
                "discord.channel_id must be a Discord channel ID, which is a number in quotes"
                    .to_string(),
            ));
        }
        if discord.approver_ids.is_empty() || !discord.approver_ids.iter().all(is_id) {
            return Err(ConfigError::Validation(
                "discord.approver_ids must list at least one Discord user ID, which is a number in quotes"
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn validate_slack(&self) -> Result<(), ConfigError> {
        let Some(slack) = &self.slack else {
            return Ok(());
        };
        for (field, value) in [
            ("bot_token_env", &slack.bot_token_env),
            ("app_token_env", &slack.app_token_env),
        ] {
            if !ENV_VAR_NAME_RE.is_match(value) {
                // The value is not echoed: it may be the token itself, pasted by mistake.
                return Err(ConfigError::Validation(format!(
                    "slack.{field} must be an environment variable name, never the token itself"
                )));
            }
        }
        let is_id = |id: &str, kinds: &[char]| {
            id.len() > 1
                && id.starts_with(kinds)
                && id
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        };
        if !is_id(&slack.channel_id, &['C', 'G', 'D']) {
            return Err(ConfigError::Validation(
                "slack.channel_id must be a Slack channel ID such as C0123456789, not a name"
                    .to_string(),
            ));
        }
        if slack.approver_ids.is_empty()
            || !slack.approver_ids.iter().all(|id| is_id(id, &['U', 'W']))
        {
            return Err(ConfigError::Validation(
                "slack.approver_ids must list at least one Slack member ID such as U0123456789"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Whether icy itself keeps a secret in the environment variable `var`.
    fn is_own_secret_env(&self, var: &str) -> bool {
        let mut own: Vec<&str> = Vec::new();
        own.extend(self.telegram.iter().map(|c| c.token_env.as_str()));
        own.extend(self.discord.iter().map(|c| c.token_env.as_str()));
        own.extend(self.receipts.iter().map(|c| c.token_env.as_str()));
        if let Some(slack) = &self.slack {
            own.extend([slack.bot_token_env.as_str(), slack.app_token_env.as_str()]);
        }
        // Windows ignores case in these names.
        var.to_ascii_uppercase().starts_with("ICY_")
            || own.iter().any(|name| name.eq_ignore_ascii_case(var))
    }

    fn validate_upstreams(&self) -> Result<(), ConfigError> {
        for (name, upstream) in &self.upstreams {
            validate_upstream_name(name)?;

            for var in &upstream.env_allow {
                if !ENV_VAR_NAME_RE.is_match(var) {
                    // The entry isn't echoed: it may be a secret, pasted by mistake.
                    return Err(ConfigError::Validation(format!(
                        "upstreams.{name}.env_allow takes names of environment variables, never their values"
                    )));
                }
                if self.is_own_secret_env(var) {
                    return Err(ConfigError::Validation(format!(
                        "upstreams.{name}.env_allow can't include '{var}', because it is for icy itself"
                    )));
                }
            }

            match upstream.transport {
                UpstreamTransport::Stdio => {
                    let Some(cmd) = &upstream.command else {
                        return Err(ConfigError::Validation(format!(
                            "upstreams.{name}: transport = 'stdio' requires a non-empty 'command'"
                        )));
                    };
                    if cmd.trim().is_empty() || cmd.contains('\0') {
                        return Err(ConfigError::Validation(format!(
                            "upstreams.{name}.command must be non-empty and contain no NUL bytes"
                        )));
                    }
                    for arg in &upstream.args {
                        if arg.contains('\0') {
                            return Err(ConfigError::Validation(format!(
                                "upstreams.{name}.args must not contain NUL bytes"
                            )));
                        }
                    }
                    if upstream.url.is_some() {
                        return Err(ConfigError::Validation(format!(
                            "upstreams.{name}: transport = 'stdio' cannot specify 'url'"
                        )));
                    }
                }
                UpstreamTransport::Http => {
                    let Some(url) = &upstream.url else {
                        return Err(ConfigError::Validation(format!(
                            "upstreams.{name}: transport = 'http' requires a valid 'url'"
                        )));
                    };
                    if !(url.starts_with("http://") || url.starts_with("https://"))
                        || url.chars().any(|c| c.is_whitespace() || c.is_control())
                    {
                        return Err(ConfigError::Validation(format!(
                            "upstreams.{name}.url '{url}' must be a valid http:// or https:// URL"
                        )));
                    }
                    if upstream.command.is_some()
                        || !upstream.args.is_empty()
                        || !upstream.env_allow.is_empty()
                    {
                        return Err(ConfigError::Validation(format!(
                            "upstreams.{name}: transport = 'http' cannot specify 'command', 'args' or 'env_allow'"
                        )));
                    }
                }
            }

            for root in &upstream.allowed_roots {
                let raw = root.to_string_lossy();
                if raw.is_empty() || raw.contains('\0') {
                    return Err(ConfigError::Validation(format!(
                        "upstreams.{name}.allowed_roots contains an empty or NUL path"
                    )));
                }
                if !root.is_absolute() {
                    return Err(ConfigError::Validation(format!(
                        "upstreams.{name}.allowed_roots entry '{}' must be an absolute path",
                        root.display()
                    )));
                }
                if root.components().any(|c| matches!(c, Component::ParentDir)) {
                    return Err(ConfigError::Validation(format!(
                        "upstreams.{name}.allowed_roots entry '{}' must not contain '..'",
                        root.display()
                    )));
                }
            }

            for key in upstream.declared_text_fields.keys() {
                let valid = key.split_once('.').is_some_and(|(tool, field)| {
                    TOOL_PART_RE.is_match(tool)
                        && !field.is_empty()
                        && !field.contains('*')
                        && !field.chars().any(char::is_control)
                });
                if !valid {
                    return Err(ConfigError::Validation(format!(
                        "upstreams.{name}.declared_text_fields key '{key}' must be '<tool>.<field>' without wildcards"
                    )));
                }
            }

            for tool in &upstream.trusted_output_tools {
                if !TOOL_PART_RE.is_match(tool) {
                    return Err(ConfigError::Validation(format!(
                        "upstreams.{name}.trusted_output_tools entry '{tool}' must be an exact tool name without wildcards"
                    )));
                }
            }

            for tool in upstream
                .egress_tools
                .iter()
                .chain(upstream.mutating_tools.iter())
                .chain(upstream.private_tools.iter())
                .chain(upstream.ask_after_outside_text.iter())
            {
                if tool != "*"
                    && !TOOL_PART_RE.is_match(tool)
                    && validate_tool_pattern(tool).is_err()
                {
                    return Err(ConfigError::Validation(format!(
                        "upstreams.{name} tool classification entry '{tool}' is invalid"
                    )));
                }
            }
        }
        Ok(())
    }

    fn validate_agents(&self) -> Result<(), ConfigError> {
        let mut teams: BTreeMap<&str, u32> = BTreeMap::new();
        for (agent_id, auth) in &self.agents {
            if agent_id == "*" || agent_id.is_empty() || !AGENT_ID_RE.is_match(agent_id) {
                return Err(ConfigError::Validation(format!(
                    "agents.{agent_id}: agent id must be a concrete non-wildcard identifier matching ^[a-zA-Z0-9][a-zA-Z0-9._:@/-]*$"
                )));
            }
            decode_hex32_lower(&auth.token_sha256).map_err(|msg| {
                ConfigError::Validation(format!("agents.{agent_id}.token_sha256: {msg}"))
            })?;
            if let Some(user_id) = &auth.user_id
                && !AGENT_ID_RE.is_match(user_id)
            {
                return Err(ConfigError::Validation(format!(
                    "agents.{agent_id}.user_id '{user_id}' must match ^[a-zA-Z0-9][a-zA-Z0-9._:@/-]*$"
                )));
            }
            if let Some(upstreams) = &auth.allowed_upstreams {
                for upstream in upstreams {
                    if !UPSTREAM_NAME_RE.is_match(upstream) {
                        return Err(ConfigError::Validation(format!(
                            "agents.{agent_id}.allowed_upstreams contains invalid upstream name '{upstream}'"
                        )));
                    }
                }
            }
            for tool in &auth.read_tools {
                self.validate_read_tool(agent_id, tool)?;
            }
            self.validate_agent_parents(agent_id)?;
            if let Some(team) = &auth.team {
                if !AGENT_ID_RE.is_match(team) {
                    return Err(ConfigError::Validation(format!(
                        "agents.{agent_id}.team '{team}' must match ^[a-zA-Z0-9][a-zA-Z0-9._:@/-]*$"
                    )));
                }
                if auth.trusted_harness {
                    return Err(ConfigError::Validation(format!(
                        "agents.{agent_id}: a trusted_harness starts each session clean, so it can't share labels with team '{team}'"
                    )));
                }
                *teams.entry(team).or_default() += 1;
            }
        }
        // A team of one is most likely a misspelled name.
        if let Some((team, _)) = teams.iter().find(|(_, members)| **members == 1) {
            return Err(ConfigError::Validation(format!(
                "team '{team}' has only one agent; give every agent in it the same team name"
            )));
        }
        Ok(())
    }

    /// A `read_tools` entry names one tool, and not one that can change things: no wildcards, no
    /// shell, and nothing the same file lists under `mutating_tools`.
    fn validate_read_tool(&self, agent_id: &str, entry: &str) -> Result<(), ConfigError> {
        let invalid = |why: &str| {
            Err(ConfigError::Validation(format!(
                "agents.{agent_id}.read_tools entry '{entry}' {why}"
            )))
        };
        let Ok(ToolPattern::Exact { upstream, .. }) = validate_tool_pattern(entry) else {
            return invalid("must be one exact tool name, '<upstream>__<tool>'");
        };
        if is_shell_tool(&entry.to_ascii_lowercase()) {
            return invalid("is a shell, which can change anything");
        }
        let tool = &entry[upstream.len() + 2..];
        if self.upstreams.get(upstream).is_some_and(|u| {
            u.mutating_tools
                .iter()
                .any(|t| t == "*" || t == tool || t == entry)
        }) {
            return invalid("is also listed in that upstream's mutating_tools");
        }
        Ok(())
    }

    /// Every `parent` must be a configured agent, and following parents must reach an end.
    fn validate_agent_parents(&self, agent_id: &str) -> Result<(), ConfigError> {
        let mut seen = vec![agent_id];
        let mut current = agent_id;
        while let Some(parent) = self.agents.get(current).and_then(|a| a.parent.as_deref()) {
            if !self.agents.contains_key(parent) {
                return Err(ConfigError::Validation(format!(
                    "agents.{current}.parent '{parent}' is not a configured agent"
                )));
            }
            if seen.contains(&parent) {
                return Err(ConfigError::Validation(format!(
                    "agents.{agent_id}.parent forms a loop through '{parent}'"
                )));
            }
            seen.push(parent);
            current = parent;
        }
        Ok(())
    }

    fn validate_telemetry(&self) -> Result<(), ConfigError> {
        let cfg = &self.telemetry;

        if cfg.batch_size == 0 {
            return Err(ConfigError::Validation(
                "telemetry.batch_size must be greater than 0".to_string(),
            ));
        }

        if cfg.flush_interval_secs == 0 {
            return Err(ConfigError::Validation(
                "telemetry.flush_interval_secs must be greater than 0".to_string(),
            ));
        }

        if let Some(otlp) = &cfg.otlp {
            if !(otlp.endpoint.starts_with("http://") || otlp.endpoint.starts_with("https://"))
                || otlp
                    .endpoint
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(ConfigError::Validation(format!(
                    "telemetry.otlp.endpoint '{}' must be a valid http:// or https:// URL",
                    otlp.endpoint
                )));
            }

            for (header_name, env_var) in &otlp.headers_env {
                if !HTTP_HEADER_NAME_RE.is_match(header_name) {
                    return Err(ConfigError::Validation(format!(
                        "telemetry.otlp.headers_env header name '{header_name}' is invalid"
                    )));
                }
                if !ENV_VAR_NAME_RE.is_match(env_var) {
                    return Err(ConfigError::Validation(format!(
                        "telemetry.otlp.headers_env['{header_name}'] must be an environment variable name \
                         (^[A-Za-z_][A-Za-z0-9_]*$), never a plaintext secret"
                    )));
                }
            }
        }

        if let Some(webhook) = &cfg.webhook {
            if !(webhook.url.starts_with("http://") || webhook.url.starts_with("https://"))
                || webhook
                    .url
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(ConfigError::Validation(format!(
                    "telemetry.webhook.url '{}' must be a valid http:// or https:// URL",
                    webhook.url
                )));
            }

            if let Some(secret_env) = &webhook.secret_env
                && !ENV_VAR_NAME_RE.is_match(secret_env)
            {
                return Err(ConfigError::Validation(
                    "telemetry.webhook.secret_env must be an environment variable name \
                     (^[A-Za-z_][A-Za-z0-9_]*$), never a plaintext secret"
                        .to_string(),
                ));
            }
        }

        Ok(())
    }

    fn validate_spend_caps(&self) -> Result<(), ConfigError> {
        let Some(caps) = &self.spend_caps else {
            return Ok(());
        };

        if caps.per_session_max < Decimal::ZERO {
            return Err(ConfigError::Validation(format!(
                "spend_caps.per_session_max ({}) must be non-negative",
                caps.per_session_max
            )));
        }
        if caps.per_agent_daily_max < Decimal::ZERO {
            return Err(ConfigError::Validation(format!(
                "spend_caps.per_agent_daily_max ({}) must be non-negative",
                caps.per_agent_daily_max
            )));
        }
        if let Some(user_max) = caps.per_user_daily_max
            && user_max < Decimal::ZERO
        {
            return Err(ConfigError::Validation(format!(
                "spend_caps.per_user_daily_max ({user_max}) must be non-negative"
            )));
        }
        Ok(())
    }

    fn validate_rules(&self) -> Result<(), ConfigError> {
        let mut seen_names = BTreeSet::new();

        for (idx, rule) in self.rules.iter().enumerate() {
            if let Some(name) = &rule.name {
                if !RULE_NAME_RE.is_match(name) {
                    return Err(ConfigError::Validation(format!(
                        "rules[{idx}].name '{name}' is invalid (must match ^[a-zA-Z][a-zA-Z0-9_-]*$)"
                    )));
                }
                if name.starts_with("icy_floor_") {
                    return Err(ConfigError::Validation(format!(
                        "rules[{idx}].name '{name}' uses reserved offline floor π_0 prefix 'icy_floor_'"
                    )));
                }
                if !seen_names.insert(name.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "duplicate rule name '{name}'"
                    )));
                }
            }

            if rule.dry_run && rule.verdict == Verdict::Allow {
                return Err(ConfigError::Validation(format!(
                    "rules[{idx}]: dry_run = true cannot use verdict = 'allow' (cannot override offline floor π_0)"
                )));
            }

            validate_agent_pattern(&rule.agent)
                .map_err(|msg| ConfigError::Validation(format!("rules[{idx}].agent: {msg}")))?;

            if rule.tools.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "rules[{idx}].tools must not be empty (fail-closed invariant)"
                )));
            }

            for tool in &rule.tools {
                validate_tool_pattern(tool).map_err(|msg| {
                    ConfigError::Validation(format!("rules[{idx}].tools '{tool}': {msg}"))
                })?;
            }
        }
        Ok(())
    }

    fn validate_decider(&self) -> Result<(), ConfigError> {
        let cfg = &self.decider;
        if cfg.mode == DeciderMode::Off {
            return Ok(());
        }
        let fail = |msg: &str| Err(ConfigError::Validation(format!("decider.{msg}")));
        let on_this_machine = ["http://127.0.0.1:", "http://[::1]:"];
        if !cfg.laya_url.as_ref().is_some_and(|url| {
            on_this_machine.iter().any(|p| url.starts_with(p)) && !url.contains('@')
        }) {
            return fail("laya_url must be http://127.0.0.1:<port> unless mode is 'off'");
        }
        if cfg.laya_model.as_ref().is_none_or(|m| m.trim().is_empty()) {
            return fail("laya_model is required unless mode is 'off'");
        }
        if cfg.laya_key_file.as_ref().is_some_and(|p| !p.is_absolute()) {
            return fail("laya_key_file must be an absolute path");
        }
        let Some(url) = &cfg.base_url else {
            return fail("base_url is required unless mode is 'off'");
        };
        let local = ["http://127.0.0.1:", "http://localhost:", "http://[::1]:"];
        if url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '@')
            || !(url.starts_with("https://") || local.iter().any(|p| url.starts_with(p)))
        {
            return fail("base_url must be https://, or http:// on this machine, without a login");
        }
        if !cfg.api_key_file.as_ref().is_some_and(|p| p.is_absolute()) {
            return fail("api_key_file must be an absolute path unless mode is 'off'");
        }
        if !self.sealed_handles.enabled {
            return fail(
                "mode needs [sealed_handles] enabled = true, so detected secrets are replaced first",
            );
        }
        Ok(())
    }

    fn validate_loop_brake(&self) -> Result<(), ConfigError> {
        let cfg = &self.loop_brake;
        if cfg.max_calls_per_tool == 0 || cfg.max_calls_per_tool > MAX_LOOP_BRAKE_CALLS {
            return Err(ConfigError::Validation(format!(
                "loop_brake.max_calls_per_tool must be within 1..={MAX_LOOP_BRAKE_CALLS}"
            )));
        }
        if cfg.window_secs == 0 || cfg.window_secs > MAX_LOOP_BRAKE_WINDOW_SECS {
            return Err(ConfigError::Validation(format!(
                "loop_brake.window_secs must be within 1..={MAX_LOOP_BRAKE_WINDOW_SECS}"
            )));
        }
        let ranges = [
            (
                "max_calls_per_agent",
                u64::from(cfg.max_calls_per_agent),
                10_000,
            ),
            (
                "max_refused_per_agent",
                u64::from(cfg.max_refused_per_agent),
                1_000,
            ),
            (
                "freeze_after_refused",
                u64::from(cfg.freeze_after_refused),
                1_000,
            ),
            ("refused_window_secs", cfg.refused_window_secs, 86_400),
            (
                "max_response_bytes",
                cfg.max_response_bytes,
                MAX_UPSTREAM_RESPONSE_BYTES,
            ),
            ("max_export_bytes", cfg.max_export_bytes, MAX_EXPORT_BYTES),
            ("max_export_rows", cfg.max_export_rows, MAX_EXPORT_ROWS),
            ("export_window_secs", cfg.export_window_secs, 86_400),
        ];
        for (name, value, max) in ranges {
            if value == 0 || value > max {
                return Err(ConfigError::Validation(format!(
                    "loop_brake.{name} must be within 1..={max}"
                )));
            }
        }
        if cfg.freeze_after_refused < cfg.max_refused_per_agent {
            return Err(ConfigError::Validation(
                "loop_brake.freeze_after_refused must be at least max_refused_per_agent"
                    .to_string(),
            ));
        }
        if cfg.verdict == Verdict::Allow {
            return Err(ConfigError::Validation(
                "loop_brake.verdict must be 'ask' or 'deny', never 'allow'".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_temporal_rules(&self) -> Result<(), ConfigError> {
        let mut seen_names = BTreeSet::new();

        for (idx, rule) in self.temporal_rules.iter().enumerate() {
            if !RULE_NAME_RE.is_match(&rule.name) {
                return Err(ConfigError::Validation(format!(
                    "temporal_rules[{idx}].name '{}' is invalid (must match ^[a-zA-Z][a-zA-Z0-9_-]*$)",
                    rule.name
                )));
            }
            if !seen_names.insert(rule.name.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate temporal_rules name '{}'",
                    rule.name
                )));
            }

            validate_agent_pattern(&rule.agent).map_err(|msg| {
                ConfigError::Validation(format!("temporal_rules[{}].agent: {msg}", rule.name))
            })?;

            if rule.tools.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "temporal_rules[{}].tools must not be empty (fail-closed invariant)",
                    rule.name
                )));
            }
            for tool in &rule.tools {
                validate_tool_pattern(tool).map_err(|msg| {
                    ConfigError::Validation(format!(
                        "temporal_rules[{}].tools '{tool}': {msg}",
                        rule.name
                    ))
                })?;
            }

            if let Some(watch_tools) = &rule.watch_tools {
                if watch_tools.is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "temporal_rules[{}].watch_tools must not be empty when specified",
                        rule.name
                    )));
                }
                for tool in watch_tools {
                    validate_tool_pattern(tool).map_err(|msg| {
                        ConfigError::Validation(format!(
                            "temporal_rules[{}].watch_tools '{tool}': {msg}",
                            rule.name
                        ))
                    })?;
                }
            }

            if let Some(verdicts) = &rule.watch_verdicts
                && verdicts.is_empty()
            {
                return Err(ConfigError::Validation(format!(
                    "temporal_rules[{}].watch_verdicts must not be empty when specified",
                    rule.name
                )));
            }

            if rule.window_secs == 0 || rule.window_secs > MAX_TEMPORAL_WINDOW_SECS {
                return Err(ConfigError::Validation(format!(
                    "temporal_rules[{}].window_secs ({}) must be within 1..={}",
                    rule.name, rule.window_secs, MAX_TEMPORAL_WINDOW_SECS
                )));
            }

            if rule.threshold == 0 || rule.threshold > i64::MAX as u64 {
                return Err(ConfigError::Validation(format!(
                    "temporal_rules[{}].threshold ({}) must be within 1..={}",
                    rule.name,
                    rule.threshold,
                    i64::MAX
                )));
            }

            if rule.verdict == Verdict::Allow {
                return Err(ConfigError::Validation(format!(
                    "temporal_rules[{}].verdict must be 'ask' or 'deny', never 'allow'",
                    rule.name
                )));
            }
        }
        Ok(())
    }

    fn validate_sealed_handles(&self) -> Result<(), ConfigError> {
        let cfg = &self.sealed_handles;

        if cfg.enabled && cfg.kinds.is_empty() {
            return Err(ConfigError::Validation(
                "sealed_handles.kinds must not be empty when sealed_handles.enabled = true \
                 (omit 'kinds' to default to all supported kinds, or specify at least one kind)"
                    .to_string(),
            ));
        }

        for kind in &cfg.kinds {
            if !SUPPORTED_SEALED_HANDLE_KINDS.contains(&kind.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "sealed_handles.kinds contains unsupported kind '{kind}'; supported kinds are: {}",
                    SUPPORTED_SEALED_HANDLE_KINDS.join(", ")
                )));
            }
        }

        for (tool, paths) in &cfg.allowed_sinks {
            validate_sealed_sink_tool(tool)?;

            if paths.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "sealed_handles.allowed_sinks['{tool}'] must not be empty (fail-closed invariant)"
                )));
            }

            for path in paths {
                validate_sealed_sink_path(tool, path)?;
            }
        }

        let mut seen_redact = BTreeSet::new();
        for spec in &cfg.redact_fields {
            validate_redact_field_spec(spec)?;
            if !seen_redact.insert(spec.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate sealed_handles.redact_fields entry '{spec}'"
                )));
            }
        }

        Ok(())
    }
}

fn validate_redact_field_spec(spec: &str) -> Result<(), ConfigError> {
    if spec.is_empty() || spec.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ConfigError::Validation(format!(
            "sealed_handles.redact_fields entry '{spec}' must be non-empty without whitespace or control characters"
        )));
    }

    let Some((tool_pattern, field_path)) = spec.split_once('.') else {
        return Err(ConfigError::Validation(format!(
            "sealed_handles.redact_fields entry '{spec}' must use '<tool_pattern>.<field_path>' format (e.g. 'gmail__send.body')"
        )));
    };

    validate_tool_pattern(tool_pattern).map_err(|msg| {
        ConfigError::Validation(format!(
            "sealed_handles.redact_fields entry '{spec}' has invalid tool prefix '{tool_pattern}': {msg}"
        ))
    })?;

    if field_path.is_empty() {
        return Err(ConfigError::Validation(format!(
            "sealed_handles.redact_fields entry '{spec}' must specify a non-empty field path after '.'"
        )));
    }

    for segment in field_path.split('.') {
        if !REDACT_FIELD_SEG_RE.is_match(segment) {
            return Err(ConfigError::Validation(format!(
                "sealed_handles.redact_fields entry '{spec}' contains invalid field segment '{segment}' (must match ^[A-Za-z0-9_-]+$)"
            )));
        }
    }

    Ok(())
}

/// Program names that can start any other program, so a tool named after one runs commands.
const COMMAND_PROGRAM_TOOLS: &[&str] = &[
    "bun",
    "cargo",
    "deno",
    "docker",
    "git",
    "make",
    "node",
    "npm",
    "npx",
    "osascript",
    "perl",
    "pip",
    "pnpm",
    "python",
    "python3",
    "ruby",
    "ssh",
    "uv",
    "uvx",
    "yarn",
];

/// Upstreams whose every tool runs commands or code.
const COMMAND_UPSTREAMS: &[&str] = &[
    "shell",
    "sh",
    "bash",
    "zsh",
    "cmd",
    "powershell",
    "pwsh",
    "exec",
    "terminal",
    "process",
    "python",
    "node",
];

/// Argument names that carry a command line or source code.
const COMMAND_ARGUMENTS: &[&str] = &["argv", "cmd", "code", "command", "commands", "script"];

/// Whether a call can run an arbitrary command: by its server, its tool name or its arguments.
/// Two such calls to one tool can do entirely different things, so approving one says nothing
/// about the next.
#[must_use]
pub fn runs_commands(namespaced_tool: &str, args: &serde_json::Value) -> bool {
    let name = namespaced_tool.to_ascii_lowercase();
    let (upstream, tool) = name.split_once("__").unwrap_or(("", name.as_str()));
    is_shell_tool(&name)
        || is_shell_tool(tool)
        || COMMAND_UPSTREAMS.contains(&upstream)
        || COMMAND_PROGRAM_TOOLS.contains(&tool)
        || args.as_object().is_some_and(|args| {
            args.keys()
                .any(|key| COMMAND_ARGUMENTS.contains(&key.to_ascii_lowercase().as_str()))
        })
}

/// `tool_lc` must be lowercase.
fn is_shell_tool(tool_lc: &str) -> bool {
    FORBIDDEN_SHELL_EXACT_TOOLS.contains(&tool_lc)
        || FORBIDDEN_SHELL_TOOL_PREFIXES
            .iter()
            .any(|prefix| tool_lc.starts_with(prefix))
        || FORBIDDEN_SHELL_TOOL_SUFFIXES
            .iter()
            .any(|suffix| tool_lc.ends_with(suffix))
}

fn validate_sealed_sink_tool(tool: &str) -> Result<(), ConfigError> {
    if tool.is_empty() || tool.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ConfigError::Validation(format!(
            "sealed_handles.allowed_sinks tool '{tool}' must be non-empty without whitespace or control characters"
        )));
    }

    if tool.contains('*') {
        return Err(ConfigError::Validation(format!(
            "sealed_handles.allowed_sinks tool '{tool}' must not contain '*' wildcards (fail-closed invariant)"
        )));
    }

    let tool_lc = tool.to_ascii_lowercase();
    if is_shell_tool(&tool_lc) {
        return Err(ConfigError::Validation(format!(
            "sealed_handles.allowed_sinks tool '{tool}' is forbidden: shell/command execution sinks may never rehydrate sealed handles"
        )));
    }

    if tool.contains("__") {
        match validate_tool_pattern(tool) {
            Ok(ToolPattern::Exact { .. }) => {}
            Ok(ToolPattern::Any | ToolPattern::UpstreamWildcard(_)) => {
                return Err(ConfigError::Validation(format!(
                    "sealed_handles.allowed_sinks tool '{tool}' must be a concrete tool name without wildcards"
                )));
            }
            Err(msg) => {
                return Err(ConfigError::Validation(format!(
                    "sealed_handles.allowed_sinks tool '{tool}' is invalid: {msg}"
                )));
            }
        }
    } else if !TOOL_PART_RE.is_match(tool) {
        return Err(ConfigError::Validation(format!(
            "sealed_handles.allowed_sinks tool '{tool}' is invalid: must be a concrete tool identifier"
        )));
    }

    Ok(())
}

fn validate_sealed_sink_path(tool: &str, path: &str) -> Result<(), ConfigError> {
    if path.is_empty() || path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ConfigError::Validation(format!(
            "sealed_handles.allowed_sinks['{tool}'] path '{path}' must be non-empty without whitespace or control characters"
        )));
    }

    if !SEALED_SINK_PATH_RE.is_match(path) {
        return Err(ConfigError::Validation(format!(
            "sealed_handles.allowed_sinks['{tool}'] path '{path}' must be a strict concrete JSONPath \
             '$.<seg>(.<seg>)*' with [A-Za-z0-9_-]+ segments (no '*', '..', or '[...]')"
        )));
    }

    let body = path
        .strip_prefix("$.")
        .expect("SEALED_SINK_PATH_RE guarantees '$.' prefix");
    for segment in body.split('.') {
        let seg_lc = segment.to_ascii_lowercase();
        if FORBIDDEN_COMMAND_PATH_SEGMENTS.contains(&seg_lc.as_str()) {
            return Err(ConfigError::Validation(format!(
                "sealed_handles.allowed_sinks['{tool}'] path '{path}' targets forbidden command execution field '{segment}'"
            )));
        }
        if FORBIDDEN_BODY_PATH_SEGMENTS.contains(&seg_lc.as_str()) {
            return Err(ConfigError::Validation(format!(
                "sealed_handles.allowed_sinks['{tool}'] path '{path}' targets forbidden free-form message/body field '{segment}'"
            )));
        }
    }

    Ok(())
}

/// Validates an MCP upstream name (must not contain `"__"` delimiter).
pub(crate) fn validate_upstream_name(name: &str) -> Result<(), ConfigError> {
    if name.is_empty() || name.contains("__") || !UPSTREAM_NAME_RE.is_match(name) {
        return Err(ConfigError::Validation(format!(
            "invalid upstream name '{name}': must match ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ and not contain '__'"
        )));
    }
    Ok(())
}

/// Validates an agent pattern (`"*"` or concrete agent identifier).
pub(crate) fn validate_agent_pattern(agent: &str) -> Result<(), String> {
    if agent == "*" {
        return Ok(());
    }
    if agent.is_empty() || !AGENT_ID_RE.is_match(agent) {
        return Err(format!(
            "invalid agent '{agent}': must be '*' or match ^[a-zA-Z0-9][a-zA-Z0-9._:@/-]*$"
        ));
    }
    Ok(())
}

/// Parsed form of a validated tool pattern from `icy.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ToolPattern<'a> {
    /// Matches any tool on any upstream (`"*"`).
    Any,
    /// Matches any tool on a specific upstream (`"<upstream>__*"`).
    UpstreamWildcard(&'a str),
    /// Matches an exact namespaced tool (`"<upstream>__<tool>"`).
    Exact {
        upstream: &'a str,
        namespaced: &'a str,
    },
}

/// Validates and parses a tool pattern (`"*"`, `"<upstream>__*"`, or `"<upstream>__<tool>"`).
pub(crate) fn validate_tool_pattern(pattern: &str) -> Result<ToolPattern<'_>, String> {
    if pattern == "*" {
        return Ok(ToolPattern::Any);
    }

    let Some((upstream, tool)) = pattern.split_once("__") else {
        return Err("must be '*', '<upstream>__*', or namespaced '<upstream>__<tool>'".to_string());
    };

    if upstream.is_empty() || upstream.contains("__") || !UPSTREAM_NAME_RE.is_match(upstream) {
        return Err(format!("invalid upstream prefix '{upstream}'"));
    }

    if tool == "*" {
        return Ok(ToolPattern::UpstreamWildcard(upstream));
    }

    if tool.is_empty() || tool.contains("__") || !TOOL_PART_RE.is_match(tool) {
        return Err(format!("invalid tool suffix '{tool}'"));
    }

    Ok(ToolPattern::Exact {
        upstream,
        namespaced: pattern,
    })
}

/// Loads all `.cedar` files from `dir` in deterministic lexicographic filename order.
///
/// Fails closed if `dir` does not exist, is not a directory, contains a symlinked `.cedar` file,
/// contains unparseable Cedar syntax, or contains unlinked Cedar policy templates.
pub fn load_extra_cedar_policies(dir: &Path) -> Result<(PolicySet, usize), ConfigError> {
    let dir_meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ConfigError::ExtraCedarDirNotFound(dir.to_path_buf()));
        }
        Err(source) => {
            return Err(ConfigError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    };

    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(ConfigError::ExtraCedarDirNotFound(dir.to_path_buf()));
    }

    let read_dir = std::fs::read_dir(dir).map_err(|source| ConfigError::Io {
        path: dir.to_path_buf(),
        source,
    })?;

    let mut cedar_files: Vec<(String, PathBuf)> = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|source| ConfigError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let is_cedar = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext == "cedar");
        if !is_cedar {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy().into_owned();
        cedar_files.push((file_name, path));
    }

    // Deterministic lexicographic ordering across filesystems.
    cedar_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut combined = PolicySet::new();
    let mut loaded_count: usize = 0;

    for (file_name, path) in cedar_files {
        let meta = std::fs::symlink_metadata(&path).map_err(|source| ConfigError::Io {
            path: path.clone(),
            source,
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(ConfigError::Validation(format!(
                "refusing non-regular or symlinked policy file in extra_cedar_dir: {}",
                path.display()
            )));
        }

        let content = std::fs::read_to_string(&path).map_err(|source| ConfigError::Io {
            path: path.clone(),
            source,
        })?;

        let file_pset = PolicySet::from_str(&content).map_err(Box::new)?;

        if file_pset.templates().next().is_some() {
            return Err(ConfigError::Validation(format!(
                "Cedar policy templates with slots are not permitted in extra_cedar_dir file '{}'",
                file_name
            )));
        }

        let mut policies: Vec<_> = file_pset.policies().cloned().collect();
        policies.sort_by_key(|a| a.id().to_string());

        let stem = sanitize_policy_id_segment(
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("policy"),
        );

        for (idx, policy) in policies.into_iter().enumerate() {
            let orig_id = sanitize_policy_id_segment(policy.id().as_ref());
            let new_id = PolicyId::new(format!("icy_extra_{stem}_{idx}_{orig_id}"));
            let renamed = policy.new_id(new_id);
            combined.add(renamed).map_err(Box::new)?;
            loaded_count += 1;
        }
    }

    tracing::debug!(
        dir = %dir.display(),
        policies = loaded_count,
        "loaded extra Cedar policies"
    );

    Ok((combined, loaded_count))
}

fn sanitize_policy_id_segment(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn decode_hex32_lower(input: &str) -> Result<[u8; 32], String> {
    if input.len() != 64 {
        return Err(format!(
            "expected exactly 64 lowercase hex characters, got {} bytes",
            input.len()
        ));
    }
    let bytes = input.as_bytes();
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_lower_nibble(chunk[0])?;
        let lo = decode_lower_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_lower_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        other => Err(format!(
            "expected lowercase hex character [0-9a-f], got byte 0x{other:02x}"
        )),
    }
}
