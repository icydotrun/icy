#![forbid(unsafe_code)]

//! `icy.toml` configuration parser, deterministic Cedar v4.16.0 / SQLite temporal compiler,
//! and load-time `cedar-policy-symcc` floor containment verifier.
//!
//! Compiles user-facing `icy.toml` rules, scopes, and optional `extra_cedar_dir` `.cedar`
//! policies into a strict-validated [`CompiledPolicyBundle`] and proves `A(P) ⊆ A(π_0)` against
//! the offline safety floor using `cedar-policy-symcc = "0.10.0"` + `cvc5` strictly at
//! policy-load time (never on the per-call hot path).

pub mod compiler;
pub mod config;
pub mod error;
mod receipts;
pub mod symcc;

pub use compiler::{
    CEDAR_AGENT_ENTITY_TYPE, CEDAR_INVOKE_ACTION, CEDAR_NAMESPACE, CEDAR_SCHEMA_SRC,
    CEDAR_TOOL_ENTITY_TYPE, CedarEvalContext, CedarEvalOutcome, CompiledPolicyBundle,
    DryRunEvalOutcome, LoweredTemporalQuery, TemporalBindParam, ToolMetadata,
    build_canonical_schema, build_floor_policy_set, classify_tool, compile_and_verify,
    compile_and_verify_file, compile_without_symcc,
};
pub use config::{
    AgentAuthConfig, AnswerTrust, CanaryTokensConfig, CloudConfig, DEFAULT_APPROVAL_TIMEOUT_SECS,
    DEFAULT_FATIGUE_CAP_15M, DEFAULT_LISTEN_ADDR, DEFAULT_TELEMETRY_BATCH_SIZE,
    DEFAULT_TELEMETRY_FLUSH_INTERVAL_SECS, DeciderMode, DeciderSettings, DiscordConfig,
    GatewayConfig, IcyConfig, LoopBrakeConfig, MAX_TEMPORAL_WINDOW_SECS,
    MAX_UPSTREAM_RESPONSE_BYTES, NoApproverBehavior, OtlpConfig, PolicyRule,
    SUPPORTED_CONFIG_VERSION, SUPPORTED_SEALED_HANDLE_KINDS, SealedHandlesConfig, SlackConfig,
    SpendCapsConfig, TelegramConfig, TelemetryConfig, TemporalRule, TemporalScope, UpstreamConfig,
    UpstreamTransport, WebhookConfig, load_extra_cedar_policies, parse_config, runs_commands,
};
pub use error::{ConfigError, FloorViolation};
pub use icy_types::{
    AgentAuthMode, AskMode, AskTimeoutBehavior, AuthStrength, MoneyAmount, RuleOfTwoMode, Verdict,
};
pub use receipts::ReceiptsConfig;
pub use symcc::{SymccProofReport, verify_bounded_by_floor};
