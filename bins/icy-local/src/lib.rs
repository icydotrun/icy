#![forbid(unsafe_code)]

//! Local MCP security gateway (`icy-local`) library entry points.
//!
//! Exposes:
//! - [`freeze`]: Atomic/`RwLock` fail-closed freeze latch (`Global`/`Device`/`Agent`/`Session`)
//! - [`upstream`]: `stdio` & `http` MCP upstream manager with `{upstream}__{tool}` namespacing
//!   and dual SHA-256 schema pinning (`ToolPinRegistry` + `SqliteStore`)
//! - [`relay`]: Persistent outbound Ed25519-authenticated WSS relay client with jittered backoff
//! - [`gateway`]: Full 7-step hot-path pipeline (`FreezeLatch` → JSON-RPC gate → `icy-canon` →
//!   `icy-pdp` → optional `SemanticDecider` → `icy-approve` → upstream forward & audit)
//! - [`server`]: Inbound MCP Streamable HTTP / SSE server (`127.0.0.1:8737/mcp`) and loopback
//!   admin routes (`/healthz`, `/admin/freeze`, `/admin/unfreeze`, `/admin/pins/*`)
//! - [`keys`]: Local `0600` Ed25519 device keypair generation & pairing URL builder
//! - [`cli`]: `clap` CLI (`icy init`, `icy up`, `icy login`, `icy freeze`/`unfreeze`,
//!   `icy log local`, `icy pin refresh`)

pub mod cli;
pub mod decider;
pub mod decider_context;
pub mod discord;
pub mod doctor;
pub mod error;
pub mod extract;
pub mod freeze;
pub mod gateway;
mod held;
pub mod hook;
pub mod incident;
pub mod ingress;
pub mod keys;
pub mod mcp;
pub mod mcp_admin;
pub mod pin_diff;
pub mod pin_update;
pub mod policy_sync;
mod receipt_record;
pub mod receipts;
pub mod relay;
pub mod replay;
mod requests;
pub mod sanitize;
pub mod selftest;
pub mod server;
pub mod service;
pub mod slack;
pub mod telegram;
pub mod telemetry;
pub mod tools_size;
pub mod upstream;

pub use icy_approve::{ApprovalError, ApprovalLease, LeaseMatch, LeaseStore};
pub use icy_canon::CanonError;
pub use icy_config::ConfigError;
pub use icy_decider::{DeciderError, OwnerApprovalReset};
pub use icy_intent::{
    BackTranslation, CompiledSessionPolicy, IntentCompiler, IntentError, TrustedPromptInput,
};
pub use icy_pdp::PdpError;
pub use icy_store_sqlite::{
    AuditHmacKey, DryRunHit, DryRunImpactRow, ErasureChainVerification, ErasureLedgerHandle,
    ErasureLogEntry, ErasureOptions, ErasureReport, IncidentFilter, IndexedAuditRow,
    RecentRunSummary, ReplayFilter, StoreError,
};
pub use icy_types::{
    CanaryEvent, DecisionStatus, FreezeScope, RedactedAuditEvent, SealedHandle, Verdict,
};
pub use icy_vault::{
    AllowedSinks, CanaryEngine, CanaryKind, SealedVault, SecretKind, SeededCanary, VaultError,
};

pub use crate::cli::{
    Cli, CliFreezeScope, CliHeadKind, CliVerdict, Command, DreamCommand, ErasureLogCommand,
    IncidentCommand, InitOutput, LogCommand, LoginOutput, MlCommand, PinCommand, STARTER_ICY_TOML,
    ServiceCommand, StagedCommand, ToolsCommand, build_incident_filter, execute_cli,
    format_erasure_report, format_erasure_verify_output, format_init_output, generate_agent_token,
    run_auditd_once, run_doctor, run_dream_list, run_dream_run, run_erase_recipient,
    run_freeze_command, run_init, run_init_with_options, run_log_local, run_login, run_mcp_admin,
    run_ml_status, run_ml_unlearn, run_pin_refresh, run_selftest, run_staged_clear, run_up,
    run_verify_erasure_log, run_verify_erasure_log_with_options,
};
pub use crate::decider::{
    DeciderOutcome, IcyDeciderAdapter, NoopDecider, SemanticDecider, decider_from_settings,
};
pub use crate::decider_context::DeciderContext;
pub use crate::doctor::{
    AgentCoverageFinding, AgentCoverageStatus, CheckStatus, DoctorOptions, DoctorReport,
    DoctorSummary, HealthCheckResult, format_doctor_report, run_doctor_audit,
};
pub use crate::error::{LocalError, LocalResult};
pub use crate::freeze::{
    FREEZE_STATE_FILENAME, FreezeEntry, FreezeLatch, FreezeMatch, FreezeNotification, FreezeSource,
};
pub use crate::gateway::{
    CheckRequest, CheckResponse, ERROR_CODE_ACTION_STAGED, ERROR_CODE_APPROVAL_RELAY_DISCONNECTED,
    ERROR_CODE_CANARY_TRIPPED, ERROR_CODE_NO_APPROVER_LINKED, ERROR_CODE_RECORD_FAILED,
    ERROR_CODE_SEALED_HANDLE_SINK_DENIED, ERROR_CODE_STAGED_QUEUE_FULL,
    ERROR_CODE_UPSTREAM_NOT_ALLOWED, ERROR_CODE_WATCH_ONLY, Gateway, GatewayHealth, GatewayOptions,
    GatewayRuntimeHandle, GatewaySseEvent, MAX_PENDING_STAGED_ACTIONS_GLOBAL, ToolCallInput,
    ToolCallOutcome, WatchOnlyRecord,
};
pub use crate::hook::{
    DEFAULT_HOOK_GATEWAY_URL, DEFAULT_HOOK_TIMEOUT, HOOK_EXIT_ALLOW, HOOK_EXIT_BLOCKED,
    HOOK_UNREACHABLE_STDERR, HookDecision, HookOptions, evaluate_hook_stdin, parse_hook_payload,
};
pub use crate::incident::{
    DEFAULT_INCIDENT_MAX_BYTES, DEFAULT_INCIDENT_MAX_ROWS, ExportedAuditRow, ExportedCanaryMeta,
    ExportedDryRunHit, ExportedEventMeta, ExportedEventRow, ExportedOutcomeRow, ExportedPinMeta,
    HARD_MAX_INCIDENT_BYTES, HARD_MAX_INCIDENT_ROWS, INCIDENT_BUNDLE_SCHEMA_VERSION,
    IncidentBundleV1, IncidentExportOptions, build_incident_bundle, run_incident_export,
};
#[cfg(unix)]
pub use crate::ingress::bind_unix_listener;
pub use crate::ingress::{
    AgentAuthenticator, AuthError, AuthMethod, AuthenticatedAgent, DEFAULT_UNIX_SOCKET_FILENAME,
    HEADER_ICY_AGENT, HEADER_ICY_AGENT_ID, HEADER_ICY_TASK, OriginError, UnixConnectInfo,
    UnixPeerCred, UnixSocketCleanup, check_origin_headers, default_xdg_socket_path,
    origin_guard_middleware, sha256_token_bytes, sha256_token_hex, validate_loopback_origin,
};
pub use crate::keys::{
    ADMIN_TOKEN_FILENAME, AUDIT_HMAC_KEY_FILENAME, ArgsHashKey, DEVICE_KEY_FILENAME,
    DEVICE_META_FILENAME, DeviceIdentityMetadata, DeviceKeyPair, build_pairing_url,
    generate_audit_hmac_key, load_admin_token, load_audit_hmac_key, load_or_create_admin_token,
    load_or_generate_audit_hmac_key, parse_verifying_key_hex,
};
pub use crate::mcp::{
    ClassifiedResourceUri, ConfinedFileResourceFetcher, DenyAllResourceFetcher,
    ERROR_CODE_ELICITATION_DENIED, ERROR_CODE_RESOURCE_FETCH_UNAVAILABLE,
    ERROR_CODE_RESOURCE_READ_ASK, ERROR_CODE_RESOURCE_READ_CANON_DENIED,
    ERROR_CODE_RESOURCE_READ_DENIED, ERROR_CODE_SAMPLING_DENIED,
    ERROR_CODE_SAMPLING_SENSITIVE_DENIED, MCP_RESOURCES_READ_NAMESPACED, MCP_RESOURCES_READ_TOOL,
    MCP_RESOURCES_READ_UPSTREAM, METHOD_ELICITATION_CREATE, METHOD_RESOURCES_READ,
    METHOD_SAMPLING_CREATE_MESSAGE, NonToolContext, NonToolDenial, NonToolMcpGate,
    ResourceBlockKind, ResourceFetcher, ResourceReadOutcome, ResourceTaintReport,
    classify_resource_response_taint, evaluate_elicitation_create,
    evaluate_sampling_create_message, inspect_upstream_request, sanitize_mcp_value,
    sanitize_upstream_message, strip_untrusted_annotations, validate_and_classify_resource_uri,
};
pub use crate::mcp_admin::{
    ALLOWED_ADMIN_TOOLS, DEFAULT_DRY_RUN_WINDOW_HOURS, DEFAULT_RECENT_RUNS_LIMIT,
    DryRunImpactProvider, MAX_DRY_RUN_WINDOW_HOURS, MAX_RECENT_RUNS_LIMIT,
    MCP_ADMIN_PROTOCOL_VERSION, MCP_ADMIN_SERVER_NAME, McpAdminServer, SqliteDryRunImpactProvider,
    StaticDryRunImpactProvider, ensure_distinct_draft_path,
};
pub use crate::pin_diff::{
    DEFAULT_PIN_DIFF_MAX_TOOLS, HARD_MAX_PIN_DIFF_TOOLS, MAX_PIN_DIFF_FILE_BYTES,
    PIN_DIFF_ADVISORY_NOTICE, PIN_DIFF_SCHEMA_VERSION, PIN_FLAG_ADDITIONAL_PROPERTIES_LOOSENED,
    PIN_FLAG_CONTROL_CHARS, PIN_FLAG_DESCRIPTION_GREW_OVER_2X, PIN_FLAG_HIDDEN_BIDI_CHARS,
    PIN_FLAG_NEW_FREE_TEXT_FIELD, PIN_FLAG_PROMPT_INJECTION_MARKERS,
    PIN_FLAG_REQUIRED_FIELD_REMOVED, PinAddedTool, PinChangedTool, PinDiffBaseline, PinDiffOptions,
    PinDiffReportV1, PinPropertyTypeChange, PinRemovedTool, UpstreamPinDiff, compute_pin_diff,
    format_pin_diff_text, run_pin_diff,
};
pub use crate::pin_update::{
    DEFAULT_PIN_DIFF_TTL_SECS, DOMAIN_PIN_APPROVAL_DECISION, PendingPinUpdate, PinUpdateRegistry,
    build_pin_diff_request, compute_tool_bundle_sha256, pin_approval_decision_signing_bytes,
    sign_pin_approval_decision, verify_pin_approval_decision,
};
pub use crate::policy_sync::{apply_policy_sync_frame, apply_policy_sync_frame_with_id};
pub use crate::relay::{
    RelayClientConfig, RelayHandle, RelayHandler, RelayTaskHandle, RelayWaitOutcome,
    decode_cloud_frame, encode_device_frame, reconnect_backoff_ms, validate_relay_url,
};
pub use crate::replay::{
    DEFAULT_REPLAY_MAX_ROWS, HARD_MAX_REPLAY_ROWS, MAX_REPLAY_ESCAPED_NAME_CHARS,
    REPLAY_SCHEMA_VERSION, REPLAY_SCOPE_NOTICE, ReplayCanaryMeta, ReplayDryRunHit, ReplayEntryV1,
    ReplayEscapeStats, ReplayHashKey, ReplayOptions, ReplayOutcomeMeta, ReplayRedactedTarget,
    ReplayReportV1, build_replay_report, compute_replay, format_replay_text, run_replay,
};
pub use crate::sanitize::{
    ExportHashKey, MAX_ESCAPED_NAME_CHARS, RedactedValue, SanitizeStats, allowlist_canary_encoding,
    allowlist_error_code, allowlist_reason_code, escape_untrusted, redact_target_or_path,
    write_private_json_atomic,
};
pub use crate::selftest::{
    ReleaseProofReport, SelfTestCase, format_selftest_report, run_selftest_suite,
};
pub use crate::server::{
    AdminEraseRequest, AdminFreezeRequest, AdminFreezeResponse, AdminLabelsClearRequest,
    AdminLabelsClearResponse, AdminStagedClearRequest, AdminStagedClearResponse,
    DEFAULT_KEEPALIVE_INTERVAL, DEFAULT_MAX_BODY_BYTES, ServerConfig, bind_and_serve, build_router,
    serve_on_listener,
};
#[cfg(unix)]
pub use crate::server::{bind_and_serve_unix, serve_on_unix_listener};
pub use crate::service::{
    LINUX_SERVICE_FILENAME, MACOS_LAUNCHD_LABEL, MACOS_PLIST_FILENAME, ServiceOptions,
    ServiceReport, ServiceTarget, format_service_report, render_launchd_plist, render_systemd_unit,
    run_service_install, run_service_status, run_service_uninstall, service_file_path,
};
pub use crate::telemetry::{TelemetryExporter, TelemetryExporterOptions, TelemetryTaskHandle};
pub use crate::tools_size::{
    DEFAULT_TOOLS_SIZE_THRESHOLD_TOKENS, DEFAULT_TOOLS_SIZE_TOP, EscapeStats, FLAG_CONTROL_CHARS,
    FLAG_HIDDEN_BIDI_CHARS, FLAG_OVERSIZED, FLAG_PROMPT_INJECTION_MARKERS, MAX_JSON_DEPTH,
    MAX_SCHEMA_FILE_BYTES, MAX_TOOLS_ANALYZED, MAX_TOOLS_SIZE_TOP, TOOLS_SIZE_ADVISORY_NOTICE,
    TOOLS_SIZE_SCHEMA_VERSION, TOOLS_SIZE_WARNING_EXIT_CODE, ToolSizeEntry, ToolsSizeOptions,
    ToolsSizeOutput, ToolsSizeReport, ToolsSizeSource, UpstreamSizeSummary, escape_untrusted_name,
    format_tools_size_text, run_tools_size, run_tools_size_cli,
};
pub use crate::upstream::{
    DEFAULT_UPSTREAM_TIMEOUT, DiscoveredTool, McpListedTool, PinRefreshReport, PinSyncReport,
    RugPullRecord, UpstreamManager,
};
