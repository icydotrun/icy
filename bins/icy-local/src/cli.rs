//! `clap` CLI definitions and command handlers for the `icy` local gateway binary.
//!
//! Subcommands:
//! - `icy init [--path icy.toml] [--force]`
//! - `icy up [--config icy.toml] [--db icy.db] ...`
//! - `icy login [--cloud-url ...] [--key-dir ...]`
//! - `icy freeze [--scope global|device|agent|session] [--target ...]`
//! - `icy unfreeze [--scope global|device|agent|session] [--target ...]`
//! - `icy log local [--db ...] [--limit N] [--json]`
//! - `icy pin refresh [--config ...] [--db ...]`

use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use clap::{ArgGroup, Parser, Subcommand, ValueEnum};
use icy_canon::{Ring0Canonicalizer, UrlGuard, UrlGuardPolicy, hex_encode_32};
use icy_config::compile_and_verify_file;
use icy_receipt::ReceiptSigner;
use icy_store_sqlite::{
    ErasureChainVerification, ErasureOptions, ErasureReport, IncidentFilter, ReplayFilter,
    SqliteStore, erasure_ledger_path, open_erasure_ledger_for_append,
};
use icy_types::{AuditRow, FreezeScope, Verdict};
use rand::Rng;
use uuid::Uuid;

use crate::decider::decider_from_settings;
use crate::discord::DiscordChannel;
use crate::error::{LocalError, LocalResult};
use crate::freeze::{FREEZE_STATE_FILENAME, FreezeLatch, FreezeSource};
use crate::gateway::{Gateway, GatewayOptions};
use crate::hook::{DEFAULT_HOOK_GATEWAY_URL, HookOptions, evaluate_hook_stdin};
use crate::incident::{
    DEFAULT_INCIDENT_MAX_BYTES, DEFAULT_INCIDENT_MAX_ROWS, IncidentExportOptions,
    run_incident_export,
};
use crate::ingress::{sha256_token_bytes, sha256_token_hex};
use crate::keys::{
    ADMIN_TOKEN_FILENAME, DeviceKeyPair, build_pairing_url, default_icy_home_dir, load_admin_token,
    load_or_create_admin_token, load_or_generate_audit_hmac_key, parse_verifying_key_hex,
};
use crate::mcp_admin::McpAdminServer;
use crate::pin_diff::{DEFAULT_PIN_DIFF_MAX_TOOLS, PinDiffBaseline, PinDiffOptions, run_pin_diff};
use crate::replay::{DEFAULT_REPLAY_MAX_ROWS, ReplayOptions, run_replay};
use crate::server::{
    AdminEraseRequest, AdminFreezeRequest, AdminFreezeResponse, AdminLabelsClearRequest,
    AdminLabelsClearResponse, AdminStagedClearRequest, AdminStagedClearResponse, ServerConfig,
    bind_and_serve,
};
use crate::service::{
    ServiceOptions, ServiceTarget, format_service_report, run_service_install, run_service_status,
    run_service_uninstall,
};
use crate::slack::SlackChannel;
use crate::telegram::TelegramChannel;
use crate::tools_size::{
    DEFAULT_TOOLS_SIZE_THRESHOLD_TOKENS, DEFAULT_TOOLS_SIZE_TOP, ToolsSizeOptions, ToolsSizeSource,
    run_tools_size_cli,
};
use crate::upstream::{
    DEFAULT_UPSTREAM_TIMEOUT, UpstreamManager, is_explicit_loopback_upstream_url,
};

/// Safe fail-closed starter `icy.toml` v0.1 written by `icy init`.
pub const STARTER_ICY_TOML: &str = r#"version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 120
fatigue_cap_15m = 10
# on_no_approver = "deny" # "deny" (fail-closed default), "stage" (hold in outbox), or "wait" (queue while relay reconnects)

[cloud]
relay_url = "wss://app.icy.run/v1/relay"
enabled = false

# Approve from Telegram with your own bot (made with @BotFather):
# [telegram]
# token_env = "ICY_TELEGRAM_TOKEN"   # the variable's name, never the token
# chat_id = 123456789                # your user ID, or a group's (negative) ID
# approver_ids = [123456789]         # only these users can answer

# Approve from Discord with your own bot, in a private channel:
# [discord]
# token_env = "ICY_DISCORD_TOKEN"         # the variable's name, never the token
# channel_id = "123456789012345678"
# approver_ids = ["123456789012345678"]   # only these users can answer

# Approve from Slack with your own app (Socket Mode on, bot scope chat:write):
# [slack]
# bot_token_env = "ICY_SLACK_BOT_TOKEN"   # the variables' names, never the tokens
# app_token_env = "ICY_SLACK_APP_TOKEN"
# channel_id = "C0123456789"              # invite the app to this channel
# approver_ids = ["U0123456789"]          # only these users can answer

[spend_caps]
currency = "USD"
per_session_max = "100.00"
per_agent_daily_max = "250.00"
new_payee_requires_ask = true

# Example MCP upstreams (uncomment and configure before enabling):
# [upstreams.files]
# transport = "stdio"
# command = "npx"
# args = ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
# allowed_roots = ["/workspace"]
#
# [upstreams.gmail]
# transport = "http"
# url = "http://127.0.0.1:9101/mcp"
#
# icy treats what a tool server returns as untrusted. If only your own systems write it, add:
# answers = "trusted"
# List the tools that return private content:
# private_tools = ["read_email"]
# List the tools that ask once the agent has read outside text, even if a rule allows them:
# ask_after_outside_text = ["send"]
# [upstreams.gmail.declared_text_fields]   # optional free text not listed here asks first
# "send.body" = ["message"]

# Action Budgets & Loop Brakes, on by default. Going over one asks first.
# [loop_brake]
# max_calls_per_tool = 30        # one tool, one session, per window_secs
# max_calls_per_agent = 120      # all tools and sessions of one agent, per window_secs
# window_secs = 60
# max_refused_per_agent = 20     # refused calls per refused_window_secs before every call asks
# freeze_after_refused = 100     # refused calls per refused_window_secs that freeze the agent
# refused_window_secs = 600
# max_response_bytes = 8388608   # one result; larger ones are withheld
# max_export_bytes = 33554432    # results per agent, per export_window_secs
# max_export_rows = 50000
# export_window_secs = 600

# Off by default. "shadow" scores calls and logs the result; "enforce" can also raise a verdict.
# Laya scores every call on this computer. Unclear calls also go to a second judge at base_url:
# their arguments, tool descriptions and recent third-party tool output, with detected secrets
# replaced first (needs [sealed_handles] enabled = true).
# [decider]
# mode = "shadow"
# laya_url = "http://127.0.0.1:8000"
# laya_model = "<name laya-serve knows it by>"
# base_url = "https://<second judge's provider>"
# api_key_file = "/absolute/path/to/key"

# Agents that pass work to each other: give them the same team, so what one of them reads counts
# for all of them.
# [agents.reader]
# token_sha256 = "<from icy init>"
# team = "inbox"
# [agents.sender]
# token_sha256 = "<from icy init>"
# team = "inbox"

[[rules]]
agent = "*"
tools = ["files__read_file", "files__list_directory"]
verdict = "allow"

[[rules]]
agent = "inbox-agent"
tools = ["gmail__send"]
verdict = "ask"

[[rules]]
agent = "*"
tools = ["shell__exec", "files__delete_file"]
verdict = "deny"
"#;

/// Top-level CLI for the `icy` local MCP security gateway.
#[derive(Debug, Parser)]
#[command(
    name = "icy",
    version,
    about = "Local-first, fail-closed MCP security gateway"
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Supported `icy` CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize a safe, fail-closed starter `icy.toml` v0.1 configuration file and
    /// generate a cryptographically random per-agent loopback bearer token.
    Init {
        /// Destination path for the generated `icy.toml`.
        #[arg(long, alias = "config", default_value = "icy.toml")]
        path: PathBuf,
        /// Agent identifier for the generated per-agent loopback bearer token.
        #[arg(long, default_value = "default-agent")]
        agent: String,
        /// Mark the generated agent as a trusted harness permitted to rotate `X-Icy-Task`.
        #[arg(long)]
        trusted_harness: bool,
        /// Optional SQLite database path to also persist the hashed token in `agent_tokens`.
        #[arg(long)]
        db: Option<PathBuf>,
        /// Overwrite an existing file at `--path`.
        #[arg(long)]
        force: bool,
    },
    /// Compile & SymCC-verify `icy.toml`, connect upstreams & WSS relay, and serve `/mcp`.
    Up {
        /// Path to `icy.toml`.
        #[arg(long, default_value = "icy.toml")]
        config: PathBuf,
        /// Path to local SQLite database (WAL mode).
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Directory holding the local `0600` Ed25519 device keypair.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Optional path for persisted local freeze latch state.
        #[arg(long)]
        freeze_state: Option<PathBuf>,
        /// Optional 64-char hex Ed25519 public verifying key for `icy-cloud`.
        #[arg(long, env = "ICY_CLOUD_PUBKEY_HEX")]
        cloud_pubkey_hex: Option<String>,
        /// Password for the `/admin/*` routes. If unset, icy creates one in the key directory.
        #[arg(long, env = "ICY_ADMIN_TOKEN")]
        admin_token: Option<String>,
    },
    /// Generate/load a `0600` local Ed25519 device keypair and print browser pairing details.
    Login {
        /// Base URL of the managed `icy-cloud` control plane.
        #[arg(long, default_value = "https://app.icy.run")]
        cloud_url: String,
        /// Directory where the `0600` Ed25519 keypair is stored.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Optional explicit device identifier to assign if creating a new keypair.
        #[arg(long)]
        device_id: Option<String>,
    },
    /// Activate the local fail-closed freeze latch for a scope.
    Freeze {
        /// Target freeze scope.
        #[arg(long, value_enum, default_value_t = CliFreezeScope::Global)]
        scope: CliFreezeScope,
        /// Target identifier required for `device`, `agent`, or `session` scopes.
        #[arg(long)]
        target: Option<String>,
        /// Also end the local tool servers and everything they started. Freezes every agent.
        #[arg(long)]
        hard: bool,
        /// Running gateway base URL (must be loopback).
        #[arg(long, default_value = "http://127.0.0.1:8737")]
        gateway_url: String,
        /// Optional local freeze state file updated when offline or alongside the running gateway.
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Directory that holds the admin password icy created, if `icy up` used `--key-dir`.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Admin password. If unset, the one icy created is used.
        #[arg(long, env = "ICY_ADMIN_TOKEN")]
        admin_token: Option<String>,
    },
    /// Deactivate (thaw) the local freeze latch for a scope.
    Unfreeze {
        /// Target freeze scope to thaw.
        #[arg(long, value_enum, default_value_t = CliFreezeScope::Global)]
        scope: CliFreezeScope,
        /// Target identifier required for `device`, `agent`, or `session` scopes.
        #[arg(long)]
        target: Option<String>,
        /// Running gateway base URL (must be loopback).
        #[arg(long, default_value = "http://127.0.0.1:8737")]
        gateway_url: String,
        /// Optional local freeze state file updated when offline or alongside the running gateway.
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Directory that holds the admin password icy created, if `icy up` used `--key-dir`.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Admin password. If unset, the one icy created is used.
        #[arg(long, env = "ICY_ADMIN_TOKEN")]
        admin_token: Option<String>,
    },
    /// Let an agent's next new session start without its old labels.
    ///
    /// icy remembers what an agent has read across all its sessions. Restart the agent first, so it
    /// no longer holds that text, then run this. Files it wrote keep their labels. If the agent is in
    /// a team, the whole team is cleared, so restart every agent in it first.
    ClearLabels {
        /// The agent's id in `icy.toml`. Leave it out if you haven't set up agent tokens.
        #[arg(long)]
        agent: Option<String>,
        /// Running gateway base URL (must be loopback).
        #[arg(long, default_value = "http://127.0.0.1:8737")]
        gateway_url: String,
        /// Directory that holds the admin password icy created, if `icy up` used `--key-dir`.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Admin password. If unset, the one icy created is used.
        #[arg(long, env = "ICY_ADMIN_TOKEN")]
        admin_token: Option<String>,
    },
    /// Manage staged (waiting) actions in the local outbox.
    Staged {
        /// Staged outbox subcommand.
        #[command(subcommand)]
        command: StagedCommand,
    },
    /// Inspect immutable audit logs.
    Log {
        /// Log subcommand.
        #[command(subcommand)]
        command: LogCommand,
    },
    /// Check that nobody changed the log.
    Audit {
        /// Audit subcommand.
        #[command(subcommand)]
        command: crate::receipts::AuditCommand,
    },
    /// Export strictly redacted, read-only incident bundles for offline triage.
    Incident {
        /// Incident subcommand.
        #[command(subcommand)]
        command: IncidentCommand,
    },
    /// Erase mutable records for a recipient email address (owner-only).
    #[command(visible_alias = "erase")]
    EraseRecipient {
        /// Recipient email address to erase (required unless `--verify` is passed).
        #[arg(long)]
        recipient: Option<String>,
        /// Preview exact per-table counts without mutating data or appending `erasure_log`.
        #[arg(long)]
        dry_run: bool,
        /// Confirm destructive recipient erasure (required for non-dry-run unless `--verify`).
        #[arg(long)]
        yes: bool,
        /// Verify cryptographic hash-chain integrity of `erasure_log`.
        #[arg(long)]
        verify: bool,
        /// Path to local SQLite database (WAL mode).
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Directory holding `audit-hmac.key` and `admin.token` (`0600`).
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Optional running loopback gateway URL to execute live via `POST /admin/erase-recipient`.
        #[arg(long)]
        gateway_url: Option<String>,
        /// Admin password when calling `--gateway-url`. If unset, the saved password is used.
        #[arg(long, env = "ICY_ADMIN_TOKEN")]
        admin_token: Option<String>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Verify the append-only, hash-chained `erasure_log`.
    ErasureLog {
        /// Erasure log subcommand.
        #[command(subcommand)]
        command: ErasureLogCommand,
    },
    /// Manage upstream MCP tool schema SHA-256 pins.
    Pin {
        /// Pin subcommand.
        #[command(subcommand)]
        command: PinCommand,
    },
    /// Read-only chronological replay of local audit decisions (redacted by default).
    Replay {
        /// Path to local SQLite database (opened strictly read-only).
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Filter by session ID or task ID.
        #[arg(long)]
        session: Option<String>,
        /// Filter by exact agent ID.
        #[arg(long)]
        agent: Option<String>,
        /// Filter to a single call UUID.
        #[arg(long)]
        call_id: Option<Uuid>,
        /// Filter calls at or after this RFC 3339 UTC timestamp.
        #[arg(long)]
        since: Option<DateTime<Utc>>,
        /// Filter calls at or before this RFC 3339 UTC timestamp.
        #[arg(long)]
        until: Option<DateTime<Utc>>,
        /// Filter by final verdict (`allow`, `ask`, or `deny`).
        #[arg(long, value_enum)]
        verdict: Option<CliVerdict>,
        /// Maximum rows returned (1..=5000).
        #[arg(long, default_value_t = DEFAULT_REPLAY_MAX_ROWS)]
        max_rows: usize,
        /// Optional device key directory for deterministic keyed HMAC labels (never creates files).
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Explicitly include escaped plain agent, upstream, tool, rule, and host names.
        #[arg(long)]
        include_names: bool,
        /// Emit deterministic machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Inspect offline MCP tool schema and description sizes (advisory only).
    Tools {
        /// Tools subcommand.
        #[command(subcommand)]
        command: ToolsCommand,
    },
    /// Run the strictly read-only / draft-only local management MCP server over stdio.
    McpAdmin {
        /// Path to live `icy.toml` configuration (read-only; never mutated).
        #[arg(long, default_value = "icy.toml")]
        config: PathBuf,
        /// Path to local SQLite database (WAL mode, read-only queries).
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Path to draft policy output file (must differ from `--config`).
        #[arg(long, default_value = "icy.draft.toml")]
        draft: PathBuf,
    },
    /// Audit local agent/MCP coverage and runtime health without modifying any files.
    Doctor {
        /// Path to `icy.toml` (read-only).
        #[arg(long, default_value = "icy.toml")]
        config: PathBuf,
        /// Path to local SQLite database (read-only).
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Directory holding the local `0600` Ed25519 device keypair.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Run reproducible local Ring-0, Rule-of-Two, rug-pull, and canary proof suite.
    Selftest {
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
        /// Optional file path to write machine-readable release proof JSON (e.g. `release-proof.json`).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Manage user-level OS auto-start service (`systemd --user` on Linux, `launchd` on macOS).
    Service {
        /// Service management subcommand (`install`, `uninstall`, or `status`).
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Fail-closed stdin hook shim for Claude Code / Cursor / Hermes calling `/v1/check`.
    Hook {
        /// Local loopback gateway URL (defaults to `http://127.0.0.1:8737`).
        #[arg(long, env = "ICY_GATEWAY_URL", default_value = DEFAULT_HOOK_GATEWAY_URL)]
        gateway_url: String,
        /// Optional per-agent bearer token (`Authorization: Bearer <token>`).
        #[arg(long, env = "ICY_AGENT_TOKEN")]
        token: Option<String>,
        /// Fallback agent identifier when omitted by the hook payload.
        #[arg(long, env = "ICY_AGENT_ID", default_value = "hook-agent")]
        agent_id: String,
        /// Fallback session identifier when omitted by the hook payload.
        #[arg(long, default_value = "hook-session")]
        session_id: String,
    },
    /// Inspect local ML stack state and unlearn episodic VSA rows.
    Ml {
        /// ML subcommand.
        #[command(subcommand)]
        command: MlCommand,
    },
    /// Run Dream-Cycle rule compilation and inspect ASPI-safe pending diff cards (never auto-commits permits).
    Dream {
        /// Dream subcommand.
        #[command(subcommand)]
        command: DreamCommand,
    },
    /// Run the ephemeral idle-burst witness & refresh daemon and exit immediately.
    Auditd {
        /// Execute one transactional idle-burst cycle and exit returning resident RAM to 0 MB.
        #[arg(long)]
        once: bool,
        /// Path to local SQLite database.
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Active ordinal head family (`logistic` default per Kill-Test E, or `vega`).
        #[arg(long, value_enum, default_value_t = CliHeadKind::Logistic)]
        head: CliHeadKind,
        /// Emit machine-readable JSON report.
        #[arg(long)]
        json: bool,
    },
}

/// Ordinal head selector accepted by `icy ml status` and `icy auditd`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum CliHeadKind {
    /// 3-class L2-regularized Logistic Regression baseline (default per Kill-Test E).
    Logistic,
    /// Method 6: Micro-Vega 3-well Hamiltonian ordinal head.
    Vega,
}

impl From<CliHeadKind> for icy_vega::HeadKind {
    fn from(kind: CliHeadKind) -> Self {
        match kind {
            CliHeadKind::Logistic => Self::LogisticBaseline,
            CliHeadKind::Vega => Self::MicroVega,
        }
    }
}

/// Subcommands under `icy ml`.
#[derive(Debug, Subcommand)]
pub enum MlCommand {
    /// Print model fingerprints, live RSS, `n_eff` per risk family, active dicts/rules, and active head.
    Status {
        /// Path to local SQLite database.
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Active ordinal head family (`logistic` default per Kill-Test E, or `vega`).
        #[arg(long, value_enum, default_value_t = CliHeadKind::Logistic)]
        head: CliHeadKind,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Immediately wipe the 512-byte VSA hypervector and mark `unlearned_at` for `<call_id>`.
    Unlearn {
        /// Episode `call_id` to unlearn immediately.
        call_id: String,
        /// Path to local SQLite database.
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `icy dream`.
#[derive(Debug, Subcommand)]
pub enum DreamCommand {
    /// Run Dream-Cycle compilation over local episodes and print ASPI-safe `Pending` diff cards (NEVER auto-commits `permit`).
    Run {
        /// Path to local SQLite database.
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// List Dream-Cycle proposals and ASPI-safe diff card summaries stored in local SQLite.
    List {
        /// Path to local SQLite database.
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `icy service`.
#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Generate and install the loopback OS auto-start unit/plist.
    Install {
        /// Print target path and rendered unit/plist without modifying host files or daemons.
        #[arg(long)]
        dry_run: bool,
        /// Target OS service manager (`linux` or `macos`; defaults to host OS).
        #[arg(long, value_enum)]
        target: Option<ServiceTarget>,
        /// Path to `icy.toml` passed to `icy up --config`.
        #[arg(long, default_value = "icy.toml")]
        config: PathBuf,
        /// Path to SQLite database passed to `icy up --db`.
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Optional explicit path to the `icy` binary.
        #[arg(long)]
        binary: Option<PathBuf>,
        /// Optional `--key-dir` passed to `icy up`.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Optional home directory override (useful for isolated testing).
        #[arg(long)]
        home_dir: Option<PathBuf>,
    },
    /// Stop and remove the loopback OS auto-start unit/plist.
    Uninstall {
        /// Print planned actions without modifying host files or daemons.
        #[arg(long)]
        dry_run: bool,
        /// Target OS service manager (`linux` or `macos`; defaults to host OS).
        #[arg(long, value_enum)]
        target: Option<ServiceTarget>,
        /// Optional home directory override.
        #[arg(long)]
        home_dir: Option<PathBuf>,
    },
    /// Report installation and runtime status of the loopback OS auto-start unit/plist.
    Status {
        /// Inspect target path without querying live host daemons.
        #[arg(long)]
        dry_run: bool,
        /// Target OS service manager (`linux` or `macos`; defaults to host OS).
        #[arg(long, value_enum)]
        target: Option<ServiceTarget>,
        /// Optional home directory override.
        #[arg(long)]
        home_dir: Option<PathBuf>,
    },
}

/// Scope flag accepted by `icy freeze` and `icy unfreeze`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum CliFreezeScope {
    /// Freeze or thaw all calls globally.
    Global,
    /// Freeze or thaw a specific device ID.
    Device,
    /// Freeze or thaw a specific agent ID.
    Agent,
    /// Freeze or thaw a specific session ID.
    Session,
}

/// Subcommands under `icy staged`.
#[derive(Debug, Subcommand)]
pub enum StagedCommand {
    /// Clear one or all waiting staged actions so they can no longer be released or approved.
    Clear {
        /// Stage ID (UUID) of a single waiting action to clear. Mutually exclusive with `--all`.
        stage_id: Option<uuid::Uuid>,
        /// Clear all waiting staged actions. Mutually exclusive with `stage_id`.
        #[arg(long)]
        all: bool,
        /// Running gateway base URL (must be loopback).
        #[arg(long, default_value = "http://127.0.0.1:8737")]
        gateway_url: String,
        /// Directory that holds the admin password icy created, if `icy up` used `--key-dir`.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Admin password. If unset, the one icy created is used.
        #[arg(long, env = "ICY_ADMIN_TOKEN")]
        admin_token: Option<String>,
    },
}

/// Subcommands under `icy log`.
#[derive(Debug, Subcommand)]
pub enum LogCommand {
    /// Print recent append-only audit rows from local SQLite storage.
    Local {
        /// Path to the local SQLite database.
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Maximum number of recent audit rows to display.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Emit machine-readable JSON instead of a formatted table.
        #[arg(long)]
        json: bool,
    },
}

/// Verdict filter accepted by `icy replay --verdict`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum CliVerdict {
    Allow,
    Ask,
    Deny,
}

impl From<CliVerdict> for Verdict {
    fn from(v: CliVerdict) -> Self {
        match v {
            CliVerdict::Allow => Self::Allow,
            CliVerdict::Ask => Self::Ask,
            CliVerdict::Deny => Self::Deny,
        }
    }
}

/// Subcommands under `icy incident`.
#[derive(Debug, Subcommand)]
pub enum IncidentCommand {
    /// Export a strictly redacted, allowlisted incident bundle from a read-only SQLite DB.
    ///
    /// By default, agent, upstream, tool, rule, and host names are emitted ONLY as keyed HMAC
    /// labels; pass `--include-names` explicitly to include sanitized plain names.
    #[command(group(
        ArgGroup::new("selector")
            .required(true)
            .multiple(false)
            .args(["session", "call_id", "since"])
    ))]
    Export {
        /// Path to the local SQLite database (opened strictly read-only).
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Export rows belonging to a specific session_id.
        #[arg(long)]
        session: Option<String>,
        /// Export rows for a single call_id UUID.
        #[arg(long)]
        call_id: Option<String>,
        /// Export rows created at or after this RFC3339 UTC timestamp.
        #[arg(long)]
        since: Option<String>,
        /// Optional output file path (written atomically with 0600 permissions; symlinks refused).
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        /// Maximum rows per table (1..=5000).
        #[arg(long, default_value_t = DEFAULT_INCIDENT_MAX_ROWS)]
        max_rows: usize,
        /// Maximum serialized bundle size in bytes (1..=10485760; fails closed if exceeded).
        #[arg(long, default_value_t = DEFAULT_INCIDENT_MAX_BYTES)]
        max_bytes: usize,
        /// Directory holding `device.key.pem` for stable device-keyed HMAC labels.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Include pinned tool digest metadata (never includes raw schema JSON).
        #[arg(long)]
        include_pin_digests: bool,
        /// Explicitly include escaped plain agent, upstream, tool, rule, and host names
        /// alongside keyed HMAC labels (omitted by default to avoid leaking client names).
        #[arg(long)]
        include_names: bool,
    },
}

/// Subcommands under `icy erasure-log`.
#[derive(Debug, Subcommand)]
pub enum ErasureLogCommand {
    /// Verify the cryptographic SHA-256 hash chain across all `erasure_log` entries.
    Verify {
        /// Path to local SQLite database (WAL mode).
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Directory holding `admin.token` (`0600`) when calling `--gateway-url`.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Optional running loopback gateway URL to verify live via `GET /admin/erasure-log/verify`.
        #[arg(long)]
        gateway_url: Option<String>,
        /// Admin password when calling `--gateway-url`. If unset, the saved password is used.
        #[arg(long, env = "ICY_ADMIN_TOKEN")]
        admin_token: Option<String>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `icy pin`.
#[derive(Debug, Subcommand)]
pub enum PinCommand {
    /// Re-query upstreams and explicitly rotate pinned MCP tool schema SHA-256 digests.
    Refresh {
        /// Path to `icy.toml`.
        #[arg(long, default_value = "icy.toml")]
        config: PathBuf,
        /// Path to local SQLite database.
        #[arg(long, default_value = "icy.db")]
        db: PathBuf,
        /// Optional running loopback gateway URL to refresh live via `/admin/pins/refresh`.
        #[arg(long)]
        gateway_url: Option<String>,
        /// Directory that holds the admin password icy created, if `icy up` used `--key-dir`.
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Admin password for `--gateway-url`. If unset, the one icy created is used.
        #[arg(long, env = "ICY_ADMIN_TOKEN")]
        admin_token: Option<String>,
    },
    /// Offline structural diff between pinned tool schemas (or a baseline file) and a candidate file.
    Diff {
        /// Path to local SQLite database (`tool_schema_pins`, opened read-only; defaults to `icy.db`).
        #[arg(long, conflicts_with = "baseline_file")]
        db: Option<PathBuf>,
        /// Optional local JSON baseline schema file (regular non-symlink <= 16 MiB).
        #[arg(long, conflicts_with = "db")]
        baseline_file: Option<PathBuf>,
        /// Local JSON candidate schema file to compare against baseline (regular non-symlink <= 16 MiB).
        #[arg(long, alias = "against")]
        candidate_file: PathBuf,
        /// Optional exact upstream name filter.
        #[arg(long)]
        upstream: Option<String>,
        /// Maximum tools analyzed per side (1..=10000).
        #[arg(long, default_value_t = DEFAULT_PIN_DIFF_MAX_TOOLS)]
        max_tools: usize,
        /// Emit deterministic machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands under `icy tools`.
#[derive(Debug, Subcommand)]
pub enum ToolsCommand {
    /// Measure pinned or local-file MCP tool description and schema sizes (offline, advisory only).
    Size {
        /// Path to local SQLite database (`tool_schema_pins`, opened read-only; defaults to `icy.db`).
        #[arg(long, conflicts_with = "schema_file")]
        db: Option<PathBuf>,
        /// Path to a local JSON tool-schema file (regular non-symlink file, <= 16 MiB).
        #[arg(long, conflicts_with = "db")]
        schema_file: Option<PathBuf>,
        /// Optional exact upstream name filter.
        #[arg(long)]
        upstream: Option<String>,
        /// Maximum number of largest tools to display (1..=500).
        #[arg(long, default_value_t = DEFAULT_TOOLS_SIZE_TOP)]
        top: usize,
        /// Advisory token-estimate threshold (`ceil(bytes / 4)`) that triggers the `oversized` flag.
        #[arg(long, default_value_t = DEFAULT_TOOLS_SIZE_THRESHOLD_TOKENS)]
        threshold_tokens: usize,
        /// Exit non-zero (code 2) if any analyzed tool triggers an advisory warning flag.
        #[arg(long)]
        fail_on_warning: bool,
        /// Emit deterministic machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Structured output returned by [`run_init_with_options`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitOutput {
    /// Written `icy.toml` path.
    pub config_path: PathBuf,
    /// Optional SQLite DB path where the hashed token was also persisted.
    pub db_path: Option<PathBuf>,
    /// Agent identifier wired into `[agents.<id>]` / `agent_tokens`.
    pub agent_id: String,
    /// Whether this agent is marked `trusted_harness = true`.
    pub trusted_harness: bool,
    /// One-time plaintext bearer token printed for wiring into the client harness
    /// (NEVER persisted to `icy.toml` or SQLite).
    pub bearer_token: String,
    /// Lowercase 64-character hex SHA-256 digest stored in `icy.toml` / `agent_tokens`.
    pub token_sha256_hex: String,
}

/// Structured output returned by [`run_login`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginOutput {
    /// Device identifier.
    pub device_id: String,
    /// Path to the `0600` Ed25519 private key file.
    pub key_path: PathBuf,
    /// 64-char hex Ed25519 public key.
    pub public_key_hex: String,
    /// SHA-256 fingerprint of the public key.
    pub fingerprint_sha256: String,
    /// Browser pairing URL containing ONLY public identity parameters.
    pub pairing_url: String,
    /// Whether a new keypair was freshly generated (`true`) or loaded (`false`).
    pub created_new: bool,
}

/// Executes a parsed [`Cli`] command and returns optional human-readable stdout output.
pub async fn execute_cli(cli: Cli) -> LocalResult<String> {
    match cli.command {
        Command::Init {
            path,
            agent,
            trusted_harness,
            db,
            force,
        } => {
            let out =
                run_init_with_options(&path, db.as_deref(), &agent, trusted_harness, force).await?;
            Ok(format_init_output(&out))
        }
        Command::Up {
            config,
            db,
            key_dir,
            freeze_state,
            cloud_pubkey_hex,
            admin_token,
        } => {
            run_up(
                &config,
                &db,
                key_dir.as_deref(),
                freeze_state.as_deref(),
                cloud_pubkey_hex.as_deref(),
                admin_token,
            )
            .await?;
            Ok("icy-local gateway stopped cleanly".to_owned())
        }
        Command::Login {
            cloud_url,
            key_dir,
            device_id,
        } => {
            let dir = key_dir.unwrap_or_else(default_icy_home_dir);
            let info = run_login(&cloud_url, &dir, device_id.as_deref())?;
            Ok(format_login_output(&info))
        }
        Command::Freeze {
            scope,
            target,
            hard,
            gateway_url,
            state_file,
            key_dir,
            admin_token,
        } => {
            let freeze_scope = build_freeze_scope(scope, target)?;
            // Starting a freeze must work even if the saved password can't be read.
            let admin_token = saved_admin_token(admin_token, key_dir.as_deref()).unwrap_or(None);
            run_freeze_command(
                freeze_scope,
                true,
                hard,
                &gateway_url,
                state_file.as_deref(),
                admin_token.as_deref(),
            )
            .await
        }
        Command::Unfreeze {
            scope,
            target,
            gateway_url,
            state_file,
            key_dir,
            admin_token,
        } => {
            let freeze_scope = build_freeze_scope(scope, target)?;
            let admin_token = saved_admin_token(admin_token, key_dir.as_deref())?;
            run_freeze_command(
                freeze_scope,
                false,
                false,
                &gateway_url,
                state_file.as_deref(),
                admin_token.as_deref(),
            )
            .await
        }
        Command::ClearLabels {
            agent,
            gateway_url,
            key_dir,
            admin_token,
        } => {
            let admin_token = saved_admin_token(admin_token, key_dir.as_deref())?;
            run_clear_labels(agent, &gateway_url, admin_token.as_deref()).await
        }
        Command::Staged { command } => match command {
            StagedCommand::Clear {
                stage_id,
                all,
                gateway_url,
                key_dir,
                admin_token,
            } => {
                let admin_token = saved_admin_token(admin_token, key_dir.as_deref())?;
                run_staged_clear(stage_id, all, &gateway_url, admin_token.as_deref()).await
            }
        },
        Command::Log { command } => match command {
            LogCommand::Local { db, limit, json } => run_log_local(&db, limit, json).await,
        },
        Command::Audit { command } => crate::receipts::run(command).await,
        Command::Incident { command } => match command {
            IncidentCommand::Export {
                db,
                session,
                call_id,
                since,
                output,
                max_rows,
                max_bytes,
                key_dir,
                include_pin_digests,
                include_names,
            } => {
                let filter = build_incident_filter(session, call_id, since)?;
                let opts = IncidentExportOptions {
                    db_path: db,
                    filter,
                    output_path: output,
                    max_rows,
                    max_bytes,
                    key_dir,
                    include_pin_digests,
                    include_names,
                };
                run_incident_export(&opts).await
            }
        },
        Command::EraseRecipient {
            recipient,
            dry_run,
            yes,
            verify,
            db,
            key_dir,
            gateway_url,
            admin_token,
            json,
        } => {
            if verify {
                if recipient.is_some() || dry_run || yes {
                    return Err(LocalError::Cli(
                        "--verify cannot be combined with --recipient, --dry-run, or --yes"
                            .to_owned(),
                    ));
                }
                let report = run_verify_erasure_log_with_options(
                    &db,
                    key_dir.as_deref(),
                    gateway_url.as_deref(),
                    admin_token.as_deref(),
                )
                .await?;
                let rendered = if json {
                    serde_json::to_string_pretty(&report)?
                } else {
                    format_erasure_verify_output(&report)
                };
                if !report.valid {
                    return Err(LocalError::Cli(rendered));
                }
                return Ok(rendered);
            }
            let addr = recipient.ok_or_else(|| {
                LocalError::Cli(
                    "either --recipient <email> or --verify is required for `icy erase-recipient`"
                        .to_owned(),
                )
            })?;
            if !dry_run && !yes {
                return Err(LocalError::Cli(
                    "refusing destructive erasure without confirmation; pass --dry-run to preview or --yes to erase"
                        .to_owned(),
                ));
            }
            let report = run_erase_recipient(
                &addr,
                dry_run,
                &db,
                key_dir.as_deref(),
                gateway_url.as_deref(),
                admin_token.as_deref(),
            )
            .await?;
            if json {
                Ok(serde_json::to_string_pretty(&report)?)
            } else {
                Ok(format_erasure_report(&report))
            }
        }
        Command::ErasureLog { command } => match command {
            ErasureLogCommand::Verify {
                db,
                key_dir,
                gateway_url,
                admin_token,
                json,
            } => {
                let report = run_verify_erasure_log_with_options(
                    &db,
                    key_dir.as_deref(),
                    gateway_url.as_deref(),
                    admin_token.as_deref(),
                )
                .await?;
                let rendered = if json {
                    serde_json::to_string_pretty(&report)?
                } else {
                    format_erasure_verify_output(&report)
                };
                if !report.valid {
                    return Err(LocalError::Cli(rendered));
                }
                Ok(rendered)
            }
        },
        Command::Pin { command } => match command {
            PinCommand::Refresh {
                config,
                db,
                gateway_url,
                key_dir,
                admin_token,
            } => {
                let admin_token = match gateway_url {
                    Some(_) => saved_admin_token(admin_token, key_dir.as_deref())?,
                    None => None,
                };
                run_pin_refresh(&config, &db, gateway_url.as_deref(), admin_token.as_deref()).await
            }
            PinCommand::Diff {
                db,
                baseline_file,
                candidate_file,
                upstream,
                max_tools,
                json,
            } => {
                let baseline = match baseline_file {
                    Some(path) => PinDiffBaseline::SchemaFile(path),
                    None => {
                        PinDiffBaseline::SqliteDb(db.unwrap_or_else(|| PathBuf::from("icy.db")))
                    }
                };
                run_pin_diff(&PinDiffOptions {
                    baseline,
                    candidate_file,
                    upstream,
                    max_tools,
                    json,
                })
                .await
            }
        },
        Command::Replay {
            db,
            session,
            agent,
            call_id,
            since,
            until,
            verdict,
            max_rows,
            key_dir,
            include_names,
            json,
        } => {
            run_replay(&ReplayOptions {
                db_path: db,
                filter: ReplayFilter {
                    session_or_task: session,
                    agent_id: agent,
                    call_id,
                    since,
                    until,
                    verdict: verdict.map(Into::into),
                },
                max_rows,
                key_dir,
                include_names,
                json,
            })
            .await
        }
        Command::Tools { command } => match command {
            ToolsCommand::Size {
                db,
                schema_file,
                upstream,
                top,
                threshold_tokens,
                fail_on_warning,
                json,
            } => {
                let source = match schema_file {
                    Some(path) => ToolsSizeSource::SchemaFile(path),
                    None => {
                        ToolsSizeSource::SqliteDb(db.unwrap_or_else(|| PathBuf::from("icy.db")))
                    }
                };
                run_tools_size_cli(&ToolsSizeOptions {
                    source,
                    upstream,
                    top,
                    threshold_tokens,
                    fail_on_warning,
                    json,
                })
                .await
            }
        },
        Command::McpAdmin { config, db, draft } => {
            run_mcp_admin(&config, &db, &draft).await?;
            Ok(String::new())
        }
        Command::Doctor {
            config,
            db,
            key_dir,
            json,
        } => run_doctor(&config, &db, key_dir, json).await,
        Command::Selftest { json, output } => run_selftest(json, output.as_deref()).await,
        Command::Service { command } => match command {
            ServiceCommand::Install {
                dry_run,
                target,
                config,
                db,
                binary,
                key_dir,
                home_dir,
            } => {
                let opts = ServiceOptions {
                    target: target.unwrap_or_else(ServiceTarget::current),
                    dry_run,
                    config_path: config,
                    db_path: db,
                    binary_path: binary,
                    key_dir,
                    home_dir,
                };
                let report = run_service_install(&opts)?;
                Ok(format_service_report(&report))
            }
            ServiceCommand::Uninstall {
                dry_run,
                target,
                home_dir,
            } => {
                let mut opts =
                    ServiceOptions::new(target.unwrap_or_else(ServiceTarget::current), dry_run);
                opts.home_dir = home_dir;
                let report = run_service_uninstall(&opts)?;
                Ok(format_service_report(&report))
            }
            ServiceCommand::Status {
                dry_run,
                target,
                home_dir,
            } => {
                let mut opts =
                    ServiceOptions::new(target.unwrap_or_else(ServiceTarget::current), dry_run);
                opts.home_dir = home_dir;
                let report = run_service_status(&opts)?;
                Ok(format_service_report(&report))
            }
        },
        Command::Hook {
            gateway_url,
            token,
            agent_id,
            session_id,
        } => {
            let raw_stdin = tokio::task::spawn_blocking(|| {
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .map(|_| buf)
                    .map_err(LocalError::Io)
            })
            .await
            .map_err(|e| LocalError::Exit {
                code: crate::hook::HOOK_EXIT_BLOCKED,
                stderr: format!("[icy] Blocked (fail-closed): failed to read stdin: {e}"),
            })??;

            let opts = HookOptions {
                gateway_url,
                agent_token: token,
                default_session_id: session_id,
                default_agent_id: agent_id,
                ..HookOptions::default()
            };
            let decision = evaluate_hook_stdin(&raw_stdin, &opts).await;
            if decision.exit_code == crate::hook::HOOK_EXIT_ALLOW {
                Ok(decision.stdout)
            } else {
                Err(LocalError::Exit {
                    code: decision.exit_code,
                    stderr: decision.stderr,
                })
            }
        }
        Command::Ml { command } => match command {
            MlCommand::Status { db, head, json } => run_ml_status(&db, head.into(), json).await,
            MlCommand::Unlearn { call_id, db, json } => run_ml_unlearn(&db, &call_id, json).await,
        },
        Command::Dream { command } => match command {
            DreamCommand::Run { db, json } => run_dream_run(&db, json).await,
            DreamCommand::List { db, json } => run_dream_list(&db, json).await,
        },
        Command::Auditd {
            once,
            db,
            head,
            json,
        } => {
            if !once {
                return Err(LocalError::Cli(
                    "icy auditd is strictly an ephemeral one-shot daemon; pass `--once`".to_owned(),
                ));
            }
            run_auditd_once(&db, head.into(), json).await
        }
    }
}

/// Executes the strictly read-only `icy doctor` host audit and formats output as JSON or text.
pub async fn run_doctor(
    config_path: &Path,
    db_path: &Path,
    key_dir: Option<PathBuf>,
    as_json: bool,
) -> LocalResult<String> {
    let opts = crate::doctor::DoctorOptions::from_paths(
        config_path.to_path_buf(),
        db_path.to_path_buf(),
        key_dir,
    );
    let report = crate::doctor::run_doctor_audit(&opts).await?;
    if as_json {
        return Ok(serde_json::to_string_pretty(&report)?);
    }
    Ok(crate::doctor::format_doctor_report(&report))
}

/// Runs the reproducible local `icy selftest` proof suite and optionally writes `release-proof.json`.
pub async fn run_selftest(as_json: bool, output_path: Option<&Path>) -> LocalResult<String> {
    let report = crate::selftest::run_selftest_suite(output_path).await?;
    let rendered = if as_json {
        serde_json::to_string_pretty(&report)?
    } else {
        crate::selftest::format_selftest_report(&report)
    };
    if report.failed_cases > 0 {
        return Err(LocalError::Cli(format!(
            "selftest failed ({} failed case(s)):\n{rendered}",
            report.failed_cases
        )));
    }
    Ok(rendered)
}

/// Generates a cryptographically random 256-bit per-agent loopback bearer token.
#[must_use]
pub fn generate_agent_token() -> String {
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    format!("icy_agt_{}", hex_encode_32(&raw))
}

/// Writes the safe default `icy.toml` v0.1 to `path` without overwriting unless `force == true`.
pub fn run_init(path: &Path, force: bool) -> LocalResult<String> {
    if path.exists() && !force {
        return Err(LocalError::Cli(format!(
            "refusing to overwrite existing {} (pass --force to overwrite)",
            path.display()
        )));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, STARTER_ICY_TOML)?;
    Ok(format!("initialized starter config at {}", path.display()))
}

/// Writes a starter `icy.toml` containing a freshly generated `[agents.<id>]` SHA-256 bearer token
/// stanza, optionally persists the hashed token into SQLite `agent_tokens`, and returns the
/// one-time plaintext bearer token for wiring into the client harness.
pub async fn run_init_with_options(
    path: &Path,
    db_path: Option<&Path>,
    agent_id: &str,
    trusted_harness: bool,
    force: bool,
) -> LocalResult<InitOutput> {
    let trimmed_agent = agent_id.trim();
    if trimmed_agent.is_empty()
        || trimmed_agent != agent_id
        || trimmed_agent
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '\\')
    {
        return Err(LocalError::Cli(format!(
            "invalid --agent identifier '{agent_id}'"
        )));
    }
    if path.exists() && !force {
        return Err(LocalError::Cli(format!(
            "refusing to overwrite existing {} (pass --force to overwrite)",
            path.display()
        )));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let bearer_token = generate_agent_token();
    let token_sha256_bytes = sha256_token_bytes(&bearer_token);
    let token_sha256_hex = sha256_token_hex(&bearer_token);

    let agent_key = format_toml_agent_key(trimmed_agent);
    let rendered = format!(
        "{STARTER_ICY_TOML}\n[agents.{agent_key}]\ntoken_sha256 = \"{token_sha256_hex}\"\ntrusted_harness = {trusted_harness}\n"
    );
    fs::write(path, rendered)?;

    if let Some(db) = db_path {
        let store = SqliteStore::open(db).await?;
        store
            .upsert_agent_token(
                trimmed_agent,
                token_sha256_bytes,
                trusted_harness,
                Utc::now(),
            )
            .await?;
        store.close().await;
    }

    Ok(InitOutput {
        config_path: path.to_path_buf(),
        db_path: db_path.map(Path::to_path_buf),
        agent_id: trimmed_agent.to_owned(),
        trusted_harness,
        bearer_token,
        token_sha256_hex,
    })
}

/// Formats [`InitOutput`] for stdout, printing the one-time bearer token for client harness wiring.
#[must_use]
pub fn format_init_output(info: &InitOutput) -> String {
    let mut out = format!(
        "initialized starter config at {}\n  agent_id:        {}\n  trusted_harness: {}\n  token_sha256:    {}\n  bearer_token:    {}  (save now; shown once)",
        info.config_path.display(),
        info.agent_id,
        info.trusted_harness,
        info.token_sha256_hex,
        info.bearer_token,
    );
    if let Some(db) = &info.db_path {
        let _ = write!(out, "\n  sqlite_db:       {}", db.display());
    }
    let _ = write!(
        out,
        "\n\nExport for your agent harness:\n  export ICY_AGENT_TOKEN=\"{}\"",
        info.bearer_token
    );
    out
}

fn format_toml_agent_key(agent_id: &str) -> String {
    if !agent_id.is_empty()
        && agent_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        agent_id.to_owned()
    } else {
        format!("\"{agent_id}\"")
    }
}

/// Generates or loads a `0600` local Ed25519 keypair in `key_dir` and computes pairing info.
///
/// Private key bytes are NEVER included in [`LoginOutput`] or logged.
pub fn run_login(
    cloud_url: &str,
    key_dir: &Path,
    device_id: Option<&str>,
) -> LocalResult<LoginOutput> {
    let (kp, created_new) = DeviceKeyPair::load_or_generate(key_dir, device_id)?;
    let meta = kp.metadata();
    let pairing_url = build_pairing_url(cloud_url, &meta)?;
    let key_path = key_dir.join(crate::keys::DEVICE_KEY_FILENAME);

    Ok(LoginOutput {
        device_id: meta.device_id,
        key_path,
        public_key_hex: meta.public_key_hex,
        fingerprint_sha256: meta.fingerprint_sha256,
        pairing_url,
        created_new,
    })
}

/// Formats [`LoginOutput`] for stdout without ever touching private key material.
#[must_use]
pub fn format_login_output(info: &LoginOutput) -> String {
    let status = if info.created_new {
        "Generated new Ed25519 device keypair (0600)"
    } else {
        "Loaded existing Ed25519 device keypair (0600)"
    };
    format!(
        "{status}\n  device_id:   {}\n  key_path:    {}\n  pubkey:      {}\n  fingerprint: sha256:{}\n  pair_url:    {}",
        info.device_id,
        info.key_path.display(),
        info.public_key_hex,
        info.fingerprint_sha256,
        info.pairing_url,
    )
}

/// Returns the given admin password, or else the one `icy up` created in the key directory.
fn saved_admin_token(given: Option<String>, key_dir: Option<&Path>) -> LocalResult<Option<String>> {
    match given.filter(|token| !token.trim().is_empty()) {
        Some(token) => Ok(Some(token)),
        None => load_admin_token(&key_dir.map_or_else(default_icy_home_dir, Path::to_path_buf)),
    }
}

/// How long icy waits for open connections before it stops anyway.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// Waits for Ctrl-C, or for the signal that systemd and launchd stop a service with.
async fn stop_requested() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Said about a database that an icy from before 0.1.0 used first.
pub(crate) const OLD_TABLES: &str = "this file also holds agents, freezes and a log from an icy \
    from before 0.1.0, which this version doesn't read. An agent that was frozen there isn't frozen \
    here, unless you froze it again with icy freeze";

/// Starts the full local MCP gateway (`icy up`) until it is asked to stop.
pub async fn run_up(
    config_path: &Path,
    db_path: &Path,
    key_dir: Option<&Path>,
    freeze_state: Option<&Path>,
    cloud_pubkey_hex: Option<&str>,
    admin_token: Option<String>,
) -> LocalResult<()> {
    let bundle = compile_and_verify_file(config_path).await?;
    let listen_addr = bundle.config.gateway.listen.clone();
    let store = SqliteStore::open(db_path).await?;
    if store.check_maker(db_path).await? {
        tracing::warn!("{}: {OLD_TABLES}", db_path.display());
    }

    let home_dir = key_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_icy_home_dir);
    let (device_keypair, _) = DeviceKeyPair::load_or_generate(&home_dir, None)?;

    let generated_admin_token = if admin_token.as_deref().is_none_or(|t| t.trim().is_empty()) {
        let token = load_or_create_admin_token(&home_dir)?;
        tracing::info!(
            path = %home_dir.join(ADMIN_TOKEN_FILENAME).display(),
            "no admin password was set, so icy uses the one it created"
        );
        Some(token)
    } else {
        None
    };

    let cloud_verifying_key = match cloud_pubkey_hex {
        Some(hex) if !hex.trim().is_empty() => Some(parse_verifying_key_hex(hex)?),
        _ => None,
    };

    let freeze_path = freeze_state
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home_dir.join(FREEZE_STATE_FILENAME));
    let freeze_latch = Arc::new(FreezeLatch::with_state_file(freeze_path)?);
    let audit_hmac_key = load_or_generate_audit_hmac_key(&home_dir)?;

    let (store, mut receipts) = crate::receipts::start(
        store,
        &device_keypair,
        &freeze_latch,
        bundle.config.receipts.as_ref(),
        crate::receipt_record::ReceiptRecord::new(&home_dir, db_path)?,
    )
    .await?;

    let telegram = bundle
        .config
        .telegram
        .as_ref()
        .map(TelegramChannel::from_config)
        .transpose()?;

    let slack = bundle
        .config
        .slack
        .as_ref()
        .map(SlackChannel::from_config)
        .transpose()?;

    let discord = bundle
        .config
        .discord
        .as_ref()
        .map(DiscordChannel::from_config)
        .transpose()?;

    let decider = decider_from_settings(&bundle.config.decider)?;
    let mut options = GatewayOptions::new(device_keypair)
        .with_cloud_verifying_key(cloud_verifying_key)
        .with_freeze_latch(freeze_latch)
        .with_upstream_timeout(DEFAULT_UPSTREAM_TIMEOUT)
        .with_url_guard_policy(UrlGuardPolicy::default())
        .with_telegram(telegram)
        .with_slack(slack)
        .with_discord(discord)
        .with_audit_hmac_key(audit_hmac_key)
        .with_db_path(db_path.to_path_buf());
    if let Some(decider) = decider {
        options = options.with_decider(decider);
    }
    options.protected_paths = vec![
        home_dir.clone(),
        config_path.to_path_buf(),
        db_path.to_path_buf(),
        erasure_ledger_path(db_path),
    ];

    let database = store.clone();
    let (gateway, mut runtime_handle) = Gateway::start(bundle, store, options).await?;
    let server_cfg = ServerConfig::for_gateway(&gateway);
    let server_cfg = match generated_admin_token {
        Some(token) => server_cfg.with_generated_admin_token(token),
        None => server_cfg.with_admin_token(admin_token),
    };

    let (stopping, stop_began) = tokio::sync::oneshot::channel();
    let serve = bind_and_serve(&listen_addr, Arc::clone(&gateway), server_cfg, async {
        stop_requested().await;
        tracing::info!("asked to stop; shutting down icy-local gateway");
        let _ = stopping.send(());
    });
    // An agent that keeps its connection open must not hold up the last receipts.
    let serve_result = tokio::select! {
        result = serve => result,
        Ok(()) = async {
            let began = stop_began.await;
            tokio::time::sleep(STOP_GRACE).await;
            began
        } => Ok(()),
    };

    runtime_handle.shutdown().await;
    receipts.finish().await;
    // A call that is still running can hold on to the database.
    let _ = tokio::time::timeout(STOP_GRACE, database.close()).await;
    serve_result
}

fn build_loopback_admin_endpoint(gateway_url: &str, admin_path: &str) -> LocalResult<String> {
    if !is_explicit_loopback_upstream_url(gateway_url)? {
        return Err(LocalError::Cli(format!(
            "refusing to send admin request to non-loopback gateway_url '{gateway_url}'"
        )));
    }
    let mut parsed = url::Url::parse(gateway_url)?;
    parsed.set_path(admin_path);
    parsed.set_query(None);
    parsed.set_fragment(None);
    Ok(parsed.to_string())
}

/// Asks the running gateway to stop carrying an agent's old labels into its new sessions.
pub async fn run_clear_labels(
    agent_id: Option<String>,
    gateway_url: &str,
    admin_token: Option<&str>,
) -> LocalResult<String> {
    let endpoint = build_loopback_admin_endpoint(gateway_url, "/admin/labels/clear")?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?;
    let mut req = client.post(&endpoint).json(&AdminLabelsClearRequest {
        agent_id: agent_id.clone(),
    });
    if let Some(tok) = admin_token {
        req = req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let resp = req.send().await?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(LocalError::Cli(format!(
            "gateway admin endpoint {endpoint} returned {status}: {body}"
        )));
    }
    let done: AdminLabelsClearResponse = resp.json().await?;
    let who = match agent_id {
        None => "agents without tokens".to_owned(),
        Some(_) if done.agents.len() > 1 => done.agents.join(", "),
        Some(id) => id,
    };
    Ok(match done.sessions_forgotten {
        0 => format!("Nothing to clear for {who}. Check the agent id if you expected something."),
        n => format!("Cleared {who}: {n} old session(s) no longer pass on their labels."),
    })
}

/// Clears one (`Some(stage_id)`) or all (`all = true`) waiting staged actions on the running
/// loopback gateway using the owner's admin password.
pub async fn run_staged_clear(
    stage_id: Option<uuid::Uuid>,
    all: bool,
    gateway_url: &str,
    admin_token: Option<&str>,
) -> LocalResult<String> {
    if stage_id.is_some() == all {
        return Err(LocalError::Cli(
            "specify either a `<stage_id>` UUID or `--all`, not both or neither".to_owned(),
        ));
    }
    let endpoint = build_loopback_admin_endpoint(gateway_url, "/admin/staged/clear")?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?;
    let mut req = client
        .post(&endpoint)
        .json(&AdminStagedClearRequest { stage_id, all });
    if let Some(tok) = admin_token {
        req = req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let resp = req.send().await?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(LocalError::Cli(format!(
            "gateway admin endpoint {endpoint} returned {status}: {body}"
        )));
    }
    let done: AdminStagedClearResponse = resp.json().await?;
    Ok(match done.cleared {
        0 => "No waiting staged actions to clear.".to_owned(),
        n => format!("Cleared {n} waiting staged action(s)."),
    })
}

/// Sends a freeze/thaw request to the running loopback admin endpoint (if reachable) and updates
/// the local freeze state file.
pub async fn run_freeze_command(
    scope: FreezeScope,
    active: bool,
    hard: bool,
    gateway_url: &str,
    state_file: Option<&Path>,
    admin_token: Option<&str>,
) -> LocalResult<String> {
    let endpoint = build_loopback_admin_endpoint(
        gateway_url,
        if active {
            "/admin/freeze"
        } else {
            "/admin/unfreeze"
        },
    )?;

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        // Ending or starting tool servers takes longer than flipping the freeze.
        .timeout(Duration::from_secs(if active && !hard { 5 } else { 60 }))
        .build()?;

    if hard && scope != FreezeScope::Global {
        return Err(LocalError::Cli(
            "--hard freezes every agent, so it can't be combined with --scope".to_owned(),
        ));
    }
    let mut req = client.post(&endpoint).json(&AdminFreezeRequest {
        scope: scope.clone(),
        hard,
    });
    if let Some(tok) = admin_token {
        req = req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
    }

    let verb = if active { "FROZEN" } else { "THAWED" };

    match req.send().await {
        Ok(resp) if resp.status().is_success() => {
            if let Some(path) = state_file {
                let latch = FreezeLatch::with_state_file(path)?;
                latch.apply_local(scope.clone(), active, FreezeSource::LocalCli, Utc::now())?;
            }
            let stopped = resp
                .json::<AdminFreezeResponse>()
                .await
                .map(|r| r.stopped_servers)
                .unwrap_or_default();
            let mut out = format!("{verb} {scope:?} via gateway {endpoint}");
            if hard {
                let _ = write!(
                    out,
                    "\n{}",
                    if stopped.is_empty() {
                        "No local tool servers were running.".to_owned()
                    } else {
                        format!("Ended tool servers: {}", stopped.join(", "))
                    }
                );
            }
            Ok(out)
        }
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            Err(LocalError::Cli(format!(
                "gateway admin endpoint {endpoint} returned {status}: {body}"
            )))
        }
        Err(_) => {
            // Gateway is offline: update local persisted state file directly so freeze takes
            // effect immediately on next startup (fail-closed).
            let path = state_file
                .map(Path::to_path_buf)
                .unwrap_or_else(|| default_icy_home_dir().join(FREEZE_STATE_FILENAME));
            let latch = FreezeLatch::with_state_file(&path)?;
            latch.apply_local(scope.clone(), active, FreezeSource::LocalCli, Utc::now())?;
            Ok(format!(
                "{verb} {scope:?} in local freeze state {}",
                path.display()
            ))
        }
    }
}

/// Reads recent append-only audit rows from local SQLite and formats them for display.
pub async fn run_log_local(db_path: &Path, limit: usize, as_json: bool) -> LocalResult<String> {
    let store = SqliteStore::open(db_path).await?;
    let rows = store.list_audit_recent(limit).await?;
    let call_ids: Vec<_> = rows.iter().map(|row| row.call_id).collect();
    let outcomes = store.call_outcomes(&call_ids).await?;
    let watched = store.watch_only_calls(&call_ids).await?;
    let reasons = store.call_reasons(&call_ids).await?;
    store.close().await;

    if as_json {
        let mut entries = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut entry = serde_json::to_value(row)?;
            entry["result"] = serde_json::to_value(outcomes.get(&row.call_id))?;
            entry["watch_only_would"] = serde_json::to_value(watched.get(&row.call_id))?;
            entry["reasons"] = serde_json::to_value(reasons.get(&row.call_id))?;
            entries.push(entry);
        }
        return Ok(serde_json::to_string_pretty(&entries)?);
    }
    Ok(format_audit_table(&rows, &outcomes, &watched, &reasons))
}

/// Executes per-recipient data erasure (or `--dry-run` preview) either live against a running
/// loopback gateway (`POST /admin/erase-recipient`) or offline directly against `db_path`.
pub async fn run_erase_recipient(
    recipient: &str,
    dry_run: bool,
    db_path: &Path,
    key_dir: Option<&Path>,
    gateway_url: Option<&str>,
    admin_token: Option<&str>,
) -> LocalResult<ErasureReport> {
    if let Some(url) = gateway_url {
        let endpoint = build_loopback_admin_endpoint(url, "/admin/erase-recipient")?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()?;
        let mut req = client.post(&endpoint).json(&AdminEraseRequest {
            recipient: recipient.to_owned(),
            dry_run,
        });
        let resolved_token = saved_admin_token(admin_token.map(str::to_owned), key_dir)?;
        if let Some(tok) = resolved_token {
            req = req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(LocalError::Cli(format!(
                "gateway admin endpoint {endpoint} returned {status}: {body}"
            )));
        }
        return Ok(resp.json::<ErasureReport>().await?);
    }

    // Validate recipient fail-closed BEFORE creating key, ledger, or SQLite files on disk.
    let _ = icy_store_sqlite::normalize_recipient_email(recipient).map_err(LocalError::Store)?;

    let dir = key_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_icy_home_dir);
    let hmac_key = load_or_generate_audit_hmac_key(&dir)?;
    // Validate & open the out-of-band `0600` non-symlink ledger BEFORE mutating SQLite to avoid
    // DB-vs-ledger split-brain on symlink/permission/path errors.
    let mut ledger_handle = if !dry_run {
        Some(open_erasure_ledger_for_append(db_path).map_err(LocalError::Store)?)
    } else {
        None
    };

    let mut store = SqliteStore::open(db_path).await?;
    if !dry_run && store.last_receipt().await?.is_some() {
        // The log has to say, signed, which details were erased. Otherwise it looks tampered with.
        let device = DeviceKeyPair::load_from_dir(&dir)?;
        let signer = ReceiptSigner::new(device.signing_key().clone());
        store = store.with_signer(signer).await?;
    }
    let report = store
        .erase_recipient(
            recipient,
            &hmac_key,
            ErasureOptions {
                dry_run,
                actor: "owner:cli".to_owned(),
                approvals_cancelled: 0,
            },
        )
        .await
        .map_err(LocalError::Store)?;
    store.close().await;

    if let Some(ref mut ledger) = ledger_handle {
        ledger
            .append_entry(&report.subject_hmac, report.created_at)
            .map_err(LocalError::Store)?;
    }

    Ok(report)
}

/// Verifies the append-only SHA-256 hash chain in `erasure_log` for `db_path`.
pub async fn run_verify_erasure_log(db_path: &Path) -> LocalResult<ErasureChainVerification> {
    run_verify_erasure_log_with_options(db_path, None, None, None).await
}

/// Verifies the append-only SHA-256 hash chain in `erasure_log`, either live via a running
/// loopback gateway (`GET /admin/erasure-log/verify`) when `gateway_url` is provided, or offline
/// directly against `db_path`.
pub async fn run_verify_erasure_log_with_options(
    db_path: &Path,
    key_dir: Option<&Path>,
    gateway_url: Option<&str>,
    admin_token: Option<&str>,
) -> LocalResult<ErasureChainVerification> {
    if let Some(url) = gateway_url {
        let endpoint = build_loopback_admin_endpoint(url, "/admin/erasure-log/verify")?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()?;
        let mut req = client.get(&endpoint);
        let resolved_token = saved_admin_token(admin_token.map(str::to_owned), key_dir)?;
        if let Some(tok) = resolved_token {
            req = req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        let resp = req.send().await?;
        let status = resp.status();
        if status == reqwest::StatusCode::OK || status == reqwest::StatusCode::CONFLICT {
            return Ok(resp.json::<ErasureChainVerification>().await?);
        }
        let body = resp.text().await.unwrap_or_default();
        return Err(LocalError::Cli(format!(
            "gateway admin endpoint {endpoint} returned {status}: {body}"
        )));
    }

    let store = SqliteStore::open(db_path).await?;
    let report = store
        .verify_erasure_log()
        .await
        .map_err(LocalError::Store)?;
    store.close().await;
    Ok(report)
}

/// Formats an [`ErasureReport`] without ever printing the raw recipient email address or
/// mislabeling keyed HMACs as `sha256:`.
#[must_use]
pub fn format_erasure_report(report: &ErasureReport) -> String {
    let header = if report.dry_run {
        "Dry-run recipient erasure preview (NO changes applied, NO erasure_log row appended):"
    } else {
        "Recipient erasure complete (audit_log & call_outcomes untouched; append-only erasure_log recorded):"
    };
    let mut out = format!(
        "{header}\n  subject_hmac:                     {}\n  events_scrubbed:                  {}\n  staged_actions_scrubbed:          {}\n  held_actions_scrubbed:            {}\n  held_actions_immutable:           {}\n  spend_ledger_scrubbed:            {}\n  approvals_cancelled:              {}\n  grants_revoked:                   {}\n  taint_scrubbed:                   {}\n  receipts_scrubbed:                {}\n  total_scrubbed:                   {}\n  may_still_hold_address:           {} (rows left unchanged that may still hold this address)\n  may_still_hold_truncated_address: {} (rows left unchanged that may still hold a cut-off address)",
        report.subject_hmac,
        report.events_scrubbed,
        report.staged_actions_scrubbed,
        report.held_actions_scrubbed,
        report.held_actions_immutable,
        report.spend_ledger_scrubbed,
        report.approvals_cancelled,
        report.grants_revoked,
        report.taint_scrubbed,
        report.receipts_scrubbed,
        report.total_scrubbed,
        report.may_still_hold_address,
        report.may_still_hold_truncated_address,
    );
    if let (Some(seq), Some(hash)) = (report.erasure_log_seq, report.erasure_log_hash.as_deref()) {
        let _ = write!(
            out,
            "\n  erasure_log_seq:                  {seq}\n  erasure_log_hash:                 {hash}"
        );
    }
    out
}

/// Formats an [`ErasureChainVerification`] result for stdout/stderr.
#[must_use]
pub fn format_erasure_verify_output(report: &ErasureChainVerification) -> String {
    if report.valid {
        format!(
            "erasure_log chain OK (entries_verified={}, head_hash={})",
            report.entries_verified,
            report.head_hash.as_deref().unwrap_or("(empty)"),
        )
    } else {
        format!(
            "erasure_log chain INVALID (entries_verified={}): {}",
            report.entries_verified,
            report
                .error
                .as_deref()
                .unwrap_or("unknown verification error"),
        )
    }
}

/// Explicitly refreshes pinned upstream MCP tool schema SHA-256 digests (`icy pin refresh`).
pub async fn run_pin_refresh(
    config_path: &Path,
    db_path: &Path,
    gateway_url: Option<&str>,
    admin_token: Option<&str>,
) -> LocalResult<String> {
    if let Some(url) = gateway_url {
        let endpoint = build_loopback_admin_endpoint(url, "/admin/pins/refresh")?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()?;
        let mut req = client.post(&endpoint);
        if let Some(tok) = admin_token {
            req = req.header(http::header::AUTHORIZATION, format!("Bearer {tok}"));
        }
        let resp = req.send().await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(LocalError::Cli(format!(
                "pin refresh failed with {status}: {body}"
            )));
        }
        return Ok(body);
    }

    let bundle = compile_and_verify_file(config_path).await?;
    let store = SqliteStore::open(db_path).await?;
    let url_guard = Arc::new(UrlGuard::new(UrlGuardPolicy::default())?);
    let canon = Ring0Canonicalizer::builder()
        .url_guard(Arc::clone(&url_guard))
        .require_pinned_tools(true)
        .build()?;
    let (upstreams, _) = UpstreamManager::connect_all(
        &bundle.config,
        url_guard,
        &store,
        &canon,
        DEFAULT_UPSTREAM_TIMEOUT,
    )
    .await?;
    let report = upstreams.refresh_all_pins(&store, &canon).await?;
    store.close().await;

    let mut out = format!("Refreshed {} MCP tool schema pin(s)\n", report.refreshed);
    for (tool, sha) in &report.digests {
        let _ = writeln!(out, "  {tool}  sha256:{sha}");
    }
    Ok(out.trim_end().to_owned())
}

/// Runs the strictly read-only / draft-only local management MCP server over stdio (`icy mcp-admin`).
pub async fn run_mcp_admin(
    config_path: &Path,
    db_path: &Path,
    draft_path: &Path,
) -> LocalResult<()> {
    let server = McpAdminServer::open(config_path, db_path, draft_path).await?;
    server.serve_stdio().await
}

/// Converts `icy incident export` selector flags into a validated [`IncidentFilter`].
pub fn build_incident_filter(
    session: Option<String>,
    call_id: Option<String>,
    since: Option<String>,
) -> LocalResult<IncidentFilter> {
    match (session, call_id, since) {
        (Some(sid), None, None) => {
            if sid.trim().is_empty() {
                return Err(LocalError::Cli("--session must not be empty".to_owned()));
            }
            Ok(IncidentFilter::Session(sid))
        }
        (None, Some(cid_raw), None) => {
            let cid = Uuid::parse_str(cid_raw.trim())
                .map_err(|e| LocalError::Cli(format!("invalid --call-id UUID '{cid_raw}': {e}")))?;
            Ok(IncidentFilter::CallId(cid))
        }
        (None, None, Some(since_raw)) => {
            let parsed = DateTime::parse_from_rfc3339(since_raw.trim()).map_err(|e| {
                LocalError::Cli(format!(
                    "invalid --since RFC3339 timestamp '{since_raw}': {e}"
                ))
            })?;
            Ok(IncidentFilter::Since(parsed.with_timezone(&Utc)))
        }
        _ => Err(LocalError::Cli(
            "specify exactly one of --session, --call-id, or --since".to_owned(),
        )),
    }
}

/// Converts CLI freeze flags into a validated [`FreezeScope`].
pub fn build_freeze_scope(
    scope: CliFreezeScope,
    target: Option<String>,
) -> LocalResult<FreezeScope> {
    match scope {
        CliFreezeScope::Global => {
            if target.is_some() {
                return Err(LocalError::Cli(
                    "--target must not be supplied when --scope=global".to_owned(),
                ));
            }
            Ok(FreezeScope::Global)
        }
        CliFreezeScope::Device => {
            let device_id = require_target("device", target)?;
            Ok(FreezeScope::Device { device_id })
        }
        CliFreezeScope::Agent => {
            let agent_id = require_target("agent", target)?;
            Ok(FreezeScope::Agent { agent_id })
        }
        CliFreezeScope::Session => {
            let session_id = require_target("session", target)?;
            Ok(FreezeScope::Session { session_id })
        }
    }
}

fn require_target(scope_name: &str, target: Option<String>) -> LocalResult<String> {
    let value = target.ok_or_else(|| {
        LocalError::Cli(format!(
            "--target <id> is required for --scope={scope_name}"
        ))
    })?;
    if value.trim().is_empty() {
        return Err(LocalError::Cli(format!(
            "--target for --scope={scope_name} must not be empty"
        )));
    }
    Ok(value)
}

fn format_audit_table(
    rows: &[AuditRow],
    outcomes: &std::collections::HashMap<uuid::Uuid, icy_store_sqlite::CallOutcomeRecord>,
    watched: &std::collections::HashMap<uuid::Uuid, String>,
    reasons: &std::collections::HashMap<uuid::Uuid, Vec<String>>,
) -> String {
    if rows.is_empty() {
        return "No audit entries recorded.".to_owned();
    }
    let mut out = String::from(
        "TIMESTAMP                 CALL_ID                               AGENT          TOOL                    VERDICT (R0/PDP/FINAL)  APPROVED_BY       RESULT     LATENCY\n",
    );
    for row in rows {
        let _ = writeln!(
            out,
            "{}  {}  {:<13}  {:<22}  {}/{}/{:<12}  {:<16}  {:<9}  {}ms",
            row.created_at.format("%Y-%m-%dT%H:%M:%SZ"),
            row.call_id,
            row.agent_id,
            row.namespaced_tool,
            short_verdict(row.ring0_verdict),
            short_verdict(row.pdp_verdict),
            short_verdict(row.final_verdict),
            row.approved_by.as_deref().unwrap_or("-"),
            // "watched" means a watch-only agent's call was recorded and not sent. "-" means icy
            // never sent the call: it was blocked, or the agent runs it itself.
            match outcomes.get(&row.call_id) {
                Some(o) => o.outcome.as_str(),
                None if watched.contains_key(&row.call_id) => "watched",
                None => "-",
            },
            row.latency_ms,
        );
        // The agent is only told which kind of check refused a call, so the rest is shown here.
        if row.final_verdict == Verdict::Deny {
            for reason in reasons.get(&row.call_id).into_iter().flatten() {
                // Part of it comes from the agent, so it must not control the terminal.
                let reason = crate::telegram::visible(reason).replace('\n', "\\n");
                let _ = writeln!(out, "    {reason}");
            }
        }
    }
    out.trim_end().to_owned()
}

fn short_verdict(v: Verdict) -> &'static str {
    match v {
        Verdict::Allow => "ALLOW",
        Verdict::Ask => "ASK",
        Verdict::Deny => "DENY",
    }
}

/// Prints local ML status (`icy ml status`): model fingerprints, RSS, `n_eff` per family,
/// active tool dicts, dream proposals, and active decision head.
pub async fn run_ml_status(
    db_path: &Path,
    head_kind: icy_vega::HeadKind,
    as_json: bool,
) -> LocalResult<String> {
    let pool = icy_local_stack::open_ml_sqlite_pool(db_path)
        .await
        .map_err(|e| LocalError::Cli(format!("failed to open ML SQLite state: {e}")))?;
    let snapshot = icy_local_stack::query_ml_status(&pool, head_kind)
        .await
        .map_err(|e| LocalError::Cli(format!("failed to query ML status: {e}")))?;
    pool.close().await;

    if as_json {
        return serde_json::to_string_pretty(&snapshot)
            .map_err(|e| LocalError::Cli(format!("failed to serialize ML status JSON: {e}")));
    }

    let mut out = String::new();
    let _ = writeln!(out, "icy-local ML Status ({})", db_path.display());
    let _ = writeln!(out, "  active_head:        {}", snapshot.active_head_kind);
    let _ = writeln!(
        out,
        "  model_fingerprints: {}",
        if snapshot.model_fingerprints.is_empty() {
            "(none persisted yet)".to_owned()
        } else {
            snapshot.model_fingerprints.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "  memory_kb:          VmRSS={} VmHWM={}",
        snapshot
            .vm_rss_kb
            .map_or_else(|| "n/a".to_owned(), |v| v.to_string()),
        snapshot
            .vm_hwm_kb
            .map_or_else(|| "n/a".to_owned(), |v| v.to_string())
    );
    let _ = writeln!(
        out,
        "  episodes:           active={} unlearned={}",
        snapshot.active_episodes, snapshot.unlearned_episodes
    );
    let _ = writeln!(out, "  active_tool_dicts:  {}", snapshot.active_tool_dicts);
    let _ = writeln!(
        out,
        "  dream_proposals:    pending={} approved={} revoked={}",
        snapshot.dream_proposals_pending,
        snapshot.dream_proposals_approved,
        snapshot.dream_proposals_revoked
    );
    let _ = writeln!(
        out,
        "  burst_witnesses:    {}",
        snapshot.burst_witnesses_total
    );
    let _ = writeln!(out, "  governor_n_eff:");
    for fam in &snapshot.families {
        let _ = writeln!(
            out,
            "    {:<12} n_eff={:>6.2}  cold_start={}",
            fam.risk_family, fam.n_eff, fam.in_cold_start
        );
    }
    Ok(out.trim_end().to_owned())
}

/// Immediately wipes the 512-byte VSA row and stamps `unlearned_at` in SQLite (`icy ml unlearn <call_id>`).
pub async fn run_ml_unlearn(db_path: &Path, call_id: &str, as_json: bool) -> LocalResult<String> {
    if call_id.trim().is_empty() {
        return Err(LocalError::Cli("call_id must not be empty".to_owned()));
    }
    let pool = icy_local_stack::open_ml_sqlite_pool(db_path)
        .await
        .map_err(|e| LocalError::Cli(format!("failed to open ML SQLite state: {e}")))?;
    let now_ms = Utc::now().timestamp_millis();
    let report = icy_local_stack::unlearn_episode_in_sqlite(&pool, call_id, now_ms)
        .await
        .map_err(|e| LocalError::Cli(format!("failed to unlearn episode '{call_id}': {e}")))?;
    pool.close().await;

    if as_json {
        return serde_json::to_string_pretty(&report)
            .map_err(|e| LocalError::Cli(format!("failed to serialize unlearn report: {e}")));
    }
    if report.rows_affected == 0 {
        Ok(format!(
            "No episode found with call_id '{call_id}' in {}",
            db_path.display()
        ))
    } else {
        Ok(format!(
            "Unlearned episode '{call_id}' (zeroed 512-byte VSA row, unlearned_at={})",
            report.unlearned_at_ms
        ))
    }
}

/// Runs Dream-Cycle compilation and prints ASPI-safe `Pending` diff cards (`icy dream run`).
/// NEVER auto-commits or signs `permit` rules.
pub async fn run_dream_run(db_path: &Path, as_json: bool) -> LocalResult<String> {
    let pool = icy_local_stack::open_ml_sqlite_pool(db_path)
        .await
        .map_err(|e| LocalError::Cli(format!("failed to open ML SQLite state: {e}")))?;
    let now_ms = Utc::now().timestamp_millis();
    let summary = icy_local_stack::run_dream_batch_from_sqlite(&pool, now_ms)
        .await
        .map_err(|e| LocalError::Cli(format!("dream cycle failed: {e}")))?;
    pool.close().await;

    if as_json {
        return serde_json::to_string_pretty(&summary)
            .map_err(|e| LocalError::Cli(format!("failed to serialize dream summary: {e}")));
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "Dream-Cycle complete (NEVER auto-commits permits; all proposals remain Pending):"
    );
    let _ = writeln!(
        out,
        "  approved_ask_scanned={} deny_witnesses={} persisted_pending={} rejected={}",
        summary.approved_ask_episodes_scanned,
        summary.deny_witnesses_scanned,
        summary.proposals_persisted_pending,
        summary.rejected_candidates
    );
    for card in &summary.diff_cards_json {
        let _ = writeln!(out, "{card}");
    }
    Ok(out.trim_end().to_owned())
}

/// Lists Dream-Cycle proposals stored in local SQLite (`icy dream list`).
pub async fn run_dream_list(db_path: &Path, as_json: bool) -> LocalResult<String> {
    let pool = icy_local_stack::open_ml_sqlite_pool(db_path)
        .await
        .map_err(|e| LocalError::Cli(format!("failed to open ML SQLite state: {e}")))?;
    let proposals = icy_local_stack::list_dream_proposals_from_sqlite(&pool)
        .await
        .map_err(|e| LocalError::Cli(format!("failed to list dream proposals: {e}")))?;
    pool.close().await;

    if as_json {
        return serde_json::to_string_pretty(&proposals)
            .map_err(|e| LocalError::Cli(format!("failed to serialize dream proposals: {e}")));
    }

    if proposals.is_empty() {
        return Ok("No Dream-Cycle proposals stored.".to_owned());
    }
    let mut out =
        String::from("PROPOSAL_ID               STATUS    R2_OK  SYMCC  REGR  SIGNED  SUMMARY\n");
    for p in &proposals {
        let _ = writeln!(
            out,
            "{:<24}  {:<8}  {:<5}  {:<5}  {:<4}  {:<6}  {}",
            p.proposal_id,
            p.status.as_str(),
            p.rule_of_two_ok,
            p.symcc_ok,
            p.witness_regressions,
            p.owner_sig.is_some(),
            p.canonical_summary
        );
    }
    Ok(out.trim_end().to_owned())
}

/// Executes one ephemeral `icy-auditd` burst cycle wired with `icy-mdl`, `icy-vega`,
/// and `icy-dream` (`icy auditd --once`) and exits cleanly.
pub async fn run_auditd_once(
    db_path: &Path,
    head_kind: icy_vega::HeadKind,
    as_json: bool,
) -> LocalResult<String> {
    let pool = icy_local_stack::open_ml_sqlite_pool(db_path)
        .await
        .map_err(|e| LocalError::Cli(format!("failed to open ML SQLite state: {e}")))?;
    let now_ms = Utc::now().timestamp_millis();
    let active_head = Arc::new(std::sync::RwLock::new(None));
    let pipeline = icy_local_stack::build_wired_audit_pipeline(
        icy_auditd::AuditdConfig::default(),
        head_kind,
        active_head,
        Arc::new(icy_auditd::LinuxSystemProbe::default()),
    );
    let report = icy_auditd::run_once(&pool, &pipeline, now_ms)
        .await
        .map_err(|e| LocalError::Cli(format!("auditd burst failed: {e}")))?;
    pool.close().await;

    if as_json {
        return serde_json::to_string_pretty(&report)
            .map_err(|e| LocalError::Cli(format!("failed to serialize auditd report: {e}")));
    }
    Ok(format!(
        "icy-auditd --once finished (exit_code={}, executed={}, dicts_refreshed={}, dream_persisted={})",
        report.exit_code,
        report.executed,
        report.dicts.dicts_refreshed,
        report.dream.proposals_persisted
    ))
}
