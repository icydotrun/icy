//! Read-only chronological session/run replay (`icy replay`).
//!
//! Security & privacy invariants:
//! - Strictly read-only: opens SQLite via `immutable=1` when no non-empty `-wal` exists (zero
//!   `-wal`/`-shm` sidecar creation on `0o444` WAL DBs in `0o555` dirs) or `open_readonly` when
//!   a live `-wal` exists. Never creates files, runs migrations, or touches forbidden tables.
//! - Fail-closed on names by default: `agent_id`, `upstream`, `tool`/`namespaced_tool`, `rule_id`,
//!   and hostnames emit keyed HMAC-SHA256 labels only unless `--include-names` is explicitly set.
//! - Fixed closed allowlists for `error_code`, `reason_codes` (prefix before `:`), and canary
//!   `encoding_matched`; anything unrecognized collapses to `"unknown"`.
//! - Never emits raw arguments, raw `approved_by`, raw `tainted_sources_json`, raw
//!   `call_outcomes.detail`, `jev_probs_json`, raw paths, URL userinfo/query, or secrets/tokens.
//! - Unknown SQL columns and unknown `metadata_json`/`canary_tripped_json` keys are silently
//!   dropped and counted in `dropped_unknown_fields_count` without ever printing key names.
//! - Deterministic `created_at ASC, call_id ASC` ordering and strict `#[serde(deny_unknown_fields)]`
//!   JSON structs.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use icy_approve::hides_text;
use icy_store_sqlite::{
    CallOutcome, ReplayAuditRowRaw, ReplayDryRunHitRaw, ReplayEventRowRaw, ReplayFilter,
    ReplayOutcomeRowRaw, ReplayRawSlice,
};
use icy_types::{DecisionStatus, SensitivityLevel, TrustLevel, Verdict};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{LocalError, LocalResult};
use crate::keys::{
    ArgsHashKey, DEVICE_KEY_FILENAME, DeviceKeyPair, default_icy_home_dir, encode_hex,
};
use crate::pin_diff::open_store_readonly;

/// Schema version tag embedded in every [`ReplayReportV1`].
pub const REPLAY_SCHEMA_VERSION: &str = "icy.replay.v1";

/// Explicit scope disclaimer embedded in replay output.
pub const REPLAY_SCOPE_NOTICE: &str =
    "MCP boundary only — does not include model prompts or built-in non-MCP tools.";

/// Default maximum rows returned by `icy replay`.
pub const DEFAULT_REPLAY_MAX_ROWS: usize = 500;

/// Hard upper bound on `--max-rows`.
pub const HARD_MAX_REPLAY_ROWS: usize = 5_000;

/// Maximum escaped display characters for names when `--include-names` is explicitly enabled.
pub const MAX_REPLAY_ESCAPED_NAME_CHARS: usize = 128;

/// Maximum allowlisted reason codes exported per entry.
const MAX_REASON_CODES_PER_ENTRY: usize = 16;

/// Maximum JSON recursion depth when silently counting unknown keys.
const MAX_JSON_DEPTH: usize = 32;

/// Maximum per-row JSON blob bytes parsed for `metadata_json`, `tainted_sources_json`, or
/// `canary_tripped_json` (1 MiB).
const MAX_ROW_JSON_PARSE_BYTES: usize = 1_048_576;

/// Statistics captured while escaping an untrusted string.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplayEscapeStats {
    pub hidden_or_bidi_count: usize,
    pub ansi_seq_count: usize,
    pub control_count: usize,
    pub truncated: bool,
}

/// Keyed HMAC-SHA256 key used to pseudonymize sensitive identifiers in `icy replay`.
/// Key material is zeroized on drop and redacted in `Debug`.
#[derive(Clone)]
pub struct ReplayHashKey {
    key: Zeroizing<[u8; 32]>,
    scheme: &'static str,
}

impl fmt::Debug for ReplayHashKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplayHashKey")
            .field("scheme", &self.scheme)
            .field("key", &"<REDACTED>")
            .finish()
    }
}

impl ReplayHashKey {
    /// Derives a domain-separated replay HMAC subkey from the local device's [`ArgsHashKey`].
    #[must_use]
    pub fn from_device_args_key(args_key: &ArgsHashKey) -> Self {
        let mut domain_input = [0u8; 32];
        domain_input.copy_from_slice(b"icy-replay-hmac-subkey-v1-------");
        let derived = args_key.hide(&domain_input);
        Self {
            key: Zeroizing::new(derived),
            scheme: "hmac-sha256-device",
        }
    }

    /// Generates an ephemeral 256-bit random HMAC key via OS CSPRNG.
    #[must_use]
    pub fn ephemeral() -> Self {
        let mut raw = [0u8; 32];
        rand::rng().fill_bytes(&mut raw);
        Self {
            key: Zeroizing::new(raw),
            scheme: "hmac-sha256-ephemeral",
        }
    }

    /// Returns the hash scheme identifier (`"hmac-sha256-device"` or `"hmac-sha256-ephemeral"`).
    #[must_use]
    pub const fn scheme(&self) -> &'static str {
        self.scheme
    }

    /// Computes a domain-separated 16-hex-character (64-bit) keyed HMAC label.
    #[must_use]
    pub fn hmac_label(&self, domain: &str, value: &str) -> String {
        let digest = self.hmac_bytes(domain.as_bytes(), value.as_bytes());
        encode_hex(&digest[..8])
    }

    /// Computes a 64-hex-character (256-bit) keyed HMAC over a 32-byte canonical args SHA-256.
    #[must_use]
    pub fn hmac_args_sha256(&self, canonical_args_sha256: &[u8; 32]) -> String {
        let digest = self.hmac_bytes(b"args_sha256", canonical_args_sha256);
        encode_hex(&digest)
    }

    fn hmac_bytes(&self, domain: &[u8], payload: &[u8]) -> [u8; 32] {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&*self.key).expect("HMAC-SHA256 accepts 32-byte keys");
        mac.update(domain);
        mac.update(&[0u8]);
        mac.update(payload);
        mac.finalize().into_bytes().into()
    }
}

/// Options controlling `icy replay`.
#[derive(Clone, Debug)]
pub struct ReplayOptions {
    pub db_path: PathBuf,
    pub filter: ReplayFilter,
    pub max_rows: usize,
    pub key_dir: Option<PathBuf>,
    pub include_names: bool,
    pub json: bool,
}

impl ReplayOptions {
    /// Validates hard bounds and filter invariants fail-closed.
    pub fn validate(&self) -> LocalResult<()> {
        if self.max_rows == 0 || self.max_rows > HARD_MAX_REPLAY_ROWS {
            return Err(LocalError::Cli(format!(
                "--max-rows must be within 1..={HARD_MAX_REPLAY_ROWS}, got {}",
                self.max_rows
            )));
        }
        if let Some(ref s) = self.filter.session_or_task
            && s.trim().is_empty()
        {
            return Err(LocalError::Cli("--session must not be empty".to_owned()));
        }
        if let Some(ref a) = self.filter.agent_id
            && a.trim().is_empty()
        {
            return Err(LocalError::Cli("--agent must not be empty".to_owned()));
        }
        if let (Some(since), Some(until)) = (self.filter.since, self.filter.until)
            && since > until
        {
            return Err(LocalError::Cli(
                "--since must not be later than --until".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Redacted classification of an event `target` (never emits raw paths, URL userinfo/query,
/// email local parts, or secrets; hostnames are HMAC-only unless `--include-names` is set).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayRedactedTarget {
    pub kind: String,
    pub hmac_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_hmac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

/// Allowlisted canary trip metadata (never emits raw canary text or raw IDs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayCanaryMeta {
    pub tripped: bool,
    pub encoding_matched: String,
    pub canary_id_hmac: String,
}

/// Allowlisted outcome summary (never emits raw `call_outcomes.detail`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayOutcomeMeta {
    pub outcome: CallOutcome,
    pub policy_sha256: String,
    pub has_detail: bool,
    pub detail_len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_hmac: Option<String>,
}

/// Allowlisted dry-run hit entry for a replayed call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayDryRunHit {
    pub rule_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub would_verdict: Verdict,
}

/// One chronological call entry in [`ReplayReportV1`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayEntryV1 {
    pub call_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub session_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_hmac: Option<String>,
    pub agent_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_hmac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_hmac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub namespaced_tool_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespaced_tool: Option<String>,
    pub args_hmac: String,
    pub ring0_verdict: Verdict,
    pub pdp_verdict: Verdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_judge_verdict: Option<Verdict>,
    pub final_verdict: Verdict,
    pub decision_status: DecisionStatus,
    pub taint_trust: TrustLevel,
    pub taint_sens: SensitivityLevel,
    pub tainted_sources_count: u32,
    pub tainted_source_hmacs: Vec<String>,
    pub taint_escalated: bool,
    pub latency_ms: u64,
    pub approved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_hmac: Option<String>,
    pub sealed_handles_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_tripped: Option<ReplayCanaryMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reason_codes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_redacted: Option<ReplayRedactedTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ReplayOutcomeMeta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dry_run_hits: Vec<ReplayDryRunHit>,
}

/// Top-level deterministic JSON report for `icy replay`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayReportV1 {
    pub schema_version: String,
    pub redaction_mode: String,
    pub hash_scheme: String,
    pub include_names: bool,
    pub scope_notice: String,
    pub truncated: bool,
    pub dropped_unknown_fields_count: u64,
    pub entries: Vec<ReplayEntryV1>,
}

/// Escapes ANSI CSI/OSC sequences, CR/LF/TAB, C0/C1 controls, and invisible/BiDi characters
/// (`icy_approve::hides_text`) in a single streaming linear pass, strictly capping output to
/// at most `max_chars` Unicode scalar values (including `"[TRUNCATED]"` when `max_chars >= 11`).
#[must_use]
pub fn escape_untrusted(input: &str, max_chars: usize) -> (String, ReplayEscapeStats) {
    const TRUNCATED_SUFFIX: &str = "[TRUNCATED]";
    let suffix_budget = max_chars.saturating_sub(TRUNCATED_SUFFIX.len());
    let mut trunc_byte_idx = 0usize;
    let mut out = String::with_capacity(input.len().min(max_chars.saturating_add(16)));
    let mut stats = ReplayEscapeStats::default();
    let mut iter = input.chars().peekable();
    let mut emitted_chars = 0usize;

    let push_escaped = |out: &mut String,
                        emitted: &mut usize,
                        trunc_idx: &mut usize,
                        truncated: &mut bool,
                        piece: &str|
     -> bool {
        let piece_len = piece.chars().count();
        if *emitted + piece_len > max_chars {
            *truncated = true;
            return false;
        }
        out.push_str(piece);
        *emitted += piece_len;
        if *emitted <= suffix_budget {
            *trunc_idx = out.len();
        }
        true
    };

    while let Some(ch) = iter.next() {
        if ch == '\x1b' {
            match iter.peek().copied() {
                Some('[') => {
                    iter.next();
                    stats.ansi_seq_count += 1;
                    let mut seq = String::from("\\x1b[");
                    let mut steps = 0usize;
                    for c in iter.by_ref() {
                        steps += 1;
                        if hides_text(c) {
                            stats.hidden_or_bidi_count += 1;
                            let _ = write!(seq, "\\u{{{:x}}}", c as u32);
                        } else if c.is_control() {
                            let _ = write!(seq, "\\u{{{:x}}}", c as u32);
                        } else {
                            seq.push(c);
                        }
                        if ('@'..='~').contains(&c) || steps > 64 {
                            break;
                        }
                    }
                    if !push_escaped(
                        &mut out,
                        &mut emitted_chars,
                        &mut trunc_byte_idx,
                        &mut stats.truncated,
                        &seq,
                    ) {
                        break;
                    }
                    continue;
                }
                Some(']') => {
                    iter.next();
                    stats.ansi_seq_count += 1;
                    let mut steps = 0usize;
                    while let Some(c) = iter.next() {
                        steps += 1;
                        if hides_text(c) {
                            stats.hidden_or_bidi_count += 1;
                        }
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && iter.peek() == Some(&'\\') {
                            iter.next();
                            break;
                        }
                        if steps > 128 {
                            break;
                        }
                    }
                    if !push_escaped(
                        &mut out,
                        &mut emitted_chars,
                        &mut trunc_byte_idx,
                        &mut stats.truncated,
                        "\\x1b]<OSC>",
                    ) {
                        break;
                    }
                    continue;
                }
                _ => {
                    stats.control_count += 1;
                    if !push_escaped(
                        &mut out,
                        &mut emitted_chars,
                        &mut trunc_byte_idx,
                        &mut stats.truncated,
                        "\\u{1b}",
                    ) {
                        break;
                    }
                    continue;
                }
            }
        }

        if hides_text(ch) {
            stats.hidden_or_bidi_count += 1;
            let esc = format!("\\u{{{:x}}}", ch as u32);
            if !push_escaped(
                &mut out,
                &mut emitted_chars,
                &mut trunc_byte_idx,
                &mut stats.truncated,
                &esc,
            ) {
                break;
            }
            continue;
        }

        if ch == '\r' || ch == '\n' || ch == '\t' || ch.is_control() {
            stats.control_count += 1;
            let esc = match ch {
                '\r' => "\\r".to_owned(),
                '\n' => "\\n".to_owned(),
                '\t' => "\\t".to_owned(),
                other => format!("\\u{{{:x}}}", other as u32),
            };
            if !push_escaped(
                &mut out,
                &mut emitted_chars,
                &mut trunc_byte_idx,
                &mut stats.truncated,
                &esc,
            ) {
                break;
            }
            continue;
        }

        let mut buf = [0u8; 4];
        let s = ch.encode_utf8(&mut buf);
        if !push_escaped(
            &mut out,
            &mut emitted_chars,
            &mut trunc_byte_idx,
            &mut stats.truncated,
            s,
        ) {
            break;
        }
    }

    if stats.truncated && max_chars >= TRUNCATED_SUFFIX.len() {
        out.truncate(trunc_byte_idx);
        out.push_str(TRUNCATED_SUFFIX);
    }

    (out, stats)
}

/// Fixed closed allowlist of canary `encoding_matched` values defined in `icy-vault`.
#[must_use]
pub fn allowlist_canary_encoding(raw: &str) -> &'static str {
    match raw {
        "raw" => "raw",
        "base64" => "base64",
        "hex" => "hex",
        _ => "unknown",
    }
}

/// Fixed closed allowlist of `ICY_*` error codes defined in `icydotrun/icy`.
#[must_use]
pub fn allowlist_error_code(raw: &str) -> &'static str {
    match raw {
        "ICY_FROZEN" => "ICY_FROZEN",
        "ICY_CANARY_TRIPPED" => "ICY_CANARY_TRIPPED",
        "ICY_SEALED_HANDLE_SINK_DENIED" => "ICY_SEALED_HANDLE_SINK_DENIED",
        "ICY_ACTION_STAGED" => "ICY_ACTION_STAGED",
        "ICY_NO_APPROVER_LINKED" => "ICY_NO_APPROVER_LINKED",
        "ICY_APPROVAL_RELAY_DISCONNECTED" => "ICY_APPROVAL_RELAY_DISCONNECTED",
        "ICY_STAGED_QUEUE_FULL" => "ICY_STAGED_QUEUE_FULL",
        "ICY_STAGE_EXPIRED" => "ICY_STAGE_EXPIRED",
        "ICY_STAGE_PERSIST_ERROR" => "ICY_STAGE_PERSIST_ERROR",
        "ICY_UPSTREAM_NOT_ALLOWED" => "ICY_UPSTREAM_NOT_ALLOWED",
        "ICY_WATCH_ONLY" => "ICY_WATCH_ONLY",
        "ICY_RECORD_FAILED" => "ICY_RECORD_FAILED",
        "ICY_DUPLICATE_REQUEST" => "ICY_DUPLICATE_REQUEST",
        "ICY_REQUEST_ID_REUSED" => "ICY_REQUEST_ID_REUSED",
        "ICY_PASS_NOT_APPROVED" => "ICY_PASS_NOT_APPROVED",
        "ICY_PASS_EXPIRED" => "ICY_PASS_EXPIRED",
        "ICY_PASS_USED" => "ICY_PASS_USED",
        "ICY_PASS_MISMATCH" => "ICY_PASS_MISMATCH",
        "ICY_REJECTED_BY_STALE_STATE" => "ICY_REJECTED_BY_STALE_STATE",
        "ICY_INVALID_ARGS" => "ICY_INVALID_ARGS",
        "ICY_INVALID_NAMESPACED_TOOL" => "ICY_INVALID_NAMESPACED_TOOL",
        "ICY_INVALID_STAGE_ID" => "ICY_INVALID_STAGE_ID",
        "ICY_INVALID_REQUEST_ID" => "ICY_INVALID_REQUEST_ID",
        "ICY_STAGE_RELEASE_DENIED" => "ICY_STAGE_RELEASE_DENIED",
        "ICY_PDP_ERROR" => "ICY_PDP_ERROR",
        "ICY_RING0_DENIED" => "ICY_RING0_DENIED",
        "ICY_APPROVAL_REQUIRED" => "ICY_APPROVAL_REQUIRED",
        "ICY_POLICY_DENIED" => "ICY_POLICY_DENIED",
        "ICY_POLICY_BLOCKED" => "ICY_POLICY_BLOCKED",
        "ICY_APPROVAL_NOT_GIVEN" => "ICY_APPROVAL_NOT_GIVEN",
        "ICY_LABELS_UNAVAILABLE" => "ICY_LABELS_UNAVAILABLE",
        "ICY_FORBIDDEN_ORIGIN" => "ICY_FORBIDDEN_ORIGIN",
        "ICY_SAMPLING_DENIED" => "ICY_SAMPLING_DENIED",
        "ICY_SAMPLING_SENSITIVE_SESSION_DENIED" => "ICY_SAMPLING_SENSITIVE_SESSION_DENIED",
        "ICY_ELICITATION_DENIED" => "ICY_ELICITATION_DENIED",
        "ICY_RESOURCE_READ_CANON_DENIED" => "ICY_RESOURCE_READ_CANON_DENIED",
        "ICY_RESOURCE_READ_DENIED" => "ICY_RESOURCE_READ_DENIED",
        "ICY_RESOURCE_READ_REQUIRES_APPROVAL" => "ICY_RESOURCE_READ_REQUIRES_APPROVAL",
        "ICY_RESOURCE_FETCH_UNAVAILABLE" => "ICY_RESOURCE_FETCH_UNAVAILABLE",
        "ICY_AUTH_MISSING_TOKEN" => "ICY_AUTH_MISSING_TOKEN",
        "ICY_AUTH_MALFORMED_HEADER" => "ICY_AUTH_MALFORMED_HEADER",
        "ICY_AUTH_INVALID_TOKEN" => "ICY_AUTH_INVALID_TOKEN",
        "ICY_AUTH_UID_UNAUTHORIZED" => "ICY_AUTH_UID_UNAUTHORIZED",
        "ICY_AUTH_UID_AMBIGUOUS" => "ICY_AUTH_UID_AMBIGUOUS",
        "ICY_AUTH_SPOOFED_AGENT" => "ICY_AUTH_SPOOFED_AGENT",
        "ICY_AUTH_SPOOFED_USER" => "ICY_AUTH_SPOOFED_USER",
        "ICY_AUTH_UNTRUSTED_TASK_ROTATION" => "ICY_AUTH_UNTRUSTED_TASK_ROTATION",
        "ICY_AUTH_SESSION_OWNED" => "ICY_AUTH_SESSION_OWNED",
        "ICY_AUTH_STORE_UNAVAILABLE" => "ICY_AUTH_STORE_UNAVAILABLE",
        _ => "unknown",
    }
}

/// Fixed closed allowlist of reason-code prefixes defined in `icydotrun/icy`.
/// Any tail detail after `:` is discarded and anything outside this closed set becomes `"unknown"`.
#[must_use]
pub fn allowlist_reason_code(raw: &str) -> &'static str {
    let prefix = extract_reason_prefix(raw);
    match prefix {
        // Ring-0 canonicalizer (`crates/icy-canon/src/lib.rs`, `ring0:<r.code>`)
        "ring0:canonical_hash_error" => "ring0:canonical_hash_error",
        "ring0:invalid_arguments_json" => "ring0:invalid_arguments_json",
        "ring0:invalid_jsonrpc_frame" => "ring0:invalid_jsonrpc_frame",
        "ring0:invalid_money_amount" => "ring0:invalid_money_amount",
        "ring0:jsonrpc_args_mismatch" => "ring0:jsonrpc_args_mismatch",
        "ring0:jsonrpc_tool_name_mismatch" => "ring0:jsonrpc_tool_name_mismatch",
        "ring0:malformed_shell_syntax" => "ring0:malformed_shell_syntax",
        "ring0:mcp_tool_rug_pull" => "ring0:mcp_tool_rug_pull",
        "ring0:missing_identifier" => "ring0:missing_identifier",
        "ring0:missing_spend_metadata" => "ring0:missing_spend_metadata",
        "ring0:no_allowed_roots" => "ring0:no_allowed_roots",
        "ring0:no_spend_policy" => "ring0:no_spend_policy",
        "ring0:non_object_arguments" => "ring0:non_object_arguments",
        "ring0:path_confinement_rejected" => "ring0:path_confinement_rejected",
        "ring0:pin_registry_lock_poisoned" => "ring0:pin_registry_lock_poisoned",
        "ring0:schema_argument_violation" => "ring0:schema_argument_violation",
        "ring0:spend_quota_violation" => "ring0:spend_quota_violation",
        "ring0:spend_tracker_lock_poisoned" => "ring0:spend_tracker_lock_poisoned",
        "ring0:tool_definition_mismatch" => "ring0:tool_definition_mismatch",
        "ring0:tool_pin_error" => "ring0:tool_pin_error",
        "ring0:tool_unpinned" => "ring0:tool_unpinned",
        "ring0:url_egress_rejected" => "ring0:url_egress_rejected",
        // Ring-0 shell AST (`crates/icy-canon/src/shell_ast.rs`, `ring0:<finding.code>`)
        "ring0:agent_startup_file_write" => "ring0:agent_startup_file_write",
        "ring0:ansi_c_escape_obfuscation" => "ring0:ansi_c_escape_obfuscation",
        "ring0:awk_command_exec" => "ring0:awk_command_exec",
        "ring0:background_execution" => "ring0:background_execution",
        "ring0:backtick_substitution" => "ring0:backtick_substitution",
        "ring0:bash_dev_network_redirect" => "ring0:bash_dev_network_redirect",
        "ring0:brace_expansion" => "ring0:brace_expansion",
        "ring0:brace_expansion_explosion" => "ring0:brace_expansion_explosion",
        "ring0:command_substitution" => "ring0:command_substitution",
        "ring0:coprocess_execution" => "ring0:coprocess_execution",
        "ring0:dangerous_env_override" => "ring0:dangerous_env_override",
        "ring0:destructive_or_admin_command" => "ring0:destructive_or_admin_command",
        "ring0:dynamic_command_name" => "ring0:dynamic_command_name",
        "ring0:dynamic_eval" => "ring0:dynamic_eval",
        "ring0:env_dump" => "ring0:env_dump",
        "ring0:env_prefix_enumeration" => "ring0:env_prefix_enumeration",
        "ring0:exec_builtin" => "ring0:exec_builtin",
        "ring0:find_exec_or_delete" => "ring0:find_exec_or_delete",
        "ring0:git_config_command" => "ring0:git_config_command",
        "ring0:git_config_override" => "ring0:git_config_override",
        "ring0:git_destructive_operation" => "ring0:git_destructive_operation",
        "ring0:git_network_operation" => "ring0:git_network_operation",
        "ring0:indirect_env_expansion" => "ring0:indirect_env_expansion",
        "ring0:indirect_exec" => "ring0:indirect_exec",
        "ring0:interpreter_exec" => "ring0:interpreter_exec",
        "ring0:interpreter_oneliner" => "ring0:interpreter_oneliner",
        "ring0:network_command" => "ring0:network_command",
        "ring0:obfuscated_command_name" => "ring0:obfuscated_command_name",
        "ring0:obfuscation_pipeline" => "ring0:obfuscation_pipeline",
        "ring0:package_install" => "ring0:package_install",
        "ring0:pipe_to_interpreter" => "ring0:pipe_to_interpreter",
        "ring0:pipe_to_shell" => "ring0:pipe_to_shell",
        "ring0:privilege_escalation" => "ring0:privilege_escalation",
        "ring0:process_substitution" => "ring0:process_substitution",
        "ring0:remote_code_pipe_to_shell" => "ring0:remote_code_pipe_to_shell",
        "ring0:sed_command_exec" => "ring0:sed_command_exec",
        "ring0:sensitive_env_expansion" => "ring0:sensitive_env_expansion",
        "ring0:sensitive_exfiltration_pipeline" => "ring0:sensitive_exfiltration_pipeline",
        "ring0:sensitive_path_access" => "ring0:sensitive_path_access",
        "ring0:sensitive_path_brace_expansion" => "ring0:sensitive_path_brace_expansion",
        "ring0:sensitive_path_in_substitution" => "ring0:sensitive_path_in_substitution",
        "ring0:sensitive_path_read_redirect" => "ring0:sensitive_path_read_redirect",
        "ring0:sensitive_path_write_redirect" => "ring0:sensitive_path_write_redirect",
        "ring0:shell_wrapper_exec" => "ring0:shell_wrapper_exec",
        "ring0:source_script" => "ring0:source_script",
        "ring0:source_script_unsafe" => "ring0:source_script_unsafe",
        "ring0:subshell_execution" => "ring0:subshell_execution",
        "ring0:wrapper_option_not_checked" => "ring0:wrapper_option_not_checked",
        "ring0:command_argument" => "ring0:command_argument",
        "ring0:missing_shell_command" => "ring0:missing_shell_command",
        "ring0:other_shell_not_checked" => "ring0:other_shell_not_checked",
        "ring0:xargs_indirect_exec" => "ring0:xargs_indirect_exec",
        // Ring-0 extraction, confinement, and non-tool resource URI reasons
        "ring0:upstream_fs_confinement" => "ring0:upstream_fs_confinement",
        "ring0:icy_state_path" => "ring0:icy_state_path",
        "ring0:path_without_allowed_roots" => "ring0:path_without_allowed_roots",
        "ring0:amount_not_counted" => "ring0:amount_not_counted",
        "ring0:payment_without_amount" => "ring0:payment_without_amount",
        "ring0:arguments_too_large_to_check" => "ring0:arguments_too_large_to_check",
        "ring0:address_not_checked" => "ring0:address_not_checked",
        "ring0:invalid_resource_uri" => "ring0:invalid_resource_uri",
        "ring0:null_byte_uri" => "ring0:null_byte_uri",
        "ring0:uri_parse_error" => "ring0:uri_parse_error",
        "ring0:forbidden_uri_scheme" => "ring0:forbidden_uri_scheme",
        "ring0:remote_file_uri_rejected" => "ring0:remote_file_uri_rejected",
        "ring0:file_uri_path_traversal" => "ring0:file_uri_path_traversal",
        "ring0:invalid_file_uri_path" => "ring0:invalid_file_uri_path",
        "ring0:non_utf8_file_uri" => "ring0:non_utf8_file_uri",
        "ring0:uri_path_traversal" => "ring0:uri_path_traversal",
        "ring0:missing_resources_read_params" => "ring0:missing_resources_read_params",
        "ring0:missing_resource_uri" => "ring0:missing_resource_uri",
        // Watch-only agent reasons
        "watch_only:would_allow" => "watch_only:would_allow",
        "watch_only:would_ask" => "watch_only:would_ask",
        // Session intent reasons (`crates/icy-intent/src/compiler.rs` & gateway)
        "intent:session_store_lock_poisoned" => "intent:session_store_lock_poisoned",
        "intent:eval_error" => "intent:eval_error",
        "intent:out_of_compiled_intent_scope" => "intent:out_of_compiled_intent_scope",
        "intent:session_mismatch" => "intent:session_mismatch",
        "intent:agent_mismatch" => "intent:agent_mismatch",
        "intent:malformed_namespaced_tool_mismatch" => "intent:malformed_namespaced_tool_mismatch",
        "intent:unverified_path_escape" => "intent:unverified_path_escape",
        "intent:malformed_canonical_url_host" => "intent:malformed_canonical_url_host",
        "intent:missing_canonical_path_for_filesystem_tool" => {
            "intent:missing_canonical_path_for_filesystem_tool"
        }
        "intent:missing_canonical_url_for_network_tool" => {
            "intent:missing_canonical_url_for_network_tool"
        }
        "intent:missing_recipient_for_messaging_tool" => {
            "intent:missing_recipient_for_messaging_tool"
        }
        "intent:invalid_or_negative_monetary_amount" => {
            "intent:invalid_or_negative_monetary_amount"
        }
        "intent:malformed_recipient_or_payee" => "intent:malformed_recipient_or_payee",
        "intent:cedar_eval_error_fail_closed" => "intent:cedar_eval_error_fail_closed",
        "intent:icy_session_permit_intent" => "intent:icy_session_permit_intent",
        "intent:icy_session_forbid_requires_confirmation" => {
            "intent:icy_session_forbid_requires_confirmation"
        }
        "intent:icy_session_forbid_rule_of_two" => "intent:icy_session_forbid_rule_of_two",
        "intent:icy_session_forbid_spend_exceeded" => "intent:icy_session_forbid_spend_exceeded",
        "intent:icy_session_forbid_temporal_triggered" => {
            "intent:icy_session_forbid_temporal_triggered"
        }
        "intent" => "intent",
        // Gateway early-deny reasons (`bins/icy-local/src/gateway.rs` `finish_early_deny`)
        "request_id_refused" => "request_id_refused",
        "call_task_stopped" => "call_task_stopped",
        "invalid_tools_call" => "invalid_tools_call",
        "invalid_namespaced_tool" => "invalid_namespaced_tool",
        "unknown_upstream" => "unknown_upstream",
        // PDP & spend reasons
        "unverified_path_escape" => "unverified_path_escape",
        "temporal_rule_triggered" => "temporal_rule_triggered",
        "cedar_policy" => "cedar_policy",
        "dry_run_matched" => "dry_run_matched",
        "rule_of_two_hard_gate" => "rule_of_two_hard_gate",
        "rule_of_two_staged" => "rule_of_two_staged",
        "undeclared_optional_text" => "undeclared_optional_text",
        "asks_after_outside_text" => "asks_after_outside_text",
        "spend_negative_amount" => "spend_negative_amount",
        "spend_currency_mismatch" => "spend_currency_mismatch",
        "spend_window_underflow" => "spend_window_underflow",
        "spend_session_cap_exceeded" => "spend_session_cap_exceeded",
        "spend_session_decimal_overflow" => "spend_session_decimal_overflow",
        "spend_agent_daily_cap_exceeded" => "spend_agent_daily_cap_exceeded",
        "spend_agent_decimal_overflow" => "spend_agent_decimal_overflow",
        "spend_user_daily_cap_exceeded" => "spend_user_daily_cap_exceeded",
        "spend_user_decimal_overflow" => "spend_user_decimal_overflow",
        "spend_user_id_missing" => "spend_user_id_missing",
        "spend_new_payee" => "spend_new_payee",
        "spend_new_payee_unverifiable" => "spend_new_payee_unverifiable",
        // Gateway, freeze, decider, approval, taint, and upstream reasons
        "freeze_latch_active" => "freeze_latch_active",
        "cancelled_by_freeze" => "cancelled_by_freeze",
        "disallowed_upstream" => "disallowed_upstream",
        "parent_limit" => "parent_limit",
        "pdp_error" => "pdp_error",
        "sealed_handle_error" => "sealed_handle_error",
        "repeats_unanswered_call" => "repeats_unanswered_call",
        "decider_context_truncated" => "decider_context_truncated",
        "decider_second_judge_failed" => "decider_second_judge_failed",
        "decider_shadow_observed" => "decider_shadow_observed",
        "decider_shadow_unscored" => "decider_shadow_unscored",
        "decider_shadow_second_judge" => "decider_shadow_second_judge",
        "decider_shadow_error" => "decider_shadow_error",
        "decider_denied" => "decider_denied",
        "decider_storm_paused" => "decider_storm_paused",
        "decider_error_fail_closed" => "decider_error_fail_closed",
        "session_paused_fail_closed" => "session_paused_fail_closed",
        "fatigue_cap_session_paused" => "fatigue_cap_session_paused",
        "fatigue_paused" => "fatigue_paused",
        "missing_cloud_verifying_key" => "missing_cloud_verifying_key",
        "no_approver_staged" => "no_approver_staged",
        "relay_disconnected" => "relay_disconnected",
        "relay_disconnected_staged" => "relay_disconnected_staged",
        "relay_disconnected_waiting" => "relay_disconnected_waiting",
        "relay_disconnected_fail_closed" => "relay_disconnected_fail_closed",
        "relay_send_failed" => "relay_send_failed",
        "approval_waiting_for_relay" => "approval_waiting_for_relay",
        "staged_queue_cap_exceeded" => "staged_queue_cap_exceeded",
        "staged_queue_global_cap_exceeded" => "staged_queue_global_cap_exceeded",
        "unstageable_synthetic_check" => "unstageable_synthetic_check",
        "stage_persist_error" => "stage_persist_error",
        "stage_redaction_error" => "stage_redaction_error",
        "owner_approved" => "owner_approved",
        "owner_denied" => "owner_denied",
        "recipient_erased" => "recipient_erased",
        "approval_lease_matched" => "approval_lease_matched",
        "approval_lease_registered" => "approval_lease_registered",
        "ask_timeout_staged" => "ask_timeout_staged",
        "approval_coalesced" => "approval_coalesced",
        "approval_controller_error" => "approval_controller_error",
        "approval_state_error" => "approval_state_error",
        "approval_send_failed" => "approval_send_failed",
        "approval_timed_out_fail_closed" => "approval_timed_out_fail_closed",
        "approval_expired_fail_closed" => "approval_expired_fail_closed",
        "approval_tamper_rejected" => "approval_tamper_rejected",
        "approval_event_error" => "approval_event_error",
        "approval_redaction_error" => "approval_redaction_error",
        "unknown_approval_call_id" => "unknown_approval_call_id",
        "monotone_prior_deny_floor" => "monotone_prior_deny_floor",
        "internal_fail_closed" => "internal_fail_closed",
        "held_action_approved" => "held_action_approved",
        "held_action_refused" => "held_action_refused",
        "upstream_error" => "upstream_error",
        "canary_encoding" => "canary_encoding",
        "resources_read_fallback_fail_closed" => "resources_read_fallback_fail_closed",
        "sampling_default_deny" => "sampling_default_deny",
        "sampling_sensitive_session_unconditional_deny" => {
            "sampling_sensitive_session_unconditional_deny"
        }
        "elicitation_default_deny" => "elicitation_default_deny",
        "aspi_deceptive_prompt_defense" => "aspi_deceptive_prompt_defense",
        "upstream_elicitation_stripped" => "upstream_elicitation_stripped",
        "upstream_sampling_stripped" => "upstream_sampling_stripped",
        "resource_fetch_error" => "resource_fetch_error",
        "taint_persist_error" => "taint_persist_error",
        "task_epoch_taint_persist_error" => "task_epoch_taint_persist_error",
        other => allowlist_error_code(other),
    }
}

fn extract_reason_prefix(raw: &str) -> &str {
    let skip = if raw.starts_with("ring0:") {
        "ring0:".len()
    } else if raw.starts_with("watch_only:") {
        "watch_only:".len()
    } else if raw.starts_with("intent:") {
        "intent:".len()
    } else {
        0
    };
    let end = raw[skip..]
        .find(|c: char| c == ':' || c.is_whitespace())
        .map_or(raw.len(), |at| skip + at);
    &raw[..end]
}

/// Classifies and redacts an event `target` without ever emitting raw paths, emails, URL
/// credentials/queries/paths, or secrets.
#[must_use]
pub fn redact_target_or_path(
    raw: &str,
    hash_key: &ReplayHashKey,
    include_names: bool,
) -> ReplayRedactedTarget {
    let trimmed = raw.trim();
    let hmac_sha256 = hash_key.hmac_label("target", trimmed);

    if looks_like_secret_or_token(trimmed) {
        return ReplayRedactedTarget {
            kind: "token".to_owned(),
            hmac_sha256,
            host_hmac: None,
            host: None,
        };
    }

    if let Ok(parsed) = Url::parse(trimmed) {
        let scheme = parsed.scheme();
        if scheme == "file" {
            return ReplayRedactedTarget {
                kind: "path".to_owned(),
                hmac_sha256,
                host_hmac: None,
                host: None,
            };
        }
        if scheme == "mailto" {
            let (host_hmac, host) = match extract_email_domain(parsed.path()) {
                Some(d) => {
                    let lower = d.to_ascii_lowercase();
                    (
                        Some(hash_key.hmac_label("host", &lower)),
                        include_names.then(|| escape_untrusted(&lower, 128).0),
                    )
                }
                None => (None, None),
            };
            return ReplayRedactedTarget {
                kind: "email".to_owned(),
                hmac_sha256,
                host_hmac,
                host,
            };
        }
        if matches!(
            scheme,
            "http"
                | "https"
                | "ws"
                | "wss"
                | "ftp"
                | "ftps"
                | "ssh"
                | "s3"
                | "postgres"
                | "postgresql"
                | "mysql"
                | "redis"
                | "rediss"
        ) {
            let (host_hmac, host) = match parsed.host_str() {
                Some(h) if !h.is_empty() => {
                    let lower = h.to_ascii_lowercase();
                    (
                        Some(hash_key.hmac_label("host", &lower)),
                        include_names.then(|| escape_untrusted(&lower, 128).0),
                    )
                }
                _ => (None, None),
            };
            return ReplayRedactedTarget {
                kind: "url".to_owned(),
                hmac_sha256,
                host_hmac,
                host,
            };
        }
    }

    if let Some(domain) = extract_email_domain(trimmed) {
        let lower = domain.to_ascii_lowercase();
        return ReplayRedactedTarget {
            kind: "email".to_owned(),
            hmac_sha256,
            host_hmac: Some(hash_key.hmac_label("host", &lower)),
            host: include_names.then(|| escape_untrusted(&lower, 128).0),
        };
    }

    if looks_like_filesystem_path(trimmed) {
        return ReplayRedactedTarget {
            kind: "path".to_owned(),
            hmac_sha256,
            host_hmac: None,
            host: None,
        };
    }

    ReplayRedactedTarget {
        kind: "other".to_owned(),
        hmac_sha256,
        host_hmac: None,
        host: None,
    }
}

fn looks_like_secret_or_token(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    const SENSITIVE_PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "rk_test_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "xapp-",
        "icy_agt_",
        "bearer ",
        "-----begin",
    ];
    if SENSITIVE_PREFIXES.iter().any(|p| lower.contains(p)) {
        return true;
    }
    if s.contains("AKIA") || s.contains("ASIA") || s.contains("AIza") {
        return true;
    }
    if contains_jwt_like_token(s) {
        return true;
    }
    for kw in ["password=", "passwd=", "secret=", "api_key=", "token="] {
        if lower.contains(kw) {
            return true;
        }
    }
    false
}

fn contains_jwt_like_token(s: &str) -> bool {
    let is_b64url = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=');
    let mut rest = s;
    while let Some(pos) = rest.find("eyJ") {
        let cand = &rest[pos..];
        let token_len = cand
            .bytes()
            .take_while(|&b| is_b64url(b) || b == b'.')
            .count();
        let token = &cand[..token_len];
        if token.len() >= 24 {
            let mut parts = token.split('.');
            if let (Some(h), Some(p), Some(sig), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
                && h.len() >= 6
                && p.len() >= 6
                && sig.len() >= 6
            {
                return true;
            }
        }
        rest = &cand[3..];
    }
    false
}

fn extract_email_domain(s: &str) -> Option<&str> {
    if s.chars()
        .any(|c| c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | ';' | ':'))
    {
        return None;
    }
    let (local, domain) = s.split_once('@')?;
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return None;
    }
    if !is_strict_rfc_hostname(domain) {
        return None;
    }
    Some(domain)
}

fn is_strict_rfc_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn looks_like_filesystem_path(s: &str) -> bool {
    if s.starts_with('/')
        || s.starts_with("~/")
        || s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with("\\\\")
    {
        return true;
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    for marker in ["/Users/", "/home/", "/tmp/", "/var/", "/etc/", "\\Users\\"] {
        if s.contains(marker) {
            return true;
        }
    }
    false
}

/// Runs `icy replay` strictly read-only and returns rendered text or deterministic JSON.
pub async fn run_replay(opts: &ReplayOptions) -> LocalResult<String> {
    let report = compute_replay(opts).await?;
    if opts.json {
        Ok(serde_json::to_string_pretty(&report)?)
    } else {
        Ok(format_replay_text(&report))
    }
}

/// Loads the replay slice strictly read-only and builds [`ReplayReportV1`].
pub async fn compute_replay(opts: &ReplayOptions) -> LocalResult<ReplayReportV1> {
    opts.validate()?;
    let hash_key = resolve_replay_hash_key(opts.key_dir.as_deref())?;
    let store = open_store_readonly(&opts.db_path).await?;
    let raw_slice = store.read_replay_slice(&opts.filter, opts.max_rows).await?;
    store.close().await;

    Ok(build_replay_report(
        raw_slice,
        &hash_key,
        opts.include_names,
    ))
}

/// Resolves the HMAC key for `icy replay` without ever creating files on disk.
fn resolve_replay_hash_key(explicit_key_dir: Option<&Path>) -> LocalResult<ReplayHashKey> {
    if let Some(dir) = explicit_key_dir {
        let kp = DeviceKeyPair::load_from_dir(dir)?;
        return Ok(ReplayHashKey::from_device_args_key(&kp.args_hash_key()));
    }

    let default_dir = default_icy_home_dir();
    if std::fs::symlink_metadata(default_dir.join(DEVICE_KEY_FILENAME)).is_ok() {
        let kp = DeviceKeyPair::load_from_dir(&default_dir)?;
        return Ok(ReplayHashKey::from_device_args_key(&kp.args_hash_key()));
    }

    Ok(ReplayHashKey::ephemeral())
}

/// Pure transformation from a raw SQLite replay slice to a strictly allowlisted [`ReplayReportV1`].
#[must_use]
pub fn build_replay_report(
    raw: ReplayRawSlice,
    hash_key: &ReplayHashKey,
    include_names: bool,
) -> ReplayReportV1 {
    let mut dropped_unknown = raw.unknown_table_columns_count;

    let mut events_by_call: BTreeMap<Uuid, Vec<ReplayEventRowRaw>> = BTreeMap::new();
    for ev in raw.events {
        events_by_call.entry(ev.call_id).or_default().push(ev);
    }

    let mut outcomes_by_call: BTreeMap<Uuid, ReplayOutcomeRowRaw> = BTreeMap::new();
    for oc in raw.outcomes {
        outcomes_by_call.insert(oc.call_id, oc);
    }

    let mut dry_runs_by_call: BTreeMap<Uuid, Vec<ReplayDryRunHitRaw>> = BTreeMap::new();
    for hit in raw.dry_run_hits {
        dry_runs_by_call.entry(hit.call_id).or_default().push(hit);
    }

    let mut prev_taint_by_session: BTreeMap<String, (u8, u8, u32)> = BTreeMap::new();
    let mut entries = Vec::with_capacity(raw.audit_rows.len());

    for row in raw.audit_rows {
        let call_events = events_by_call.remove(&row.call_id).unwrap_or_default();
        let call_outcome = outcomes_by_call.remove(&row.call_id);
        let call_dry_runs = dry_runs_by_call.remove(&row.call_id).unwrap_or_default();

        let entry = project_replay_entry(
            row,
            call_events,
            call_outcome,
            call_dry_runs,
            hash_key,
            include_names,
            &mut prev_taint_by_session,
            &mut dropped_unknown,
        );
        entries.push(entry);
    }

    ReplayReportV1 {
        schema_version: REPLAY_SCHEMA_VERSION.to_owned(),
        redaction_mode: "strict_allowlist".to_owned(),
        hash_scheme: hash_key.scheme().to_owned(),
        include_names,
        scope_notice: REPLAY_SCOPE_NOTICE.to_owned(),
        truncated: raw.truncated,
        dropped_unknown_fields_count: dropped_unknown,
        entries,
    }
}

#[allow(clippy::too_many_arguments)]
fn project_replay_entry(
    row: ReplayAuditRowRaw,
    call_events: Vec<ReplayEventRowRaw>,
    call_outcome: Option<ReplayOutcomeRowRaw>,
    call_dry_runs: Vec<ReplayDryRunHitRaw>,
    hash_key: &ReplayHashKey,
    include_names: bool,
    prev_taint_by_session: &mut BTreeMap<String, (u8, u8, u32)>,
    dropped_unknown: &mut u64,
) -> ReplayEntryV1 {
    let (tainted_source_hmacs, tainted_sources_count) =
        project_tainted_sources(&row.tainted_sources_json, hash_key, dropped_unknown);

    let cur_taint = (
        trust_rank(row.taint_trust),
        sens_rank(row.taint_sens),
        tainted_sources_count,
    );
    let taint_escalated = match prev_taint_by_session.get(&row.session_id) {
        Some(&prev) => cur_taint.0 > prev.0 || cur_taint.1 > prev.1 || cur_taint.2 > prev.2,
        None => cur_taint.0 > 0 || cur_taint.1 > 0 || cur_taint.2 > 0,
    };
    prev_taint_by_session.insert(row.session_id.clone(), cur_taint);

    let canary_tripped = row
        .canary_tripped_json
        .as_deref()
        .map(|j| project_canary_meta(j, hash_key, dropped_unknown));

    let (mut upstream_raw, mut tool_raw) = split_namespaced_tool(&row.namespaced_tool);
    let mut error_code: Option<String> = None;
    let mut reason_codes: Vec<String> = Vec::new();
    let mut target_redacted: Option<ReplayRedactedTarget> = None;

    for ev in call_events {
        if upstream_raw.is_none() && !ev.upstream.is_empty() {
            upstream_raw = Some(ev.upstream);
        }
        if tool_raw.is_none() && !ev.tool.is_empty() {
            tool_raw = Some(ev.tool);
        }
        if target_redacted.is_none()
            && let Some(ref t) = ev.target
            && !t.trim().is_empty()
        {
            target_redacted = Some(redact_target_or_path(t, hash_key, include_names));
        }
        merge_event_meta(
            &ev.metadata_json,
            &mut error_code,
            &mut reason_codes,
            dropped_unknown,
        );
    }

    let outcome = call_outcome.map(|oc| {
        let (has_detail, detail_len, detail_hmac) = match oc.detail.as_deref() {
            Some(d) if !d.is_empty() => (true, d.len(), Some(hash_key.hmac_label("detail", d))),
            _ => (false, 0, None),
        };
        ReplayOutcomeMeta {
            outcome: oc.outcome,
            policy_sha256: oc.policy_sha256,
            has_detail,
            detail_len,
            detail_hmac,
        }
    });

    let dry_run_hits = call_dry_runs
        .into_iter()
        .map(|h| ReplayDryRunHit {
            rule_hmac: hash_key.hmac_label("rule", &h.rule_id),
            rule_id: include_names.then(|| escape_untrusted(&h.rule_id, 64).0),
            would_verdict: h.would_verdict,
        })
        .collect();

    let (approved, approver_hmac) = match row.approved_by.as_deref() {
        Some(a) if !a.trim().is_empty() => (true, Some(hash_key.hmac_label("approver", a))),
        _ => (false, None),
    };

    ReplayEntryV1 {
        call_id: row.call_id,
        created_at: row.created_at,
        session_hmac: hash_key.hmac_label("session", &row.session_id),
        task_hmac: row
            .task_id
            .as_deref()
            .filter(|t| !t.is_empty())
            .map(|t| hash_key.hmac_label("task", t)),
        agent_hmac: hash_key.hmac_label("agent", &row.agent_id),
        agent_id: include_names.then(|| escape_untrusted(&row.agent_id, 64).0),
        upstream_hmac: upstream_raw
            .as_deref()
            .map(|u| hash_key.hmac_label("upstream", u)),
        upstream: if include_names {
            upstream_raw.as_deref().map(|u| escape_untrusted(u, 64).0)
        } else {
            None
        },
        tool_hmac: tool_raw.as_deref().map(|t| hash_key.hmac_label("tool", t)),
        tool: if include_names {
            tool_raw.as_deref().map(|t| escape_untrusted(t, 64).0)
        } else {
            None
        },
        namespaced_tool_hmac: hash_key.hmac_label("namespaced_tool", &row.namespaced_tool),
        namespaced_tool: include_names
            .then(|| escape_untrusted(&row.namespaced_tool, MAX_REPLAY_ESCAPED_NAME_CHARS).0),
        args_hmac: hash_key.hmac_args_sha256(&row.canonical_args_sha256),
        ring0_verdict: row.ring0_verdict,
        pdp_verdict: row.pdp_verdict,
        second_judge_verdict: row.second_judge_verdict,
        final_verdict: row.final_verdict,
        decision_status: row.decision_status,
        taint_trust: row.taint_trust,
        taint_sens: row.taint_sens,
        tainted_sources_count,
        tainted_source_hmacs,
        taint_escalated,
        latency_ms: row.latency_ms,
        approved,
        approver_hmac,
        sealed_handles_count: row.sealed_handles_count,
        canary_tripped,
        error_code,
        reason_codes,
        target_redacted,
        outcome,
        dry_run_hits,
    }
}

fn split_namespaced_tool(ns: &str) -> (Option<String>, Option<String>) {
    match ns.split_once("__") {
        Some((u, t)) if !u.is_empty() && !t.is_empty() => (Some(u.to_owned()), Some(t.to_owned())),
        _ => (None, None),
    }
}

fn trust_rank(t: TrustLevel) -> u8 {
    match t {
        TrustLevel::Trusted => 0,
        TrustLevel::Sanitized => 1,
        TrustLevel::Derived => 2,
        TrustLevel::Untrusted => 3,
    }
}

fn sens_rank(s: SensitivityLevel) -> u8 {
    match s {
        SensitivityLevel::Public => 0,
        SensitivityLevel::Sensitive => 1,
    }
}

fn project_tainted_sources(
    raw_json: &str,
    hash_key: &ReplayHashKey,
    dropped_unknown: &mut u64,
) -> (Vec<String>, u32) {
    if raw_json.len() > MAX_ROW_JSON_PARSE_BYTES {
        *dropped_unknown = dropped_unknown.saturating_add(1);
        return (Vec::new(), 0);
    }
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(raw_json) else {
        *dropped_unknown = dropped_unknown.saturating_add(1);
        return (Vec::new(), 0);
    };
    let mut hmacs = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::String(s) => hmacs.push(hash_key.hmac_label("tainted_source", &s)),
            other => {
                *dropped_unknown =
                    dropped_unknown.saturating_add(1 + count_nested_json_keys(&other, 0));
            }
        }
    }
    let count = u32::try_from(hmacs.len()).unwrap_or(u32::MAX);
    (hmacs, count)
}

fn project_canary_meta(
    raw_json: &str,
    hash_key: &ReplayHashKey,
    dropped_unknown: &mut u64,
) -> ReplayCanaryMeta {
    if raw_json.len() > MAX_ROW_JSON_PARSE_BYTES {
        *dropped_unknown = dropped_unknown.saturating_add(1);
        return ReplayCanaryMeta {
            tripped: true,
            encoding_matched: "unknown".to_owned(),
            canary_id_hmac: hash_key.hmac_label("canary_id", "oversized"),
        };
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw_json) else {
        *dropped_unknown = dropped_unknown.saturating_add(1);
        return ReplayCanaryMeta {
            tripped: true,
            encoding_matched: "unknown".to_owned(),
            canary_id_hmac: hash_key.hmac_label("canary_id", "corrupt"),
        };
    };

    let mut encoding_matched = "unknown".to_owned();
    let mut canary_id_hmac = hash_key.hmac_label("canary_id", "unknown");

    for (k, v) in &map {
        match k.as_str() {
            "encoding_matched" => {
                if let Some(s) = v.as_str() {
                    encoding_matched = allowlist_canary_encoding(s).to_owned();
                } else {
                    *dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(v, 0));
                }
            }
            "canary_id" => {
                if let Some(s) = v.as_str() {
                    canary_id_hmac = hash_key.hmac_label("canary_id", s);
                } else {
                    *dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(v, 0));
                }
            }
            "session_id" | "namespaced_tool" => {}
            _ => {
                *dropped_unknown = dropped_unknown.saturating_add(1 + count_nested_json_keys(v, 0));
            }
        }
    }

    ReplayCanaryMeta {
        tripped: true,
        encoding_matched,
        canary_id_hmac,
    }
}

fn merge_event_meta(
    raw_json: &str,
    error_code: &mut Option<String>,
    reason_codes: &mut Vec<String>,
    dropped_unknown: &mut u64,
) {
    if raw_json.len() > MAX_ROW_JSON_PARSE_BYTES {
        *dropped_unknown = dropped_unknown.saturating_add(1);
        return;
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw_json) else {
        *dropped_unknown = dropped_unknown.saturating_add(1);
        return;
    };

    for (k, v) in &map {
        match k.as_str() {
            "error_code" => match v {
                Value::String(s) if !s.is_empty() => {
                    *error_code = Some(allowlist_error_code(s).to_owned());
                }
                Value::Null | Value::String(_) => {}
                other => {
                    *dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(other, 0));
                }
            },
            "reasons" => match v {
                Value::Array(arr) => {
                    for item in arr {
                        if reason_codes.len() >= MAX_REASON_CODES_PER_ENTRY {
                            break;
                        }
                        match item {
                            Value::String(s) => {
                                let code = allowlist_reason_code(s).to_owned();
                                if !reason_codes.contains(&code) {
                                    reason_codes.push(code);
                                }
                            }
                            other => {
                                *dropped_unknown = dropped_unknown
                                    .saturating_add(1 + count_nested_json_keys(other, 0));
                            }
                        }
                    }
                }
                Value::Null => {}
                other => {
                    *dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(other, 0));
                }
            },
            // Known event metadata fields handled elsewhere or intentionally redacted.
            "allowed"
            | "decision_status"
            | "approved_by"
            | "sealed_handles_count"
            | "dry_run_matched_rules"
            | "canary_tripped"
            | "target_hmacs"
            | "primary_target_hmac"
            | "target_hmac" => {}
            _ => {
                *dropped_unknown = dropped_unknown.saturating_add(1 + count_nested_json_keys(v, 0));
            }
        }
    }
}

fn count_nested_json_keys(val: &Value, depth: usize) -> u64 {
    if depth >= MAX_JSON_DEPTH {
        return 0;
    }
    match val {
        Value::Object(map) => {
            let mut total = map.len() as u64;
            for v in map.values() {
                total = total.saturating_add(count_nested_json_keys(v, depth + 1));
            }
            total
        }
        Value::Array(arr) => {
            let mut total = 0u64;
            for v in arr {
                total = total.saturating_add(count_nested_json_keys(v, depth + 1));
            }
            total
        }
        _ => 0,
    }
}

/// Formats a [`ReplayReportV1`] as deterministic, terminal-safe chronological text.
/// Respects `include_names` (emits HMAC labels by default; escaped plain names only with
/// `--include-names`) and prints the MCP-boundary-only scope notice.
#[must_use]
pub fn format_replay_text(report: &ReplayReportV1) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "icy replay (entries={}, hash_scheme={}, include_names={}, truncated={})",
        report.entries.len(),
        report.hash_scheme,
        report.include_names,
        report.truncated
    );

    if report.entries.is_empty() {
        let _ = writeln!(out, "\nNo matching audit entries.");
        let _ = writeln!(out, "\nNote: {}", report.scope_notice);
        return out;
    }

    for e in &report.entries {
        let call_short = e.call_id.to_string();
        let call_short = call_short.get(..8).unwrap_or(&call_short);
        let tool_label = e
            .namespaced_tool
            .as_deref()
            .unwrap_or(&e.namespaced_tool_hmac);
        let agent_label = e.agent_id.as_deref().unwrap_or(&e.agent_hmac);
        let taint_tag = if e.taint_escalated { " [TAINT+]" } else { "" };
        let outcome_str = e
            .outcome
            .as_ref()
            .map_or("not_sent", |o| o.outcome.as_str());
        let reasons_str = if e.reason_codes.is_empty() {
            "-".to_owned()
        } else {
            e.reason_codes.join(",")
        };
        let _ = writeln!(
            out,
            "{} call={} agent={} tool={} pipeline={:?}->{:?}->{:?} outcome={} latency={}ms{} reasons={}",
            e.created_at.to_rfc3339(),
            call_short,
            agent_label,
            tool_label,
            e.ring0_verdict,
            e.pdp_verdict,
            e.final_verdict,
            outcome_str,
            e.latency_ms,
            taint_tag,
            reasons_str
        );
    }

    let _ = writeln!(out, "\nNote: {}", report.scope_notice);
    out
}
