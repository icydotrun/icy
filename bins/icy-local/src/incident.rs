//! Fail-closed, redacted-by-default incident bundle exporter (`icy incident export`).
//!
//! Security invariants:
//! - Strictly read-only: opens SQLite via [`SqliteStore::open_readonly_immutable`] when no
//!   active `-wal` sidecar exists (zero `-wal`/`-shm` creation, works on `0o444` WAL DBs in
//!   read-only directories) or [`SqliteStore::open_readonly`] when a live `-wal` file is present
//!   (zero migrations, zero writes, zero network, zero subprocesses).
//! - Fail-closed on names by default: `agent_id`, `upstream`, `tool`/`namespaced_tool`, `rule_id`,
//!   and hostnames are emitted ONLY as keyed HMAC-SHA256 labels unless `--include-names` is
//!   explicitly supplied.
//! - Fixed closed allowlists for `error_code`, `reason_codes`, and `encoding_matched`: anything
//!   outside the allowlist becomes `"unknown"` (never echoed).
//! - Explicit SQL projections + `#[serde(deny_unknown_fields)]` export structs: unknown SQL
//!   columns and unknown `metadata_json` keys are silently dropped and counted in
//!   `dropped_unknown_fields_count` without ever printing or logging dropped key names.
//! - Hard row (`<= 5_000`) and byte (`<= 10 MiB`) bounds; fails closed without writing partial
//!   files if serialized JSON exceeds `--max-bytes`.
//! - Atomic `0o600` non-symlink file write when `-o <path>` is used.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use icy_store_sqlite::{
    CallOutcome, IncidentAuditRowRaw, IncidentDryRunHitRaw, IncidentEventRowRaw, IncidentFilter,
    IncidentOutcomeRowRaw, IncidentPinRowRaw, SqliteStore,
};
use icy_types::{DecisionStatus, SensitivityLevel, TrustLevel, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};
use crate::keys::{DEVICE_KEY_FILENAME, DeviceKeyPair, default_icy_home_dir};
use crate::sanitize::{
    ExportHashKey, MAX_ESCAPED_NAME_CHARS, RedactedValue, allowlist_canary_encoding,
    allowlist_error_code, allowlist_reason_code, escape_untrusted, redact_target_or_path,
    write_private_json_atomic,
};

/// Schema version tag embedded in every exported [`IncidentBundleV1`].
pub const INCIDENT_BUNDLE_SCHEMA_VERSION: &str = "icy.incident_bundle.v1";

/// Default maximum rows exported per primary table (`audit_log`, `events`, `dry_run_hits`, `pins`).
pub const DEFAULT_INCIDENT_MAX_ROWS: usize = 500;

/// Hard upper bound on `--max-rows`.
pub const HARD_MAX_INCIDENT_ROWS: usize = 5_000;

/// Default maximum serialized bundle size in bytes (1 MiB).
pub const DEFAULT_INCIDENT_MAX_BYTES: usize = 1_048_576;

/// Hard upper bound on `--max-bytes` (10 MiB).
pub const HARD_MAX_INCIDENT_BYTES: usize = 10 * 1_048_576;

/// Maximum allowlisted reason codes exported per event.
const MAX_REASON_CODES_PER_EVENT: usize = 16;

/// Maximum JSON recursion depth when silently counting unknown keys in `metadata_json`.
const MAX_JSON_DEPTH: usize = 32;

/// Maximum pin `schema_json` size parsed for `description_bytes` inspection (16 MiB).
const MAX_PIN_SCHEMA_PARSE_BYTES: usize = 16 * 1_048_576;

/// Maximum per-row JSON blob size parsed for `metadata_json`, `tainted_sources_json`, or
/// `canary_tripped_json` (1 MiB) before failing closed without allocating an oversized AST.
const MAX_ROW_JSON_PARSE_BYTES: usize = 1_048_576;

/// Options controlling `icy incident export`.
#[derive(Clone, Debug)]
pub struct IncidentExportOptions {
    pub db_path: PathBuf,
    pub filter: IncidentFilter,
    pub output_path: Option<PathBuf>,
    pub max_rows: usize,
    pub max_bytes: usize,
    pub key_dir: Option<PathBuf>,
    pub include_pin_digests: bool,
    pub include_names: bool,
}

impl IncidentExportOptions {
    /// Validates hard caps and filter invariants fail-closed.
    pub fn validate(&self) -> LocalResult<()> {
        if self.max_rows == 0 || self.max_rows > HARD_MAX_INCIDENT_ROWS {
            return Err(LocalError::Cli(format!(
                "--max-rows must be within 1..={HARD_MAX_INCIDENT_ROWS}, got {}",
                self.max_rows
            )));
        }
        if self.max_bytes == 0 || self.max_bytes > HARD_MAX_INCIDENT_BYTES {
            return Err(LocalError::Cli(format!(
                "--max-bytes must be within 1..={HARD_MAX_INCIDENT_BYTES}, got {}",
                self.max_bytes
            )));
        }
        if let IncidentFilter::Session(ref sid) = self.filter
            && sid.trim().is_empty()
        {
            return Err(LocalError::Cli("--session must not be empty".to_owned()));
        }
        Ok(())
    }
}

/// Top-level redacted incident bundle (`icy.incident_bundle.v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentBundleV1 {
    pub schema_version: String,
    pub redaction_mode: String,
    pub hash_scheme: String,
    pub include_names: bool,
    pub truncated: bool,
    pub dropped_unknown_fields_count: u64,
    pub audit_rows: Vec<ExportedAuditRow>,
    pub events: Vec<ExportedEventRow>,
    pub outcomes: Vec<ExportedOutcomeRow>,
    pub dry_run_hits: Vec<ExportedDryRunHit>,
    pub pin_digests: Vec<ExportedPinMeta>,
}

/// Allowlisted, redacted projection of a single `audit_log` row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedAuditRow {
    pub call_id: Uuid,
    pub session_hmac: String,
    pub agent_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_hmac: Option<String>,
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
    pub tainted_source_hmacs: Vec<String>,
    pub tainted_sources_count: u32,
    pub latency_ms: u64,
    pub approved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_hmac: Option<String>,
    pub sealed_handles_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_tripped: Option<ExportedCanaryMeta>,
    pub created_at: DateTime<Utc>,
}

/// Redacted projection of a canary tripwire event (never includes raw canary IDs or plaintexts).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedCanaryMeta {
    pub tripped: bool,
    pub encoding_matched: String,
    pub canary_id_hmac: String,
}

/// Allowlisted, redacted projection of a single `events` row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedEventRow {
    pub call_id: Uuid,
    pub session_hmac: String,
    pub agent_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    pub upstream_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    pub tool_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub namespaced_tool_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespaced_tool: Option<String>,
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_redacted: Option<RedactedValue>,
    pub meta: ExportedEventMeta,
    pub created_at: DateTime<Utc>,
}

/// Strictly allowlisted projection of `events.metadata_json`.
///
/// Unknown JSON keys are silently dropped and counted in `dropped_unknown_fields_count`
/// (never echoed). Reason tails after `:` are discarded and mapped through the fixed closed
/// allowlist (`"unknown"` if unrecognized).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedEventMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_status: Option<DecisionStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_handles_count: Option<u32>,
    pub dry_run_matched_rule_hmacs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dry_run_matched_rules: Option<Vec<String>>,
    pub reason_codes: Vec<String>,
}

/// Redacted projection of a `call_outcomes` record (raw `detail` is NEVER exported).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedOutcomeRow {
    pub call_id: Uuid,
    pub outcome: String,
    pub policy_sha256: String,
    pub detail_len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail_hmac: Option<String>,
    pub has_detail: bool,
}

/// Redacted projection of a `dry_run_hits` row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedDryRunHit {
    pub call_id: Uuid,
    pub agent_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    pub namespaced_tool_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespaced_tool: Option<String>,
    pub rule_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub would_verdict: Verdict,
    pub created_at: DateTime<Utc>,
}

/// Redacted metadata projection of a `tool_schema_pins` entry (raw `schema_json` omitted).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedPinMeta {
    pub namespaced_tool_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespaced_tool: Option<String>,
    pub upstream_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    pub tool_hmac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub schema_sha256: String,
    pub description_bytes: usize,
    pub schema_bytes: usize,
    pub pinned_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Executes `icy incident export` strictly read-only, enforcing all redaction, allowlist,
/// and size-bound invariants. Returns the rendered JSON (when stdout) or a concise confirmation
/// message (when `-o <path>` is written atomically at `0o600`).
pub async fn run_incident_export(opts: &IncidentExportOptions) -> LocalResult<String> {
    opts.validate()?;

    let hash_key = resolve_export_hash_key(opts.key_dir.as_deref())?;
    let store = open_incident_store_readonly(&opts.db_path).await?;
    let raw_slice = store
        .read_incident_slice(&opts.filter, opts.max_rows, opts.include_pin_digests)
        .await?;
    store.close().await;

    let bundle = build_incident_bundle(raw_slice, &hash_key, opts.include_names);
    let rendered = serde_json::to_string_pretty(&bundle)?;

    if rendered.len() > opts.max_bytes {
        return Err(LocalError::Cli(format!(
            "exported incident bundle size ({} bytes) exceeds --max-bytes ({} bytes); narrow the filter or lower --max-rows (no file written)",
            rendered.len(),
            opts.max_bytes
        )));
    }

    if let Some(ref output_path) = opts.output_path {
        write_private_json_atomic(output_path, rendered.as_bytes())?;
        Ok(format!(
            "Exported redacted incident bundle ({} bytes, {} audit rows, {} events) to {}",
            rendered.len(),
            bundle.audit_rows.len(),
            bundle.events.len(),
            output_path.display()
        ))
    } else {
        Ok(rendered)
    }
}

/// Opens the incident SQLite database read-only without creating sidecars on cold WAL DBs.
///
/// - If a non-empty `<db>-wal` sidecar exists (live writer with uncheckpointed WAL frames),
///   opens with [`SqliteStore::open_readonly`] so uncommitted WAL rows remain visible.
/// - Otherwise opens with [`SqliteStore::open_readonly_immutable`] (`immutable=1`), which works
///   on `0o444` WAL-mode databases inside read-only directories without creating `-wal`/`-shm`.
async fn open_incident_store_readonly(db_path: &Path) -> LocalResult<SqliteStore> {
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);

    let has_active_wal = std::fs::symlink_metadata(&wal_path).is_ok_and(|m| m.len() > 0);
    if has_active_wal {
        Ok(SqliteStore::open_readonly(db_path).await?)
    } else {
        Ok(SqliteStore::open_readonly_immutable(db_path).await?)
    }
}

/// Resolves the HMAC key for export without ever creating files on disk.
///
/// - If `--key-dir` is explicitly given, loads `device.key.pem` fail-closed.
/// - Otherwise tries the default `~/.icy` keypair if present, falling back to an ephemeral
///   256-bit OS-CSPRNG key when no device key exists.
fn resolve_export_hash_key(explicit_key_dir: Option<&Path>) -> LocalResult<ExportHashKey> {
    if let Some(dir) = explicit_key_dir {
        let kp = DeviceKeyPair::load_from_dir(dir)?;
        return Ok(ExportHashKey::from_device_args_key(&kp.args_hash_key()));
    }

    let default_dir = default_icy_home_dir();
    if std::fs::symlink_metadata(default_dir.join(DEVICE_KEY_FILENAME)).is_ok() {
        let kp = DeviceKeyPair::load_from_dir(&default_dir)?;
        return Ok(ExportHashKey::from_device_args_key(&kp.args_hash_key()));
    }

    Ok(ExportHashKey::ephemeral())
}

/// Pure transformation from a raw SQLite slice to a redacted, allowlisted [`IncidentBundleV1`].
#[must_use]
pub fn build_incident_bundle(
    raw: icy_store_sqlite::IncidentRawSlice,
    hash_key: &ExportHashKey,
    include_names: bool,
) -> IncidentBundleV1 {
    let mut dropped_unknown_fields_count = raw.unknown_table_columns_count;

    let audit_rows = raw
        .audit_rows
        .into_iter()
        .map(|row| {
            project_audit_row(
                row,
                hash_key,
                include_names,
                &mut dropped_unknown_fields_count,
            )
        })
        .collect();

    let events = raw
        .events
        .into_iter()
        .map(|row| {
            project_event_row(
                row,
                hash_key,
                include_names,
                &mut dropped_unknown_fields_count,
            )
        })
        .collect();

    let outcomes = raw
        .outcomes
        .into_iter()
        .map(|row| project_outcome_row(row, hash_key))
        .collect();

    let dry_run_hits = raw
        .dry_run_hits
        .into_iter()
        .map(|row| project_dry_run_hit(row, hash_key, include_names))
        .collect();

    let pin_digests = raw
        .pins
        .into_iter()
        .map(|row| project_pin_meta(row, hash_key, include_names))
        .collect();

    IncidentBundleV1 {
        schema_version: INCIDENT_BUNDLE_SCHEMA_VERSION.to_owned(),
        redaction_mode: "strict_allowlist".to_owned(),
        hash_scheme: hash_key.scheme().to_owned(),
        include_names,
        truncated: raw.truncated,
        dropped_unknown_fields_count,
        audit_rows,
        events,
        outcomes,
        dry_run_hits,
        pin_digests,
    }
}

fn project_audit_row(
    row: IncidentAuditRowRaw,
    hash_key: &ExportHashKey,
    include_names: bool,
    dropped_unknown: &mut u64,
) -> ExportedAuditRow {
    let (tainted_source_hmacs, tainted_sources_count) =
        project_tainted_sources(&row.tainted_sources_json, hash_key, dropped_unknown);

    let canary_tripped = row
        .canary_tripped_json
        .as_deref()
        .map(|raw_json| project_canary_meta(raw_json, hash_key, dropped_unknown));

    let approved = row.approved_by.is_some();
    let approver_hmac = row
        .approved_by
        .as_deref()
        .map(|a| hash_key.hmac_label("approver", a));

    ExportedAuditRow {
        call_id: row.call_id,
        session_hmac: hash_key.hmac_label("session", &row.session_id),
        agent_hmac: hash_key.hmac_label("agent", &row.agent_id),
        agent_id: include_names.then(|| escape_untrusted(&row.agent_id, 64).0),
        task_hmac: row
            .task_id
            .as_deref()
            .map(|t| hash_key.hmac_label("task", t)),
        namespaced_tool_hmac: hash_key.hmac_label("namespaced_tool", &row.namespaced_tool),
        namespaced_tool: include_names
            .then(|| escape_untrusted(&row.namespaced_tool, MAX_ESCAPED_NAME_CHARS).0),
        args_hmac: hash_key.hmac_args_sha256(&row.canonical_args_sha256),
        ring0_verdict: row.ring0_verdict,
        pdp_verdict: row.pdp_verdict,
        second_judge_verdict: row.second_judge_verdict,
        final_verdict: row.final_verdict,
        decision_status: row.decision_status,
        taint_trust: row.taint_trust,
        taint_sens: row.taint_sens,
        tainted_source_hmacs,
        tainted_sources_count,
        latency_ms: row.latency_ms,
        approved,
        approver_hmac,
        sealed_handles_count: row.sealed_handles_count,
        canary_tripped,
        created_at: row.created_at,
    }
}

fn project_tainted_sources(
    raw_json: &str,
    hash_key: &ExportHashKey,
    dropped_unknown: &mut u64,
) -> (Vec<String>, u32) {
    if raw_json.len() > MAX_ROW_JSON_PARSE_BYTES {
        *dropped_unknown = dropped_unknown.saturating_add(1);
        return (Vec::new(), 0);
    }
    match serde_json::from_str::<Vec<String>>(raw_json) {
        Ok(sources) => {
            let count = u32::try_from(sources.len()).unwrap_or(u32::MAX);
            let mut hmacs: Vec<String> = sources
                .iter()
                .map(|s| hash_key.hmac_label("tainted_source", s))
                .collect();
            hmacs.sort();
            hmacs.dedup();
            (hmacs, count)
        }
        Err(_) => {
            *dropped_unknown = dropped_unknown.saturating_add(1);
            (Vec::new(), 0)
        }
    }
}

fn project_canary_meta(
    raw_json: &str,
    hash_key: &ExportHashKey,
    dropped_unknown: &mut u64,
) -> ExportedCanaryMeta {
    if raw_json.len() > MAX_ROW_JSON_PARSE_BYTES {
        *dropped_unknown = dropped_unknown.saturating_add(1);
        return ExportedCanaryMeta {
            tripped: true,
            encoding_matched: "unknown".to_owned(),
            canary_id_hmac: hash_key.hmac_label("canary_id", "oversized"),
        };
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw_json) else {
        *dropped_unknown = dropped_unknown.saturating_add(1);
        return ExportedCanaryMeta {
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
                    *dropped_unknown = dropped_unknown.saturating_add(1);
                }
            }
            "canary_id" => {
                if let Some(s) = v.as_str() {
                    canary_id_hmac = hash_key.hmac_label("canary_id", s);
                } else {
                    *dropped_unknown = dropped_unknown.saturating_add(1);
                }
            }
            // Known sensitive fields on CanaryEvent intentionally excluded from export.
            "session_id" | "namespaced_tool" => {}
            _ => {
                *dropped_unknown = dropped_unknown.saturating_add(1 + count_nested_json_keys(v, 0));
            }
        }
    }

    ExportedCanaryMeta {
        tripped: true,
        encoding_matched,
        canary_id_hmac,
    }
}

fn project_event_row(
    row: IncidentEventRowRaw,
    hash_key: &ExportHashKey,
    include_names: bool,
    dropped_unknown: &mut u64,
) -> ExportedEventRow {
    let target_redacted = row
        .target
        .as_deref()
        .filter(|t| !t.trim().is_empty())
        .map(|t| redact_target_or_path(t, hash_key, include_names));

    let meta = project_event_meta(&row.metadata_json, hash_key, include_names, dropped_unknown);

    ExportedEventRow {
        call_id: row.call_id,
        session_hmac: hash_key.hmac_label("session", &row.session_id),
        agent_hmac: hash_key.hmac_label("agent", &row.agent_id),
        agent_id: include_names.then(|| escape_untrusted(&row.agent_id, 64).0),
        upstream_hmac: hash_key.hmac_label("upstream", &row.upstream),
        upstream: include_names.then(|| escape_untrusted(&row.upstream, 64).0),
        tool_hmac: hash_key.hmac_label("tool", &row.tool),
        tool: include_names.then(|| escape_untrusted(&row.tool, 64).0),
        namespaced_tool_hmac: hash_key.hmac_label("namespaced_tool", &row.namespaced_tool),
        namespaced_tool: include_names
            .then(|| escape_untrusted(&row.namespaced_tool, MAX_ESCAPED_NAME_CHARS).0),
        verdict: row.verdict,
        target_redacted,
        meta,
        created_at: row.created_at,
    }
}

fn project_event_meta(
    raw_json: &str,
    hash_key: &ExportHashKey,
    include_names: bool,
    dropped_unknown: &mut u64,
) -> ExportedEventMeta {
    if raw_json.len() > MAX_ROW_JSON_PARSE_BYTES {
        *dropped_unknown = dropped_unknown.saturating_add(1);
        return ExportedEventMeta::default();
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw_json) else {
        *dropped_unknown = dropped_unknown.saturating_add(1);
        return ExportedEventMeta::default();
    };

    let mut meta = ExportedEventMeta::default();
    let mut plain_rules: Vec<String> = Vec::new();

    for (key, value) in &map {
        match key.as_str() {
            "allowed" => match value {
                Value::Bool(b) => meta.allowed = Some(*b),
                Value::Null => {}
                other => {
                    *dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(other, 0));
                }
            },
            "decision_status" => match value {
                Value::String(s) => {
                    if let Some(ds) = parse_decision_status_str(s) {
                        meta.decision_status = Some(ds);
                    } else {
                        *dropped_unknown = dropped_unknown.saturating_add(1);
                    }
                }
                Value::Null => {}
                other => {
                    *dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(other, 0));
                }
            },
            "error_code" => match value {
                Value::String(s) if !s.is_empty() => {
                    meta.error_code = Some(allowlist_error_code(s).to_owned());
                }
                Value::Null | Value::String(_) => {}
                other => {
                    *dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(other, 0));
                }
            },
            "sealed_handles_count" => match value {
                Value::Number(n) => {
                    if let Some(count) = n.as_u64().and_then(|u| u32::try_from(u).ok()) {
                        meta.sealed_handles_count = Some(count);
                    } else {
                        *dropped_unknown = dropped_unknown.saturating_add(1);
                    }
                }
                Value::Null => {}
                other => {
                    *dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(other, 0));
                }
            },
            "dry_run_matched_rules" => match value {
                Value::Array(items) => {
                    for item in items {
                        if let Some(rule_id) = item.as_str() {
                            let rule_hmac = hash_key.hmac_label("rule_id", rule_id);
                            if !meta.dry_run_matched_rule_hmacs.contains(&rule_hmac) {
                                meta.dry_run_matched_rule_hmacs.push(rule_hmac);
                            }
                            if include_names {
                                let safe_rule = escape_untrusted(rule_id, 64).0;
                                if !plain_rules.contains(&safe_rule) {
                                    plain_rules.push(safe_rule);
                                }
                            }
                        } else {
                            *dropped_unknown =
                                dropped_unknown.saturating_add(1 + count_nested_json_keys(item, 0));
                        }
                    }
                }
                Value::Null => {}
                other => {
                    *dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(other, 0));
                }
            },
            "reasons" => match value {
                Value::Array(items) => {
                    for item in items {
                        if meta.reason_codes.len() >= MAX_REASON_CODES_PER_EVENT {
                            break;
                        }
                        if let Some(raw_reason) = item.as_str() {
                            let code = allowlist_reason_code(raw_reason).to_owned();
                            if !meta.reason_codes.contains(&code) {
                                meta.reason_codes.push(code);
                            }
                        } else {
                            *dropped_unknown =
                                dropped_unknown.saturating_add(1 + count_nested_json_keys(item, 0));
                        }
                    }
                }
                Value::Null => {}
                other => {
                    *dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(other, 0));
                }
            },
            // Known sensitive keys written by gateway.rs intentionally redacted/omitted here
            // (already projected on ExportedAuditRow as approved/approver_hmac/canary_tripped, or
            // local audit-hmac.key recipient hashes kept strictly inside icy.db).
            "approved_by"
            | "canary_tripped"
            | "target_hmacs"
            | "primary_target_hmac"
            | "target_hmac" => {}
            // Any unknown key (plus any nested keys inside it) is silently dropped & counted.
            // Dropped key names are NEVER stored, printed, or logged.
            _ => {
                *dropped_unknown =
                    dropped_unknown.saturating_add(1 + count_nested_json_keys(value, 0));
            }
        }
    }

    meta.dry_run_matched_rule_hmacs.sort();
    if include_names {
        plain_rules.sort();
        meta.dry_run_matched_rules = Some(plain_rules);
    }

    meta
}

fn count_nested_json_keys(value: &Value, depth: usize) -> u64 {
    if depth >= MAX_JSON_DEPTH {
        return 1;
    }
    match value {
        Value::Object(map) => {
            let mut count = 0u64;
            for v in map.values() {
                count = count
                    .saturating_add(1)
                    .saturating_add(count_nested_json_keys(v, depth + 1));
            }
            count
        }
        Value::Array(items) => {
            let mut count = 0u64;
            for item in items {
                count = count.saturating_add(count_nested_json_keys(item, depth + 1));
            }
            count
        }
        _ => 0,
    }
}

fn parse_decision_status_str(raw: &str) -> Option<DecisionStatus> {
    match raw {
        "allowed_policy" => Some(DecisionStatus::AllowedPolicy),
        "denied" => Some(DecisionStatus::Denied),
        "staged" => Some(DecisionStatus::Staged),
        "dry_run_would_deny" => Some(DecisionStatus::DryRunWouldDeny),
        "dry_run_would_ask" => Some(DecisionStatus::DryRunWouldAsk),
        "errored_fail_closed" => Some(DecisionStatus::ErroredFailClosed),
        _ => None,
    }
}

fn project_outcome_row(row: IncidentOutcomeRowRaw, hash_key: &ExportHashKey) -> ExportedOutcomeRow {
    let outcome = match row.outcome {
        CallOutcome::Succeeded => "succeeded",
        CallOutcome::Failed => "failed",
        CallOutcome::Unknown => "unknown",
    }
    .to_owned();
    let has_detail = row.detail.as_deref().is_some_and(|d| !d.is_empty());
    let detail_len = row.detail.as_deref().map_or(0, str::len);
    let detail_hmac = row
        .detail
        .as_deref()
        .filter(|d| !d.is_empty())
        .map(|d| hash_key.hmac_label("outcome_detail", d));

    ExportedOutcomeRow {
        call_id: row.call_id,
        outcome,
        policy_sha256: row.policy_sha256,
        detail_len,
        detail_hmac,
        has_detail,
    }
}

fn project_dry_run_hit(
    row: IncidentDryRunHitRaw,
    hash_key: &ExportHashKey,
    include_names: bool,
) -> ExportedDryRunHit {
    ExportedDryRunHit {
        call_id: row.call_id,
        agent_hmac: hash_key.hmac_label("agent", &row.agent_id),
        agent_id: include_names.then(|| escape_untrusted(&row.agent_id, 64).0),
        namespaced_tool_hmac: hash_key.hmac_label("namespaced_tool", &row.namespaced_tool),
        namespaced_tool: include_names
            .then(|| escape_untrusted(&row.namespaced_tool, MAX_ESCAPED_NAME_CHARS).0),
        rule_hmac: hash_key.hmac_label("rule_id", &row.rule_id),
        rule_id: include_names.then(|| escape_untrusted(&row.rule_id, 64).0),
        would_verdict: row.would_verdict,
        created_at: row.created_at,
    }
}

fn project_pin_meta(
    row: IncidentPinRowRaw,
    hash_key: &ExportHashKey,
    include_names: bool,
) -> ExportedPinMeta {
    let schema_bytes = row.schema_json.len();
    let description_bytes = if schema_bytes <= MAX_PIN_SCHEMA_PARSE_BYTES {
        serde_json::from_str::<Value>(&row.schema_json)
            .ok()
            .and_then(|v| v.get("description").and_then(Value::as_str).map(str::len))
            .unwrap_or(0)
    } else {
        0
    };

    ExportedPinMeta {
        namespaced_tool_hmac: hash_key.hmac_label("namespaced_tool", &row.namespaced_tool),
        namespaced_tool: include_names
            .then(|| escape_untrusted(&row.namespaced_tool, MAX_ESCAPED_NAME_CHARS).0),
        upstream_hmac: hash_key.hmac_label("upstream", &row.upstream),
        upstream: include_names.then(|| escape_untrusted(&row.upstream, 64).0),
        tool_hmac: hash_key.hmac_label("tool", &row.tool),
        tool: include_names.then(|| escape_untrusted(&row.tool, 64).0),
        schema_sha256: row.schema_sha256,
        description_bytes,
        schema_bytes,
        pinned_at: row.pinned_at,
        updated_at: row.updated_at,
    }
}
