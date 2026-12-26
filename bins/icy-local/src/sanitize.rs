//! Shared pure-Rust sanitization, closed allowlists, keyed HMAC redaction, and atomic private
//! file output for offline CLI reporting (`icy incident export`, etc.).
//!
//! Security invariants:
//! - Linear single-pass scans only (zero regex backtracking / ReDoS risk).
//! - Escapes all C0/C1 control characters, CR/LF/TAB, ANSI CSI/OSC sequences, and invisible/BiDi
//!   characters (`icy_approve::hides_text`).
//! - Uses fixed closed allowlists of icy-defined `error_code`, `reason_code`, and canary
//!   `encoding_matched` values; anything outside the allowlist becomes `"unknown"`.
//! - Keyed HMAC-SHA256 labels zeroize key material on drop (`zeroize::Zeroizing`).
//! - Atomic `0o600` non-symlink file writes via [`crate::keys::create_private_file`].

use std::fmt::{self, Write as _};
use std::fs;
use std::io::Write as _;
use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use icy_approve::hides_text;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{LocalError, LocalResult};
use crate::keys::{ArgsHashKey, create_private_dir, create_private_file, encode_hex};

/// Maximum characters emitted for escaped names when `--include-names` is explicitly enabled.
pub const MAX_ESCAPED_NAME_CHARS: usize = 128;

/// Statistics recorded while escaping an untrusted string.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SanitizeStats {
    pub hidden_or_bidi_count: usize,
    pub ansi_seq_count: usize,
    pub control_count: usize,
    pub truncated: bool,
}

/// Keyed HMAC-SHA256 key used to pseudonymize sensitive identifiers and targets in exported
/// incident bundles. Key bytes are zeroized on drop and redacted in `Debug`.
#[derive(Clone)]
pub struct ExportHashKey {
    key: Zeroizing<[u8; 32]>,
    scheme: &'static str,
}

impl fmt::Debug for ExportHashKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportHashKey")
            .field("scheme", &self.scheme)
            .field("key", &"<REDACTED>")
            .finish()
    }
}

impl ExportHashKey {
    /// Derives a domain-separated export HMAC key from the local device's [`ArgsHashKey`].
    #[must_use]
    pub fn from_device_args_key(args_key: &ArgsHashKey) -> Self {
        // Derive a dedicated subkey from `args_key.hide(...)` so incident-export labels are
        // domain-separated from raw audit argument hashes.
        let mut domain_input = [0u8; 32];
        let label = b"icy-incident-export-subkey-v1---";
        domain_input.copy_from_slice(label);
        let derived = args_key.hide(&domain_input);
        Self {
            key: Zeroizing::new(derived),
            scheme: "hmac-sha256-device",
        }
    }

    /// Generates an ephemeral per-export 256-bit random HMAC key using the OS CSPRNG.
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

    /// Computes a domain-separated 16-hex-character (64-bit) keyed HMAC label for `value`.
    #[must_use]
    pub fn hmac_label(&self, domain: &str, value: &str) -> String {
        let digest = self.hmac_bytes(domain.as_bytes(), value.as_bytes());
        encode_hex(&digest[..8])
    }

    /// Computes a full 64-hex-character (256-bit) keyed HMAC over a 32-byte canonical argument
    /// SHA-256 digest.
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

/// Redacted classification of an event `target` (path, URL, email, token, or other).
///
/// Raw paths, emails, query strings, credentials, and tokens are NEVER emitted. Even hostnames
/// are keyed HMAC labels by default; plain sanitized hostnames appear ONLY when `--include-names`
/// is explicitly enabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedValue {
    /// Coarse classification: `"path"`, `"url"`, `"email"`, `"token"`, or `"other"`.
    pub kind: String,
    /// Domain-separated 16-hex keyed HMAC of the raw target.
    pub hmac_sha256: String,
    /// Keyed HMAC of the normalized hostname/domain when `kind` is `"url"` or `"email"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_hmac: Option<String>,
    /// Escaped hostname/domain emitted ONLY when `--include-names` is explicitly enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

/// Escapes all ANSI CSI/OSC sequences, CR/LF/TAB, C0/C1 control characters, and invisible/BiDi
/// characters (`icy_approve::hides_text`) in a single streaming linear pass (O(`max_chars`) RAM),
/// strictly capping output to at most `max_chars` Unicode scalar values (including any
/// `"[TRUNCATED]"` suffix when `max_chars >= 11`).
#[must_use]
pub fn escape_untrusted(input: &str, max_chars: usize) -> (String, SanitizeStats) {
    const TRUNCATED_SUFFIX: &str = "[TRUNCATED]";
    let suffix_budget = max_chars.saturating_sub(TRUNCATED_SUFFIX.len());
    let mut trunc_byte_idx = 0usize;
    let mut out = String::with_capacity(input.len().min(max_chars.saturating_add(16)));
    let mut stats = SanitizeStats::default();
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
        // Detect ANSI CSI (`ESC [` ... 0x40..=0x7E) and OSC (`ESC ]` ... BEL or `ESC \`).
        if ch == '\x1b' {
            match iter.peek().copied() {
                Some('[') => {
                    iter.next();
                    stats.ansi_seq_count += 1;
                    let mut seq = String::from("\\x1b[");
                    let mut steps = 0usize;
                    for c in iter.by_ref() {
                        steps += 1;
                        if c.is_control() || hides_text(c) {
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

/// Classifies and redacts an event `target` string without ever emitting raw paths, emails,
/// URL credentials/queries/paths, or secrets.
#[must_use]
pub fn redact_target_or_path(
    raw: &str,
    hash_key: &ExportHashKey,
    include_names: bool,
) -> RedactedValue {
    let trimmed = raw.trim();
    let hmac_sha256 = hash_key.hmac_label("target", trimmed);

    if looks_like_secret_or_token(trimmed) {
        return RedactedValue {
            kind: "token".to_owned(),
            hmac_sha256,
            host_hmac: None,
            host: None,
        };
    }

    if let Ok(parsed) = Url::parse(trimmed) {
        let scheme = parsed.scheme();
        if scheme == "file" {
            return RedactedValue {
                kind: "path".to_owned(),
                hmac_sha256,
                host_hmac: None,
                host: None,
            };
        }
        if scheme == "mailto" {
            let domain = extract_email_domain(parsed.path());
            let (host_hmac, host) = match domain {
                Some(d) => {
                    let lower = d.to_ascii_lowercase();
                    (
                        Some(hash_key.hmac_label("host", &lower)),
                        include_names.then(|| escape_untrusted(&lower, 128).0),
                    )
                }
                None => (None, None),
            };
            return RedactedValue {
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
                    let h_hmac = hash_key.hmac_label("host", &lower);
                    let plain = include_names.then(|| escape_untrusted(&lower, 128).0);
                    (Some(h_hmac), plain)
                }
                _ => (None, None),
            };
            return RedactedValue {
                kind: "url".to_owned(),
                hmac_sha256,
                host_hmac,
                host,
            };
        }
    }

    if let Some(domain) = extract_email_domain(trimmed) {
        let lower = domain.to_ascii_lowercase();
        return RedactedValue {
            kind: "email".to_owned(),
            hmac_sha256,
            host_hmac: Some(hash_key.hmac_label("host", &lower)),
            host: include_names.then(|| escape_untrusted(&lower, 128).0),
        };
    }

    if looks_like_filesystem_path(trimmed) {
        return RedactedValue {
            kind: "path".to_owned(),
            hmac_sha256,
            host_hmac: None,
            host: None,
        };
    }

    RedactedValue {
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
    // Embedded or standalone JWT shape: `eyJ<b64>.<b64>.<b64>` (>= 24 chars).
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

/// Fixed closed allowlist of `ICY_*` error codes defined in `icydotrun/icy` source.
/// Anything outside this closed set becomes `"unknown"` (never echoed).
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

/// Extracts the structural reason-code prefix from a raw `reasons` string and maps it strictly
/// through the fixed closed allowlist of codes defined in `icydotrun/icy` source.
///
/// Any tail detail after `:` (paths, amounts, rule names, hostnames, errors) is discarded, and
/// any code outside the closed allowlist becomes `"unknown"`.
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

/// Atomically writes `bytes` to `path` with strict `0o600` POSIX permissions via
/// [`crate::keys::create_private_file`], rejecting symlinks (both target and parent directory)
/// and non-regular files fail-closed.
pub fn write_private_json_atomic(path: &Path, bytes: &[u8]) -> LocalResult<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // Reject a symlink parent directory fail-closed before creating or renaming any file.
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(LocalError::Cli(format!(
                    "refusing to write incident bundle inside symlink directory {}",
                    parent.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(LocalError::Cli(format!(
                    "parent path {} is not a directory",
                    parent.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            create_private_dir(parent)?;
        }
        Err(err) => return Err(LocalError::Io(err)),
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(LocalError::Cli(format!(
                    "refusing to write incident bundle over symlink {}",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(LocalError::Cli(format!(
                    "refusing to write incident bundle over non-regular file {}",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(LocalError::Io(err)),
    }

    let tmp_path = parent.join(format!(".icy_incident.{}.tmp", Uuid::now_v7()));
    let mut file = create_private_file(&tmp_path)?;

    if let Err(err) = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()
    })() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(LocalError::Io(err));
    }
    drop(file);

    // Re-check target immediately before rename to narrow any TOCTOU window.
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(LocalError::Cli(format!(
            "refusing to write incident bundle over symlink or non-regular file {}",
            path.display()
        )));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(LocalError::Io(err));
    }
    Ok(())
}
