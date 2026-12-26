//! Per-recipient data erasure, linear-time RFC-boundary-aware email masking, JSON-escape-aware
//! masking & erasure, keyed audit HMACs, append-only hash-chained `erasure_log`, and pre-validated
//! out-of-band erasure ledger helpers.
//!
//! Security invariants:
//! - NO migration, startup, upgrade, timer, or restore step ever automatically erases or rewrites
//!   existing rows in any table. Only an explicit owner erase request mutates rows, and only for
//!   the named recipient.
//! - Rust `audit_log` and `call_outcomes` are STRICTLY append-only (enforced by SQLite triggers)
//!   and are NEVER mutated or deleted by erasure.
//! - `held_actions` rows already consumed (`used_at IS NOT NULL`) are protected by migration
//!   `0007`'s `trg_held_actions_use_once` trigger and are NEVER mutated; historical matches are
//!   counted honestly in [`ErasureReport::held_actions_immutable`]. New post-upgrade `held_actions`
//!   mask `decided_by` on answer and mask `request_json` on denial or pass consumption before
//!   `used_at` freezes the row.
//! - `spend_ledger.payee` is replaced with `"[erased]"` while keeping `amount_decimal` and
//!   `currency` intact for exact monetary ledger integrity.
//! - `staged_actions` matching an erased recipient are atomically expired and their
//!   `canonical_call_json` replaced with `{"erased":true}` so they can never be released or used.
//! - `erasure_log` (migration `0012`) is append-only (SQLite triggers), hash-chained via SHA-256,
//!   and stores ONLY keyed `subject_hmac` (HMAC-SHA256) and per-table counts — NEVER raw emails.
//! - Non-dry-run erasure executes inside ONE atomic `BEGIN IMMEDIATE ... COMMIT` transaction
//!   with `PRAGMA secure_delete = ON` on a dedicated SQLite connection, followed by
//!   `PRAGMA wal_checkpoint(TRUNCATE)` and restoration of the prior `secure_delete` setting.
//! - ASCII limitation: non-ASCII local parts (accented names) and non-ASCII/IDN domains are
//!   rejected fail-closed by [`normalize_recipient_email`] and are neither masked nor erasable.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::codec::{
    decode_hex32, encode_hex32, format_rfc3339_nanos, parse_rfc3339_utc, parse_uuid,
    require_non_empty,
};
use crate::{SqliteStore, StoreError};

type HmacSha256 = Hmac<Sha256>;

/// Replacement string written into scrubbed fields (e.g. `spend_ledger.payee`, `events.target`).
pub const ERASED_MARKER: &str = "[erased]";

/// Minimal redacted JSON stored in `staged_actions.canonical_call_json` after recipient erasure.
pub const ERASED_STAGED_CALL_JSON: &str = r#"{"erased":true}"#;

/// 64-character lowercase hex genesis `prev_hash` for `erasure_log.seq = 1`.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Default filename for the out-of-band keyed-HMAC erasure ledger kept beside the SQLite DB.
pub const ERASURE_LEDGER_FILENAME: &str = "erased-recipients.log";

/// Unicode horizontal ellipsis (`…`, U+2026) used as a truncation marker.
const ELLIPSIS: &str = "\u{2026}";

/// Maximum nested-JSON string parsing depth (e.g. JSON object serialized inside a JSON string).
const MAX_NESTED_JSON_DEPTH: usize = 8;
/// Maximum JSON value tree traversal depth (matches `serde_json`'s default 128 recursion limit
/// and exceeds `icy-canon`'s `MAX_JSON_DEPTH = 64` so deeply nested valid MCP arguments can never
/// silently bypass masking, indexing, pending-approval cancellation, or erasure).
const MAX_JSON_TREE_DEPTH: usize = 128;

const DOMAIN_AUDIT_ARGS_HMAC: &[u8] = b"icy:audit_args:v1:";
const DOMAIN_RECIPIENT_HMAC: &[u8] = b"icy:recipient:v1:";
const DOMAIN_ERASURE_LOG_ROW: &str = "icy:erasure_log:v1";

/// 256-bit local secret key used for domain-separated HMAC-SHA256 digests in `audit_log`
/// (`canonical_args_sha256`), `events.metadata_json` (`target_hmacs`), `erasure_log`
/// (`subject_hmac`), and the out-of-band erasure ledger.
///
/// Key bytes are zeroized on drop and NEVER printed in `Debug` output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AuditHmacKey {
    bytes: [u8; 32],
}

impl fmt::Debug for AuditHmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditHmacKey(<REDACTED>)")
    }
}

impl AuditHmacKey {
    /// Constructs a key from raw 32-byte key material.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Parses a 64-character hexadecimal string into an [`AuditHmacKey`].
    pub fn from_hex(hex_str: &str) -> Result<Self, StoreError> {
        let trimmed = hex_str.trim();
        let bytes = decode_hex32(&trimmed.to_ascii_lowercase()).map_err(|_| {
            StoreError::InvalidInput(
                "audit HMAC key must be exactly 64 hexadecimal characters (32 bytes)".to_owned(),
            )
        })?;
        Ok(Self { bytes })
    }

    /// Encodes the key as 64 lowercase hexadecimal characters (for `0600` persistence only).
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex32(&self.bytes)
    }

    /// Computes the keyed 32-byte HMAC-SHA256 persisted into `audit_log.canonical_args_sha256`.
    ///
    /// Prevents offline dictionary guessing of low-entropy tool calls such as
    /// `{"email":"alice@example.test"}` from the SQLite database file while leaving live
    /// `CanonicalCall.canonical_args_sha256` and `ApprovalEvent.body_sha256` signatures unchanged.
    #[must_use]
    pub fn hmac_audit_args(&self, canonical_args_sha256: &[u8; 32]) -> [u8; 32] {
        let mut mac =
            HmacSha256::new_from_slice(&self.bytes).expect("HMAC-SHA256 accepts 32-byte key");
        mac.update(DOMAIN_AUDIT_ARGS_HMAC);
        mac.update(canonical_args_sha256);
        let tag = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&tag);
        out
    }

    /// Computes the keyed 64-character lowercase hex HMAC-SHA256 for a normalized lowercase
    /// recipient email address (`icy:recipient:v1:<email>`).
    #[must_use]
    pub fn hmac_recipient(&self, normalized_email: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.bytes).expect("HMAC-SHA256 accepts 32-byte key");
        mac.update(DOMAIN_RECIPIENT_HMAC);
        mac.update(normalized_email.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

// =============================================================================
// Email normalization, RFC-boundary-aware linear-time scanning, masking & erasure
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct EmailMatch {
    start: usize,
    end: usize,
    local: String,
    domain: String,
    already_masked: bool,
}

/// Validates and normalizes a recipient email address fail-closed.
///
/// Rejects empty strings, whitespace, control characters, non-ASCII characters (names with accents
/// and accented/IDN domains are neither masked nor erasable), oversized inputs, missing/multiple
/// `@`, invalid local parts, or domains lacking a valid alphabetic TLD.
pub fn normalize_recipient_email(raw: &str) -> Result<String, StoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidInput(
            "recipient email must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > 320 {
        return Err(StoreError::InvalidInput(
            "recipient email exceeds maximum length (320 bytes)".to_owned(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || !c.is_ascii())
    {
        return Err(StoreError::InvalidInput(
            "recipient email must be a valid ASCII email address without whitespace or control characters"
                .to_owned(),
        ));
    }

    let mut parts = trimmed.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    if parts.next().is_some() || local.is_empty() || domain.is_empty() {
        return Err(StoreError::InvalidInput(
            "recipient email must contain exactly one '@' with non-empty local and domain parts"
                .to_owned(),
        ));
    }
    if local.len() > 64 || domain.len() > 255 {
        return Err(StoreError::InvalidInput(
            "recipient email local or domain part exceeds length limit".to_owned(),
        ));
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err(StoreError::InvalidInput(
            "recipient email local part contains invalid dot placement".to_owned(),
        ));
    }
    if !local.bytes().all(is_valid_strict_local_byte) {
        return Err(StoreError::InvalidInput(
            "recipient email local part contains disallowed characters".to_owned(),
        ));
    }
    if !is_valid_email_domain(domain) {
        return Err(StoreError::InvalidInput(
            "recipient email domain must be a valid hostname with an alphabetic TLD".to_owned(),
        ));
    }

    Ok(format!(
        "{}@{}",
        local.to_ascii_lowercase(),
        domain.to_ascii_lowercase()
    ))
}

/// Exact set of ASCII bytes accepted in a local part by [`normalize_recipient_email`]:
/// `A-Za-z0-9._-+!#$%&'*^`{|}~`.
fn is_valid_strict_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || is_ambiguous_local_symbol_byte(b)
}

/// All 17 non-alphanumeric symbol bytes allowed in a local part by [`normalize_recipient_email`].
fn is_ambiguous_local_symbol_byte(b: u8) -> bool {
    matches!(
        b,
        b'.' | b'_'
            | b'-'
            | b'+'
            | b'!'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'^'
            | b'`'
            | b'{'
            | b'|'
            | b'}'
            | b'~'
    )
}

/// Characters consumed when scanning backwards from `@`/`%40` to extract a local part.
/// Mirrors H3a `redact.ts` (`SCAN_LOCAL_CHAR_RE`): omits `%` (handling `%2B`/`%2b` explicitly so
/// percent-encoded URL delimiters like `%20` / `%3A` / `%3C` are never eaten) and `}`.
fn is_scan_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'.' | b'_'
                | b'-'
                | b'+'
                | b'!'
                | b'#'
                | b'$'
                | b'^'
                | b'|'
                | b'~'
                | b'\''
                | b'*'
                | b'`'
                | b'{'
                | b'&'
        )
}

/// Percent-encoded URL delimiters that may immediately precede an email address in encoded URLs
/// (e.g. `%20`, `%3C`, `%3A`, `%2C`, `%26`, `%3D`). Notice `%2B` (`+`) is intentionally NOT a
/// delimiter because `+` is a valid local-part character.
fn is_pct_delim_exact(slice: &[u8]) -> bool {
    if slice.len() != 3 || slice[0] != b'%' {
        return false;
    }
    let hi = slice[1].to_ascii_uppercase();
    let lo = slice[2].to_ascii_uppercase();
    matches!(
        (hi, lo),
        (b'0', b'9')
            | (b'0', b'A')
            | (b'0', b'D')
            | (b'2', b'0')
            | (b'2', b'2')
            | (b'2', b'6')
            | (b'2', b'7')
            | (b'2', b'8')
            | (b'2', b'9')
            | (b'2', b'C')
            | (b'2', b'F')
            | (b'3', b'A')
            | (b'3', b'B')
            | (b'3', b'C')
            | (b'3', b'D')
            | (b'3', b'E')
            | (b'3', b'F')
            | (b'5', b'B')
            | (b'5', b'D')
            | (b'7', b'B')
            | (b'7', b'D')
    )
}

fn is_pct_encoded_plus(slice: &[u8]) -> bool {
    slice.len() == 3 && slice[0] == b'%' && slice[1] == b'2' && slice[2].eq_ignore_ascii_case(&b'b')
}

fn is_pct_encoded_at(slice: &[u8]) -> bool {
    slice.len() == 3 && slice[0] == b'%' && slice[1] == b'4' && slice[2] == b'0'
}

fn is_already_masked_local(local: &str) -> bool {
    if local == "***" {
        return true;
    }
    let mut chars = local.chars();
    matches!(
        (
            chars.next(),
            chars.next(),
            chars.next(),
            chars.next(),
            chars.next()
        ),
        (Some(first), Some('*'), Some('*'), Some('*'), None) if first != '*'
    )
}

fn is_valid_email_domain(domain: &str) -> bool {
    if domain.len() < 3 || domain.len() > 255 || !domain.contains('.') {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return false;
    }
    let mut label_count = 0usize;
    let mut last_label = "";
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        label_count += 1;
        last_label = label;
    }
    label_count >= 2 && last_label.len() >= 2 && last_label.bytes().all(|b| b.is_ascii_alphabetic())
}

fn is_url_token_boundary_byte(b: u8) -> bool {
    b <= 32
        || matches!(
            b,
            b'"' | b'\''
                | b'`'
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b','
                | b';'
        )
}

/// True when `&` at `amp_idx` acts as a URL query separator (preceding URL token contains `?` or `=`).
fn is_url_query_ampersand(bytes: &[u8], amp_idx: usize) -> bool {
    let min_idx = amp_idx.saturating_sub(512);
    let mut i = amp_idx;
    while i > min_idx {
        i -= 1;
        let b = bytes[i];
        if b == b'?' || b == b'=' {
            return true;
        }
        if is_url_token_boundary_byte(b) {
            return false;
        }
    }
    false
}

/// True when `text` looks like raw or cut JSON object/array/fragment text where JSON escapes
/// (`\n`, `\r`, `\t`, `\b`, `\f`, `\uXXXX`) appear as literal backslash sequences.
fn looks_like_json_text(text: &str) -> bool {
    let t = text.trim_start();
    t.starts_with('{') || t.starts_with('[') || (t.starts_with('"') && t.contains("\":"))
}

/// Counts consecutive `\` bytes strictly before `pos` (bounded to avoid pathological work, though
/// still exact for any realistic nesting depth; O(1) amortized).
fn count_preceding_backslashes(bytes: &[u8], pos: usize) -> usize {
    let mut k = pos;
    while k > 0 && bytes[k - 1] == b'\\' {
        k -= 1;
    }
    pos - k
}

/// True when the cut JSON prefix before `pos` contains nested-JSON escaped quotes (`\"`) indicating
/// double-encoded escapes such as `\\n` or `\\u0001` are JSON escapes of an inner JSON payload.
fn has_nested_json_quote_before(bytes: &[u8], pos: usize) -> bool {
    let window_start = pos.saturating_sub(4096);
    let slice = &bytes[window_start..pos];
    slice.windows(2).any(|w| w == b"\\\"")
}

/// Checks whether the byte(s) immediately preceding `start` in cut/unparseable JSON form a valid
/// JSON escape boundary (`\n`, `\r`, `\t`, `\b`, `\f`, or `\uXXXX`) preceded by an unescaped
/// backslash (odd backslash count) or doubled backslash for nested JSON (never bare `nmargaret`
/// and never top-level literal `\\nmargaret` without nested JSON).
fn is_json_escape_left_boundary(bytes: &[u8], start: usize) -> bool {
    // 1. Single-char JSON escapes: \n, \r, \t, \b, \f
    if start >= 2 && matches!(bytes[start - 1], b'n' | b'r' | b't' | b'b' | b'f') {
        let bs = count_preceding_backslashes(bytes, start - 1);
        if bs % 2 == 1 {
            return true;
        }
        if bs == 2 && has_nested_json_quote_before(bytes, start - 1 - bs) {
            return true;
        }
    }
    // 2. Unicode JSON escape: \uXXXX
    if start >= 6
        && bytes[start - 5] == b'u'
        && bytes[start - 4..start].iter().all(u8::is_ascii_hexdigit)
    {
        let bs = count_preceding_backslashes(bytes, start - 5);
        if bs % 2 == 1 {
            return true;
        }
        if bs == 2 && has_nested_json_quote_before(bytes, start - 5 - bs) {
            return true;
        }
    }
    false
}

/// True when the Unicode scalar value immediately before byte offset `pos` is an alphabetic
/// character (ASCII or non-ASCII letter such as `é`, `í`, etc.), while returning `false` for
/// punctuation/delimiters such as `…`, `“`, `—`, whitespace, or start-of-string.
fn prev_char_is_alphabetic(text: &str, pos: usize) -> bool {
    pos > 0
        && text.is_char_boundary(pos)
        && text[..pos]
            .chars()
            .next_back()
            .is_some_and(char::is_alphabetic)
}

/// True when the Unicode scalar value at byte offset `end` is an alphabetic character (ASCII or
/// non-ASCII letter such as `é`, `í`, etc.), while returning `false` for punctuation/delimiters
/// such as `…`, `”`, `—`, whitespace, or end-of-string.
fn next_char_is_alphabetic(text: &str, end: usize) -> bool {
    end < text.len()
        && text.is_char_boundary(end)
        && text[end..].chars().next().is_some_and(char::is_alphabetic)
}

/// True when `'` or `` ` `` at `quote_idx` opens a delimited quote rather than an embedded
/// local-part character such as `o'brien@x.com`.
fn is_opening_quote_delim(
    text: &str,
    quote_idx: usize,
    match_end: usize,
    quote_byte: u8,
    json_escape_mode: bool,
) -> bool {
    let bytes = text.as_bytes();
    if quote_idx > 0
        && (is_valid_strict_local_byte(bytes[quote_idx - 1])
            || prev_char_is_alphabetic(text, quote_idx))
        && !(json_escape_mode && is_json_escape_left_boundary(bytes, quote_idx))
    {
        return false;
    }
    if text[match_end..].starts_with(ELLIPSIS) {
        return true;
    }
    let punct_limit = bytes.len().min(match_end.saturating_add(16));
    let mut j = match_end;
    while j < punct_limit && matches!(bytes[j], b'.' | b',' | b'!' | b'?' | b';' | b':') {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == quote_byte {
        return true;
    }
    // Bounded O(1) scan on the same line for a closing quote (not an embedded word apostrophe).
    let scan_limit = bytes.len().min(match_end.saturating_add(256));
    for k in match_end..scan_limit {
        let b = bytes[k];
        if b == b'\n' || b == b'\r' {
            break;
        }
        if b == quote_byte {
            let next = bytes.get(k + 1).copied();
            if next.is_none_or(|nb| !nb.is_ascii_alphanumeric()) {
                return true;
            }
        }
    }
    false
}

/// True when `{` at `brace_idx` opens a `{email}` delimiter rather than an embedded local-part char.
fn is_opening_brace_delim(
    text: &str,
    brace_idx: usize,
    match_end: usize,
    json_escape_mode: bool,
) -> bool {
    let bytes = text.as_bytes();
    if brace_idx > 0
        && (is_valid_strict_local_byte(bytes[brace_idx - 1])
            || prev_char_is_alphabetic(text, brace_idx))
        && !(json_escape_mode && is_json_escape_left_boundary(bytes, brace_idx))
    {
        return false;
    }
    if text[match_end..].starts_with(ELLIPSIS) {
        return true;
    }
    let punct_limit = bytes.len().min(match_end.saturating_add(16));
    let mut j = match_end;
    while j < punct_limit && matches!(bytes[j], b'.' | b',' | b'!' | b'?' | b';' | b':') {
        j += 1;
    }
    j < bytes.len() && bytes[j] == b'}'
}

/// True when `*` run `[star_start, star_start + count)` opens Markdown `*email*` / `**email**`.
fn is_opening_star_delim(
    text: &str,
    star_start: usize,
    count: usize,
    match_end: usize,
    json_escape_mode: bool,
) -> bool {
    let bytes = text.as_bytes();
    if star_start > 0
        && (is_valid_strict_local_byte(bytes[star_start - 1])
            || prev_char_is_alphabetic(text, star_start))
        && !(json_escape_mode && is_json_escape_left_boundary(bytes, star_start))
    {
        return false;
    }
    if text[match_end..].starts_with(ELLIPSIS) {
        return true;
    }
    let punct_limit = bytes.len().min(match_end.saturating_add(16));
    let mut j = match_end;
    while j < punct_limit && matches!(bytes[j], b'.' | b',' | b'!' | b'?' | b';' | b':') {
        j += 1;
    }
    j.saturating_add(count) <= bytes.len() && bytes[j..j + count].iter().all(|&b| b == b'*')
}

/// Deterministic left-boundary check refusing EVERY character [`normalize_recipient_email`] allows
/// in a local part (`A-Za-z0-9._-+!#$%&'*^`{|}~`), EXCEPT real opening delimiters (`'...'`,
/// `` `...` ``, `*...*` / `**...**`, `{...}`, URL query `&`, percent-encoded URL delimiters such
/// as `%20`, `%3C`, `%2C`, `%3A`, and when `json_escape_mode == true`, JSON escapes `\n`, `\r`,
/// `\t`, `\b`, `\f`, `\uXXXX`).
fn has_valid_email_left_boundary(
    text: &str,
    start: usize,
    end: usize,
    json_escape_mode: bool,
) -> bool {
    if start == 0 {
        return true;
    }
    let bytes = text.as_bytes();
    if json_escape_mode && is_json_escape_left_boundary(bytes, start) {
        return true;
    }
    if start >= 3 && is_pct_delim_exact(&bytes[start - 3..start]) {
        return true;
    }
    if start >= 2 && bytes[start - 2] == b'%' && bytes[start - 1].is_ascii_hexdigit() {
        return false;
    }
    let prev = bytes[start - 1];
    if !is_valid_strict_local_byte(prev) {
        // Non-ASCII alphabetic letters (e.g. `joséalice@example.com`) belong to an accented
        // local part and are NOT valid boundaries; non-letter Unicode punctuation (`…`, `“`, `—`)
        // remains a valid boundary.
        return !prev_char_is_alphabetic(text, start);
    }
    if prev == b'\'' || prev == b'`' {
        return is_opening_quote_delim(text, start - 1, end, prev, json_escape_mode);
    }
    if prev == b'&' {
        return is_url_query_ampersand(bytes, start - 1);
    }
    if prev == b'{' {
        return is_opening_brace_delim(text, start - 1, end, json_escape_mode);
    }
    if prev == b'*' {
        let mut star_start = start - 1;
        let star_min = start.saturating_sub(16);
        while star_start > star_min && bytes[star_start - 1] == b'*' {
            star_start -= 1;
        }
        if star_start > 0 && bytes[star_start - 1] == b'*' {
            return false;
        }
        return is_opening_star_delim(text, star_start, start - star_start, end, json_escape_mode);
    }
    false
}

/// Deterministic right-boundary check matching `(?![A-Za-z0-9\p{L}]|[.-][A-Za-z0-9\p{L}])`:
/// allows sentence-final `.`, `...`, `--`, `…`, `”`, `—`, whitespace, punctuation, and EOF while
/// refusing superdomain extensions like `.org`, `-evil`, trailing alphanumeric characters, and
/// non-ASCII alphabetic letters (e.g. `alice@example.comé`).
fn has_valid_email_right_boundary(text: &str, end: usize) -> bool {
    let bytes = text.as_bytes();
    let Some(&next) = bytes.get(end) else {
        return true;
    };
    if next.is_ascii_alphanumeric() || (next >= 0x80 && next_char_is_alphabetic(text, end)) {
        return false;
    }
    if matches!(next, b'.' | b'-')
        && let Some(&after) = bytes.get(end + 1)
        && (after.is_ascii_alphanumeric()
            || (after >= 0x80 && next_char_is_alphabetic(text, end + 1)))
    {
        return false;
    }
    true
}

/// Scans backwards from `at_start` (`@` or `%40`) in O(1) bounded steps (at most 64 logical local
/// units) to extract the clean local-part span `[start, at_start)`.
fn extract_local_part_before_at(
    text: &str,
    at_start: usize,
    match_end: usize,
    min_start: usize,
    json_escape_mode: bool,
) -> Option<(usize, &str)> {
    let bytes = text.as_bytes();
    let mut p = at_start;
    let mut units = 0usize;
    while p > min_start && units < 64 {
        if p >= min_start + 3
            && bytes[p - 3] == b'%'
            && bytes[p - 2].is_ascii_hexdigit()
            && bytes[p - 1].is_ascii_hexdigit()
        {
            if is_pct_encoded_plus(&bytes[p - 3..p]) {
                p -= 3;
                units += 1;
                continue;
            }
            if is_pct_delim_exact(&bytes[p - 3..p]) {
                break;
            }
        }
        let b = bytes[p - 1];
        if b == b'%' {
            // Bare `%` (not part of a `%XX` URL delimiter, e.g. `foo%alice@example.com`) is a
            // valid RFC 5322 local-part byte; consume it so we never split `foo%` from `alice`.
            p -= 1;
            units += 1;
            continue;
        }
        if b == b'}' {
            // Consume `}` inside a local part (e.g. `o}brien@example.com`, `a{b}c@example.com`)
            // when preceded by a local-part byte; standalone `}alice@example.com` stops so
            // `has_valid_email_left_boundary` rejects it cleanly.
            if p >= min_start + 2 && is_valid_strict_local_byte(bytes[p - 2]) {
                p -= 1;
                units += 1;
                continue;
            }
            break;
        }
        if !is_scan_local_byte(b) {
            break;
        }
        p -= 1;
        units += 1;
    }

    let mut cand_start = p;
    let mut cand = &text[cand_start..at_start];
    if cand.is_empty() {
        return None;
    }

    // Never consume a JSON escape sequence (`\n`, `\r`, `\t`, `\b`, `\f`, `\uXXXX`) into the
    // local part when scanning raw/cut JSON text!
    if json_escape_mode && cand_start > 0 && bytes[cand_start - 1] == b'\\' {
        let bs = count_preceding_backslashes(bytes, cand_start);
        let is_escape_bs =
            bs % 2 == 1 || (bs == 2 && has_nested_json_quote_before(bytes, cand_start - bs));
        if is_escape_bs {
            let cb = cand.as_bytes();
            if cb.len() > 5 && cb[0] == b'u' && cb[1..5].iter().all(u8::is_ascii_hexdigit) {
                cand_start += 5;
                cand = &text[cand_start..at_start];
            } else if cb.len() > 1 && matches!(cb[0], b'n' | b'r' | b't' | b'b' | b'f') {
                cand_start += 1;
                cand = &text[cand_start..at_start];
            }
        }
    }

    // If a URL query `&` appears inside the scanned token (e.g. `a=1&alice`), split after the
    // rightmost query `&`.
    let mut checked_amp_without_break = false;
    let cand_bytes = cand.as_bytes();
    for i in (0..cand_bytes.len()).rev() {
        let ch = cand_bytes[i];
        if matches!(ch, b'\'' | b'`' | b'{') {
            checked_amp_without_break = false;
            continue;
        }
        if ch == b'&' && !checked_amp_without_break {
            if is_url_query_ampersand(bytes, cand_start + i) {
                cand_start = cand_start + i + 1;
                cand = &text[cand_start..at_start];
                break;
            }
            checked_amp_without_break = true;
        }
    }

    // Peel real opening delimiters (`'`, `` ` ``, `{`, Markdown `*`). Do NOT peel leading `.`
    // because `.` is a strict local-part character (peeling `.` would partially mask accented
    // compounds like `josé.alice@example.com` into `josé.a***@example.com`).
    while !cand.is_empty() {
        let first = cand.as_bytes()[0];
        if (first == b'\'' || first == b'`')
            && is_opening_quote_delim(text, cand_start, match_end, first, json_escape_mode)
        {
            cand_start += 1;
            cand = &text[cand_start..at_start];
            continue;
        }
        if first == b'{' && is_opening_brace_delim(text, cand_start, match_end, json_escape_mode) {
            cand_start += 1;
            cand = &text[cand_start..at_start];
            continue;
        }
        if first == b'*' {
            if cand == "***" {
                break;
            }
            let k = cand.bytes().take_while(|&b| b == b'*').count();
            if is_opening_star_delim(text, cand_start, k, match_end, json_escape_mode) {
                cand_start += k;
                cand = &text[cand_start..at_start];
                continue;
            }
        }
        break;
    }

    if cand.is_empty() || cand.starts_with('.') || cand.ends_with('.') || cand.contains("..") {
        return None;
    }
    // Enforce the exact left-boundary invariant on the extracted span:
    // - Rejects >64-char local parts (e.g. `secretprefix + "a"*64 + "@example.com"`) instead of
    //   leaking `secretprefix` or extracting a bogus 64-char email.
    // - Rejects accented neighbors (e.g. `joséalice@example.com`, `josé.alice@example.com`).
    // - Rejects standalone non-delimiter prefixes (e.g. `}alice@example.com`, non-delim `%XX`).
    if !has_valid_email_left_boundary(text, cand_start, match_end, json_escape_mode) {
        return None;
    }
    Some((cand_start, cand))
}

/// Linear O(n) forward scan locating all valid email addresses (`@` or `%40`) in `input`.
fn find_email_matches(input: &str, json_escape_mode: bool) -> Vec<EmailMatch> {
    let mut out = Vec::new();
    if !input.contains('@') && !input.contains("%40") {
        return out;
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut prev_end = 0usize;
    let mut i = 0usize;

    while i < len {
        let sep_len = if bytes[i] == b'@' {
            1usize
        } else if i + 3 <= len && is_pct_encoded_at(&bytes[i..i + 3]) {
            3usize
        } else {
            0usize
        };
        if sep_len == 0 {
            i += 1;
            continue;
        }

        let at_start = i;
        let dom_start = i + sep_len;
        // Bound domain scan strictly to 256 bytes so adversarial inputs stay strictly O(n).
        let dom_limit = len.min(dom_start.saturating_add(256));
        let mut dom_end = dom_start;
        while dom_end < dom_limit
            && (bytes[dom_end].is_ascii_alphanumeric()
                || bytes[dom_end] == b'.'
                || bytes[dom_end] == b'-')
        {
            dom_end += 1;
        }
        if dom_end == dom_limit
            && dom_end < len
            && (bytes[dom_end].is_ascii_alphanumeric()
                || bytes[dom_end] == b'.'
                || bytes[dom_end] == b'-')
        {
            i = dom_start;
            continue;
        }
        while dom_end > dom_start && matches!(bytes[dom_end - 1], b'.' | b'-') {
            dom_end -= 1;
        }

        let domain = &input[dom_start..dom_end];
        if !is_valid_email_domain(domain) || !has_valid_email_right_boundary(input, dom_end) {
            i = dom_start;
            continue;
        }

        let Some((start, local)) =
            extract_local_part_before_at(input, at_start, dom_end, prev_end, json_escape_mode)
        else {
            i = dom_start;
            continue;
        };

        out.push(EmailMatch {
            start,
            end: dom_end,
            local: local.to_owned(),
            domain: domain.to_owned(),
            already_masked: is_already_masked_local(local),
        });
        prev_end = dom_end;
        i = dom_end;
    }

    out
}

/// Masks a single email address into a deterministic, non-reversible form (`a***@example.test`,
/// `o'brien@x.com` -> `o***@x.com`, or `***@example.test` for 1-character local parts).
#[must_use]
pub fn mask_email_address(email: &str) -> String {
    let trimmed = email.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return ERASED_MARKER.to_owned();
    };
    let domain_lower = domain.to_ascii_lowercase();
    if is_already_masked_local(local) {
        return format!("{local}@{domain_lower}");
    }
    let mut chars = local.chars();
    let first = chars.next();
    if chars.next().is_none() {
        format!("***@{domain_lower}")
    } else {
        let ch = first.unwrap_or('*').to_ascii_lowercase();
        format!("{ch}***@{domain_lower}")
    }
}

/// Masks any pre-truncated `<local>@<domain-prefix>…` tail directly before `"…"` into `a***@…`
/// (or `***@…`), skipping canonical already-masked forms and numeric version tokens (`pkg@1.2…`).
/// Strictly O(n): collects replacement spans in a single forward scan and rebuilds the string once.
fn mask_truncated_emails_before_ellipsis(input: &str, json_escape_mode: bool) -> String {
    if !input.contains(ELLIPSIS) || (!input.contains('@') && !input.contains("%40")) {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    let mut pos = 0usize;
    let mut min_start = 0usize;

    while let Some(rel) = input[pos..].find(ELLIPSIS) {
        let ell_idx = pos + rel;
        pos = ell_idx + ELLIPSIS.len();
        if ell_idx <= min_start {
            continue;
        }
        let window_start = min_start.max(ell_idx.saturating_sub(256));
        let mut at_start = None;
        let mut at_end = 0usize;
        let mut i = ell_idx;
        while i > window_start {
            i -= 1;
            if bytes[i] == b'@' {
                at_start = Some(i);
                at_end = i + 1;
                break;
            }
            if i >= window_start + 2 && is_pct_encoded_at(&bytes[i - 2..=i]) {
                at_start = Some(i - 2);
                at_end = i + 1;
                break;
            }
            if !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'-') {
                break;
            }
        }
        let Some(at_s) = at_start else {
            continue;
        };
        if at_s <= min_start {
            continue;
        }
        let dom_prefix = &input[at_end..ell_idx];
        if dom_prefix.starts_with('.') || dom_prefix.starts_with('-') || dom_prefix.contains("..") {
            continue;
        }
        // Skip numeric version tokens like `pkg@1.2…`.
        if !dom_prefix.is_empty()
            && dom_prefix
                .split('.')
                .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        let Some((start, local)) =
            extract_local_part_before_at(input, at_s, ell_idx, min_start, json_escape_mode)
        else {
            continue;
        };
        if is_already_masked_local(local) {
            continue;
        }
        let mut chars = local.chars();
        let first = chars.next();
        let masked_local = if chars.next().is_none() {
            "***".to_owned()
        } else {
            format!("{}***", first.unwrap_or('*').to_ascii_lowercase())
        };
        spans.push((start, ell_idx, format!("{masked_local}@")));
        min_start = pos;
    }

    if spans.is_empty() {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    for (s, e, rep) in spans {
        out.push_str(&input[cursor..s]);
        out.push_str(&rep);
        cursor = e;
    }
    out.push_str(&input[cursor..]);
    out
}

fn mask_emails_in_str_mode(input: &str, json_escape_mode: bool) -> String {
    if !input.contains('@') && !input.contains("%40") {
        return input.to_owned();
    }
    let matches = find_email_matches(input, json_escape_mode);
    let out = if matches.is_empty() {
        input.to_owned()
    } else {
        let mut buf = String::with_capacity(input.len());
        let mut cursor = 0usize;
        for m in matches {
            buf.push_str(&input[cursor..m.start]);
            if m.already_masked {
                buf.push_str(&input[m.start..m.end]);
            } else {
                buf.push_str(&mask_email_address(&format!("{}@{}", m.local, m.domain)));
            }
            cursor = m.end;
        }
        buf.push_str(&input[cursor..]);
        buf
    };
    mask_truncated_emails_before_ellipsis(&out, json_escape_mode)
}
/// `name`, or a numbered one if `map` has it. Masking can make two names the same, and neither value
/// may be lost.
fn unused_name(map: &serde_json::Map<String, serde_json::Value>, name: String) -> String {
    if !map.contains_key(&name) {
        return name;
    }
    let mut number = 2_u64;
    loop {
        let numbered = format!("{name} ({number})");
        if !map.contains_key(&numbered) {
            return numbered;
        }
        number += 1;
    }
}

/// Masks email addresses in all decoded strings and decoded object keys of a [`serde_json::Value`]
/// (including nested parseable JSON strings up to depth 8) BEFORE serialization so JSON escape
/// sequences (`\n`, `\r`, `\t`, `\b`, `\f`, `\uXXXX`) are never corrupted.
pub fn mask_emails_in_json_value(value: &mut serde_json::Value) {
    fn walk(val: &mut serde_json::Value, tree_depth: usize, nested_depth: usize) {
        if tree_depth > MAX_JSON_TREE_DEPTH {
            return;
        }
        match val {
            serde_json::Value::String(s) => {
                *s = mask_text_or_nested_json(s, nested_depth);
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    walk(item, tree_depth + 1, nested_depth);
                }
            }
            serde_json::Value::Object(map) => {
                let old = std::mem::take(map);
                for (k, mut v) in old {
                    let masked_k = mask_text_or_nested_json(&k, nested_depth);
                    walk(&mut v, tree_depth + 1, nested_depth);
                    map.insert(unused_name(map, masked_k), v);
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            }
        }
    }

    fn mask_text_or_nested_json(s: &str, nested_depth: usize) -> String {
        if !s.contains('@') && !s.contains("%40") {
            return s.to_owned();
        }
        let trimmed = s.trim_start();
        if nested_depth < MAX_NESTED_JSON_DEPTH
            && (trimmed.starts_with('{') || trimmed.starts_with('['))
        {
            if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(s) {
                walk(&mut parsed, 0, nested_depth + 1);
                if let Ok(serialized) = serde_json::to_string(&parsed) {
                    return serialized;
                }
            }
            // Cut/unparseable nested JSON string: preserve JSON escapes cleanly.
            return mask_emails_in_str_mode(s, true);
        }
        mask_emails_in_str_mode(s, false)
    }

    walk(value, 0, 0);
}

/// Scans `input` in strictly linear O(n) time and masks every email address in place
/// (`alice@example.test` -> `a***@example.test`, `o'brien@x.com` -> `o***@x.com`), including
/// URL-encoded `%40` forms and pre-truncated `<local>@<domain-prefix>…` tails.
///
/// When `input` is parseable JSON object/array text, masks decoded strings and decoded object keys
/// BEFORE re-serializing so `\n`, `\r`, `\t`, `\b`, `\f`, `\uXXXX` are never corrupted. When
/// `input` is cut/unparseable JSON text, preserves JSON escape letters instead of consuming them
/// into email local parts.
///
/// Strictly idempotent: canonical already-masked forms (`a***@example.test`, `***@example.test`,
/// `a***@…`) and non-email `@` tokens (e.g. `pkg@1.2.3`) are preserved unchanged.
#[must_use]
pub fn mask_emails_in_str(input: &str) -> String {
    if !input.contains('@') && !input.contains("%40") {
        return input.to_owned();
    }
    let trimmed = input.trim_start();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(input)
    {
        mask_emails_in_json_value(&mut parsed);
        if let Ok(serialized) = serde_json::to_string(&parsed) {
            return serialized;
        }
    }
    let json_mode = looks_like_json_text(input);
    mask_emails_in_str_mode(input, json_mode)
}

/// Masks ALL email addresses in `input` BEFORE truncating to at most `max_chars` Unicode scalar
/// values (appending `"…"` if truncated and `max_chars >= 1`).
///
/// Guarantees that no raw cut-off email prefix can ever be emitted on new writes.
#[must_use]
pub fn truncate_with_masked_emails(input: &str, max_chars: usize) -> String {
    let masked = mask_emails_in_str(input);
    if max_chars == 0 {
        return String::new();
    }
    let mut chars = masked.chars();
    let mut kept = String::new();
    for _ in 0..max_chars {
        let Some(ch) = chars.next() else {
            return masked;
        };
        kept.push(ch);
    }
    if chars.next().is_none() {
        return masked;
    }
    kept.pop();
    kept.push('\u{2026}');
    kept
}

/// Masks ONLY unmasked email address(es) that would straddle the `cut_chars` truncation boundary,
/// leaving complete email addresses that fit strictly before `cut_chars` untouched (for live
/// approval prompts where the owner needs to see who a message goes to).
#[must_use]
pub fn mask_straddling_emails_at_char_limit(input: &str, cut_chars: usize) -> String {
    let json_mode = looks_like_json_text(input);
    let mut current = input.to_owned();
    for _ in 0..8 {
        let Some((cut_byte, _)) = current.char_indices().nth(cut_chars) else {
            return current;
        };
        if !current.contains('@') && !current.contains("%40") {
            return current;
        }
        let matches = find_email_matches(&current, json_mode);
        let Some(straddling) = matches
            .into_iter()
            .find(|m| !m.already_masked && m.start < cut_byte && m.end > cut_byte)
        else {
            return current;
        };
        let masked = mask_email_address(&format!("{}@{}", straddling.local, straddling.domain));
        let mut next = String::with_capacity(current.len());
        next.push_str(&current[..straddling.start]);
        next.push_str(&masked);
        next.push_str(&current[straddling.end..]);
        current = next;
    }
    mask_emails_in_str(&current)
}

/// Extracts all distinct normalized lowercase email addresses embedded anywhere in `input`,
/// supporting display names (`"Alice Smith <alice@example.test>"`), `mailto:` URIs,
/// comma/semicolon-separated lists, `o'brien@x.com`, JSON escapes, and `%40`/`%2B`-encoded forms.
///
/// Preserves first-seen order and skips already-masked (`a***@domain`, `***@domain`) and
/// non-email tokens (e.g. `pkg@1.2.3`).
#[must_use]
pub fn extract_normalized_emails(input: &str) -> Vec<String> {
    if !input.contains('@') && !input.contains("%40") {
        return Vec::new();
    }
    let trimmed = input.trim_start();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(input)
    {
        return extract_normalized_emails_from_json(&parsed);
    }
    let json_mode = looks_like_json_text(input);
    extract_normalized_emails_mode(input, json_mode)
}

fn extract_normalized_emails_mode(input: &str, json_escape_mode: bool) -> Vec<String> {
    if !input.contains('@') && !input.contains("%40") {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in find_email_matches(input, json_escape_mode) {
        if m.already_masked {
            continue;
        }
        let decoded_local = decode_percent_2b(&m.local);
        let candidate = format!("{decoded_local}@{}", m.domain);
        if let Ok(norm) = normalize_recipient_email(&candidate)
            && seen.insert(norm.clone())
        {
            out.push(norm);
        }
    }
    out
}

fn decode_percent_2b(s: &str) -> String {
    if !s.contains('%') {
        return s.to_owned();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 3 <= bytes.len() && is_pct_encoded_plus(&bytes[i..i + 3]) {
            out.push('+');
            i += 3;
        } else {
            let ch = s[i..].chars().next().expect("valid utf8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Recursively extracts all distinct normalized lowercase email addresses from all decoded string
/// values, decoded object keys, and nested parseable JSON strings (bounded depth) inside a JSON tree.
#[must_use]
pub fn extract_normalized_emails_from_json(value: &serde_json::Value) -> Vec<String> {
    fn walk_str(s: &str, nested_depth: usize, seen: &mut HashSet<String>, out: &mut Vec<String>) {
        if !s.contains('@') && !s.contains("%40") {
            return;
        }
        let trimmed = s.trim_start();
        if nested_depth < MAX_NESTED_JSON_DEPTH
            && (trimmed.starts_with('{') || trimmed.starts_with('['))
        {
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(s) {
                walk(&parsed, 0, nested_depth + 1, seen, out);
                return;
            }
            for email in extract_normalized_emails_mode(s, true) {
                if seen.insert(email.clone()) {
                    out.push(email);
                }
            }
            return;
        }
        for email in extract_normalized_emails_mode(s, false) {
            if seen.insert(email.clone()) {
                out.push(email);
            }
        }
    }

    fn walk(
        val: &serde_json::Value,
        tree_depth: usize,
        nested_depth: usize,
        seen: &mut HashSet<String>,
        out: &mut Vec<String>,
    ) {
        if tree_depth > MAX_JSON_TREE_DEPTH {
            return;
        }
        match val {
            serde_json::Value::String(s) => walk_str(s, nested_depth, seen, out),
            serde_json::Value::Array(items) => {
                for item in items {
                    walk(item, tree_depth + 1, nested_depth, seen, out);
                }
            }
            serde_json::Value::Object(map) => {
                for (k, child) in map {
                    walk_str(k, nested_depth, seen, out);
                    walk(child, tree_depth + 1, nested_depth, seen, out);
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            }
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    walk(value, 0, 0, &mut seen, &mut out);
    out
}

/// Sanitizes an MCP resource URI before recording it into `tainted_sources` / `audit_log`
/// (`resource_read:{uri}`).
///
/// - Strips query strings (`?...` -> `?[redacted]`) and fragments (`#...`) so query parameters
///   carrying email addresses or tokens never enter append-only `audit_log`.
/// - Decodes `%40` into `@` and masks all email addresses (`mailto:alice@example.test` ->
///   `mailto:a***@example.test`, `mail://alice@example.test/1` -> `mail://a***@example.test/1`).
/// - Masks embedded `user:pass@host` authority credentials to `[redacted]@host`.
#[must_use]
pub fn sanitize_resource_uri_for_audit(uri: &str) -> String {
    let trimmed = uri.trim();
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let (base, had_query) = match without_fragment.split_once('?') {
        Some((before, _query)) => (before, true),
        None => (without_fragment, false),
    };

    let decoded_at = replace_percent_40(base);

    let creds_scrubbed = if let Some(scheme_end) = decoded_at.find("://") {
        let after_scheme = scheme_end + 3;
        let auth_end = decoded_at[after_scheme..]
            .find('/')
            .map_or(decoded_at.len(), |idx| after_scheme + idx);
        let authority = &decoded_at[after_scheme..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if userinfo.contains(':') {
                format!(
                    "{}[redacted]{}{}",
                    &decoded_at[..after_scheme],
                    &authority[at_pos..],
                    &decoded_at[auth_end..]
                )
            } else {
                decoded_at
            }
        } else {
            decoded_at
        }
    } else {
        decoded_at
    };

    let mut masked = mask_emails_in_str(&creds_scrubbed);
    if had_query {
        masked.push_str("?[redacted]");
    }
    masked
}

fn replace_percent_40(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 3 <= bytes.len() && is_pct_encoded_at(&bytes[i..i + 3]) {
            out.push('@');
            i += 3;
        } else {
            let ch = s[i..].chars().next().expect("valid utf8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Matches an ASCII `local_slice` backwards ending at `end_idx` in `bytes`, treating `+` in
/// `local_slice` as matching either `+` or `%2B`/`%2b` in `bytes`. Returns the matched start byte
/// offset if matched.
fn match_local_backwards(bytes: &[u8], end_idx: usize, local_slice: &[u8]) -> Option<usize> {
    let mut li = local_slice.len();
    let mut hi = end_idx;
    while li > 0 {
        let expected = local_slice[li - 1];
        if expected == b'+' {
            if hi >= 1 && bytes[hi - 1] == b'+' {
                hi -= 1;
                li -= 1;
            } else if hi >= 3 && is_pct_encoded_plus(&bytes[hi - 3..hi]) {
                hi -= 3;
                li -= 1;
            } else {
                return None;
            }
        } else if hi >= 1 && bytes[hi - 1].eq_ignore_ascii_case(&expected) {
            hi -= 1;
            li -= 1;
        } else {
            return None;
        }
    }
    Some(hi)
}

/// Strictly linear O(n) finder for full boundary-matched occurrences of `normalized_email`
/// (supporting `@`/`%40`, `+`/`%2B`, strict RFC left boundary, sentence-end right boundary, and
/// optional cut-JSON escape boundaries).
fn find_full_email_spans(
    haystack: &str,
    normalized_email: &str,
    json_escape_mode: bool,
) -> Vec<(usize, usize)> {
    let Some((local, domain)) = normalized_email.split_once('@') else {
        return Vec::new();
    };
    if local.is_empty() || domain.is_empty() {
        return Vec::new();
    }
    if !haystack.contains('@') && !haystack.contains("%40") {
        return Vec::new();
    }
    let bytes = haystack.as_bytes();
    let local_bytes = local.as_bytes();
    let domain_bytes = domain.as_bytes();
    let len = bytes.len();
    let mut spans = Vec::new();
    let mut prev_end = 0usize;
    let mut i = 0usize;

    while i < len {
        let sep_len = if bytes[i] == b'@' {
            1usize
        } else if i + 3 <= len && is_pct_encoded_at(&bytes[i..i + 3]) {
            3usize
        } else {
            0usize
        };
        if sep_len == 0 {
            i += 1;
            continue;
        }
        let at_start = i;
        let dom_start = i + sep_len;
        let dom_end = dom_start + domain_bytes.len();
        if dom_end <= len
            && bytes[dom_start..dom_end].eq_ignore_ascii_case(domain_bytes)
            && has_valid_email_right_boundary(haystack, dom_end)
            && let Some(match_start) = match_local_backwards(bytes, at_start, local_bytes)
            && match_start >= prev_end
            && has_valid_email_left_boundary(haystack, match_start, dom_end, json_escape_mode)
        {
            spans.push((match_start, dom_end));
            prev_end = dom_end;
            i = dom_end;
            continue;
        }
        i = dom_start;
    }

    spans
}

/// Case A: matches a truncated `<local>@<domain-prefix>` tail directly before `"…"` (where the
/// whole local part and `@`/`%40` are present, followed by `0..domain.len()-1` prefix bytes of
/// `domain`), enforcing [`has_valid_email_left_boundary`]. Strictly O(n).
fn find_truncated_domain_tail_spans(
    haystack: &str,
    normalized_email: &str,
    json_escape_mode: bool,
) -> Vec<(usize, usize)> {
    if !haystack.contains(ELLIPSIS) || (!haystack.contains('@') && !haystack.contains("%40")) {
        return Vec::new();
    }
    let Some((local, domain)) = normalized_email.split_once('@') else {
        return Vec::new();
    };
    if local.is_empty() || domain.is_empty() {
        return Vec::new();
    }
    let bytes = haystack.as_bytes();
    let local_bytes = local.as_bytes();
    let domain_lower = domain.to_ascii_lowercase();
    let mut spans = Vec::new();
    let mut pos = 0usize;

    while let Some(rel) = haystack[pos..].find(ELLIPSIS) {
        let ell_idx = pos + rel;
        pos = ell_idx + ELLIPSIS.len();
        let window_start = ell_idx.saturating_sub(domain_lower.len().saturating_add(4));
        let mut at_start = None;
        let mut at_end = 0usize;
        let mut i = ell_idx;
        while i > window_start {
            i -= 1;
            if bytes[i] == b'@' {
                at_start = Some(i);
                at_end = i + 1;
                break;
            }
            if i >= window_start + 2 && is_pct_encoded_at(&bytes[i - 2..=i]) {
                at_start = Some(i - 2);
                at_end = i + 1;
                break;
            }
            if !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'-') {
                break;
            }
        }
        let Some(at_s) = at_start else {
            continue;
        };
        if at_s == 0 {
            continue;
        }
        let dom_part = haystack[at_end..ell_idx].to_ascii_lowercase();
        if dom_part.len() >= domain_lower.len() || !domain_lower.starts_with(&dom_part) {
            continue;
        }
        if let Some(match_start) = match_local_backwards(bytes, at_s, local_bytes)
            && has_valid_email_left_boundary(haystack, match_start, ell_idx, json_escape_mode)
        {
            spans.push((match_start, ell_idx));
        }
    }

    spans
}

/// Case B: matches a cut-off local-part prefix directly before `"…"` (cut fell inside or at the
/// end of the local part before `@`), enforcing [`has_valid_email_left_boundary`] and skipping
/// already-erased `"[erased]…"` tails. Strictly O(n).
fn find_truncated_local_tail_spans(
    haystack: &str,
    normalized_email: &str,
    min_prefix_len: usize,
    json_escape_mode: bool,
) -> Vec<(usize, usize)> {
    if !haystack.contains(ELLIPSIS) {
        return Vec::new();
    }
    let Some((local, _domain)) = normalized_email.split_once('@') else {
        return Vec::new();
    };
    if local.is_empty() {
        return Vec::new();
    }
    let bytes = haystack.as_bytes();
    let local_bytes = local.as_bytes();
    let effective_min = local_bytes.len().min(min_prefix_len.max(1));
    let mut spans = Vec::new();
    let mut pos = 0usize;

    while let Some(rel) = haystack[pos..].find(ELLIPSIS) {
        let ell_idx = pos + rel;
        pos = ell_idx + ELLIPSIS.len();
        if haystack[..ell_idx].ends_with(ERASED_MARKER) {
            continue;
        }
        for len in (effective_min..=local_bytes.len()).rev() {
            if let Some(match_start) = match_local_backwards(bytes, ell_idx, &local_bytes[..len])
                && has_valid_email_left_boundary(haystack, match_start, ell_idx, json_escape_mode)
            {
                spans.push((match_start, ell_idx));
                break;
            }
        }
    }

    spans
}

/// True when a literal backslash + `n`, `r`, `t`, `b`, `f` (or `\uXXXX`) stands directly before
/// `pos` (e.g., decoded plain text `Copy to:\nmargaret...`, doubled escapes `\\nmargaret...`,
/// or cut-off triple-nested JSON `\\\\nmargaret...` left unchanged during erasure).
fn is_backslash_escape_before(bytes: &[u8], pos: usize) -> bool {
    if pos >= 2
        && matches!(bytes[pos - 1], b'n' | b'r' | b't' | b'b' | b'f')
        && bytes[pos - 2] == b'\\'
    {
        return true;
    }
    if pos >= 6
        && bytes[pos - 6] == b'\\'
        && bytes[pos - 5] == b'u'
        && bytes[pos - 4..pos].iter().all(u8::is_ascii_hexdigit)
    {
        return true;
    }
    false
}

/// Returns `true` when `match_start` (not erased by `has_valid_email_left_boundary`) should be
/// counted in `may_still_hold_address`:
/// 1. Preceded directly by a non-empty run of local-part symbols (`- _ . + ' ` ! # $ % & * ^ { | } ~`)
///    that is NOT preceded by `[A-Za-z0-9]` (unless those preceding bytes are a backslash escape
///    such as `\n` / `\\n`), e.g. `-margaret...`, `|margaret...|`, `_margaret..._`, `#margaret...`,
///    `~margaret...`, `!margaret...`, `$margaret...`, `+margaret...`, `"...margaret..."`,
///    `*margaret...` (unclosed bullet), `it's 'margaret...` (unclosed quote).
/// 2. Preceded directly by an un-erased literal backslash + `n`/`r`/`t`/`b`/`f` or `\uXXXX`
///    (e.g. decoded plain text `Copy to:\nmargaret...`, doubled escape `\\nmargaret...`, or a
///    cut-off triple-nested JSON preview with `\\\\nmargaret...`).
///
/// Examples that return `false`: `o'margaret...`, `r&margaret...`, `nmargaret...`, `rmargaret...`,
/// `tmargaret...`, `bmargaret...`, `fmargaret...`, `r-margaret...`, `foo+margaret...`,
/// `foo%2Bmargaret...`.
fn is_ambiguous_symbol_prefixed(
    haystack: &str,
    match_start: usize,
    match_end: usize,
    json_escape_mode: bool,
) -> bool {
    if match_start == 0 {
        return false;
    }
    if has_valid_email_left_boundary(haystack, match_start, match_end, json_escape_mode) {
        return false;
    }
    let bytes = haystack.as_bytes();
    let mut sym_start = match_start;
    while sym_start > 0 && is_ambiguous_local_symbol_byte(bytes[sym_start - 1]) {
        sym_start -= 1;
    }
    if sym_start == match_start {
        // Immediately preceded by a non-symbol byte: leave untouched, and count in
        // `may_still_hold_address` ONLY when a literal backslash + `n`/`r`/`t`/`b`/`f` or `\uXXXX`
        // stands directly before the address (never bare `nmargaret`, `rmargaret`, etc.).
        return is_backslash_escape_before(bytes, match_start);
    }
    if sym_start == 0 {
        return true;
    }
    if !bytes[sym_start - 1].is_ascii_alphanumeric() {
        // Compound other-person address with an accented non-ASCII letter before the symbol
        // (e.g. `maría.margaret.thornbury@example.com`, `josé-margaret...`) is another person's
        // accented address, NOT an ambiguous punctuation prefix.
        return !prev_char_is_alphabetic(haystack, sym_start);
    }
    // In cut/unparseable JSON or decoded text, `\n-margaret...` (or `\\n-margaret...`) has `n`
    // right before `-`, which is an escape sequence rather than a compound word prefix.
    is_backslash_escape_before(bytes, sym_start)
        || (json_escape_mode && is_json_escape_left_boundary(bytes, sym_start))
}

/// Detects whether `haystack` contains a full or Case A (`<local>@<domain-prefix>…`) occurrence of
/// `normalized_email` preceded by an ambiguous non-alphanumeric symbol prefix (left unchanged
/// during erasure, counted in `may_still_hold_address`). Strictly O(n).
fn has_symbol_prefixed_email_mode(
    haystack: &str,
    normalized_email: &str,
    json_escape_mode: bool,
) -> bool {
    let Some((local, domain)) = normalized_email.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() {
        return false;
    }
    if !haystack.contains('@') && !haystack.contains("%40") {
        return false;
    }
    let bytes = haystack.as_bytes();
    let local_bytes = local.as_bytes();
    let domain_bytes = domain.as_bytes();
    let len = bytes.len();

    // 1. Check full occurrences with rejected left boundary that are symbol-prefixed.
    let mut i = 0usize;
    while i < len {
        let sep_len = if bytes[i] == b'@' {
            1usize
        } else if i + 3 <= len && is_pct_encoded_at(&bytes[i..i + 3]) {
            3usize
        } else {
            0usize
        };
        if sep_len == 0 {
            i += 1;
            continue;
        }
        let at_start = i;
        let dom_start = i + sep_len;
        let dom_end = dom_start + domain_bytes.len();
        if dom_end <= len
            && bytes[dom_start..dom_end].eq_ignore_ascii_case(domain_bytes)
            && has_valid_email_right_boundary(haystack, dom_end)
            && let Some(match_start) = match_local_backwards(bytes, at_start, local_bytes)
            && is_ambiguous_symbol_prefixed(haystack, match_start, dom_end, json_escape_mode)
        {
            return true;
        }
        i = dom_start;
    }

    // 2. Check Case A truncated `<local>@<domain-prefix>…` tails that are symbol-prefixed.
    if haystack.contains(ELLIPSIS) {
        let domain_lower = domain.to_ascii_lowercase();
        let mut pos = 0usize;
        while let Some(rel) = haystack[pos..].find(ELLIPSIS) {
            let ell_idx = pos + rel;
            pos = ell_idx + ELLIPSIS.len();
            let window_start = ell_idx.saturating_sub(domain_lower.len().saturating_add(4));
            let mut at_start = None;
            let mut at_end = 0usize;
            let mut j = ell_idx;
            while j > window_start {
                j -= 1;
                if bytes[j] == b'@' {
                    at_start = Some(j);
                    at_end = j + 1;
                    break;
                }
                if j >= window_start + 2 && is_pct_encoded_at(&bytes[j - 2..=j]) {
                    at_start = Some(j - 2);
                    at_end = j + 1;
                    break;
                }
                if !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'.' || bytes[j] == b'-') {
                    break;
                }
            }
            let Some(at_s) = at_start else {
                continue;
            };
            if at_s == 0 {
                continue;
            }
            let dom_part = haystack[at_end..ell_idx].to_ascii_lowercase();
            if dom_part.len() >= domain_lower.len() || !domain_lower.starts_with(&dom_part) {
                continue;
            }
            if let Some(match_start) = match_local_backwards(bytes, at_s, local_bytes)
                && is_ambiguous_symbol_prefixed(haystack, match_start, ell_idx, json_escape_mode)
            {
                return true;
            }
        }
    }

    false
}

fn apply_spans(haystack: &str, spans: &[(usize, usize)], replacement: &str) -> (String, bool) {
    if spans.is_empty() {
        return (haystack.to_owned(), false);
    }
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    for &(start, end) in spans {
        if start < cursor {
            continue;
        }
        out.push_str(&haystack[cursor..start]);
        out.push_str(replacement);
        cursor = end;
    }
    out.push_str(&haystack[cursor..]);
    (out, true)
}

fn replace_email_mode(
    haystack: &str,
    normalized_email: &str,
    replacement: &str,
    json_escape_mode: bool,
) -> (String, bool) {
    if normalized_email.is_empty() || haystack.is_empty() {
        return (haystack.to_owned(), false);
    }
    let full_spans = find_full_email_spans(haystack, normalized_email, json_escape_mode);
    let (after_full, changed_full) = apply_spans(haystack, &full_spans, replacement);
    let trunc_spans =
        find_truncated_domain_tail_spans(&after_full, normalized_email, json_escape_mode);
    let (after_trunc, changed_trunc) = apply_spans(&after_full, &trunc_spans, replacement);
    (after_trunc, changed_full || changed_trunc)
}

/// Outcome of JSON-aware text/JSON scrubbing for a single field or column.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ScrubOutcome {
    text: String,
    changed: bool,
    /// True when an ambiguous symbol-prefixed occurrence of the target email (e.g. `-margaret...`)
    /// remains untouched in this field and must be counted in `may_still_hold_address`.
    may_still_hold_address: bool,
    /// True when an uncorroborated Case B cut-off local-part prefix before `"…"` remains untouched
    /// in this field and must be counted in `may_still_hold_truncated_address`.
    may_still_hold_truncated: bool,
}

/// Unified JSON-aware scrubber handling:
/// - Parseable JSON objects/arrays (parsing with `serde_json`, replacing in decoded strings AND
///   decoded object keys, recursing into nested parseable JSON strings up to depth 8, and
///   re-serializing back to valid JSON — so `\n`, `\r`, `\t`, `\b`, `\f`, `\u0001` are real
///   decoded characters while literal `\\nmargaret` stays untouched).
/// - Cut/unparseable JSON text (enabling JSON escape left-boundary recognition for `\n`, `\r`,
///   `\t`, `\b`, `\f`, `\uXXXX` with unescaped or nested-doubled backslashes).
/// - Plain text (strict RFC left boundary + sentence-end right boundary + Case A/B `…`).
/// - Tracks both `may_still_hold_address` (symbol-prefixed unchanged rows) and
///   `may_still_hold_truncated` (uncorroborated Case B `…` rows).
fn scrub_text_or_json(
    input: &str,
    normalized_email: &str,
    replacement: &str,
    corroborated: bool,
    nested_depth: usize,
) -> ScrubOutcome {
    let trimmed = input.trim_start();
    if nested_depth < MAX_NESTED_JSON_DEPTH
        && (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(input)
    {
        let mut changed = false;
        let mut may_addr = false;
        let mut may_trunc = false;
        scrub_json_value(
            &mut parsed,
            0,
            nested_depth + 1,
            normalized_email,
            replacement,
            corroborated,
            &mut changed,
            &mut may_addr,
            &mut may_trunc,
        );
        let text = if changed {
            serde_json::to_string(&parsed).unwrap_or_else(|_| input.to_owned())
        } else {
            input.to_owned()
        };
        return ScrubOutcome {
            text,
            changed,
            may_still_hold_address: may_addr,
            may_still_hold_truncated: may_trunc,
        };
    }

    let json_escape_mode = looks_like_json_text(input);
    let (mut cur, mut changed) =
        replace_email_mode(input, normalized_email, replacement, json_escape_mode);
    if corroborated && cur.contains(ELLIPSIS) {
        let spans = find_truncated_local_tail_spans(&cur, normalized_email, 2, json_escape_mode);
        let (after_b, b_changed) = apply_spans(&cur, &spans, replacement);
        if b_changed {
            cur = after_b;
            changed = true;
        }
    }
    let may_addr = has_symbol_prefixed_email_mode(&cur, normalized_email, json_escape_mode);
    let may_trunc = !corroborated
        && !changed
        && !may_addr
        && !find_truncated_local_tail_spans(&cur, normalized_email, 3, json_escape_mode).is_empty();
    ScrubOutcome {
        text: cur,
        changed,
        may_still_hold_address: may_addr,
        may_still_hold_truncated: may_trunc,
    }
}

#[allow(clippy::too_many_arguments)]
fn scrub_json_value(
    val: &mut serde_json::Value,
    tree_depth: usize,
    nested_depth: usize,
    normalized_email: &str,
    replacement: &str,
    corroborated: bool,
    changed: &mut bool,
    may_addr: &mut bool,
    may_trunc: &mut bool,
) {
    if tree_depth > MAX_JSON_TREE_DEPTH {
        return;
    }
    match val {
        serde_json::Value::String(s) => {
            let outcome =
                scrub_text_or_json(s, normalized_email, replacement, corroborated, nested_depth);
            if outcome.changed {
                *s = outcome.text;
                *changed = true;
            }
            *may_addr |= outcome.may_still_hold_address;
            *may_trunc |= outcome.may_still_hold_truncated;
        }
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_json_value(
                    item,
                    tree_depth + 1,
                    nested_depth,
                    normalized_email,
                    replacement,
                    corroborated,
                    changed,
                    may_addr,
                    may_trunc,
                );
            }
        }
        serde_json::Value::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut v) in old {
                let key_outcome = scrub_text_or_json(
                    &k,
                    normalized_email,
                    replacement,
                    corroborated,
                    nested_depth,
                );
                let final_k = if key_outcome.changed {
                    *changed = true;
                    key_outcome.text
                } else {
                    k
                };
                *may_addr |= key_outcome.may_still_hold_address;
                *may_trunc |= key_outcome.may_still_hold_truncated;
                scrub_json_value(
                    &mut v,
                    tree_depth + 1,
                    nested_depth,
                    normalized_email,
                    replacement,
                    corroborated,
                    changed,
                    may_addr,
                    may_trunc,
                );
                map.insert(unused_name(map, final_k), v);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Returns `true` if `haystack` (plain text, parseable JSON, nested JSON, or cut JSON) contains
/// `normalized_email` (case-insensitive, RFC-boundary-aware, matching `@`/`%40`, `+`/`%2B`, JSON
/// escapes, AND Case A truncated `<local>@<domain-prefix>…` tails directly before `"…"`).
#[must_use]
pub fn contains_email_case_insensitive(haystack: &str, normalized_email: &str) -> bool {
    if haystack.is_empty() || normalized_email.is_empty() {
        return false;
    }
    let trimmed = haystack.trim_start();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(haystack)
    {
        return contains_email_in_json(&parsed, normalized_email);
    }
    let json_escape_mode = looks_like_json_text(haystack);
    !find_full_email_spans(haystack, normalized_email, json_escape_mode).is_empty()
        || !find_truncated_domain_tail_spans(haystack, normalized_email, json_escape_mode)
            .is_empty()
}

/// Returns `true` if any decoded string value, decoded object key, or nested JSON string inside
/// `value` contains `normalized_email` (boundary-aware, full or Case A).
#[must_use]
pub fn contains_email_in_json(value: &serde_json::Value, normalized_email: &str) -> bool {
    fn walk_str(s: &str, normalized: &str, nested_depth: usize) -> bool {
        if s.is_empty() {
            return false;
        }
        let trimmed = s.trim_start();
        if nested_depth < MAX_NESTED_JSON_DEPTH
            && (trimmed.starts_with('{') || trimmed.starts_with('['))
        {
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(s) {
                return walk(&parsed, normalized, 0, nested_depth + 1);
            }
            return !find_full_email_spans(s, normalized, true).is_empty()
                || !find_truncated_domain_tail_spans(s, normalized, true).is_empty();
        }
        !find_full_email_spans(s, normalized, false).is_empty()
            || !find_truncated_domain_tail_spans(s, normalized, false).is_empty()
    }

    fn walk(
        val: &serde_json::Value,
        normalized: &str,
        tree_depth: usize,
        nested_depth: usize,
    ) -> bool {
        if tree_depth > MAX_JSON_TREE_DEPTH {
            return false;
        }
        match val {
            serde_json::Value::String(s) => walk_str(s, normalized, nested_depth),
            serde_json::Value::Array(items) => items
                .iter()
                .any(|item| walk(item, normalized, tree_depth + 1, nested_depth)),
            serde_json::Value::Object(map) => map.iter().any(|(k, v)| {
                walk_str(k, normalized, nested_depth)
                    || walk(v, normalized, tree_depth + 1, nested_depth)
            }),
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
                false
            }
        }
    }

    if normalized_email.is_empty() {
        return false;
    }
    walk(value, normalized_email, 0, 0)
}

/// Replaces all case-insensitive RFC-boundary-matched occurrences of `normalized_email` (full
/// address with `@`/`%40`, `+`/`%2B`, JSON escapes in JSON/nested JSON/cut JSON, AND Case A
/// truncated `<local>@<domain-prefix>…` tails directly before `"…"`) in `haystack` with
/// `replacement`.
///
/// Strictly enforces RFC local-part left boundaries so erasing `margaret.thornbury@example.com`
/// NEVER modifies `o'margaret.thornbury@example.com`, `r&margaret.thornbury@example.com`,
/// `nmargaret.thornbury@example.com`, or symbol-prefixed `-margaret.thornbury@example.com`, while
/// still erasing real delimited forms (`'...'`, `` `...` ``, `**...**`, `{...}`, `a=1&...`,
/// `%20...`, `mailto%3A...`, JSON `\n`/`\r`/`\t`/`\b`/`\f`/`\uXXXX`, sentence-final `.`/`...`/`--`).
#[must_use]
pub fn replace_email_case_insensitive(
    haystack: &str,
    normalized_email: &str,
    replacement: &str,
) -> (String, bool) {
    if normalized_email.is_empty() || haystack.is_empty() {
        return (haystack.to_owned(), false);
    }
    let outcome = scrub_text_or_json(haystack, normalized_email, replacement, false, 0);
    (outcome.text, outcome.changed)
}

/// Case B helper: replaces cut-off local-part prefixes directly before `"…"` ONLY when
/// corroborated by a sibling full record for the same call/stage proving the full target address.
#[must_use]
pub fn replace_truncated_local_tail(
    haystack: &str,
    normalized_email: &str,
    replacement: &str,
    min_prefix_len: usize,
) -> (String, bool) {
    if haystack.is_empty() || normalized_email.is_empty() || !haystack.contains(ELLIPSIS) {
        return (haystack.to_owned(), false);
    }
    let json_escape_mode = looks_like_json_text(haystack);
    let spans = find_truncated_local_tail_spans(
        haystack,
        normalized_email,
        min_prefix_len,
        json_escape_mode,
    );
    apply_spans(haystack, &spans, replacement)
}

/// Case B advisory detector: returns `true` when `haystack` may still hold an uncorroborated
/// cut-off local-part prefix of `normalized_email` directly before `"…"`.
#[must_use]
pub fn has_truncated_local_tail(
    haystack: &str,
    normalized_email: &str,
    min_prefix_len: usize,
) -> bool {
    if haystack.is_empty() || normalized_email.is_empty() || !haystack.contains(ELLIPSIS) {
        return false;
    }
    let json_escape_mode = looks_like_json_text(haystack);
    !find_truncated_local_tail_spans(haystack, normalized_email, min_prefix_len, json_escape_mode)
        .is_empty()
}

/// Advisory detector for symbol-prefixed unchanged addresses (e.g. `-margaret...`,
/// `|margaret...|`, `"...margaret..."`, `*margaret...`, `it's 'margaret...`) that are left
/// untouched to avoid erasing another person's address, while never flagging compound
/// alphanumeric-prefixed addresses such as `o'margaret...`, `r&margaret...`, or `nmargaret...`.
#[must_use]
pub fn has_symbol_prefixed_email_address(haystack: &str, normalized_email: &str) -> bool {
    if haystack.is_empty() || normalized_email.is_empty() {
        return false;
    }
    scrub_text_or_json(haystack, normalized_email, ERASED_MARKER, false, 0).may_still_hold_address
}

/// Masks email addresses in decoded string leaves and decoded object keys inside
/// `canonical_diff`, `masked_fields`, `provenance`, and `taint_state` of a serialized `HeldAction`
/// JSON payload (including nested parseable JSON strings) while preserving structural identifiers
/// (`stage_id`, `agent_id`, `expires_at`, `body_sha256`) so `HeldAction` continues to deserialize
/// cleanly for status lookups.
#[must_use]
pub(crate) fn mask_held_action_json(request_json: &str) -> String {
    let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(request_json) else {
        return mask_emails_in_str(request_json);
    };
    if let Some(obj) = parsed.as_object_mut() {
        for field in [
            "canonical_diff",
            "masked_fields",
            "provenance",
            "taint_state",
        ] {
            if let Some(v) = obj.get_mut(field) {
                mask_emails_in_json_value(v);
            }
        }
        if let Ok(serialized) = serde_json::to_string(&parsed) {
            return serialized;
        }
    }
    mask_emails_in_str(request_json)
}

/// Scrubs occurrences of `normalized_email` (full + Case A, plus Case B if `corroborated`) inside
/// `canonical_diff`, `masked_fields`, `provenance`, and `taint_state` of a serialized `HeldAction`
/// JSON payload while keeping valid `HeldAction` JSON shape intact.
fn scrub_held_action_json(
    request_json: &str,
    normalized_email: &str,
    corroborated: bool,
) -> ScrubOutcome {
    if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(request_json)
        && let Some(obj) = parsed.as_object_mut()
    {
        let mut changed = false;
        let mut may_addr = false;
        let mut may_trunc = false;
        for field in [
            "canonical_diff",
            "masked_fields",
            "provenance",
            "taint_state",
        ] {
            if let Some(v) = obj.get_mut(field) {
                scrub_json_value(
                    v,
                    0,
                    1,
                    normalized_email,
                    ERASED_MARKER,
                    corroborated,
                    &mut changed,
                    &mut may_addr,
                    &mut may_trunc,
                );
            }
        }
        let text = if changed {
            serde_json::to_string(&parsed).unwrap_or_else(|_| request_json.to_owned())
        } else {
            request_json.to_owned()
        };
        return ScrubOutcome {
            text,
            changed,
            may_still_hold_address: may_addr,
            may_still_hold_truncated: may_trunc,
        };
    }

    scrub_text_or_json(
        request_json,
        normalized_email,
        ERASED_MARKER,
        corroborated,
        0,
    )
}

// =============================================================================
// Erasure options, reports, log entries, hash-chain verification & OOB ledger
// =============================================================================

/// Options controlling [`SqliteStore::erase_recipient`].
#[derive(Clone, Debug)]
pub struct ErasureOptions {
    /// When `true`, compute exact per-table counts without mutating any table or appending
    /// `erasure_log`.
    pub dry_run: bool,
    /// Authenticated actor identifier recorded in `erasure_log.actor` (e.g. `"owner:cli"`).
    pub actor: String,
    /// Number of live in-flight approvals cancelled by the gateway alongside this erasure.
    pub approvals_cancelled: u64,
}

impl Default for ErasureOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            actor: "owner".to_owned(),
            approvals_cancelled: 0,
        }
    }
}

/// Structured result of a recipient erasure or dry-run preview (NEVER contains raw email).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureReport {
    pub dry_run: bool,
    pub subject_hmac: String,
    pub events_scrubbed: u64,
    pub staged_actions_scrubbed: u64,
    pub held_actions_scrubbed: u64,
    /// Historical `held_actions` rows matching the recipient that could not be edited because
    /// migration `0007`'s `trg_held_actions_use_once` or `trg_held_actions_answer_once` trigger
    /// protects already-used passes / already-answered `decided_by` fields.
    pub held_actions_immutable: u64,
    pub spend_ledger_scrubbed: u64,
    pub approvals_cancelled: u64,
    pub grants_revoked: u64,
    pub taint_scrubbed: u64,
    /// Count of receipts scrubbed via the isolated future receipts hook (always `0` on this branch).
    pub receipts_scrubbed: u64,
    /// Number of rows left UNCHANGED that contain the target address preceded by an ambiguous
    /// non-alphanumeric symbol (e.g. `-margaret...`, `|margaret...|`, `*margaret...`, unclosed
    /// `'margaret...`): may still hold this address.
    pub may_still_hold_address: u64,
    /// Number of rows left UNCHANGED that may still hold an uncorroborated cut-off local-part
    /// prefix directly before `"…"` (Case B with no sibling full record proving the address).
    pub may_still_hold_truncated_address: u64,
    pub total_scrubbed: u64,
    pub erasure_log_seq: Option<i64>,
    pub erasure_log_hash: Option<String>,
    pub created_at: DateTime<Utc>,
    /// Affected `held_actions.stage_id`s so the gateway can push status updates to the cloud relay.
    #[serde(skip)]
    pub affected_held_stage_ids: Vec<Uuid>,
}

/// Persisted append-only, hash-chained row from `erasure_log`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureLogEntry {
    pub id: i64,
    pub seq: i64,
    pub prev_hash: String,
    pub row_hash: String,
    pub subject_hmac: String,
    pub events_scrubbed: i64,
    pub staged_actions_scrubbed: i64,
    pub held_actions_scrubbed: i64,
    pub spend_ledger_scrubbed: i64,
    pub approvals_cancelled: i64,
    pub grants_revoked: i64,
    pub taint_scrubbed: i64,
    pub receipts_scrubbed: i64,
    pub actor: String,
    pub created_at: DateTime<Utc>,
}

/// Result of [`SqliteStore::verify_erasure_log`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureChainVerification {
    pub valid: bool,
    pub entries_verified: u64,
    pub head_hash: Option<String>,
    pub error: Option<String>,
}

/// Computes the canonical SHA-256 chain hash for an `erasure_log` row.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn compute_erasure_row_hash(
    seq: i64,
    prev_hash: &str,
    subject_hmac: &str,
    events_scrubbed: i64,
    staged_actions_scrubbed: i64,
    held_actions_scrubbed: i64,
    spend_ledger_scrubbed: i64,
    approvals_cancelled: i64,
    grants_revoked: i64,
    taint_scrubbed: i64,
    receipts_scrubbed: i64,
    actor: &str,
    created_at_rfc3339: &str,
) -> String {
    let canonical = serde_json::to_string(&(
        DOMAIN_ERASURE_LOG_ROW,
        seq,
        prev_hash,
        subject_hmac,
        events_scrubbed,
        staged_actions_scrubbed,
        held_actions_scrubbed,
        spend_ledger_scrubbed,
        approvals_cancelled,
        grants_revoked,
        taint_scrubbed,
        receipts_scrubbed,
        actor,
        created_at_rfc3339,
    ))
    .expect("canonical tuple serialization cannot fail");
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

/// Returns the default path for the out-of-band keyed-HMAC erasure ledger kept beside `db_path`.
#[must_use]
pub fn erasure_ledger_path(db_path: &Path) -> PathBuf {
    let dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join(ERASURE_LEDGER_FILENAME)
}

/// Pre-validated handle to the `0600` non-symlink out-of-band erasure ledger
/// (`erased-recipients.log`).
///
/// Open via [`open_erasure_ledger_for_append`] **BEFORE** starting the SQLite erasure transaction
/// so any symlink, permissive mode (`mode & 0o077 != 0`), TOCTOU swap, or unwritable path fails
/// closed BEFORE mutating SQLite (preventing DB-vs-ledger split-brain).
#[derive(Debug)]
pub struct ErasureLedgerHandle {
    path: PathBuf,
    file: fs::File,
}

impl ErasureLedgerHandle {
    /// Returns the resolved ledger path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends `<subject_hmac> <rfc3339>\n` and fsyncs the pre-validated ledger handle.
    pub fn append_entry(
        &mut self,
        subject_hmac: &str,
        created_at: DateTime<Utc>,
    ) -> Result<PathBuf, StoreError> {
        decode_hex32(subject_hmac).map_err(|_| {
            StoreError::InvalidInput("subject_hmac must be 64 lowercase hex characters".to_owned())
        })?;
        let line = format!("{} {}\n", subject_hmac, format_rfc3339_nanos(created_at));
        self.file.write_all(line.as_bytes())?;
        self.file.sync_all()?;
        Ok(self.path.clone())
    }
}

/// Validates and opens `<dirname(db_path)>/erased-recipients.log` for append with strict `0600`,
/// non-symlink, and `(dev, ino)` TOCTOU verification.
///
/// Uses atomic `create_new(true)` (`O_CREAT | O_EXCL`) when creating the ledger so a symlink at
/// the target path can never be followed or clobbered.
pub fn open_erasure_ledger_for_append(db_path: &Path) -> Result<ErasureLedgerHandle, StoreError> {
    let ledger_path = erasure_ledger_path(db_path);
    if let Some(parent) = ledger_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    for _attempt in 0..2 {
        match fs::symlink_metadata(&ledger_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut opts = OpenOptions::new();
                opts.create_new(true).append(true);
                #[cfg(unix)]
                opts.mode(0o600);
                match opts.open(&ledger_path) {
                    Ok(file) => {
                        #[cfg(unix)]
                        file.set_permissions(fs::Permissions::from_mode(0o600))?;
                        return Ok(ErasureLedgerHandle {
                            path: ledger_path,
                            file,
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        continue;
                    }
                    Err(e) => return Err(StoreError::Io(e)),
                }
            }
            Err(e) => return Err(StoreError::Io(e)),
            Ok(lstat) => {
                if lstat.file_type().is_symlink() || !lstat.file_type().is_file() {
                    return Err(StoreError::InvalidInput(format!(
                        "refusing to append erasure ledger over symlink or non-file {}",
                        ledger_path.display()
                    )));
                }
                #[cfg(unix)]
                {
                    let mode = lstat.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        return Err(StoreError::InvalidInput(format!(
                            "refusing to write erasure ledger {} with permissive mode {:04o}; expected 0600",
                            ledger_path.display(),
                            mode
                        )));
                    }
                }
                let file = OpenOptions::new().append(true).open(&ledger_path)?;
                let fstat = file.metadata()?;
                if !fstat.file_type().is_file() {
                    return Err(StoreError::InvalidInput(format!(
                        "refusing to append erasure ledger {}: opened handle is not a regular file",
                        ledger_path.display()
                    )));
                }
                #[cfg(unix)]
                {
                    if lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
                        return Err(StoreError::InvalidInput(format!(
                            "refusing to write erasure ledger {}: concurrent TOCTOU swap detected",
                            ledger_path.display()
                        )));
                    }
                    let mode = fstat.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        return Err(StoreError::InvalidInput(format!(
                            "refusing to write erasure ledger {} with permissive mode {:04o}; expected 0600",
                            ledger_path.display(),
                            mode
                        )));
                    }
                }
                return Ok(ErasureLedgerHandle {
                    path: ledger_path,
                    file,
                });
            }
        }
    }

    Err(StoreError::InvalidInput(format!(
        "could not open erasure ledger {} without concurrent race",
        ledger_path.display()
    )))
}

/// Convenience helper that validates, opens, and appends a single keyed-HMAC erasure record
/// (`<subject_hmac> <rfc3339>\n`) to the `0600` out-of-band ledger beside `db_path` (NEVER writes
/// raw email addresses).
pub fn record_erased_recipient_ledger(
    db_path: &Path,
    subject_hmac: &str,
    created_at: DateTime<Utc>,
) -> Result<PathBuf, StoreError> {
    let mut handle = open_erasure_ledger_for_append(db_path)?;
    handle.append_entry(subject_hmac, created_at)
}

/// Reads all `(subject_hmac, timestamp)` records from the out-of-band `0600` erasure ledger beside
/// `db_path`, if it exists.
pub fn read_erased_recipient_ledger(db_path: &Path) -> Result<Vec<(String, String)>, StoreError> {
    let ledger_path = erasure_ledger_path(db_path);
    let lstat = match fs::symlink_metadata(&ledger_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(StoreError::Io(e)),
    };
    if lstat.file_type().is_symlink() || !lstat.file_type().is_file() {
        return Err(StoreError::InvalidInput(format!(
            "refusing to read erasure ledger {}: must be a regular non-symlink file",
            ledger_path.display()
        )));
    }
    let mut file = fs::File::open(&ledger_path)?;
    #[cfg(unix)]
    {
        let fstat = file.metadata()?;
        if lstat.dev() != fstat.dev() || lstat.ino() != fstat.ino() {
            return Err(StoreError::InvalidInput(format!(
                "refusing to read erasure ledger {}: concurrent TOCTOU swap detected",
                ledger_path.display()
            )));
        }
        let mode = fstat.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(StoreError::InvalidInput(format!(
                "refusing to read erasure ledger {} with permissive mode {:04o}; expected 0600",
                ledger_path.display(),
                mode
            )));
        }
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;

    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hmac_hex = parts.next().unwrap_or("");
        let ts = parts.next().unwrap_or("");
        decode_hex32(hmac_hex).map_err(|_| {
            StoreError::CorruptData(format!(
                "invalid subject_hmac entry in erasure ledger {}",
                ledger_path.display()
            ))
        })?;
        out.push((hmac_hex.to_owned(), ts.to_owned()));
    }
    Ok(out)
}

fn replace_masked_email_bounded(
    haystack: &str,
    masked_email: &str,
    replacement: &str,
) -> (String, bool) {
    let n_bytes = masked_email.as_bytes();
    let h_bytes = haystack.as_bytes();
    if n_bytes.is_empty() || h_bytes.len() < n_bytes.len() {
        return (haystack.to_owned(), false);
    }

    let json_escape_mode = looks_like_json_text(haystack);
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    let mut changed = false;

    while i + n_bytes.len() <= h_bytes.len() {
        if haystack.is_char_boundary(i)
            && haystack.is_char_boundary(i + n_bytes.len())
            && h_bytes[i..i + n_bytes.len()].eq_ignore_ascii_case(n_bytes)
        {
            let after_idx = i + n_bytes.len();
            let before_ok = has_valid_email_left_boundary(haystack, i, after_idx, json_escape_mode)
                && (i == 0 || h_bytes[i - 1] != b'*');
            let after_ok = has_valid_email_right_boundary(haystack, after_idx);
            if before_ok && after_ok {
                out.push_str(&haystack[cursor..i]);
                out.push_str(replacement);
                cursor = after_idx;
                i = after_idx;
                changed = true;
                continue;
            }
        }
        i += 1;
    }

    if !changed {
        return (haystack.to_owned(), false);
    }
    out.push_str(&haystack[cursor..]);
    (out, true)
}

/// Also scrubs a masked-then-truncated `<masked_local>@<domain-prefix>…` tail (e.g. `m***@exam…`
/// or `m***@…`) when keyed HMAC confirms the row belongs to the erased recipient.
fn replace_masked_truncated_tail(
    haystack: &str,
    masked_email: &str,
    replacement: &str,
) -> (String, bool) {
    if !haystack.contains(ELLIPSIS) {
        return (haystack.to_owned(), false);
    }
    let Some((masked_local, domain)) = masked_email.split_once('@') else {
        return (haystack.to_owned(), false);
    };
    let json_escape_mode = looks_like_json_text(haystack);
    let domain_lower = domain.to_ascii_lowercase();
    let bytes = haystack.as_bytes();
    let local_bytes = masked_local.as_bytes();
    let mut spans = Vec::new();
    let mut pos = 0usize;

    while let Some(rel) = haystack[pos..].find(ELLIPSIS) {
        let ell_idx = pos + rel;
        pos = ell_idx + ELLIPSIS.len();
        let window_start = ell_idx.saturating_sub(domain_lower.len().saturating_add(4));
        let mut at_start = None;
        let mut i = ell_idx;
        while i > window_start {
            i -= 1;
            if bytes[i] == b'@' {
                at_start = Some(i);
                break;
            }
            if !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'-') {
                break;
            }
        }
        let Some(at_s) = at_start else {
            continue;
        };
        let dom_part = haystack[at_s + 1..ell_idx].to_ascii_lowercase();
        if dom_part.len() >= domain_lower.len() || !domain_lower.starts_with(&dom_part) {
            continue;
        }
        if at_s >= local_bytes.len()
            && bytes[at_s - local_bytes.len()..at_s].eq_ignore_ascii_case(local_bytes)
        {
            let start = at_s - local_bytes.len();
            if (start == 0 || bytes[start - 1] != b'*')
                && has_valid_email_left_boundary(haystack, start, ell_idx, json_escape_mode)
            {
                spans.push((start, ell_idx));
            }
        }
    }

    apply_spans(haystack, &spans, replacement)
}

fn event_metadata_has_subject_hmac(metadata_raw: &str, subject_hmac: &str) -> bool {
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(metadata_raw) else {
        return false;
    };
    let Some(obj) = parsed.as_object() else {
        return false;
    };
    obj.get("target_hmacs")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(subject_hmac)))
        || obj.get("target_hmac").and_then(serde_json::Value::as_str) == Some(subject_hmac)
        || obj
            .get("primary_target_hmac")
            .and_then(serde_json::Value::as_str)
            == Some(subject_hmac)
}

struct EventScrubResult {
    new_target: Option<String>,
    new_metadata: String,
    changed: bool,
    may_still_hold_address: bool,
    may_still_hold_truncated: bool,
}

/// Scrubs a single `events` row (`target` + `metadata_json`) with full JSON-escape awareness,
/// keyed-HMAC matching, Case A/B `…` handling, and symbol-prefix advisory reporting.
fn scrub_event_row(
    target: Option<&str>,
    metadata_raw: &str,
    normalized_email: &str,
    masked_email: &str,
    subject_hmac: &str,
    corroborated: bool,
) -> EventScrubResult {
    let mut changed = false;

    // 1. Check metadata_json for matching `target_hmacs` / `target_hmac` / `primary_target_hmac`.
    let mut hmac_matched = false;
    let mut primary_hmac_matched = false;
    let mut other_primary_hmac_present = false;
    let mut new_metadata = metadata_raw.to_owned();
    if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(metadata_raw)
        && let Some(obj) = parsed.as_object_mut()
    {
        if let Some(arr) = obj
            .get_mut("target_hmacs")
            .and_then(serde_json::Value::as_array_mut)
        {
            let before = arr.len();
            arr.retain(|v| v.as_str() != Some(subject_hmac));
            if arr.len() != before {
                hmac_matched = true;
                changed = true;
            }
        }
        if obj.get("target_hmac").and_then(serde_json::Value::as_str) == Some(subject_hmac) {
            obj.remove("target_hmac");
            hmac_matched = true;
            changed = true;
        }
        if let Some(primary) = obj
            .get("primary_target_hmac")
            .and_then(serde_json::Value::as_str)
        {
            if primary == subject_hmac {
                obj.remove("primary_target_hmac");
                hmac_matched = true;
                primary_hmac_matched = true;
                changed = true;
            } else {
                other_primary_hmac_present = true;
            }
        }
        if changed && let Ok(serialized) = serde_json::to_string(&parsed) {
            new_metadata = serialized;
        }
    }

    let row_corroborated = corroborated || hmac_matched;

    let meta_outcome = scrub_text_or_json(
        &new_metadata,
        normalized_email,
        ERASED_MARKER,
        row_corroborated,
        0,
    );
    if meta_outcome.changed {
        new_metadata = meta_outcome.text;
        changed = true;
    }

    // 2. Scrub `target`: replace raw/Case-A/JSON-escaped/corroborated-Case-B occurrences, AND when
    //    matched via keyed HMAC, replace boundary-aware occurrences of `masked_email` (and masked
    //    truncated tails) without overwriting a distinct remaining `primary_target_hmac` holder.
    let mut target_may_addr = false;
    let mut target_may_trunc = false;
    let new_target = match target {
        Some(t) => {
            let mut outcome =
                scrub_text_or_json(t, normalized_email, ERASED_MARKER, row_corroborated, 0);
            let mut cur = outcome.text;
            if outcome.changed {
                changed = true;
            }
            let allow_masked_scrub =
                primary_hmac_matched || (hmac_matched && !other_primary_hmac_present);
            if allow_masked_scrub {
                let (after_masked, t_masked_changed) =
                    replace_masked_email_bounded(&cur, masked_email, ERASED_MARKER);
                if t_masked_changed {
                    cur = after_masked;
                    changed = true;
                }
                let (after_masked_trunc, t_mt_changed) =
                    replace_masked_truncated_tail(&cur, masked_email, ERASED_MARKER);
                if t_mt_changed {
                    cur = after_masked_trunc;
                    changed = true;
                }
                // Re-check advisory flags after masked scrub.
                if t_masked_changed || t_mt_changed {
                    outcome.may_still_hold_address =
                        has_symbol_prefixed_email_address(&cur, normalized_email);
                    outcome.may_still_hold_truncated = false;
                }
            }
            target_may_addr = outcome.may_still_hold_address;
            target_may_trunc = outcome.may_still_hold_truncated;
            Some(cur)
        }
        None => None,
    };

    let may_addr = meta_outcome.may_still_hold_address || target_may_addr;
    let may_trunc = !row_corroborated
        && !changed
        && !may_addr
        && (meta_outcome.may_still_hold_truncated || target_may_trunc);

    EventScrubResult {
        new_target,
        new_metadata,
        changed,
        may_still_hold_address: may_addr,
        may_still_hold_truncated: may_trunc,
    }
}

/// Receipts whose saved details an erasure deletes.
#[derive(Debug, Default)]
struct MatchedReceipts {
    seqs: Vec<u64>,
    may_still_hold_address: u64,
    may_still_hold_truncated: u64,
}

/// Finds the receipts about the recipient's calls and held actions, and the ones whose saved text,
/// such as a signed answer, has the address in it.
async fn find_receipts_for_recipient(
    conn: &mut sqlx::pool::PoolConnection<sqlx::Sqlite>,
    normalized: &str,
    call_ids: &HashSet<String>,
    stage_ids: &HashSet<String>,
) -> Result<MatchedReceipts, StoreError> {
    let rows = sqlx::query(
        "SELECT d.seq, r.call_id, d.content FROM receipt_details d \
         JOIN receipts r ON r.seq = d.seq ORDER BY d.seq",
    )
    .fetch_all(&mut **conn)
    .await?;
    let mut found = MatchedReceipts::default();
    for row in &rows {
        let seq: i64 = row.try_get("seq")?;
        let call_id: Option<String> = row.try_get("call_id")?;
        let content: Option<String> = row.try_get("content")?;
        let saved = content
            .as_deref()
            .map(|text| scrub_text_or_json(text, normalized, ERASED_MARKER, false, 0));
        // An answer to a held action names the action, not a call.
        let about_stage = content
            .as_deref()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .and_then(|answer| Some(answer.get("stage_id")?.as_str()?.to_owned()))
            .is_some_and(|id| stage_ids.contains(&id));
        if about_stage
            || call_id.is_some_and(|id| call_ids.contains(&id))
            || saved.as_ref().is_some_and(|saved| saved.changed)
        {
            found.seqs.push(seq.cast_unsigned());
        } else if saved
            .as_ref()
            .is_some_and(|saved| saved.may_still_hold_address)
        {
            found.may_still_hold_address += 1;
        } else if saved.is_some_and(|saved| saved.may_still_hold_truncated) {
            found.may_still_hold_truncated += 1;
        }
    }
    Ok(found)
}

/// Collects `(corroborated_call_ids, corroborated_stage_ids)` where a sibling full record (or
/// keyed HMAC tag) proves the full target email address for Case B truncated-tail corroboration.
async fn collect_corroborated_ids(
    conn: &mut sqlx::pool::PoolConnection<sqlx::Sqlite>,
    normalized: &str,
    subject_hmac: &str,
) -> Result<(HashSet<String>, HashSet<String>), StoreError> {
    let mut call_ids = HashSet::new();
    let mut stage_ids = HashSet::new();

    // 1. Staged actions (`stage_id`, `call_id`) with full / Case A match (JSON-aware).
    let staged_rows = sqlx::query(
        "SELECT stage_id, call_id, canonical_call_json, state_precondition_json \
         FROM staged_actions",
    )
    .fetch_all(&mut **conn)
    .await?;
    let mut stage_to_call: Vec<(String, String)> = Vec::with_capacity(staged_rows.len());
    for row in &staged_rows {
        let stage_id: String = row.try_get("stage_id")?;
        let call_id: String = row.try_get("call_id")?;
        let call_json: String = row.try_get("canonical_call_json")?;
        let precond: Option<String> = row.try_get("state_precondition_json")?;
        stage_to_call.push((stage_id.clone(), call_id.clone()));
        if call_json != ERASED_STAGED_CALL_JSON
            && (contains_email_case_insensitive(&call_json, normalized)
                || precond
                    .as_deref()
                    .is_some_and(|p| contains_email_case_insensitive(p, normalized)))
        {
            stage_ids.insert(stage_id);
            call_ids.insert(call_id);
        }
    }

    // 2. Held actions (`stage_id`) with full / Case A match in `request_json` or `decided_by`.
    let held_rows = sqlx::query("SELECT stage_id, request_json, decided_by FROM held_actions")
        .fetch_all(&mut **conn)
        .await?;
    for row in &held_rows {
        let stage_id: String = row.try_get("stage_id")?;
        let req_json: String = row.try_get("request_json")?;
        let decided_by: Option<String> = row.try_get("decided_by")?;
        if contains_email_case_insensitive(&req_json, normalized)
            || decided_by
                .as_deref()
                .is_some_and(|d| contains_email_case_insensitive(d, normalized))
        {
            stage_ids.insert(stage_id);
        }
    }

    // 3. Events (`call_id`) with full / Case A match OR keyed `subject_hmac`.
    let event_rows = sqlx::query(
        "SELECT call_id, target, metadata_json FROM events \
         WHERE target IS NOT NULL OR metadata_json != '{}'",
    )
    .fetch_all(&mut **conn)
    .await?;
    for row in &event_rows {
        let call_id: String = row.try_get("call_id")?;
        let target: Option<String> = row.try_get("target")?;
        let meta: String = row.try_get("metadata_json")?;
        if target
            .as_deref()
            .is_some_and(|t| contains_email_case_insensitive(t, normalized))
            || contains_email_case_insensitive(&meta, normalized)
            || event_metadata_has_subject_hmac(&meta, subject_hmac)
        {
            call_ids.insert(call_id);
        }
    }

    // 4. Spend ledger (`call_id`) with full / Case A match in `payee`.
    let spend_rows = sqlx::query("SELECT call_id, payee FROM spend_ledger WHERE payee != ?1")
        .bind(ERASED_MARKER)
        .fetch_all(&mut **conn)
        .await?;
    for row in &spend_rows {
        let call_id: String = row.try_get("call_id")?;
        let payee: String = row.try_get("payee")?;
        if payee.eq_ignore_ascii_case(normalized)
            || contains_email_case_insensitive(&payee, normalized)
        {
            call_ids.insert(call_id);
        }
    }

    // Propagate bidirectional links between `stage_id` and `call_id`.
    for (stage_id, call_id) in &stage_to_call {
        if stage_ids.contains(stage_id) {
            call_ids.insert(call_id.clone());
        } else if call_ids.contains(call_id) {
            stage_ids.insert(stage_id.clone());
        }
    }

    Ok((call_ids, stage_ids))
}

impl SqliteStore {
    /// Performs atomic, fail-closed per-recipient data erasure (or a read-only `--dry-run` preview).
    ///
    /// - Mutates ONLY mutable tables (`events`, `staged_actions`, `held_actions` where
    ///   `used_at IS NULL`, `spend_ledger`, `approval_grants`, `taint_ledger`, `artifact_taint`)
    ///   and deletes the saved details of receipts about them.
    /// - NEVER edits or deletes strictly append-only `audit_log` or `call_outcomes`, and NEVER
    ///   alters migration `0007` triggers protecting already-used `held_actions`.
    /// - Replaces `spend_ledger.payee` with `"[erased]"` while keeping `amount_decimal` and
    ///   `currency` intact.
    /// - Expires matching `staged_actions` and replaces `canonical_call_json` with
    ///   `{"erased":true}` so they can never be released or used.
    /// - Cancels matching pending `held_actions` (`approved = 0, decided_by = 'system:erasure'`)
    ///   and scrubs `request_json` while keeping valid `HeldAction` JSON structure.
    /// - Appends an entry with keyed `subject_hmac` and per-table counts to the append-only,
    ///   hash-chained `erasure_log` inside the SAME `BEGIN IMMEDIATE` transaction (with
    ///   `PRAGMA secure_delete = ON` + post-commit `PRAGMA wal_checkpoint(TRUNCATE)`).
    pub async fn erase_recipient(
        &self,
        recipient: &str,
        hmac_key: &AuditHmacKey,
        opts: ErasureOptions,
    ) -> Result<ErasureReport, StoreError> {
        let normalized = normalize_recipient_email(recipient)?;
        require_non_empty("actor", &opts.actor)?;
        let actor = mask_emails_in_str(opts.actor.trim());
        let masked_email = mask_email_address(&normalized);
        let subject_hmac = hmac_key.hmac_recipient(&normalized);
        let now = Utc::now();
        let now_rfc3339 = format_rfc3339_nanos(now);

        if opts.dry_run {
            let mut conn = self.pool.acquire().await?;
            let counts =
                scan_erasure_counts(&mut conn, &normalized, &masked_email, &subject_hmac).await?;
            let total = counts
                .events
                .saturating_add(counts.staged)
                .saturating_add(counts.held)
                .saturating_add(counts.spend)
                .saturating_add(opts.approvals_cancelled)
                .saturating_add(counts.grants)
                .saturating_add(counts.taint)
                .saturating_add(counts.receipts);
            return Ok(ErasureReport {
                dry_run: true,
                subject_hmac,
                events_scrubbed: counts.events,
                staged_actions_scrubbed: counts.staged,
                held_actions_scrubbed: counts.held,
                held_actions_immutable: counts.held_immutable,
                spend_ledger_scrubbed: counts.spend,
                approvals_cancelled: opts.approvals_cancelled,
                grants_revoked: counts.grants,
                taint_scrubbed: counts.taint,
                receipts_scrubbed: counts.receipts,
                may_still_hold_address: counts.may_still_hold_address,
                may_still_hold_truncated_address: counts.may_still_hold_truncated,
                total_scrubbed: total,
                erasure_log_seq: None,
                erasure_log_hash: None,
                created_at: now,
                affected_held_stage_ids: Vec::new(),
            });
        }

        // Acquire a single dedicated connection so `PRAGMA secure_delete = ON`,
        // `BEGIN IMMEDIATE ... COMMIT`, `PRAGMA wal_checkpoint(TRUNCATE)`, and restoring
        // `PRAGMA secure_delete` all execute deterministically on the exact same connection.
        let mut conn = self.pool.acquire().await?;
        let prior_secure_delete: i64 = sqlx::query_scalar("PRAGMA secure_delete")
            .fetch_one(&mut *conn)
            .await?;
        sqlx::query("PRAGMA secure_delete = ON")
            .execute(&mut *conn)
            .await?;

        let tx_result: Result<_, StoreError> = async {
            sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;

            let inner = execute_erasure_in_tx(
                &mut conn,
                &normalized,
                &masked_email,
                &subject_hmac,
                &actor,
                opts.approvals_cancelled,
                now,
                &now_rfc3339,
            )
            .await;
            let inner = match inner {
                Ok((report, seqs)) => self
                    .record_erased_receipts(&mut conn, &seqs)
                    .await
                    .map(|receipt| (report, receipt)),
                Err(err) => Err(err),
            };

            match inner {
                Ok(done) => {
                    sqlx::query("COMMIT").execute(&mut *conn).await?;
                    Ok(done)
                }
                Err(err) => {
                    let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    Err(err)
                }
            }
        }
        .await;

        if tx_result.is_ok() {
            let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
                .execute(&mut *conn)
                .await;
        }

        let restore_pragma = match prior_secure_delete {
            0 => "PRAGMA secure_delete = OFF",
            2 => "PRAGMA secure_delete = FAST",
            _ => "PRAGMA secure_delete = ON",
        };
        let _ = sqlx::query(restore_pragma).execute(&mut *conn).await;

        let (report, receipt) = tx_result?;
        for stage_id in &report.affected_held_stage_ids {
            self.answers.erase(*stage_id);
        }
        self.receipt_written(receipt, false);
        Ok(report)
    }

    /// Replays keyed `subject_hmac` entries (from an out-of-band `erased-recipients.log` after a
    /// backup restore) to re-scrub any post-upgrade `events` rows whose `metadata_json` still
    /// carries those HMACs.
    ///
    /// Deduplicates `subject_hmacs` (preserving order) and applies cumulative in-memory updates
    /// per event row before flushing once to SQLite so multi-recipient events never resurrect an
    /// already-scrubbed HMAC and duplicate ledger entries never double-count or append duplicate
    /// `erasure_log` rows. Returns the total number of `(event_row, subject_hmac)` scrubs applied.
    pub async fn replay_erasure_ledger_hmacs(
        &self,
        subject_hmacs: &[String],
        actor: &str,
    ) -> Result<u64, StoreError> {
        require_non_empty("actor", actor)?;
        if subject_hmacs.is_empty() {
            return Ok(0);
        }

        let mut seen_hmacs = HashSet::with_capacity(subject_hmacs.len());
        let mut unique_hmacs: Vec<&str> = Vec::with_capacity(subject_hmacs.len());
        for h in subject_hmacs {
            decode_hex32(h)?;
            if seen_hmacs.insert(h.as_str()) {
                unique_hmacs.push(h.as_str());
            }
        }

        let mut conn = self.pool.acquire().await?;
        let prior_secure_delete: i64 = sqlx::query_scalar("PRAGMA secure_delete")
            .fetch_one(&mut *conn)
            .await?;
        sqlx::query("PRAGMA secure_delete = ON")
            .execute(&mut *conn)
            .await?;

        struct ReplayEventRow {
            id: i64,
            target: Option<String>,
            parsed: serde_json::Value,
            dirty: bool,
        }

        let result: Result<u64, StoreError> = async {
            sqlx::query("BEGIN IMMEDIATE").execute(&mut *conn).await?;
            let inner: Result<u64, StoreError> = async {
                let raw_rows = sqlx::query(
                    "SELECT id, target, metadata_json FROM events \
                     WHERE metadata_json LIKE '%target_hmac%'",
                )
                .fetch_all(&mut *conn)
                .await?;

                let mut state: Vec<ReplayEventRow> = Vec::with_capacity(raw_rows.len());
                for row in &raw_rows {
                    let id: i64 = row.try_get("id")?;
                    let target: Option<String> = row.try_get("target")?;
                    let metadata_raw: String = row.try_get("metadata_json")?;
                    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&metadata_raw)
                        && parsed.is_object()
                    {
                        state.push(ReplayEventRow {
                            id,
                            target,
                            parsed,
                            dirty: false,
                        });
                    }
                }

                let mut scrubbed_total = 0u64;
                let now = Utc::now();
                let now_rfc3339 = format_rfc3339_nanos(now);
                let safe_actor = mask_emails_in_str(actor.trim());
                let mut per_hmac_counts: Vec<(&str, u64)> = Vec::new();

                for subject_hmac in &unique_hmacs {
                    let mut scrubbed_for_hmac = 0u64;
                    for row in &mut state {
                        let Some(obj) = row.parsed.as_object_mut() else {
                            continue;
                        };
                        let mut matched = false;
                        let mut primary_matched = false;

                        if let Some(arr) = obj
                            .get_mut("target_hmacs")
                            .and_then(serde_json::Value::as_array_mut)
                        {
                            let before = arr.len();
                            arr.retain(|v| v.as_str() != Some(*subject_hmac));
                            if arr.len() != before {
                                matched = true;
                            }
                        }
                        if obj.get("target_hmac").and_then(serde_json::Value::as_str)
                            == Some(*subject_hmac)
                        {
                            obj.remove("target_hmac");
                            matched = true;
                        }
                        if obj
                            .get("primary_target_hmac")
                            .and_then(serde_json::Value::as_str)
                            == Some(*subject_hmac)
                        {
                            obj.remove("primary_target_hmac");
                            matched = true;
                            primary_matched = true;
                        }

                        if matched {
                            let has_other_primary = obj.contains_key("primary_target_hmac");
                            let remaining_hmacs = obj
                                .get("target_hmacs")
                                .and_then(serde_json::Value::as_array)
                                .map_or(0, Vec::len);
                            if (primary_matched || (!has_other_primary && remaining_hmacs == 0))
                                && row
                                    .target
                                    .as_deref()
                                    .is_some_and(|t| t.contains('@') || t.contains("%40"))
                            {
                                row.target = Some(ERASED_MARKER.to_owned());
                            }
                            row.dirty = true;
                            scrubbed_for_hmac = scrubbed_for_hmac.saturating_add(1);
                        }
                    }

                    if scrubbed_for_hmac > 0 {
                        per_hmac_counts.push((*subject_hmac, scrubbed_for_hmac));
                        scrubbed_total = scrubbed_total.saturating_add(scrubbed_for_hmac);
                    }
                }

                for row in &state {
                    if row.dirty {
                        let new_meta = serde_json::to_string(&row.parsed)?;
                        sqlx::query(
                            "UPDATE events SET target = ?1, metadata_json = ?2 WHERE id = ?3",
                        )
                        .bind(&row.target)
                        .bind(&new_meta)
                        .bind(row.id)
                        .execute(&mut *conn)
                        .await?;
                    }
                }

                for (subject_hmac, count) in per_hmac_counts {
                    append_erasure_log_in_tx(
                        &mut conn,
                        subject_hmac,
                        count,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        &safe_actor,
                        &now_rfc3339,
                    )
                    .await?;
                }

                Ok(scrubbed_total)
            }
            .await;

            match inner {
                Ok(n) => {
                    sqlx::query("COMMIT").execute(&mut *conn).await?;
                    Ok(n)
                }
                Err(err) => {
                    let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                    Err(err)
                }
            }
        }
        .await;

        if result.is_ok() {
            let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
                .execute(&mut *conn)
                .await;
        }
        let restore_pragma = match prior_secure_delete {
            0 => "PRAGMA secure_delete = OFF",
            2 => "PRAGMA secure_delete = FAST",
            _ => "PRAGMA secure_delete = ON",
        };
        let _ = sqlx::query(restore_pragma).execute(&mut *conn).await;

        result
    }

    /// Lists the most recent `limit` rows from the append-only `erasure_log` newest-first.
    pub async fn list_erasure_log(&self, limit: usize) -> Result<Vec<ErasureLogEntry>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = sqlx::query(
            "SELECT id, seq, prev_hash, row_hash, subject_hmac, \
                    events_scrubbed, staged_actions_scrubbed, held_actions_scrubbed, \
                    spend_ledger_scrubbed, approvals_cancelled, grants_revoked, \
                    taint_scrubbed, receipts_scrubbed, actor, created_at \
             FROM erasure_log \
             ORDER BY seq DESC, id DESC \
             LIMIT ?1",
        )
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(decode_erasure_log_row).collect()
    }

    /// Verifies the cryptographic SHA-256 hash chain across ALL rows in `erasure_log`.
    ///
    /// Fails closed (`valid: false` with diagnostic `error`) if any row was edited, deleted,
    /// inserted out of sequence, reordered, or contains a non-hex `subject_hmac`.
    pub async fn verify_erasure_log(&self) -> Result<ErasureChainVerification, StoreError> {
        let rows = sqlx::query(
            "SELECT id, seq, prev_hash, row_hash, subject_hmac, \
                    events_scrubbed, staged_actions_scrubbed, held_actions_scrubbed, \
                    spend_ledger_scrubbed, approvals_cancelled, grants_revoked, \
                    taint_scrubbed, receipts_scrubbed, actor, created_at \
             FROM erasure_log \
             ORDER BY seq ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut expected_seq = 1i64;
        let mut expected_prev = GENESIS_PREV_HASH.to_owned();
        let mut head_hash: Option<String> = None;
        let mut verified = 0u64;

        for row in &rows {
            let seq: i64 = row.try_get("seq")?;
            let prev_hash: String = row.try_get("prev_hash")?;
            let row_hash: String = row.try_get("row_hash")?;
            let subject_hmac: String = row.try_get("subject_hmac")?;
            let events_scrubbed: i64 = row.try_get("events_scrubbed")?;
            let staged_actions_scrubbed: i64 = row.try_get("staged_actions_scrubbed")?;
            let held_actions_scrubbed: i64 = row.try_get("held_actions_scrubbed")?;
            let spend_ledger_scrubbed: i64 = row.try_get("spend_ledger_scrubbed")?;
            let approvals_cancelled: i64 = row.try_get("approvals_cancelled")?;
            let grants_revoked: i64 = row.try_get("grants_revoked")?;
            let taint_scrubbed: i64 = row.try_get("taint_scrubbed")?;
            let receipts_scrubbed: i64 = row.try_get("receipts_scrubbed")?;
            let actor: String = row.try_get("actor")?;
            let created_at_raw: String = row.try_get("created_at")?;

            if seq != expected_seq {
                return Ok(ErasureChainVerification {
                    valid: false,
                    entries_verified: verified,
                    head_hash,
                    error: Some(format!(
                        "erasure_log sequence gap or reorder: expected seq={expected_seq}, got seq={seq}"
                    )),
                });
            }
            if prev_hash != expected_prev {
                return Ok(ErasureChainVerification {
                    valid: false,
                    entries_verified: verified,
                    head_hash,
                    error: Some(format!(
                        "erasure_log prev_hash mismatch at seq={seq}: expected {expected_prev}, got {prev_hash}"
                    )),
                });
            }
            if decode_hex32(&subject_hmac).is_err() {
                return Ok(ErasureChainVerification {
                    valid: false,
                    entries_verified: verified,
                    head_hash,
                    error: Some(format!(
                        "erasure_log invalid subject_hmac at seq={seq} (must be 64 lowercase hex)"
                    )),
                });
            }
            let recomputed = compute_erasure_row_hash(
                seq,
                &prev_hash,
                &subject_hmac,
                events_scrubbed,
                staged_actions_scrubbed,
                held_actions_scrubbed,
                spend_ledger_scrubbed,
                approvals_cancelled,
                grants_revoked,
                taint_scrubbed,
                receipts_scrubbed,
                &actor,
                &created_at_raw,
            );
            if row_hash != recomputed {
                return Ok(ErasureChainVerification {
                    valid: false,
                    entries_verified: verified,
                    head_hash,
                    error: Some(format!(
                        "erasure_log row_hash mismatch at seq={seq}: expected {recomputed}, got {row_hash}"
                    )),
                });
            }

            expected_prev = row_hash.clone();
            head_hash = Some(row_hash);
            expected_seq = expected_seq.saturating_add(1);
            verified = verified.saturating_add(1);
        }

        Ok(ErasureChainVerification {
            valid: true,
            entries_verified: verified,
            head_hash,
            error: None,
        })
    }
}

#[derive(Default)]
struct DryRunCounts {
    events: u64,
    staged: u64,
    held: u64,
    held_immutable: u64,
    spend: u64,
    grants: u64,
    taint: u64,
    receipts: u64,
    may_still_hold_address: u64,
    may_still_hold_truncated: u64,
}

async fn scan_erasure_counts(
    conn: &mut sqlx::pool::PoolConnection<sqlx::Sqlite>,
    normalized: &str,
    masked_email: &str,
    subject_hmac: &str,
) -> Result<DryRunCounts, StoreError> {
    let (corroborated_call_ids, corroborated_stage_ids) =
        collect_corroborated_ids(conn, normalized, subject_hmac).await?;
    let mut counts = DryRunCounts::default();

    // 1. Events
    let event_rows = sqlx::query(
        "SELECT id, call_id, target, metadata_json FROM events \
         WHERE target IS NOT NULL OR metadata_json != '{}'",
    )
    .fetch_all(&mut **conn)
    .await?;
    for row in &event_rows {
        let call_id: String = row.try_get("call_id")?;
        let target: Option<String> = row.try_get("target")?;
        let meta: String = row.try_get("metadata_json")?;
        let res = scrub_event_row(
            target.as_deref(),
            &meta,
            normalized,
            masked_email,
            subject_hmac,
            corroborated_call_ids.contains(&call_id),
        );
        if res.changed {
            counts.events = counts.events.saturating_add(1);
        }
        if res.may_still_hold_address {
            counts.may_still_hold_address = counts.may_still_hold_address.saturating_add(1);
        } else if !res.changed && res.may_still_hold_truncated {
            counts.may_still_hold_truncated = counts.may_still_hold_truncated.saturating_add(1);
        }
    }

    // 2. Staged actions
    let staged_rows = sqlx::query(
        "SELECT stage_id, call_id, canonical_call_json, state_precondition_json \
         FROM staged_actions \
         WHERE canonical_call_json != ?1 OR state_precondition_json IS NOT NULL",
    )
    .bind(ERASED_STAGED_CALL_JSON)
    .fetch_all(&mut **conn)
    .await?;
    let mut erased_stage_ids = HashSet::new();
    for row in &staged_rows {
        let stage_id: String = row.try_get("stage_id")?;
        let call_id: String = row.try_get("call_id")?;
        let call_json: String = row.try_get("canonical_call_json")?;
        let precond: Option<String> = row.try_get("state_precondition_json")?;
        let corroborated =
            corroborated_stage_ids.contains(&stage_id) || corroborated_call_ids.contains(&call_id);
        let call_out = scrub_text_or_json(&call_json, normalized, ERASED_MARKER, corroborated, 0);
        let precond_out = precond
            .as_deref()
            .map(|p| scrub_text_or_json(p, normalized, ERASED_MARKER, corroborated, 0));
        let matched = call_out.changed
            || precond_out.as_ref().is_some_and(|o| o.changed)
            || corroborated_stage_ids.contains(&stage_id);
        if matched {
            counts.staged = counts.staged.saturating_add(1);
            erased_stage_ids.insert(stage_id);
        } else if call_out.may_still_hold_address
            || precond_out
                .as_ref()
                .is_some_and(|o| o.may_still_hold_address)
        {
            counts.may_still_hold_address = counts.may_still_hold_address.saturating_add(1);
        } else if !corroborated
            && (call_out.may_still_hold_truncated
                || precond_out
                    .as_ref()
                    .is_some_and(|o| o.may_still_hold_truncated))
        {
            counts.may_still_hold_truncated = counts.may_still_hold_truncated.saturating_add(1);
        }
    }

    // 3. Held actions
    let held_rows = sqlx::query(
        "SELECT stage_id, request_json, approved, decided_by, used_at FROM held_actions",
    )
    .fetch_all(&mut **conn)
    .await?;
    for row in &held_rows {
        let stage_id: String = row.try_get("stage_id")?;
        let req_json: String = row.try_get("request_json")?;
        let approved: Option<i64> = row.try_get("approved")?;
        let decided_by: Option<String> = row.try_get("decided_by")?;
        let used_at: Option<String> = row.try_get("used_at")?;
        let corroborated = corroborated_stage_ids.contains(&stage_id);
        let req_out = scrub_held_action_json(&req_json, normalized, corroborated);
        let decided_out = decided_by
            .as_deref()
            .map(|d| scrub_text_or_json(d, normalized, ERASED_MARKER, corroborated, 0));
        let decided_matches = decided_out.as_ref().is_some_and(|o| o.changed);
        let row_may_addr = req_out.may_still_hold_address
            || decided_out
                .as_ref()
                .is_some_and(|o| o.may_still_hold_address);
        let row_may_trunc = req_out.may_still_hold_truncated
            || decided_out
                .as_ref()
                .is_some_and(|o| o.may_still_hold_truncated);

        if used_at.is_some() {
            if req_out.changed || decided_matches {
                counts.held_immutable = counts.held_immutable.saturating_add(1);
            }
            if row_may_addr {
                counts.may_still_hold_address = counts.may_still_hold_address.saturating_add(1);
            } else if !(req_out.changed || decided_matches) && row_may_trunc {
                counts.may_still_hold_truncated = counts.may_still_hold_truncated.saturating_add(1);
            }
        } else if approved.is_none() {
            let will_scrub = req_out.changed || erased_stage_ids.contains(&stage_id);
            if will_scrub {
                counts.held = counts.held.saturating_add(1);
            }
            if row_may_addr {
                counts.may_still_hold_address = counts.may_still_hold_address.saturating_add(1);
            } else if !will_scrub && row_may_trunc {
                counts.may_still_hold_truncated = counts.may_still_hold_truncated.saturating_add(1);
            }
        } else {
            if req_out.changed {
                counts.held = counts.held.saturating_add(1);
            }
            if decided_matches {
                counts.held_immutable = counts.held_immutable.saturating_add(1);
            }
            if row_may_addr {
                counts.may_still_hold_address = counts.may_still_hold_address.saturating_add(1);
            } else if !req_out.changed && !decided_matches && row_may_trunc {
                counts.may_still_hold_truncated = counts.may_still_hold_truncated.saturating_add(1);
            }
        }
    }

    // 4. Spend ledger
    let spend_rows = sqlx::query("SELECT id, call_id, payee FROM spend_ledger WHERE payee != ?1")
        .bind(ERASED_MARKER)
        .fetch_all(&mut **conn)
        .await?;
    for row in &spend_rows {
        let call_id: String = row.try_get("call_id")?;
        let payee: String = row.try_get("payee")?;
        let corroborated = corroborated_call_ids.contains(&call_id);
        let outcome = scrub_text_or_json(&payee, normalized, ERASED_MARKER, corroborated, 0);
        if payee.eq_ignore_ascii_case(normalized) || outcome.changed {
            counts.spend = counts.spend.saturating_add(1);
        } else if outcome.may_still_hold_address {
            counts.may_still_hold_address = counts.may_still_hold_address.saturating_add(1);
        } else if !corroborated && outcome.may_still_hold_truncated {
            counts.may_still_hold_truncated = counts.may_still_hold_truncated.saturating_add(1);
        }
    }

    // 5. Approval grants
    let grant_rows = sqlx::query(
        "SELECT grant_id, target_pattern FROM approval_grants WHERE target_pattern IS NOT NULL",
    )
    .fetch_all(&mut **conn)
    .await?;
    for row in &grant_rows {
        let pat: String = row.try_get("target_pattern")?;
        let outcome = scrub_text_or_json(&pat, normalized, ERASED_MARKER, false, 0);
        if outcome.changed {
            counts.grants = counts.grants.saturating_add(1);
        }
        if outcome.may_still_hold_address {
            counts.may_still_hold_address = counts.may_still_hold_address.saturating_add(1);
        } else if !outcome.changed && outcome.may_still_hold_truncated {
            counts.may_still_hold_truncated = counts.may_still_hold_truncated.saturating_add(1);
        }
    }

    // 6. Taint ledger & artifact taint
    let session_taints = sqlx::query("SELECT session_id, tainted_sources_json FROM taint_ledger")
        .fetch_all(&mut **conn)
        .await?;
    for row in &session_taints {
        let src: String = row.try_get("tainted_sources_json")?;
        let outcome = scrub_text_or_json(&src, normalized, ERASED_MARKER, false, 0);
        if outcome.changed {
            counts.taint = counts.taint.saturating_add(1);
        }
        if outcome.may_still_hold_address {
            counts.may_still_hold_address = counts.may_still_hold_address.saturating_add(1);
        } else if !outcome.changed && outcome.may_still_hold_truncated {
            counts.may_still_hold_truncated = counts.may_still_hold_truncated.saturating_add(1);
        }
    }
    let artifact_taints =
        sqlx::query("SELECT artifact_key, kind, tainted_sources_json FROM artifact_taint")
            .fetch_all(&mut **conn)
            .await?;
    for row in &artifact_taints {
        let src: String = row.try_get("tainted_sources_json")?;
        let outcome = scrub_text_or_json(&src, normalized, ERASED_MARKER, false, 0);
        if outcome.changed {
            counts.taint = counts.taint.saturating_add(1);
        }
        if outcome.may_still_hold_address {
            counts.may_still_hold_address = counts.may_still_hold_address.saturating_add(1);
        } else if !outcome.changed && outcome.may_still_hold_truncated {
            counts.may_still_hold_truncated = counts.may_still_hold_truncated.saturating_add(1);
        }
    }

    // 7. Receipts whose saved details would be deleted.
    let receipts = find_receipts_for_recipient(
        conn,
        normalized,
        &corroborated_call_ids,
        &corroborated_stage_ids,
    )
    .await?;
    counts.receipts = receipts.seqs.len() as u64;
    counts.may_still_hold_address += receipts.may_still_hold_address;
    counts.may_still_hold_truncated += receipts.may_still_hold_truncated;

    Ok(counts)
}

#[allow(clippy::too_many_arguments)]
async fn execute_erasure_in_tx(
    conn: &mut sqlx::pool::PoolConnection<sqlx::Sqlite>,
    normalized: &str,
    masked_email: &str,
    subject_hmac: &str,
    actor: &str,
    approvals_cancelled: u64,
    now: DateTime<Utc>,
    now_rfc3339: &str,
) -> Result<(ErasureReport, Vec<u64>), StoreError> {
    let (corroborated_call_ids, corroborated_stage_ids) =
        collect_corroborated_ids(conn, normalized, subject_hmac).await?;

    let mut may_still_hold_address = 0u64;
    let mut may_still_hold_truncated = 0u64;

    // 1. Scrub matching `events` rows (raw/Case-A/JSON-escaped email, keyed HMAC, or corroborated Case-B).
    let event_rows = sqlx::query(
        "SELECT id, call_id, target, metadata_json FROM events \
         WHERE target IS NOT NULL OR metadata_json != '{}'",
    )
    .fetch_all(&mut **conn)
    .await?;
    let mut events_scrubbed = 0u64;
    for row in &event_rows {
        let id: i64 = row.try_get("id")?;
        let call_id: String = row.try_get("call_id")?;
        let target: Option<String> = row.try_get("target")?;
        let meta: String = row.try_get("metadata_json")?;
        let res = scrub_event_row(
            target.as_deref(),
            &meta,
            normalized,
            masked_email,
            subject_hmac,
            corroborated_call_ids.contains(&call_id),
        );
        if res.changed {
            sqlx::query("UPDATE events SET target = ?1, metadata_json = ?2 WHERE id = ?3")
                .bind(&res.new_target)
                .bind(&res.new_metadata)
                .bind(id)
                .execute(&mut **conn)
                .await?;
            events_scrubbed = events_scrubbed.saturating_add(1);
        }
        if res.may_still_hold_address {
            may_still_hold_address = may_still_hold_address.saturating_add(1);
        } else if !res.changed && res.may_still_hold_truncated {
            may_still_hold_truncated = may_still_hold_truncated.saturating_add(1);
        }
    }

    // 2. Scrub & fail-closed expire matching `staged_actions` rows so they can never be released.
    let staged_rows = sqlx::query(
        "SELECT stage_id, call_id, canonical_call_json, state_precondition_json \
         FROM staged_actions \
         WHERE canonical_call_json != ?1 OR state_precondition_json IS NOT NULL",
    )
    .bind(ERASED_STAGED_CALL_JSON)
    .fetch_all(&mut **conn)
    .await?;
    let mut staged_actions_scrubbed = 0u64;
    let mut erased_stage_ids = HashSet::new();
    for row in &staged_rows {
        let stage_id: String = row.try_get("stage_id")?;
        let call_id: String = row.try_get("call_id")?;
        let call_json: String = row.try_get("canonical_call_json")?;
        let precond: Option<String> = row.try_get("state_precondition_json")?;
        let corroborated =
            corroborated_stage_ids.contains(&stage_id) || corroborated_call_ids.contains(&call_id);
        let call_out = scrub_text_or_json(&call_json, normalized, ERASED_MARKER, corroborated, 0);
        let precond_out = precond
            .as_deref()
            .map(|p| scrub_text_or_json(p, normalized, ERASED_MARKER, corroborated, 0));
        let matched = call_out.changed
            || precond_out.as_ref().is_some_and(|o| o.changed)
            || corroborated_stage_ids.contains(&stage_id);
        if matched {
            sqlx::query(
                "UPDATE staged_actions \
                 SET canonical_call_json = ?1, state_precondition_json = NULL, \
                     status = 'expired', updated_at = ?2 \
                 WHERE stage_id = ?3",
            )
            .bind(ERASED_STAGED_CALL_JSON)
            .bind(now_rfc3339)
            .bind(&stage_id)
            .execute(&mut **conn)
            .await?;
            staged_actions_scrubbed = staged_actions_scrubbed.saturating_add(1);
            erased_stage_ids.insert(stage_id);
        } else if call_out.may_still_hold_address
            || precond_out
                .as_ref()
                .is_some_and(|o| o.may_still_hold_address)
        {
            may_still_hold_address = may_still_hold_address.saturating_add(1);
        } else if !corroborated
            && (call_out.may_still_hold_truncated
                || precond_out
                    .as_ref()
                    .is_some_and(|o| o.may_still_hold_truncated))
        {
            may_still_hold_truncated = may_still_hold_truncated.saturating_add(1);
        }
    }

    // 3. Scrub & cancel matching `held_actions` rows (`used_at IS NULL`); leave historical used
    //    rows (`used_at IS NOT NULL`, protected by `0007` `trg_held_actions_use_once`) untouched
    //    and report them honestly in `held_actions_immutable`.
    let held_rows = sqlx::query(
        "SELECT stage_id, request_json, approved, decided_by, used_at FROM held_actions",
    )
    .fetch_all(&mut **conn)
    .await?;
    let mut held_actions_scrubbed = 0u64;
    let mut held_actions_immutable = 0u64;
    let mut affected_held_stage_ids = Vec::new();
    for row in &held_rows {
        let stage_id: String = row.try_get("stage_id")?;
        let req_json: String = row.try_get("request_json")?;
        let approved: Option<i64> = row.try_get("approved")?;
        let decided_by: Option<String> = row.try_get("decided_by")?;
        let used_at: Option<String> = row.try_get("used_at")?;
        let corroborated = corroborated_stage_ids.contains(&stage_id);
        let req_out = scrub_held_action_json(&req_json, normalized, corroborated);
        let decided_out = decided_by
            .as_deref()
            .map(|d| scrub_text_or_json(d, normalized, ERASED_MARKER, corroborated, 0));
        let decided_matches = decided_out.as_ref().is_some_and(|o| o.changed);
        let row_may_addr = req_out.may_still_hold_address
            || decided_out
                .as_ref()
                .is_some_and(|o| o.may_still_hold_address);
        let row_may_trunc = req_out.may_still_hold_truncated
            || decided_out
                .as_ref()
                .is_some_and(|o| o.may_still_hold_truncated);

        if used_at.is_some() {
            if req_out.changed || decided_matches {
                held_actions_immutable = held_actions_immutable.saturating_add(1);
            }
            if row_may_addr {
                may_still_hold_address = may_still_hold_address.saturating_add(1);
            } else if !(req_out.changed || decided_matches) && row_may_trunc {
                may_still_hold_truncated = may_still_hold_truncated.saturating_add(1);
            }
            continue;
        }

        if approved.is_none() {
            if req_out.changed || erased_stage_ids.contains(&stage_id) {
                sqlx::query(
                    "UPDATE held_actions \
                     SET request_json = ?1, approved = 0, decided_by = 'system:erasure', \
                         decided_at = ?2, pass_expires_at = NULL \
                     WHERE stage_id = ?3 AND approved IS NULL AND used_at IS NULL",
                )
                .bind(&req_out.text)
                .bind(now_rfc3339)
                .bind(&stage_id)
                .execute(&mut **conn)
                .await?;
                held_actions_scrubbed = held_actions_scrubbed.saturating_add(1);
                if let Ok(uuid) = parse_uuid(&stage_id) {
                    affected_held_stage_ids.push(uuid);
                }
            }
            if row_may_addr {
                may_still_hold_address = may_still_hold_address.saturating_add(1);
            } else if !(req_out.changed || erased_stage_ids.contains(&stage_id)) && row_may_trunc {
                may_still_hold_truncated = may_still_hold_truncated.saturating_add(1);
            }
        } else {
            // Already answered (`approved IS NOT NULL`) and unused (`used_at IS NULL`):
            // `trg_held_actions_answer_once` allows updating `request_json` while forbidding
            // changes to `approved`, `decided_by`, and `pass_expires_at`.
            if req_out.changed {
                sqlx::query(
                    "UPDATE held_actions SET request_json = ?1 \
                     WHERE stage_id = ?2 AND used_at IS NULL",
                )
                .bind(&req_out.text)
                .bind(&stage_id)
                .execute(&mut **conn)
                .await?;
                held_actions_scrubbed = held_actions_scrubbed.saturating_add(1);
                if let Ok(uuid) = parse_uuid(&stage_id) {
                    affected_held_stage_ids.push(uuid);
                }
            } else if erased_stage_ids.contains(&stage_id)
                && let Ok(uuid) = parse_uuid(&stage_id)
            {
                affected_held_stage_ids.push(uuid);
            }
            if decided_matches {
                held_actions_immutable = held_actions_immutable.saturating_add(1);
            }
            if row_may_addr {
                may_still_hold_address = may_still_hold_address.saturating_add(1);
            } else if !req_out.changed && !decided_matches && row_may_trunc {
                may_still_hold_truncated = may_still_hold_truncated.saturating_add(1);
            }
        }
    }

    // 4. Replace matching `spend_ledger.payee` with `"[erased]"`, keeping amount & currency intact.
    let spend_rows = sqlx::query("SELECT id, call_id, payee FROM spend_ledger WHERE payee != ?1")
        .bind(ERASED_MARKER)
        .fetch_all(&mut **conn)
        .await?;
    let mut spend_ledger_scrubbed = 0u64;
    for row in &spend_rows {
        let id: i64 = row.try_get("id")?;
        let call_id: String = row.try_get("call_id")?;
        let payee: String = row.try_get("payee")?;
        let corroborated = corroborated_call_ids.contains(&call_id);
        let outcome = scrub_text_or_json(&payee, normalized, ERASED_MARKER, corroborated, 0);
        if payee.eq_ignore_ascii_case(normalized) || outcome.changed {
            sqlx::query("UPDATE spend_ledger SET payee = ?1 WHERE id = ?2")
                .bind(ERASED_MARKER)
                .bind(id)
                .execute(&mut **conn)
                .await?;
            spend_ledger_scrubbed = spend_ledger_scrubbed.saturating_add(1);
        } else if outcome.may_still_hold_address {
            may_still_hold_address = may_still_hold_address.saturating_add(1);
        } else if !corroborated && outcome.may_still_hold_truncated {
            may_still_hold_truncated = may_still_hold_truncated.saturating_add(1);
        }
    }

    // 5. Revoke & scrub matching `approval_grants` rows targeting the erased recipient.
    let grant_rows = sqlx::query(
        "SELECT grant_id, target_pattern FROM approval_grants WHERE target_pattern IS NOT NULL",
    )
    .fetch_all(&mut **conn)
    .await?;
    let mut grants_revoked = 0u64;
    for row in &grant_rows {
        let grant_id: String = row.try_get("grant_id")?;
        let pat: String = row.try_get("target_pattern")?;
        let outcome = scrub_text_or_json(&pat, normalized, ERASED_MARKER, false, 0);
        if outcome.changed {
            sqlx::query(
                "UPDATE approval_grants \
                 SET target_pattern = ?1, revoked_at = COALESCE(revoked_at, ?2) \
                 WHERE grant_id = ?3",
            )
            .bind(&outcome.text)
            .bind(now_rfc3339)
            .bind(&grant_id)
            .execute(&mut **conn)
            .await?;
            grants_revoked = grants_revoked.saturating_add(1);
        }
        if outcome.may_still_hold_address {
            may_still_hold_address = may_still_hold_address.saturating_add(1);
        } else if !outcome.changed && outcome.may_still_hold_truncated {
            may_still_hold_truncated = may_still_hold_truncated.saturating_add(1);
        }
    }

    // 6. Scrub pre-upgrade emails from `taint_ledger` & `artifact_taint` without lowering
    //    monotonic `trust` or `sens`.
    let mut taint_scrubbed = 0u64;
    let session_taints = sqlx::query("SELECT session_id, tainted_sources_json FROM taint_ledger")
        .fetch_all(&mut **conn)
        .await?;
    for row in &session_taints {
        let session_id: String = row.try_get("session_id")?;
        let src: String = row.try_get("tainted_sources_json")?;
        let outcome = scrub_text_or_json(&src, normalized, ERASED_MARKER, false, 0);
        if outcome.changed {
            sqlx::query(
                "UPDATE taint_ledger SET tainted_sources_json = ?1, updated_at = ?2 \
                 WHERE session_id = ?3",
            )
            .bind(&outcome.text)
            .bind(now_rfc3339)
            .bind(&session_id)
            .execute(&mut **conn)
            .await?;
            taint_scrubbed = taint_scrubbed.saturating_add(1);
        }
        if outcome.may_still_hold_address {
            may_still_hold_address = may_still_hold_address.saturating_add(1);
        } else if !outcome.changed && outcome.may_still_hold_truncated {
            may_still_hold_truncated = may_still_hold_truncated.saturating_add(1);
        }
    }
    let artifact_taints =
        sqlx::query("SELECT artifact_key, kind, tainted_sources_json FROM artifact_taint")
            .fetch_all(&mut **conn)
            .await?;
    for row in &artifact_taints {
        let artifact_key: String = row.try_get("artifact_key")?;
        let kind: String = row.try_get("kind")?;
        let src: String = row.try_get("tainted_sources_json")?;
        let outcome = scrub_text_or_json(&src, normalized, ERASED_MARKER, false, 0);
        if outcome.changed {
            sqlx::query(
                "UPDATE artifact_taint SET tainted_sources_json = ?1, updated_at = ?2 \
                 WHERE artifact_key = ?3 AND kind = ?4",
            )
            .bind(&outcome.text)
            .bind(now_rfc3339)
            .bind(&artifact_key)
            .bind(&kind)
            .execute(&mut **conn)
            .await?;
            taint_scrubbed = taint_scrubbed.saturating_add(1);
        }
        if outcome.may_still_hold_address {
            may_still_hold_address = may_still_hold_address.saturating_add(1);
        } else if !outcome.changed && outcome.may_still_hold_truncated {
            may_still_hold_truncated = may_still_hold_truncated.saturating_add(1);
        }
    }

    // 7. Delete the saved details of matching receipts. The caller writes the receipt that says so.
    let receipts = find_receipts_for_recipient(
        conn,
        normalized,
        &corroborated_call_ids,
        &corroborated_stage_ids,
    )
    .await?;
    may_still_hold_address += receipts.may_still_hold_address;
    may_still_hold_truncated += receipts.may_still_hold_truncated;
    for seq in &receipts.seqs {
        sqlx::query("DELETE FROM receipt_details WHERE seq = ?1")
            .bind(seq.cast_signed())
            .execute(&mut **conn)
            .await?;
    }
    let receipts_scrubbed = receipts.seqs.len() as u64;

    // 8. Append hash-chained row into `erasure_log` inside the SAME transaction (ZERO raw email).
    let (seq, row_hash) = append_erasure_log_in_tx(
        conn,
        subject_hmac,
        events_scrubbed,
        staged_actions_scrubbed,
        held_actions_scrubbed,
        spend_ledger_scrubbed,
        approvals_cancelled,
        grants_revoked,
        taint_scrubbed,
        receipts_scrubbed,
        actor,
        now_rfc3339,
    )
    .await?;

    let total = events_scrubbed
        .saturating_add(staged_actions_scrubbed)
        .saturating_add(held_actions_scrubbed)
        .saturating_add(spend_ledger_scrubbed)
        .saturating_add(approvals_cancelled)
        .saturating_add(grants_revoked)
        .saturating_add(taint_scrubbed)
        .saturating_add(receipts_scrubbed);

    let report = ErasureReport {
        dry_run: false,
        subject_hmac: subject_hmac.to_owned(),
        events_scrubbed,
        staged_actions_scrubbed,
        held_actions_scrubbed,
        held_actions_immutable,
        spend_ledger_scrubbed,
        approvals_cancelled,
        grants_revoked,
        taint_scrubbed,
        receipts_scrubbed,
        may_still_hold_address,
        may_still_hold_truncated_address: may_still_hold_truncated,
        total_scrubbed: total,
        erasure_log_seq: Some(seq),
        erasure_log_hash: Some(row_hash),
        created_at: now,
        affected_held_stage_ids,
    };
    Ok((report, receipts.seqs))
}

#[allow(clippy::too_many_arguments)]
async fn append_erasure_log_in_tx(
    conn: &mut sqlx::pool::PoolConnection<sqlx::Sqlite>,
    subject_hmac: &str,
    events_scrubbed: u64,
    staged_actions_scrubbed: u64,
    held_actions_scrubbed: u64,
    spend_ledger_scrubbed: u64,
    approvals_cancelled: u64,
    grants_revoked: u64,
    taint_scrubbed: u64,
    receipts_scrubbed: u64,
    actor: &str,
    created_at_rfc3339: &str,
) -> Result<(i64, String), StoreError> {
    let last =
        sqlx::query("SELECT seq, row_hash FROM erasure_log ORDER BY seq DESC, id DESC LIMIT 1")
            .fetch_optional(&mut **conn)
            .await?;

    let (seq, prev_hash) = match last {
        Some(row) => {
            let last_seq: i64 = row.try_get("seq")?;
            let last_hash: String = row.try_get("row_hash")?;
            (last_seq.saturating_add(1), last_hash)
        }
        None => (1i64, GENESIS_PREV_HASH.to_owned()),
    };

    let events_i64 = i64::try_from(events_scrubbed).unwrap_or(i64::MAX);
    let staged_i64 = i64::try_from(staged_actions_scrubbed).unwrap_or(i64::MAX);
    let held_i64 = i64::try_from(held_actions_scrubbed).unwrap_or(i64::MAX);
    let spend_i64 = i64::try_from(spend_ledger_scrubbed).unwrap_or(i64::MAX);
    let approvals_i64 = i64::try_from(approvals_cancelled).unwrap_or(i64::MAX);
    let grants_i64 = i64::try_from(grants_revoked).unwrap_or(i64::MAX);
    let taint_i64 = i64::try_from(taint_scrubbed).unwrap_or(i64::MAX);
    let receipts_i64 = i64::try_from(receipts_scrubbed).unwrap_or(i64::MAX);

    let row_hash = compute_erasure_row_hash(
        seq,
        &prev_hash,
        subject_hmac,
        events_i64,
        staged_i64,
        held_i64,
        spend_i64,
        approvals_i64,
        grants_i64,
        taint_i64,
        receipts_i64,
        actor,
        created_at_rfc3339,
    );

    sqlx::query(
        "INSERT INTO erasure_log (\
            seq, prev_hash, row_hash, subject_hmac, \
            events_scrubbed, staged_actions_scrubbed, held_actions_scrubbed, \
            spend_ledger_scrubbed, approvals_cancelled, grants_revoked, \
            taint_scrubbed, receipts_scrubbed, actor, created_at\
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )
    .bind(seq)
    .bind(&prev_hash)
    .bind(&row_hash)
    .bind(subject_hmac)
    .bind(events_i64)
    .bind(staged_i64)
    .bind(held_i64)
    .bind(spend_i64)
    .bind(approvals_i64)
    .bind(grants_i64)
    .bind(taint_i64)
    .bind(receipts_i64)
    .bind(actor)
    .bind(created_at_rfc3339)
    .execute(&mut **conn)
    .await?;

    Ok((seq, row_hash))
}

fn decode_erasure_log_row(row: &sqlx::sqlite::SqliteRow) -> Result<ErasureLogEntry, StoreError> {
    let created_raw: String = row.try_get("created_at")?;
    Ok(ErasureLogEntry {
        id: row.try_get("id")?,
        seq: row.try_get("seq")?,
        prev_hash: row.try_get("prev_hash")?,
        row_hash: row.try_get("row_hash")?,
        subject_hmac: row.try_get("subject_hmac")?,
        events_scrubbed: row.try_get("events_scrubbed")?,
        staged_actions_scrubbed: row.try_get("staged_actions_scrubbed")?,
        held_actions_scrubbed: row.try_get("held_actions_scrubbed")?,
        spend_ledger_scrubbed: row.try_get("spend_ledger_scrubbed")?,
        approvals_cancelled: row.try_get("approvals_cancelled")?,
        grants_revoked: row.try_get("grants_revoked")?,
        taint_scrubbed: row.try_get("taint_scrubbed")?,
        receipts_scrubbed: row.try_get("receipts_scrubbed")?,
        actor: row.try_get("actor")?,
        created_at: parse_rfc3339_utc(&created_raw)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_normalization_and_masking_cover_edge_cases() {
        assert_eq!(
            normalize_recipient_email("  Alice@Example.Test ").unwrap(),
            "alice@example.test"
        );
        assert_eq!(
            normalize_recipient_email("o'brien@x.com").unwrap(),
            "o'brien@x.com"
        );
        assert!(normalize_recipient_email("").is_err());
        assert!(normalize_recipient_email("   ").is_err());
        assert!(normalize_recipient_email("not-an-email").is_err());
        assert!(normalize_recipient_email("alice@localhost").is_err());
        assert!(normalize_recipient_email("alice@example.123").is_err());
        assert!(normalize_recipient_email("a b@example.test").is_err());
        assert!(normalize_recipient_email("alice@bad..test").is_err());
        // Non-ASCII accented names & IDN domains are rejected fail-closed.
        assert!(normalize_recipient_email("josé@example.com").is_err());
        assert!(normalize_recipient_email("alice@münchen.de").is_err());

        assert_eq!(
            mask_email_address("alice@example.test"),
            "a***@example.test"
        );
        assert_eq!(mask_email_address("a@example.test"), "***@example.test");
        assert_eq!(mask_email_address("o'brien@x.com"), "o***@x.com");
        assert_eq!(mask_emails_in_str("o'brien@x.com"), "o***@x.com");
        assert_eq!(
            mask_emails_in_str("sent to Alice@Example.Test and bob@example.test; pkg@1.2.3"),
            "sent to a***@example.test and b***@example.test; pkg@1.2.3"
        );
        // Strictly idempotent.
        let once = mask_emails_in_str("lease:owner@example.test:1234");
        assert_eq!(once, "lease:o***@example.test:1234");
        assert_eq!(mask_emails_in_str(&once), once);
    }

    #[test]
    fn json_escapes_in_json_nested_json_and_cut_json_mask_and_erase_cleanly() {
        let target = "margaret.thornbury@example.com";

        // 1. Masking parseable JSON preserves valid JSON and first letter (never \n***@ or \u***@).
        let json_nl = r#"{"body":"Hi\nmargaret.thornbury@example.com","ctrl":"\u0001margaret.thornbury@example.com"}"#;
        let masked = mask_emails_in_str(json_nl);
        let parsed: serde_json::Value =
            serde_json::from_str(&masked).expect("masked JSON must stay valid JSON");
        assert_eq!(parsed["body"], "Hi\nm***@example.com");
        assert_eq!(parsed["ctrl"], "\u{0001}m***@example.com");

        // 2. Masking cut/unparseable JSON preserves escapes and never corrupts \u0001 -> \u***@.
        let cut_json = r#"{"body":"Hi\nmargaret.thornbury@example.com","ctrl":"\u0001margaret.thornbury@exam…"#;
        let masked_cut = mask_emails_in_str(cut_json);
        assert!(masked_cut.contains(r"\nm***@example.com"), "{masked_cut}");
        assert!(masked_cut.contains(r"\u0001m***@…"), "{masked_cut}");
        assert!(!masked_cut.contains(r"\u***@"), "{masked_cut}");

        // 3. Erasing parseable JSON handles \n, \r, \t, \b, \f, \u0001 AND object keys AND nested JSON!
        let nested_inner =
            serde_json::to_string(&serde_json::json!({ "body": format!("Copy:\n{target}") }))
                .unwrap();
        let payload = serde_json::to_string(&serde_json::json!({
            "nl": format!("Copy to:\n{target}"),
            "cr": format!("Copy to:\r{target}"),
            "tab": format!("Copy to:\t{target}"),
            "bs": format!("Copy to:\u{0008}{target}"),
            "ff": format!("Copy to:\u{000C}{target}"),
            "u01": format!("\u{0001}{target}"),
            "nested": nested_inner,
            format!("\n{target}"): "key-val",
            "literal_backslash_n": format!("Copy:\\n{target}"),
            "other_person_n": format!("Copy: n{target}"),
        }))
        .unwrap();

        let (erased, changed) = replace_email_case_insensitive(&payload, target, ERASED_MARKER);
        assert!(changed);
        let out: serde_json::Value = serde_json::from_str(&erased).expect("valid JSON");
        assert_eq!(out["nl"], "Copy to:\n[erased]");
        assert_eq!(out["cr"], "Copy to:\r[erased]");
        assert_eq!(out["tab"], "Copy to:\t[erased]");
        assert_eq!(out["bs"], "Copy to:\u{0008}[erased]");
        assert_eq!(out["ff"], "Copy to:\u{000C}[erased]");
        assert_eq!(out["u01"], "\u{0001}[erased]");
        assert_eq!(out["\n[erased]"], "key-val");
        let inner_out: serde_json::Value =
            serde_json::from_str(out["nested"].as_str().unwrap()).unwrap();
        assert_eq!(inner_out["body"], "Copy:\n[erased]");
        // Escaped `\\nmargaret` decodes to `\nmargaret` -> NOT falsely erased!
        assert_eq!(out["literal_backslash_n"], format!("Copy:\\n{target}"));
        // Plain `nmargaret` is another person -> NOT falsely erased!
        assert_eq!(out["other_person_n"], format!("Copy: n{target}"));

        // 4. Cut/unparseable JSON and cut nested JSON erase escapes without erasing bare `nmargaret`!
        let cut_top = format!(
            r#"{{"body":"Copy:\n{target} and \t{target} and \u0001{target} and n{target}…"#
        );
        let (cut_erased, cut_ch) = replace_email_case_insensitive(&cut_top, target, ERASED_MARKER);
        assert!(cut_ch);
        assert!(cut_erased.contains(r"\n[erased]"), "{cut_erased}");
        assert!(cut_erased.contains(r"\t[erased]"), "{cut_erased}");
        assert!(cut_erased.contains(r"\u0001[erased]"), "{cut_erased}");
        assert!(cut_erased.contains(&format!("n{target}")), "{cut_erased}");

        let cut_nested = format!(r#"{{"inner":"{{\"body\":\"Copy:\\n{target}…"#);
        let (cn_erased, cn_ch) = replace_email_case_insensitive(&cut_nested, target, ERASED_MARKER);
        assert!(cn_ch);
        assert!(cn_erased.contains(r"\\n[erased]"), "{cn_erased}");
    }

    #[test]
    fn symbol_prefixed_addresses_stay_unchanged_and_flag_may_still_hold_address() {
        let target = "margaret.thornbury@example.com";

        let ambiguous = [
            format!("-{target}"),
            format!("|{target}|"),
            format!("_{target}_"),
            format!("#{target}"),
            format!("~{target}"),
            format!("!{target}"),
            format!("${target}"),
            format!("+{target}"),
            format!("\"...{target}\""),
            format!("*{target}"),
            format!("it's '{target}"),
            format!(r#"{{"body":"item:\n-{target}"}}"#),
            "...margaret.thornbury@exam…".to_owned(),
            // Literal backslash + n/r/t/b/f (or \uXXXX) directly before the address,
            // plus doubled escapes and cut-off triple-nested JSON previews.
            format!(r"Copy to:\n{target}"),
            format!(r"Copy to:\r{target}"),
            format!(r"Copy to:\t{target}"),
            format!(r"Copy to:\b{target}"),
            format!(r"Copy to:\f{target}"),
            format!(r"Copy to:\u0001{target}"),
            r"Copy to:\nmargaret.thornbury@exam…".to_owned(),
            format!(r#"{{"note":"Copy to:\\n{target}"}}"#),
            format!(r#"{{"a":"{{\"b\":\"{{\\\"c\\\":\\\"Copy:\\\\n{target}…"#),
            format!(r#"{{"a":"{{\"b\":\"{{\\\"c\\\":\\\"Copy:\\\\u0001{target}…"#),
        ];
        for input in &ambiguous {
            let (out, changed) = replace_email_case_insensitive(input, target, ERASED_MARKER);
            assert!(!changed && out == *input, "must leave unchanged: {input}");
            assert!(
                has_symbol_prefixed_email_address(input, target),
                "must flag may_still_hold_address for: {input}"
            );
        }

        // Compound other-person addresses with a letter/digit before the symbol (and plain
        // `n`/`r`/`t`/`b`/`f`/`u0001` prefixes with NO backslash) stay untouched AND MUST NOT be
        // flagged in `may_still_hold_address`.
        let other_people = [
            format!("o'{target}"),
            format!("n{target}"),
            format!("r{target}"),
            format!("t{target}"),
            format!("b{target}"),
            format!("f{target}"),
            format!("u0001{target}"),
            format!("r&{target}"),
            format!("r-{target}"),
            format!("foo+{target}"),
            format!("foo%2B{target}"),
            format!("a.{target}"),
        ];
        for input in &other_people {
            let (out, changed) = replace_email_case_insensitive(input, target, ERASED_MARKER);
            assert!(!changed && out == *input, "must leave unchanged: {input}");
            assert!(
                !has_symbol_prefixed_email_address(input, target),
                "must NOT flag may_still_hold_address for other person: {input}"
            );
        }
    }

    #[test]
    fn rfc_local_part_left_boundaries_and_real_delimiters() {
        let target = "margaret.thornbury@example.com";

        // Every RFC local-part prefix character preceded by a letter MUST block erasure of another person.
        for prefix_char in [
            '\'', '!', '#', '$', '%', '&', '*', '^', '`', '{', '|', '}', '~', '+', '-', '_', '.',
            'a', '0',
        ] {
            let other = format!("r{prefix_char}{target}");
            let (out, changed) = replace_email_case_insensitive(&other, target, ERASED_MARKER);
            assert!(
                !changed && out == other,
                "prefix 'r{prefix_char}' must NOT erase {other}, got {out}"
            );
            assert!(
                !has_symbol_prefixed_email_address(&other, target),
                "compound other person 'r{prefix_char}' must NOT be flagged"
            );
        }

        // Real opening delimiters and sentence-final punctuation MUST match & erase cleanly.
        let cases = [
            (format!("'{target}'"), format!("'{ERASED_MARKER}'")),
            (format!("`{target}`"), format!("`{ERASED_MARKER}`")),
            (format!("*{target}*"), format!("*{ERASED_MARKER}*")),
            (format!("**{target}**"), format!("**{ERASED_MARKER}**")),
            (format!("{{{target}}}"), format!("{{{ERASED_MARKER}}}")),
            (
                format!("https://x.test/?a=1&{target}"),
                format!("https://x.test/?a=1&{ERASED_MARKER}"),
            ),
            (
                format!("mailto%3A{target}"),
                format!("mailto%3A{ERASED_MARKER}"),
            ),
            (
                format!("hello%20{target}%3E"),
                format!("hello%20{ERASED_MARKER}%3E"),
            ),
            (
                format!("sent to {target}."),
                format!("sent to {ERASED_MARKER}."),
            ),
            (
                format!("sent to {target}..."),
                format!("sent to {ERASED_MARKER}..."),
            ),
            (
                format!("sent to {target}--done"),
                format!("sent to {ERASED_MARKER}--done"),
            ),
        ];
        for (input, expected) in cases {
            let (out, changed) = replace_email_case_insensitive(&input, target, ERASED_MARKER);
            assert!(changed, "expected match for {input}");
            assert_eq!(out, expected, "unexpected output for {input}");
        }
    }

    #[test]
    fn truncated_emails_mask_before_cut_and_handle_case_a_and_b() {
        let target = "margaret.thornbury@example.com";

        let long_msg = format!("{} {target}", "x".repeat(55));
        let truncated = truncate_with_masked_emails(&long_msg, 80);
        assert!(truncated.chars().count() <= 80);
        assert!(!truncated.contains("margaret"));
        assert!(truncated.contains("m***@example.com"));

        let live = format!("from a@example.com {} {target}", "x".repeat(40));
        let safe = mask_straddling_emails_at_char_limit(&live, 75);
        assert!(safe.contains("a@example.com"));
        assert!(!safe.contains("margaret"));
        assert!(safe.contains("m***@example.com"));

        let (out_a, ch_a) =
            replace_email_case_insensitive("to margaret.thornbury@exam…", target, ERASED_MARKER);
        assert!(ch_a);
        assert_eq!(out_a, "to [erased]…");

        let (out_other_a, ch_other_a) =
            replace_email_case_insensitive("to o'margaret.thornbury@exam…", target, ERASED_MARKER);
        assert!(!ch_other_a);
        assert_eq!(out_other_a, "to o'margaret.thornbury@exam…");

        assert!(has_truncated_local_tail("to margaret.tho…", target, 3));
        assert!(!has_truncated_local_tail("to o'margaret.tho…", target, 3));
        let (out_b, ch_b) =
            replace_truncated_local_tail("to margaret.tho…", target, ERASED_MARKER, 2);
        assert!(ch_b);
        assert_eq!(out_b, "to [erased]…");
    }

    #[test]
    fn sanitize_resource_uri_removes_raw_emails_and_query_params() {
        assert_eq!(
            sanitize_resource_uri_for_audit("mailto:alice@example.test"),
            "mailto:a***@example.test"
        );
        assert_eq!(
            sanitize_resource_uri_for_audit("mail://alice@example.test/1"),
            "mail://a***@example.test/1"
        );
        assert_eq!(
            sanitize_resource_uri_for_audit(
                "https://mail.example.test/msg?to=alice%40example.test&k=1#frag"
            ),
            "https://mail.example.test/msg?[redacted]"
        );
        assert_eq!(
            sanitize_resource_uri_for_audit("file:///workspace/notes.txt"),
            "file:///workspace/notes.txt"
        );
    }

    #[test]
    fn boundary_aware_replacement_does_not_corrupt_superstrings() {
        let input = r#"{"to":"alice@example.test","cc":"malice@example.test","other":"alice@example.test.org"}"#;
        let (out, changed) =
            replace_email_case_insensitive(input, "alice@example.test", ERASED_MARKER);
        assert!(changed);
        assert_eq!(
            out,
            r#"{"to":"[erased]","cc":"malice@example.test","other":"alice@example.test.org"}"#
        );
    }

    #[test]
    fn audit_hmac_key_debug_is_redacted_and_differs_from_unsalted_sha256() {
        let key = AuditHmacKey::from_bytes([0x42; 32]);
        assert_eq!(format!("{key:?}"), "AuditHmacKey(<REDACTED>)");
        let unsalted: [u8; 32] = Sha256::digest(br#"{"email":"alice@example.test"}"#).into();
        let keyed = key.hmac_audit_args(&unsalted);
        assert_ne!(keyed, unsalted);
        assert_eq!(keyed, key.hmac_audit_args(&unsalted));
    }

    #[test]
    fn linear_time_on_1mb_adversarial_inputs() {
        let inputs = [
            "@".repeat(1_000_000),
            "a@".repeat(500_000),
            "a".repeat(1_000_000),
            format!("{}a@b.co", "'".repeat(500_000)),
            format!("{}a@b.co", "a".repeat(1_000_000)),
            "\u{2026}".repeat(300_000),
            format!("a@b.{}", "x".repeat(500_000)),
            format!(r#"{{"body":"{}a@b.co"#, "\\".repeat(500_000)),
        ];
        let start = std::time::Instant::now();
        for input in &inputs {
            let _ = mask_emails_in_str(input);
            let _ = replace_email_case_insensitive(
                input,
                "margaret.thornbury@example.com",
                ERASED_MARKER,
            );
            let _ = has_symbol_prefixed_email_address(input, "margaret.thornbury@example.com");
            let _ = has_truncated_local_tail(input, "margaret.thornbury@example.com", 3);
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "adversarial 1MB inputs took {:?} (expected linear time)",
            start.elapsed()
        );
    }

    #[test]
    fn deep_json_nesting_depth_40_to_64_masks_extracts_and_scrubs_cleanly() {
        fn wrap_depth(mut val: serde_json::Value, depth: usize) -> serde_json::Value {
            for _ in 0..depth {
                val = serde_json::json!({ "nested": val });
            }
            val
        }

        let target = "alice@example.test";
        for depth in [40usize, 64usize] {
            let mut val = wrap_depth(serde_json::json!({ "to": target }), depth);
            assert!(
                contains_email_in_json(&val, target),
                "depth {depth}: contains_email_in_json must traverse"
            );
            assert_eq!(
                extract_normalized_emails_from_json(&val),
                vec![target.to_owned()],
                "depth {depth}: extract_normalized_emails_from_json must traverse"
            );

            let serialized = serde_json::to_string(&val).unwrap();
            let (scrubbed, changed) =
                replace_email_case_insensitive(&serialized, target, ERASED_MARKER);
            assert!(changed, "depth {depth}: erasure must scrub deep leaf");
            assert!(!scrubbed.contains(target));
            assert!(scrubbed.contains(ERASED_MARKER));

            mask_emails_in_json_value(&mut val);
            let masked_str = serde_json::to_string(&val).unwrap();
            assert!(!masked_str.contains(target));
            assert!(masked_str.contains("a***@example.test"));
        }
    }

    #[test]
    fn local_part_scanner_handles_over64_percent_brace_and_accented_utf8_neighbors() {
        // 1. >64-char local part must NOT leak prefix or extract a bogus 64-char email.
        let over64 = format!("secretprefix{}@example.com", "a".repeat(64));
        assert_eq!(mask_emails_in_str(&over64), over64);
        assert!(extract_normalized_emails(&over64).is_empty());

        // Exact legal 64-char local part STILL masks and extracts cleanly.
        let exact64 = format!("{}@example.com", "a".repeat(64));
        assert_eq!(mask_emails_in_str(&exact64), "a***@example.com");
        assert_eq!(extract_normalized_emails(&exact64), vec![exact64]);

        // 2. Bare `%` (non-delimiter) and `}` inside local parts mask cleanly without splitting.
        assert_eq!(
            mask_emails_in_str("foo%alice@example.com"),
            "f***@example.com"
        );
        assert_eq!(
            extract_normalized_emails("foo%alice@example.com"),
            vec!["foo%alice@example.com".to_owned()]
        );
        assert_eq!(
            mask_emails_in_str("o}brien@example.com"),
            "o***@example.com"
        );
        assert_eq!(
            extract_normalized_emails("o}brien@example.com"),
            vec!["o}brien@example.com".to_owned()]
        );
        // Standalone `}alice@example.com` is NOT extracted as `alice@example.com`.
        assert!(extract_normalized_emails("foo }alice@example.com").is_empty());

        // 3. Non-ASCII alphabetic neighbors must NOT corrupt or partially mask accented emails.
        for accented in [
            "joséalice@example.com",
            "alice@example.comé",
            "josé.alice@example.com",
        ] {
            let (out, changed) =
                replace_email_case_insensitive(accented, "alice@example.com", ERASED_MARKER);
            assert!(!changed && out == accented, "must not erase {accented}");
            assert_eq!(
                mask_emails_in_str(accented),
                accented,
                "must not partially mask {accented}"
            );
            assert!(
                extract_normalized_emails(accented).is_empty(),
                "must not extract bogus ASCII suffix from {accented}"
            );
        }

        // Accented compound names must NOT be falsely flagged in `may_still_hold_address`.
        assert!(!has_symbol_prefixed_email_address(
            "maría.margaret.thornbury@example.com",
            "margaret.thornbury@example.com"
        ));
        assert!(!has_symbol_prefixed_email_address(
            "josé.margaret.thornbury@example.com",
            "margaret.thornbury@example.com"
        ));

        // Non-letter Unicode punctuation (`“`, `”`, `—`, `…`) STILL acts as a valid boundary!
        for (input, expected_masked, expected_erased) in [
            ("“alice@example.com”", "“a***@example.com”", "“[erased]”"),
            ("—alice@example.com—", "—a***@example.com—", "—[erased]—"),
            ("…alice@example.com…", "…a***@example.com…", "…[erased]…"),
        ] {
            assert_eq!(mask_emails_in_str(input), expected_masked);
            assert_eq!(
                extract_normalized_emails(input),
                vec!["alice@example.com".to_owned()]
            );
            let (erased, changed) =
                replace_email_case_insensitive(input, "alice@example.com", ERASED_MARKER);
            assert!(changed);
            assert_eq!(erased, expected_erased);
        }
    }
}
